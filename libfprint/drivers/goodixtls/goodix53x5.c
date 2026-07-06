/*
 * Goodix 53x5 (GF5288, e.g. 27c6:5395) fingerprint driver for libfprint.
 *
 * Copyright (C) 2026  (adventure port)
 *
 * This library is free software; you can redistribute it and/or modify it
 * under the terms of the GNU Lesser General Public License as published by the
 * Free Software Foundation; either version 2.1 of the License, or (at your
 * option) any later version.
 *
 * Unlike the 51x0 sibling (goodix511.c, which builds on the two-layer "wrapped"
 * transport in goodix.c + an external TLS socket), the 53x5 speaks the flat
 * "wrapless" protocol and an in-firmware GTLS channel. This driver is therefore
 * standalone: it talks to gusb directly and drives the ported, golden-vector
 * tested modules:
 *   goodix_wrapless / goodix_wl_transport  - framing + USB chunking
 *   goodix_gtls / goodix_gtls_data         - PSK/handshake + sensor-data decrypt
 *   goodix_calib                           - OTP -> calibration -> config blob
 *   goodix_capture                         - 12-bit image unpack
 *
 * The sequencing mirrors driver_53x5.py (device_init + main capture loop).
 * Transfers are synchronous within SSM states for clarity; this is the initial
 * hardware-bring-up version and the finger-detect timing is expected to be
 * tuned against the real sensor.
 */

#define FP_COMPONENT "goodixtls53x5"

#include <glib.h>
#include <string.h>

#include "drivers_api.h"
#include "fpi-image-device.h"
#include "fpi-image.h"
#include "fpi-ssm.h"
#include "fpi-usb-transfer.h"

#include "goodix_wrapless.h"
#include "goodix_wl_transport.h"
#include "goodix_gtls.h"
#include "goodix_gtls_data.h"
#include "goodix_calib.h"
#include "goodix_capture.h"

#define GOODIX53X5_INTERFACE 1
#define GOODIX53X5_EP_OUT (0x03 | FPI_USB_ENDPOINT_OUT)
#define GOODIX53X5_EP_IN (0x81 | FPI_USB_ENDPOINT_IN)

#define GX_TIMEOUT 2000       /* ms, normal command turnaround     */
#define GX_FINGER_TIMEOUT 0   /* ms, 0 == wait indefinitely (FDT)  */

#define GX_RX_BUFSIZE (GOODIX_WL_MAX_FRAME + GOODIX_WL_USB_CHUNK_SIZE)

/* The all-zero PSK (32 bytes) and its white-box, from driver_53x5.py. */
static const guint8 GX_PSK[32] = { 0 };
static const guint8 GX_PSK_WHITE_BOX[96] = {
  0xec, 0x35, 0xae, 0x3a, 0xbb, 0x45, 0xed, 0x3f, 0x12, 0xc4, 0x75, 0x1f, 0x1e,
  0x5c, 0x2c, 0xc0, 0x5b, 0x3c, 0x54, 0x52, 0xe9, 0x10, 0x4d, 0x9f, 0x2a, 0x31,
  0x18, 0x64, 0x4f, 0x37, 0xa0, 0x4b, 0x6f, 0xd6, 0x6b, 0x1d, 0x97, 0xcf, 0x80,
  0xf1, 0x34, 0x5f, 0x76, 0xc8, 0x4f, 0x03, 0xff, 0x30, 0xbb, 0x51, 0xbf, 0x30,
  0x8f, 0x2a, 0x98, 0x75, 0xc4, 0x1e, 0x65, 0x92, 0xcd, 0x2a, 0x2f, 0x9e, 0x60,
  0x80, 0x9b, 0x17, 0xb5, 0x31, 0x60, 0x37, 0xb6, 0x9b, 0xb2, 0xfa, 0x5d, 0x4c,
  0x8a, 0xc3, 0x1e, 0xdb, 0x33, 0x94, 0x04, 0x6e, 0xc0, 0x6b, 0xbd, 0xac, 0xc5,
  0x7d, 0xa6, 0xa7, 0x56, 0xc5,
};

struct _FpiDeviceGoodixTls53x5
{
  FpImageDevice parent;

  guint8 *rx;                 /* reassembly buffer (GX_RX_BUFSIZE) */
  GoodixCalibParams calib;
  guint8 fdt_base[GOODIX_WL_USB_CHUNK_SIZE]; /* 24-byte manual FDT base */
  guint8 calib_image_valid;
  guint16 calib_image[GOODIX53X5_SENSOR_PIXELS];

  GoodixGtlsKeys keys;
  guint32 server_counter;
  gboolean gtls_up;
};

G_DECLARE_FINAL_TYPE (FpiDeviceGoodixTls53x5, fpi_device_goodixtls53x5, FPI,
                      DEVICE_GOODIXTLS53X5, FpImageDevice);
G_DEFINE_TYPE (FpiDeviceGoodixTls53x5, fpi_device_goodixtls53x5,
               FP_TYPE_IMAGE_DEVICE);

static const FpIdEntry id_table[] = {
  { .vid = 0x27c6, .pid = 0x5395 },
  { .vid = 0, .pid = 0, .driver_data = 0 },
};

/* ------------------------------------------------------------- transport */

/* Send a fully-built frame: split into 0x40 packets and push in one bulk
 * transfer (the USB layer packetises on 64-byte boundaries, so each logical
 * chunk lands as one packet, exactly as the Python reference sends them). */
static gboolean
gx_send_frame (FpDevice *dev, const guint8 *frame, gsize frame_len,
               GError **error)
{
  gsize nchunks = goodix_wl_num_chunks (frame_len);
  gsize wire_len = nchunks * GOODIX_WL_USB_CHUNK_SIZE;
  guint8 *wire = g_malloc0 (wire_len);
  FpiUsbTransfer *transfer;
  gboolean ok;

  goodix_wl_split_chunks (frame, frame_len, wire);

  transfer = fpi_usb_transfer_new (dev);
  transfer->short_is_error = TRUE;
  fpi_usb_transfer_fill_bulk_full (transfer, GOODIX53X5_EP_OUT, wire, wire_len,
                                   g_free);
  ok = fpi_usb_transfer_submit_sync (transfer, GX_TIMEOUT, error);
  fpi_usb_transfer_unref (transfer);
  return ok;
}

/* Receive one complete frame into self->rx, via the streaming reassembler.
 * Returns the frame via the frame and frame_len out-params (into self->rx). */
static gboolean
gx_recv_frame (FpDevice *dev, guint timeout, const guint8 **frame,
               gsize *frame_len, GError **error)
{
  FpiDeviceGoodixTls53x5 *self = FPI_DEVICE_GOODIXTLS53X5 (dev);
  GoodixWlReasm reasm;
  int empty_reads = 0;

  goodix_wl_reasm_init (&reasm, self->rx, GX_RX_BUFSIZE);

  for (;;)
    {
      FpiUsbTransfer *transfer = fpi_usb_transfer_new (dev);
      GoodixWlReasmStatus st;

      transfer->short_is_error = FALSE;
      fpi_usb_transfer_fill_bulk (transfer, GOODIX53X5_EP_IN,
                                  GOODIX_WL_USB_CHUNK_SIZE);
      if (!fpi_usb_transfer_submit_sync (transfer, timeout, error))
        {
          fpi_usb_transfer_unref (transfer);
          return FALSE;
        }

      /* The sensor emits empty packets while a reply is pending; skip them and
       * retry, exactly like the reference's _recv_next_chunk(). */
      if (transfer->actual_length == 0)
        {
          fpi_usb_transfer_unref (transfer);
          if (++empty_reads > 1024)
            {
              g_set_error_literal (error, FP_DEVICE_ERROR,
                                   FP_DEVICE_ERROR_PROTO,
                                   "too many empty reads");
              return FALSE;
            }
          continue;
        }
      empty_reads = 0;

      st = goodix_wl_reasm_feed (&reasm, transfer->buffer,
                                 transfer->actual_length);
      fpi_usb_transfer_unref (transfer);

      if (st == GOODIX_WL_REASM_ERROR)
        {
          g_set_error_literal (error, FP_DEVICE_ERROR,
                               FP_DEVICE_ERROR_PROTO,
                               "wrapless reassembly error");
          return FALSE;
        }
      if (st == GOODIX_WL_REASM_DONE)
        {
          *frame = self->rx;
          *frame_len = reasm.len;
          return TRUE;
        }
    }
}

/* Receive and decode a message, verifying the (category,command). payload is
 * copied into `payload` (up to cap); *plen gets its true length. */
static gboolean
gx_recv_message (FpDevice *dev, guint timeout, guint8 exp_cat, guint8 exp_cmd,
                 guint8 *payload, gsize cap, guint16 *plen, GError **error)
{
  const guint8 *frame;
  gsize frame_len;
  guint8 cat, cmd;
  const guint8 *pl;
  guint16 pl_len;

  if (!gx_recv_frame (dev, timeout, &frame, &frame_len, error))
    return FALSE;

  if (!goodix_wl_decode_frame (frame, frame_len, &cat, &cmd, &pl, &pl_len))
    {
      g_set_error_literal (error, FP_DEVICE_ERROR, FP_DEVICE_ERROR_PROTO,
                           "bad wrapless frame");
      return FALSE;
    }
  if (cat != exp_cat || cmd != exp_cmd)
    {
      g_set_error (error, FP_DEVICE_ERROR, FP_DEVICE_ERROR_PROTO,
                   "unexpected reply cat/cmd %d/%d (want %d/%d)", cat, cmd,
                   exp_cat, exp_cmd);
      return FALSE;
    }
  if (pl_len > cap)
    {
      g_set_error_literal (error, FP_DEVICE_ERROR, FP_DEVICE_ERROR_PROTO,
                           "reply payload too large");
      return FALSE;
    }
  if (payload && pl_len)
    memcpy (payload, pl, pl_len);
  if (plen)
    *plen = pl_len;
  return TRUE;
}

/* Send a message (category/command/payload) and consume the mandatory ACK
 * (category 0xB, command 0, payload[0] == command_byte). */
static gboolean
gx_send_message (FpDevice *dev, guint8 category, guint8 command,
                 const guint8 *payload, guint16 payload_len,
                 gboolean use_checksum, GError **error)
{
  guint8 *frame = g_malloc (payload_len + GOODIX_WL_FRAME_OVERHEAD);
  gsize frame_len;
  guint8 command_byte = (guint8) ((category << 4) | (command << 1));
  guint8 ack[8];
  guint16 ack_len;
  gboolean ok;

  frame_len = goodix_wl_encode_frame (category, command, payload, payload_len,
                                      use_checksum, frame);
  ok = gx_send_frame (dev, frame, frame_len, error);
  g_free (frame);
  if (!ok)
    return FALSE;

  if (!gx_recv_message (dev, GX_TIMEOUT, 0xB, 0, ack, sizeof ack, &ack_len,
                        error))
    return FALSE;
  if (ack_len < 1 || ack[0] != command_byte)
    {
      g_set_error_literal (error, FP_DEVICE_ERROR, FP_DEVICE_ERROR_PROTO,
                           "wrong ACK for command");
      return FALSE;
    }
  return TRUE;
}

/* Drain any stale chunks left in the sensor's IN buffer (e.g. from a previous
 * session). Mirrors the reference's _empty_buffer(): read with a short timeout
 * until it times out or returns empty. Never fails. */
static void
gx_drain (FpDevice *dev)
{
  for (int i = 0; i < 64; i++)
    {
      FpiUsbTransfer *transfer = fpi_usb_transfer_new (dev);
      GError *err = NULL;
      gboolean ok;
      gsize got;

      transfer->short_is_error = FALSE;
      fpi_usb_transfer_fill_bulk (transfer, GOODIX53X5_EP_IN,
                                  GOODIX_WL_USB_CHUNK_SIZE);
      ok = fpi_usb_transfer_submit_sync (transfer, 50, &err);
      got = transfer->actual_length;
      fpi_usb_transfer_unref (transfer);

      if (!ok)
        {
          g_clear_error (&err); /* timeout => buffer drained */
          return;
        }
      if (got == 0)
        return;
    }
}

/* ------------------------------------------------------- wire operations */

static gboolean
gx_ping (FpDevice *dev, GError **error)
{
  const guint8 p[2] = { 0, 0 };
  return gx_send_message (dev, 0x0, 0x0, p, sizeof p, TRUE, error);
}

static gboolean
gx_read_firmware_version (FpDevice *dev, char *out, gsize out_cap,
                          GError **error)
{
  const guint8 p[2] = { 0, 0 };
  guint8 pl[64];
  guint16 plen;

  if (!gx_send_message (dev, 0xA, 0x4, p, sizeof p, TRUE, error))
    return FALSE;
  if (!gx_recv_message (dev, GX_TIMEOUT, 0xA, 0x4, pl, sizeof pl, &plen, error))
    return FALSE;

  gsize n = 0;
  while (n < plen && n < out_cap - 1 && pl[n] != 0)
    n++;
  memcpy (out, pl, n);
  out[n] = 0;
  return TRUE;
}

/* reset(0, FALSE): msg = 0b001 | (20 << 8) = 0x1401, no reply expected. */
static gboolean
gx_reset_soft (FpDevice *dev, GError **error)
{
  guint16 msg = 0x0001u | (20u << 8);
  guint8 p[2] = { (guint8) (msg & 0xFF), (guint8) (msg >> 8) };

  return gx_send_message (dev, 0xA, 0x1, p, sizeof p, TRUE, error);
}

static gboolean
gx_read_data (FpDevice *dev, guint16 addr, guint16 read_size, guint8 *out,
              gsize out_cap, guint16 *out_len, GError **error)
{
  guint8 p[5];

  p[0] = 0;
  p[1] = addr & 0xFF;
  p[2] = addr >> 8;
  p[3] = read_size & 0xFF;
  p[4] = read_size >> 8;
  if (!gx_send_message (dev, 0x8, 0x1, p, sizeof p, TRUE, error))
    return FALSE;
  return gx_recv_message (dev, GX_TIMEOUT, 0x8, 0x1, out, out_cap, out_len,
                          error);
}

/* device_enable: soft reset, then read chip-id register and validate 0x220C. */
static gboolean
gx_device_enable (FpDevice *dev, GError **error)
{
  guint8 reg[8];
  guint16 rlen;
  guint32 chip_id;

  if (!gx_reset_soft (dev, error))
    return FALSE;
  g_usleep (10000);

  if (!gx_read_data (dev, 0, 4, reg, sizeof reg, &rlen, error))
    return FALSE;
  if (rlen < 4)
    {
      g_set_error_literal (error, FP_DEVICE_ERROR, FP_DEVICE_ERROR_PROTO,
                           "short chip-id read");
      return FALSE;
    }
  chip_id = goodix_decode_u32 (reg);
  if ((chip_id >> 8) != 0x220C)
    {
      g_set_error (error, FP_DEVICE_ERROR, FP_DEVICE_ERROR_NOT_SUPPORTED,
                   "unsupported chip id %#x", chip_id);
      return FALSE;
    }
  fp_info ("goodix53x5: chip id %#x", chip_id);
  return TRUE;
}

static gboolean
gx_read_otp (FpDevice *dev, guint8 otp[GOODIX53X5_OTP_LEN], GError **error)
{
  const guint8 p[2] = { 0, 0 };
  guint8 pl[64];
  guint16 plen;

  if (!gx_send_message (dev, 0xA, 0x3, p, sizeof p, TRUE, error))
    return FALSE;
  if (!gx_recv_message (dev, GX_TIMEOUT, 0xA, 0x3, pl, sizeof pl, &plen, error))
    return FALSE;
  if (plen < GOODIX53X5_OTP_LEN)
    {
      g_set_error_literal (error, FP_DEVICE_ERROR, FP_DEVICE_ERROR_DATA_INVALID,
                           "short OTP");
      return FALSE;
    }
  memcpy (otp, pl, GOODIX53X5_OTP_LEN);
  return TRUE;
}

static gboolean
gx_upload_config (FpDevice *dev, const guint8 cfg[GOODIX53X5_CONFIG_LEN],
                  GError **error)
{
  guint8 pl[8];
  guint16 plen;

  if (!gx_send_message (dev, 0x9, 0x0, cfg, GOODIX53X5_CONFIG_LEN, TRUE, error))
    return FALSE;
  if (!gx_recv_message (dev, GX_TIMEOUT, 0x9, 0x0, pl, sizeof pl, &plen, error))
    return FALSE;
  if (plen < 1 || pl[0] != 1)
    {
      g_set_error_literal (error, FP_DEVICE_ERROR, FP_DEVICE_ERROR_PROTO,
                           "config upload rejected");
      return FALSE;
    }
  return TRUE;
}

/* --- production read/write (PSK) --- */

static gboolean
gx_production_read (FpDevice *dev, guint32 read_type, guint8 *out,
                    gsize out_cap, guint16 *out_len, GError **error)
{
  guint8 p[4] = { read_type & 0xFF, (read_type >> 8) & 0xFF,
                  (read_type >> 16) & 0xFF, (read_type >> 24) & 0xFF };
  guint8 pl[512];
  guint16 plen;
  guint32 rtype, psize;

  if (!gx_send_message (dev, 0xE, 0x2, p, sizeof p, TRUE, error))
    return FALSE;
  if (!gx_recv_message (dev, GX_TIMEOUT, 0xE, 0x2, pl, sizeof pl, &plen, error))
    return FALSE;
  if (plen < 9 || pl[0] != 0)
    {
      g_set_error_literal (error, FP_DEVICE_ERROR, FP_DEVICE_ERROR_PROTO,
                           "production read failed");
      return FALSE;
    }
  rtype = pl[1] | pl[2] << 8 | pl[3] << 16 | pl[4] << 24;
  psize = pl[5] | pl[6] << 8 | pl[7] << 16 | pl[8] << 24;
  if (rtype != read_type || psize != (guint32) (plen - 9) || psize > out_cap)
    {
      g_set_error_literal (error, FP_DEVICE_ERROR, FP_DEVICE_ERROR_PROTO,
                           "production read size mismatch");
      return FALSE;
    }
  memcpy (out, pl + 9, psize);
  if (out_len)
    *out_len = (guint16) psize;
  return TRUE;
}

static gboolean
gx_production_write (FpDevice *dev, guint32 data_type, const guint8 *data,
                     guint16 data_len, GError **error)
{
  guint16 pl_len = (guint16) (8 + data_len);
  guint8 *pl = g_malloc (pl_len);
  guint8 reply[8];
  guint16 rlen;
  gboolean ok;

  pl[0] = data_type & 0xFF;
  pl[1] = (data_type >> 8) & 0xFF;
  pl[2] = (data_type >> 16) & 0xFF;
  pl[3] = (data_type >> 24) & 0xFF;
  pl[4] = data_len & 0xFF;
  pl[5] = (data_len >> 8) & 0xFF;
  pl[6] = 0;
  pl[7] = 0;
  memcpy (pl + 8, data, data_len);

  ok = gx_send_message (dev, 0xE, 0x1, pl, pl_len, TRUE, error);
  g_free (pl);
  if (!ok)
    return FALSE;
  if (!gx_recv_message (dev, GX_TIMEOUT, 0xE, 0x1, reply, sizeof reply, &rlen,
                        error))
    return FALSE;
  if (rlen < 1 || reply[0] != 0)
    {
      g_set_error_literal (error, FP_DEVICE_ERROR, FP_DEVICE_ERROR_PROTO,
                           "production write failed");
      return FALSE;
    }
  return TRUE;
}

static gboolean
gx_ensure_psk (FpDevice *dev, GError **error)
{
  guint8 hash[64];
  guint16 hlen;
  guint8 expect[GOODIX_SHA256_LEN];

  goodix_gtls_psk_hash (GX_PSK, sizeof GX_PSK, expect);

  if (!gx_production_read (dev, 0xB003, hash, sizeof hash, &hlen, error))
    return FALSE;
  if (hlen == GOODIX_SHA256_LEN && memcmp (hash, expect, hlen) == 0)
    return TRUE; /* PSK already correct */

  fp_info ("goodix53x5: writing all-zero PSK white-box");
  if (!gx_production_write (dev, 0xB002, GX_PSK_WHITE_BOX,
                            sizeof GX_PSK_WHITE_BOX, error))
    return FALSE;

  if (!gx_production_read (dev, 0xB003, hash, sizeof hash, &hlen, error))
    return FALSE;
  if (hlen != GOODIX_SHA256_LEN || memcmp (hash, expect, hlen) != 0)
    {
      g_set_error_literal (error, FP_DEVICE_ERROR, FP_DEVICE_ERROR_PROTO,
                           "could not set all-zero PSK");
      return FALSE;
    }
  return TRUE;
}

/* --- GTLS handshake over the MCU channel (category 0xD command 1) --- */

static gboolean
gx_send_mcu (FpDevice *dev, guint32 data_type, const guint8 *data,
             guint16 data_len, GError **error)
{
  guint16 pl_len = (guint16) (8 + data_len);
  guint8 *pl = g_malloc (pl_len);
  guint32 total = (guint32) (data_len + 8);
  gboolean ok;

  pl[0] = data_type & 0xFF;
  pl[1] = (data_type >> 8) & 0xFF;
  pl[2] = (data_type >> 16) & 0xFF;
  pl[3] = (data_type >> 24) & 0xFF;
  pl[4] = total & 0xFF;
  pl[5] = (total >> 8) & 0xFF;
  pl[6] = (total >> 16) & 0xFF;
  pl[7] = (total >> 24) & 0xFF;
  memcpy (pl + 8, data, data_len);

  ok = gx_send_message (dev, 0xD, 0x1, pl, pl_len, TRUE, error);
  g_free (pl);
  return ok;
}

static gboolean
gx_recv_mcu (FpDevice *dev, guint32 read_type, guint8 *out, gsize out_cap,
             guint16 *out_len, GError **error)
{
  guint8 pl[128];
  guint16 plen;
  guint32 rtype, psize;

  if (!gx_recv_message (dev, GX_TIMEOUT, 0xD, 0x1, pl, sizeof pl, &plen, error))
    return FALSE;
  if (plen < 8)
    {
      g_set_error_literal (error, FP_DEVICE_ERROR, FP_DEVICE_ERROR_PROTO,
                           "short MCU reply");
      return FALSE;
    }
  rtype = pl[0] | pl[1] << 8 | pl[2] << 16 | pl[3] << 24;
  psize = pl[4] | pl[5] << 8 | pl[6] << 16 | pl[7] << 24;
  if (rtype != read_type || psize != plen)
    {
      g_set_error_literal (error, FP_DEVICE_ERROR, FP_DEVICE_ERROR_PROTO,
                           "MCU reply type/size mismatch");
      return FALSE;
    }
  if ((gsize) (plen - 8) > out_cap)
    {
      g_set_error_literal (error, FP_DEVICE_ERROR, FP_DEVICE_ERROR_PROTO,
                           "MCU reply too large");
      return FALSE;
    }
  memcpy (out, pl + 8, plen - 8);
  if (out_len)
    *out_len = (guint16) (plen - 8);
  return TRUE;
}

static gboolean
gx_establish_gtls (FpDevice *dev, GError **error)
{
  FpiDeviceGoodixTls53x5 *self = FPI_DEVICE_GOODIXTLS53X5 (dev);
  guint8 client_random[32];
  guint8 server_msg[64];
  guint16 server_len;
  const guint8 *server_random, *server_identity;
  guint8 client_identity[GOODIX_SHA256_LEN];
  guint8 msg3[GOODIX_SHA256_LEN + 4];
  guint8 done[8];
  guint16 done_len;

  /* FF01: client hello (client_random). */
  for (int i = 0; i < 32; i++)
    client_random[i] = (guint8) g_random_int_range (0, 256);
  if (!gx_send_mcu (dev, 0xFF01, client_random, 32, error))
    return FALSE;

  /* FF02: server_random || server_identity. */
  if (!gx_recv_mcu (dev, 0xFF02, server_msg, sizeof server_msg, &server_len,
                    error))
    return FALSE;
  if (server_len != 0x40)
    {
      g_set_error_literal (error, FP_DEVICE_ERROR, FP_DEVICE_ERROR_PROTO,
                           "bad server identity size");
      return FALSE;
    }
  server_random = server_msg;
  server_identity = server_msg + 32;

  goodix_gtls_derive_keys (GX_PSK, sizeof GX_PSK, client_random, server_random,
                           &self->keys);
  goodix_gtls_client_identity (self->keys.hmac_key, client_random,
                               server_random, client_identity);

  if (memcmp (server_identity, client_identity, GOODIX_SHA256_LEN) != 0)
    {
      g_set_error_literal (error, FP_DEVICE_ERROR, FP_DEVICE_ERROR_PROTO,
                           "GTLS session key mismatch");
      return FALSE;
    }

  /* FF03: client identity + 0xEE padding. */
  memcpy (msg3, client_identity, GOODIX_SHA256_LEN);
  memset (msg3 + GOODIX_SHA256_LEN, 0xEE, 4);
  if (!gx_send_mcu (dev, 0xFF03, msg3, sizeof msg3, error))
    return FALSE;

  /* FF04: server done (result == 0). */
  if (!gx_recv_mcu (dev, 0xFF04, done, sizeof done, &done_len, error))
    return FALSE;
  if (done_len < 4 ||
      (done[0] | done[1] << 8 | done[2] << 16 | done[3] << 24) != 0)
    {
      g_set_error_literal (error, FP_DEVICE_ERROR, FP_DEVICE_ERROR_PROTO,
                           "GTLS handshake not accepted");
      return FALSE;
    }

  self->server_counter = self->keys.server_counter;
  self->gtls_up = TRUE;
  fp_info ("goodix53x5: GTLS channel established");
  return TRUE;
}

/* -------------------------------------------------------------- activate */

enum activate_states {
  ACT_DRAIN,
  ACT_PING,
  ACT_FW_VERSION,
  ACT_ENABLE,
  ACT_CALIBRATE,   /* read OTP + derive params + upload config */
  ACT_PSK,
  ACT_GTLS,
  ACT_NUM_STATES,
};

static void
activate_run_state (FpiSsm *ssm, FpDevice *dev)
{
  FpiDeviceGoodixTls53x5 *self = FPI_DEVICE_GOODIXTLS53X5 (dev);
  GError *error = NULL;

  switch (fpi_ssm_get_cur_state (ssm))
    {
    case ACT_DRAIN:
      gx_drain (dev);
      break;

    case ACT_PING:
      if (!gx_ping (dev, &error))
        goto fail;
      break;

    case ACT_FW_VERSION:
      {
        char ver[64];
        if (!gx_read_firmware_version (dev, ver, sizeof ver, &error))
          goto fail;
        fp_info ("goodix53x5: firmware %s", ver);
        if (!g_str_has_prefix (ver, "GF5288_HTSEC_APP_100"))
          {
            error = g_error_new (FP_DEVICE_ERROR, FP_DEVICE_ERROR_NOT_SUPPORTED,
                                 "unexpected firmware: %s", ver);
            goto fail;
          }
      }
      break;

    case ACT_ENABLE:
      if (!gx_device_enable (dev, &error))
        goto fail;
      break;

    case ACT_CALIBRATE:
      {
        guint8 otp[GOODIX53X5_OTP_LEN];
        guint8 cfg[GOODIX53X5_CONFIG_LEN];
        if (!gx_read_otp (dev, otp, &error))
          goto fail;
        if (!goodix_otp_valid (otp))
          {
            error = g_error_new_literal (FP_DEVICE_ERROR,
                                         FP_DEVICE_ERROR_DATA_INVALID,
                                         "OTP hash invalid");
            goto fail;
          }
        goodix_calib_from_otp (otp, &self->calib);
        goodix_build_upload_config (&self->calib, cfg);
        if (!gx_upload_config (dev, cfg, &error))
          goto fail;
      }
      break;

    case ACT_PSK:
      if (!gx_ensure_psk (dev, &error))
        goto fail;
      break;

    case ACT_GTLS:
      if (!gx_establish_gtls (dev, &error))
        goto fail;
      break;
    }

  fpi_ssm_next_state (ssm);
  return;

fail:
  fpi_ssm_mark_failed (ssm, error);
}

static void
activate_complete (FpiSsm *ssm, FpDevice *dev, GError *error)
{
  fpi_image_device_activate_complete (FP_IMAGE_DEVICE (dev), error);
}

static void
dev_activate (FpImageDevice *img_dev)
{
  FpDevice *dev = FP_DEVICE (img_dev);

  fpi_ssm_start (fpi_ssm_new (dev, activate_run_state, ACT_NUM_STATES),
                 activate_complete);
}

/* ------------------------------------------------------------ open/close */

static void
dev_init (FpImageDevice *img_dev)
{
  FpDevice *dev = FP_DEVICE (img_dev);
  FpiDeviceGoodixTls53x5 *self = FPI_DEVICE_GOODIXTLS53X5 (img_dev);
  GError *error = NULL;

  if (!g_usb_device_claim_interface (fpi_device_get_usb_device (dev),
                                     GOODIX53X5_INTERFACE, 0, &error))
    {
      fpi_image_device_open_complete (img_dev, error);
      return;
    }

  self->rx = g_malloc (GX_RX_BUFSIZE);
  fpi_image_device_open_complete (img_dev, NULL);
}

static void
dev_deinit (FpImageDevice *img_dev)
{
  FpDevice *dev = FP_DEVICE (img_dev);
  FpiDeviceGoodixTls53x5 *self = FPI_DEVICE_GOODIXTLS53X5 (img_dev);
  GError *error = NULL;

  g_clear_pointer (&self->rx, g_free);
  g_usb_device_release_interface (fpi_device_get_usb_device (dev),
                                  GOODIX53X5_INTERFACE, 0, &error);
  fpi_image_device_close_complete (img_dev, error);
}

static void
dev_deactivate (FpImageDevice *img_dev)
{
  FpiDeviceGoodixTls53x5 *self = FPI_DEVICE_GOODIXTLS53X5 (img_dev);

  self->gtls_up = FALSE;
  fpi_image_device_deactivate_complete (img_dev, NULL);
}

/* ---------------------------------------------------------------- class */

static void
fpi_device_goodixtls53x5_init (FpiDeviceGoodixTls53x5 *self)
{
}

static void
fpi_device_goodixtls53x5_class_init (FpiDeviceGoodixTls53x5Class *class)
{
  FpDeviceClass *dev_class = FP_DEVICE_CLASS (class);
  FpImageDeviceClass *img_class = FP_IMAGE_DEVICE_CLASS (class);

  dev_class->id = "goodixtls53x5";
  dev_class->full_name = "Goodix TLS Fingerprint Sensor 53x5 (GF5288)";
  dev_class->type = FP_DEVICE_TYPE_USB;
  dev_class->id_table = id_table;
  dev_class->nr_enroll_stages = 12;
  dev_class->scan_type = FP_SCAN_TYPE_PRESS;

  img_class->img_width = GOODIX53X5_SENSOR_WIDTH;
  img_class->img_height = GOODIX53X5_SENSOR_HEIGHT;
  img_class->bz3_threshold = 24;

  img_class->img_open = dev_init;
  img_class->img_close = dev_deinit;
  img_class->activate = dev_activate;
  img_class->deactivate = dev_deactivate;

  fpi_device_class_auto_initialize_features (dev_class);
}
