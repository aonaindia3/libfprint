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
#include <stdio.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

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
/* ms to wait for a finger-down/up FDT event: 0 == indefinitely. The waits use
 * the cancellable read path, so the caller (fprintd, pam_fprintd, GDM) ends
 * them by cancelling; a fixed timeout here instead failed the whole action
 * and threw away a nearly finished enrollment when the user paused 30 s. */
#define GX_FINGER_TIMEOUT 0

/* Start-up calibration fails when a finger is on or near the sensor: the
 * tx-on and tx-off finger-detect readings then disagree (by ~40 with a resting
 * finger, limit 10). Retry it this many times, this far apart, before failing.
 * An attempt takes ~160 ms, so this gives the finger ~30 s to lift, as long as
 * pam_fprintd's own default timeout: at a sudo or login prompt the driver never
 * gives up first. Users keep the finger resting for 10 s and more (pressing
 * the power button to wake the laptop, or waiting for the unlock); the
 * earlier 10 s budget failed them. */
#define GX_CALIB_ATTEMPTS 75
#define GX_CALIB_RETRY_MS 250

/* ...unless this device calibrated successfully within the last minute: then
 * that calibration is reused at once (the no-finger baseline does not drift in
 * a minute). This is the common case of a finger left resting on the button
 * after the previous attempt: armed with the earlier bases, the sensor sees
 * the resting finger straight away and scans it. */
#define GX_CALIB_REUSE_US (60 * G_USEC_PER_SEC)

/* Clock for that minute: CLOCK_BOOTTIME keeps counting while suspended
 * (g_get_monotonic_time does not), so a calibration from before a suspend is
 * never mistaken for a fresh one after resume. */
static gint64
gx_boottime_us (void)
{
  struct timespec ts;

  if (clock_gettime (CLOCK_BOOTTIME, &ts) != 0)
    return g_get_real_time (); /* not reached on Linux */
  return (gint64) ts.tv_sec * G_USEC_PER_SEC + ts.tv_nsec / 1000;
}

/* Test hooks (environment; used by hwtest.py and the tuning scripts). They
 * are ignored when running as root, so they can never affect fprintd:
 *   GX_TEST_USB_RESET=1      the first activation ping "hangs" -> USB reset
 *   GX_TEST_CALIB_FAIL=N[:S] the first N calibration attempts report a finger
 *                            on the sensor -> retry path (N >= 75: give up);
 *                            with :S only from the S-th session (activation)
 *                            of this process on -> calibration reuse path
 *   GX_TEST_FAKE_TOUCH=N     no finger needed: a finger wait that times out
 *                            (GX_TEST_TOUCH_MS) counts as a touch, real frames
 *                            are captured but their content is replaced by the
 *                            synthetic finger N (goodix_synth_frame), and the
 *                            lift is a timeout (GX_TEST_LIFT_MS)
 *   GX_TEST_FAKE_GRAZE=1     like GX_TEST_FAKE_TOUCH but keeps the real (empty)
 *                            frames, so no frame clears the settle gate
 *   GX_TEST_ENROLL_STAGES=N  enroll in N stages instead of 30
 *   GX_DUMP=dir              dump each processed frame (see gx_build_image) */
#define GX_TEST_TOUCH_MS 300
#define GX_TEST_LIFT_MS 1500

static const char *
gx_test_env (const char *name)
{
  return geteuid () == 0 ? NULL : g_getenv (name);
}

#define GX_RX_BUFSIZE (GOODIX_WL_MAX_FRAME + GOODIX_WL_USB_CHUNK_SIZE)

#define GOODIX53X5_FDT_BASE_LEN 24

/* Finger-detection operations (category 0x3 command == op value). */
#define GX_FDT_DOWN 1
#define GX_FDT_UP 2
#define GX_FDT_MANUAL 3

#define HV_VALUE 6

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
  guint8 fdt_base_down[GOODIX53X5_FDT_BASE_LEN];
  guint8 fdt_base_up[GOODIX53X5_FDT_BASE_LEN];
  guint8 fdt_base_manual[GOODIX53X5_FDT_BASE_LEN];
  gboolean calib_image_valid;
  guint16 calib_image[GOODIX53X5_SENSOR_PIXELS];

  GoodixGtlsKeys keys;
  guint32 server_counter;
  gboolean gtls_up;

  /* When TRUE, gx_recv_frame() waits on the IN endpoint via an async,
   * cancellable transfer that keeps the GLib main loop pumping (so fprintd's
   * cancel/timeout and the verify-result D-Bus signal are serviced promptly).
   * Set only around the long finger-detect waits; everything else uses the
   * short, fully-synchronous path. */

  /* Set once this activation has USB-reset an unresponsive sensor, so a sensor
   * that stays dead fails the activation instead of resetting forever. */
  gboolean usb_reset_tried;

  /* Start-up calibration attempts made so far in this activation, sessions
   * (activations) so far, and when calibration last succeeded (monotonic us,
   * 0 = never / invalid). */
  guint calib_attempt;
  guint activations;
  gint64 calib_time_us;

  /* Session state machines (finger-down scan, finger-off) still running, the
   * cancellable of the finger wait in progress, and whether libfprint asked us
   * to deactivate. Deactivation completes only once both machines finished,
   * so the device is never closed under a pending transfer. */
  FpiSsm *scan_ssm;
  FpiSsm *off_ssm;
  GCancellable *wait_cancel;
  gboolean deactivating;

  /* GX_TEST_FAKE_TOUCH: synthetic finger id (0 = off), touches so far, and
   * whether the current touch is a fake one. */
  guint32 fake_finger;
  gboolean fake_graze;
  guint fake_touches;
  gboolean fake_touch_active;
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
      guint8 chunk[GOODIX_WL_USB_CHUNK_SIZE];
      gsize got = 0;
      GoodixWlReasmStatus st;

      {
        FpiUsbTransfer *transfer = fpi_usb_transfer_new (dev);

        transfer->short_is_error = FALSE;
        fpi_usb_transfer_fill_bulk (transfer, GOODIX53X5_EP_IN,
                                    GOODIX_WL_USB_CHUNK_SIZE);
        if (!fpi_usb_transfer_submit_sync (transfer, timeout, error))
          {
            fpi_usb_transfer_unref (transfer);
            return FALSE;
          }
        got = MIN (transfer->actual_length, sizeof chunk);
        memcpy (chunk, transfer->buffer, got);
        fpi_usb_transfer_unref (transfer);
      }

      /* The sensor emits empty packets while a reply is pending; skip them and
       * retry, exactly like the reference's _recv_next_chunk(). */
      if (got == 0)
        {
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

      st = goodix_wl_reasm_feed (&reasm, chunk, got);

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

  for (int stale = 0;; stale++)
    {
      if (!gx_recv_frame (dev, timeout, &frame, &frame_len, error))
        return FALSE;

      if (!goodix_wl_decode_frame (frame, frame_len, &cat, &cmd, &pl, &pl_len))
        {
          g_set_error_literal (error, FP_DEVICE_ERROR, FP_DEVICE_ERROR_PROTO,
                               "bad wrapless frame");
          return FALSE;
        }
      /* The sensor can emit a finger-down/up event after the wait for it
       * ended (e.g. the user touches between sessions). Such an event is never
       * a command's reply: drop it instead of failing on it, which used to
       * desynchronise the session and leave the sensor unresponsive. */
      if (goodix_wl_is_stray_fdt_event (cat, cmd, exp_cat, exp_cmd) &&
          stale < 4)
        {
          fp_dbg ("discarding stale finger event 3/%d (waiting for %d/%d)",
                  cmd, exp_cat, exp_cmd);
          continue;
        }
      break;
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
 * until a read times out. Never fails. */
static void
gx_drain (FpDevice *dev)
{
  gsize total = 0;
  int reads = 0;

  for (int i = 0; i < 64; i++)
    {
      FpiUsbTransfer *transfer = fpi_usb_transfer_new (dev);
      GError *err = NULL;
      gboolean ok;
      gsize got;

      transfer->short_is_error = FALSE;
      fpi_usb_transfer_fill_bulk (transfer, GOODIX53X5_EP_IN,
                                  GOODIX_WL_USB_CHUNK_SIZE);
      ok = fpi_usb_transfer_submit_sync (transfer, 100, &err);
      got = transfer->actual_length;
      fpi_usb_transfer_unref (transfer);

      if (!ok)
        {
          g_clear_error (&err); /* timeout => buffer drained */
          break;
        }
      /* Keep going on an empty read: a zero-length packet only terminates the
       * previous message, and stopping there left a stale finger event queued
       * behind it, which the next command then read as its reply. */
      reads++;
      total += got;
    }
  if (total)
    fp_dbg ("drain: discarded %" G_GSIZE_FORMAT " stale bytes in %d reads",
            total, reads);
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

/* ------------------------------------------------------ capture wire ops */

static gboolean
gx_ec_control (FpDevice *dev, gboolean on, GError **error)
{
  guint8 p[3] = { on ? 1 : 0, on ? 1 : 0, 0 };
  guint8 reply[8];
  guint16 rlen;

  if (!gx_send_message (dev, 0xA, 0x7, p, sizeof p, TRUE, error))
    return FALSE;
  if (!gx_recv_message (dev, GX_TIMEOUT, 0xA, 0x7, reply, sizeof reply, &rlen,
                        error))
    return FALSE;
  if (rlen < 1 || reply[0] != 1)
    {
      g_set_error_literal (error, FP_DEVICE_ERROR, FP_DEVICE_ERROR_PROTO,
                           "EC control failed");
      return FALSE;
    }
  return TRUE;
}

static gboolean
gx_set_sleep_mode (FpDevice *dev, GError **error)
{
  const guint8 p[2] = { 1, 0 };
  return gx_send_message (dev, 0x6, 0x0, p, sizeof p, TRUE, error);
}

/* get_image: request a frame, decrypt it over GTLS, decode to 12-bit pixels.
 * out_px must hold GOODIX53X5_SENSOR_PIXELS uint16 values. */
static gboolean
gx_get_image (FpDevice *dev, gboolean tx_enable, gboolean hv_enable,
              gboolean use_dac_h, gboolean is_finger, guint16 *out_px,
              GError **error)
{
  FpiDeviceGoodixTls53x5 *self = FPI_DEVICE_GOODIXTLS53X5 (dev);
  guint8 op_code = tx_enable ? 0x1 : 0x81;
  guint8 hv_value = hv_enable ? HV_VALUE : 0x10;
  guint16 dac = use_dac_h ? self->calib.dac_h : self->calib.dac_l;
  guint8 request[4];
  guint8 *enc;
  guint16 enc_len;
  guint8 *dec;
  int dec_len;
  gboolean ok = FALSE;

  if (is_finger)
    op_code |= 0x40;

  request[0] = op_code;
  request[1] = hv_value;
  request[2] = dac & 0xFF;
  request[3] = dac >> 8;

  enc = g_malloc (GX_RX_BUFSIZE);
  dec = g_malloc (GX_RX_BUFSIZE);

  if (!gx_send_message (dev, 0x2, 0x0, request, sizeof request, TRUE, error))
    goto out;
  if (!gx_recv_message (dev, GX_TIMEOUT, 0x2, 0x0, enc, GX_RX_BUFSIZE, &enc_len,
                        error))
    goto out;

  dec_len = goodix_gtls_decrypt_sensor_data (&self->keys, &self->server_counter,
                                             enc, enc_len, dec, GX_RX_BUFSIZE);
  if (dec_len < 0)
    {
      g_set_error_literal (error, FP_DEVICE_ERROR, FP_DEVICE_ERROR_PROTO,
                           "sensor-data decrypt/verify failed");
      goto out;
    }
  if ((gsize) goodix_decode_image_npixels (dec_len) < GOODIX53X5_SENSOR_PIXELS)
    {
      g_set_error (error, FP_DEVICE_ERROR, FP_DEVICE_ERROR_PROTO,
                   "decrypted image too small (%d bytes)", dec_len);
      goto out;
    }
  goodix_decode_image (dec, dec_len, out_px);
  ok = TRUE;

out:
  g_free (enc);
  g_free (dec);
  return ok;
}

/* execute_fdt_operation(MANUAL): op_base 0xD (tx) / 0xDD (no tx). Returns the
 * 24-byte FDT data (get_fdt_base_with_tx). */
static gboolean
gx_fdt_manual (FpDevice *dev, gboolean tx_enable,
               guint8 out_fdt[GOODIX53X5_FDT_BASE_LEN], GError **error)
{
  FpiDeviceGoodixTls53x5 *self = FPI_DEVICE_GOODIXTLS53X5 (dev);
  guint8 payload[2 + GOODIX53X5_FDT_BASE_LEN];
  guint8 reply[64];
  guint16 rlen;

  payload[0] = tx_enable ? 0xD : (0xD | 0x80);
  payload[1] = 1;
  memcpy (payload + 2, self->fdt_base_manual, GOODIX53X5_FDT_BASE_LEN);

  if (!gx_send_message (dev, 0x3, GX_FDT_MANUAL, payload, sizeof payload, TRUE,
                        error))
    return FALSE;
  if (!gx_recv_message (dev, GX_TIMEOUT, 0x3, GX_FDT_MANUAL, reply,
                        sizeof reply, &rlen, error))
    return FALSE;
  if (rlen != 28)
    {
      g_set_error (error, FP_DEVICE_ERROR, FP_DEVICE_ERROR_PROTO,
                   "bad FDT reply length %d", rlen);
      return FALSE;
    }
  memcpy (out_fdt, reply + 4, GOODIX53X5_FDT_BASE_LEN); /* skip irq + touch */
  return TRUE;
}

/* Arm a finger-detection operation (DOWN=0xC / UP=0xE). ACK only, no reply. */
static gboolean
gx_fdt_arm (FpDevice *dev, int op, const guint8 fdt_base[GOODIX53X5_FDT_BASE_LEN],
            GError **error)
{
  guint8 payload[2 + GOODIX53X5_FDT_BASE_LEN];

  payload[0] = (op == GX_FDT_DOWN) ? 0xC : 0xE;
  payload[1] = 1;
  memcpy (payload + 2, fdt_base, GOODIX53X5_FDT_BASE_LEN);

  return gx_send_message (dev, 0x3, op, payload, sizeof payload, TRUE, error);
}

/* Waiting for a finger event (down or up) can take forever, so it is fully
 * asynchronous: the state-machine step submits a USB read and returns; the
 * read's callback reassembles the event chunk by chunk and resumes the state
 * machine through `done`. Never block or run a nested main loop here: fprintd
 * cancels an action and then spins the main loop until it has ended, which
 * deadlocks if the step that must end is still on the stack below.
 *
 * The read uses the driver's own cancellable (self->wait_cancel), which
 * follows the action's cancellable, so dev_deactivate() can end a wait even
 * when the action itself is not being cancelled (end of enrollment). */
typedef void (*GxFdtDone) (FpDevice *dev, FpiSsm *ssm,
                           const guint8 *fdt, guint16 touch_flag,
                           GError *error);

typedef struct
{
  FpiSsm       *ssm;
  int           op;           /* GX_FDT_DOWN / GX_FDT_UP */
  guint         timeout;      /* per read, ms; 0 = forever */
  GxFdtDone     done;
  GCancellable *action_cancel;
  gulong        handler;
  GoodixWlReasm reasm;
  guint8        buf[GX_RX_BUFSIZE];
  int           empty_reads;
  int           stale;
} GxFdtWait;

static void gx_fdt_wait_submit (FpDevice *dev, GxFdtWait *w);

static void
gx_forward_cancel (GCancellable *source, gpointer target)
{
  g_cancellable_cancel (G_CANCELLABLE (target));
}

static void
gx_fdt_wait_finish (FpDevice *dev, GxFdtWait *w, const guint8 *fdt,
                    guint16 touch_flag, GError *error)
{
  FpiDeviceGoodixTls53x5 *self = FPI_DEVICE_GOODIXTLS53X5 (dev);
  guint8 data[GOODIX53X5_FDT_BASE_LEN];

  if (fdt)
    memcpy (data, fdt, sizeof data); /* fdt points into w->buf */
  /* Plain signal disconnect: g_cancellable_disconnect() would block forever
   * if this ran inside the cancellable's own "cancelled" emission. */
  if (w->handler)
    g_signal_handler_disconnect (w->action_cancel, w->handler);
  g_clear_object (&w->action_cancel);
  g_clear_object (&self->wait_cancel);
  w->done (dev, w->ssm, fdt ? data : NULL, touch_flag, error);
  g_free (w);
}

static void
gx_fdt_wait_cb (FpiUsbTransfer *transfer, FpDevice *dev, gpointer user_data,
                GError *error)
{
  GxFdtWait *w = user_data;
  const guint8 *pl;
  guint16 pl_len;
  guint8 cat, cmd;
  gsize got;

  if (error)
    {
      gx_fdt_wait_finish (dev, w, NULL, 0, error);
      return;
    }
  got = transfer->actual_length;
  /* The sensor sends empty packets while nothing is pending; read again. */
  if (got == 0)
    {
      if (++w->empty_reads > 1024)
        goto proto_error;
      gx_fdt_wait_submit (dev, w);
      return;
    }
  w->empty_reads = 0;

  switch (goodix_wl_reasm_feed (&w->reasm, transfer->buffer, got))
    {
    case GOODIX_WL_REASM_MORE:
      gx_fdt_wait_submit (dev, w);
      return;
    case GOODIX_WL_REASM_ERROR:
      goto proto_error;
    case GOODIX_WL_REASM_DONE:
      break;
    }

  if (!goodix_wl_decode_frame (w->buf, w->reasm.len, &cat, &cmd, &pl, &pl_len))
    goto proto_error;
  goodix_wl_reasm_init (&w->reasm, w->buf, sizeof w->buf);
  if (goodix_wl_is_stray_fdt_event (cat, cmd, GOODIX_WL_FDT_CATEGORY,
                                    (guint8) w->op) && w->stale++ < 4)
    {
      fp_dbg ("discarding stale finger event 3/%d (waiting for 3/%d)", cmd,
              w->op);
      gx_fdt_wait_submit (dev, w);
      return;
    }
  if (cat != GOODIX_WL_FDT_CATEGORY || cmd != w->op || pl_len != 28)
    {
      gx_fdt_wait_finish (dev, w, NULL, 0,
                          g_error_new (FP_DEVICE_ERROR, FP_DEVICE_ERROR_PROTO,
                                       "unexpected message %d/%d (%d bytes) "
                                       "while waiting for finger event 3/%d",
                                       cat, cmd, pl_len, w->op));
      return;
    }
  gx_fdt_wait_finish (dev, w, pl + 4, pl[2] | (pl[3] << 8), NULL);
  return;

proto_error:
  gx_fdt_wait_finish (dev, w, NULL, 0,
                      g_error_new_literal (FP_DEVICE_ERROR,
                                           FP_DEVICE_ERROR_PROTO,
                                           "bad data while waiting for a "
                                           "finger event"));
}

static void
gx_fdt_wait_submit (FpDevice *dev, GxFdtWait *w)
{
  FpiDeviceGoodixTls53x5 *self = FPI_DEVICE_GOODIXTLS53X5 (dev);
  FpiUsbTransfer *transfer = fpi_usb_transfer_new (dev);

  transfer->short_is_error = FALSE;
  fpi_usb_transfer_fill_bulk (transfer, GOODIX53X5_EP_IN,
                              GOODIX_WL_USB_CHUNK_SIZE);
  fpi_usb_transfer_submit (transfer, w->timeout, self->wait_cancel,
                           gx_fdt_wait_cb, w);
}

/* Start waiting for finger event `op` (already armed); `done` resumes `ssm`. */
static void
gx_fdt_wait_async (FpDevice *dev, FpiSsm *ssm, int op, guint timeout,
                   GxFdtDone done)
{
  FpiDeviceGoodixTls53x5 *self = FPI_DEVICE_GOODIXTLS53X5 (dev);
  GxFdtWait *w = g_new0 (GxFdtWait, 1);
  GCancellable *action_cancel = fpi_device_get_cancellable (dev);

  g_assert (self->wait_cancel == NULL); /* one finger wait at a time */
  w->ssm = ssm;
  w->op = op;
  w->timeout = timeout;
  w->done = done;
  goodix_wl_reasm_init (&w->reasm, w->buf, sizeof w->buf);
  self->wait_cancel = g_cancellable_new ();
  if (action_cancel)
    {
      w->action_cancel = g_object_ref (action_cancel);
      /* 0 (and an immediate cancel) if the action is already cancelled */
      w->handler = g_cancellable_connect (action_cancel,
                                          G_CALLBACK (gx_forward_cancel),
                                          g_object_ref (self->wait_cancel),
                                          g_object_unref);
    }
  if (self->deactivating)
    g_cancellable_cancel (self->wait_cancel);
  gx_fdt_wait_submit (dev, w);
}

/* update_all_base: the FDT/base-image calibration dance from driver_53x5.py.
 * Assumes the calibrated config has already been uploaded (ACT_CALIBRATE). */
static gboolean
gx_update_all_base (FpDevice *dev, gboolean *transient, GError **error)
{
  FpiDeviceGoodixTls53x5 *self = FPI_DEVICE_GOODIXTLS53X5 (dev);
  guint8 fdt_tx_on[GOODIX53X5_FDT_BASE_LEN];
  guint8 fdt_tx_off[GOODIX53X5_FDT_BASE_LEN];
  guint8 fdt_tx_on2[GOODIX53X5_FDT_BASE_LEN];
  guint16 *img_tx_on = g_malloc (GOODIX53X5_SENSOR_PIXELS * sizeof (guint16));
  guint16 *img_tx_off = g_malloc (GOODIX53X5_SENSOR_PIXELS * sizeof (guint16));
  guint8 fdt_base[GOODIX53X5_FDT_BASE_LEN];
  const char *forced = gx_test_env ("GX_TEST_CALIB_FAIL");
  const char *from = forced ? strchr (forced, ':') : NULL;
  gboolean ok = FALSE;

  /* *transient: the readings were inconsistent (a finger on or near the
   * sensor), as opposed to a communication failure; worth retrying. */
  *transient = FALSE;
  if (forced && self->calib_attempt < (guint) g_ascii_strtoull (forced, NULL, 10) &&
      (!from || self->activations >= (guint) g_ascii_strtoull (from + 1, NULL, 10)))
    {
      *transient = TRUE;
      g_set_error_literal (error, FP_DEVICE_ERROR, FP_DEVICE_ERROR_PROTO,
                           "simulated unstable calibration");
      goto out;
    }

  if (!gx_fdt_manual (dev, TRUE, fdt_tx_on, error))
    goto out;
  if (!gx_get_image (dev, TRUE, TRUE, FALSE, FALSE, img_tx_on, error))
    goto out;
  if (!gx_fdt_manual (dev, FALSE, fdt_tx_off, error))
    goto out;

  if (!goodix_is_fdt_base_valid (fdt_tx_on, fdt_tx_off, GOODIX53X5_FDT_BASE_LEN,
                                 self->calib.delta_fdt))
    {
      *transient = TRUE;
      g_set_error (error, FP_DEVICE_ERROR, FP_DEVICE_ERROR_PROTO,
                   "invalid FDT during calibration (tx on/off differ by %d, "
                   "limit %d)",
                   goodix_fdt_max_delta (fdt_tx_on, fdt_tx_off,
                                         GOODIX53X5_FDT_BASE_LEN),
                   self->calib.delta_fdt);
      goto out;
    }

  if (!gx_get_image (dev, FALSE, TRUE, FALSE, FALSE, img_tx_off, error))
    goto out;
  if (!goodix_validate_base_img (img_tx_on, img_tx_off, self->calib.delta_img))
    {
      *transient = TRUE;
      g_set_error_literal (error, FP_DEVICE_ERROR, FP_DEVICE_ERROR_PROTO,
                           "invalid base image during calibration");
      goto out;
    }

  if (!gx_fdt_manual (dev, TRUE, fdt_tx_on2, error))
    goto out;
  if (!goodix_is_fdt_base_valid (fdt_tx_on2, fdt_tx_off, GOODIX53X5_FDT_BASE_LEN,
                                 self->calib.delta_fdt))
    {
      *transient = TRUE;
      g_set_error (error, FP_DEVICE_ERROR, FP_DEVICE_ERROR_PROTO,
                   "invalid FDT (2) during calibration (tx on/off differ by "
                   "%d, limit %d)",
                   goodix_fdt_max_delta (fdt_tx_on2, fdt_tx_off,
                                         GOODIX53X5_FDT_BASE_LEN),
                   self->calib.delta_fdt);
      goto out;
    }

  /* update_fdt_bases(generate_fdt_base(fdt_tx_on)) -> down/up/manual */
  goodix_generate_fdt_base (fdt_tx_on, GOODIX53X5_FDT_BASE_LEN, fdt_base);
  memcpy (self->fdt_base_down, fdt_base, GOODIX53X5_FDT_BASE_LEN);
  memcpy (self->fdt_base_up, fdt_base, GOODIX53X5_FDT_BASE_LEN);
  memcpy (self->fdt_base_manual, fdt_base, GOODIX53X5_FDT_BASE_LEN);

  /* Capture a no-finger baseline at the SAME settings as the finger capture
   * (tx on, hv on, dac_h, is_finger). The sensor has strong fixed per-row
   * pattern noise; subtracting this baseline at capture time cancels it and
   * exposes the ridges (without it, NBIS matches noise, not the print). */
  if (!gx_get_image (dev, TRUE, TRUE, TRUE, TRUE, self->calib_image, error))
    goto out;
  self->calib_image_valid = TRUE;
  ok = TRUE;

out:
  g_free (img_tx_on);
  g_free (img_tx_off);
  return ok;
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
  ACT_UPDATE_BASE, /* FDT + base-image calibration */
  ACT_SLEEP,
  ACT_NUM_STATES,
};

static void
activate_run_state (FpiSsm *ssm, FpDevice *dev)
{
  FpiDeviceGoodixTls53x5 *self = FPI_DEVICE_GOODIXTLS53X5 (dev);
  GError *error = NULL;

  /* libfprint ignores a deactivate request while we are still activating,
   * so notice a cancelled action here (calibration retries take seconds). */
  if (g_cancellable_is_cancelled (fpi_device_get_cancellable (dev)))
    {
      g_set_error_literal (&error, G_IO_ERROR, G_IO_ERROR_CANCELLED,
                           "activation cancelled");
      goto fail;
    }

  switch (fpi_ssm_get_cur_state (ssm))
    {
    case ACT_DRAIN:
      gx_drain (dev);
      break;

    case ACT_PING:
      if (gx_test_env ("GX_TEST_USB_RESET") && !self->usb_reset_tried)
        g_set_error_literal (&error, G_USB_DEVICE_ERROR,
                             G_USB_DEVICE_ERROR_TIMED_OUT, "simulated hang");
      else if (gx_ping (dev, &error))
        break;
      /* A sensor whose firmware stopped answering does not recover on its
       * own, but a USB port reset brings it back. Try that once. */
      if (!self->usb_reset_tried &&
          g_error_matches (error, G_USB_DEVICE_ERROR,
                           G_USB_DEVICE_ERROR_TIMED_OUT))
        {
          self->usb_reset_tried = TRUE;
          self->calib_time_us = 0; /* recalibrate after a reset, no reuse */
          fp_warn ("sensor not answering (%s); resetting it", error->message);
          g_clear_error (&error);
          if (!g_usb_device_reset (fpi_device_get_usb_device (dev), &error))
            goto fail;
          fpi_ssm_jump_to_state (ssm, ACT_DRAIN);
          return;
        }
      goto fail;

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

    case ACT_UPDATE_BASE:
      {
        gboolean transient = FALSE;

        /* The reference uploads the config at the start of every
         * update_all_base; a failed attempt (finger on the sensor) can leave
         * the chip's detection settings shifted, so re-upload before a
         * retry. The first attempt follows ACT_CALIBRATE's upload. */
        if (self->calib_attempt > 0)
          {
            guint8 cfg[GOODIX53X5_CONFIG_LEN];

            goodix_build_upload_config (&self->calib, cfg);
            if (!gx_upload_config (dev, cfg, &error))
              goto fail;
          }
        if (gx_update_all_base (dev, &transient, &error))
          {
            self->calib_time_us = gx_boottime_us ();
            break;
          }
        if (!transient)
          {
            self->calib_time_us = 0; /* may be half-written */
            goto fail;
          }
        if (self->calib_time_us &&
            gx_boottime_us () - self->calib_time_us < GX_CALIB_REUSE_US)
          {
            fp_info ("calibration unstable (%s) - finger on the sensor? "
                     "reusing the calibration from %.0f s ago", error->message,
                     (gx_boottime_us () - self->calib_time_us) /
                     (double) G_USEC_PER_SEC);
            g_clear_error (&error);
            break;
          }
        if (++self->calib_attempt < GX_CALIB_ATTEMPTS)
          {
            fp_info ("calibration unstable (%s) - finger on the sensor? "
                     "retry %u/%u", error->message, self->calib_attempt,
                     GX_CALIB_ATTEMPTS - 1);
            g_clear_error (&error);
            fpi_ssm_jump_to_state_delayed (ssm, ACT_UPDATE_BASE,
                                           GX_CALIB_RETRY_MS);
            return;
          }
        g_prefix_error (&error, "calibration failed %u times, finger kept on "
                        "the sensor? last: ", GX_CALIB_ATTEMPTS);
        goto fail;
      }

    case ACT_SLEEP:
      if (!gx_set_sleep_mode (dev, &error))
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

  FpiDeviceGoodixTls53x5 *self = FPI_DEVICE_GOODIXTLS53X5 (dev);
  const char *fake = gx_test_env ("GX_TEST_FAKE_TOUCH");

  self->usb_reset_tried = FALSE;
  self->calib_attempt = 0;
  self->activations++;
  self->deactivating = FALSE;
  self->fake_finger = fake ? (guint32) g_ascii_strtoull (fake, NULL, 10) : 0;
  self->fake_graze = gx_test_env ("GX_TEST_FAKE_GRAZE") != NULL;
  if (self->fake_graze && !self->fake_finger)
    self->fake_finger = 1;
  self->fake_touch_active = FALSE;
  fpi_ssm_start (fpi_ssm_new (dev, activate_run_state, ACT_NUM_STATES),
                 activate_complete);
}

/* ---------------------------------------------------------------- capture */

/* generate_fdt_up_base: derive the finger-up FDT base from a down event. */
static void
gx_generate_fdt_up_base (const guint8 fdt_data[GOODIX53X5_FDT_BASE_LEN],
                         guint16 touch_flag, const GoodixCalibParams *calib,
                         guint8 out[GOODIX53X5_FDT_BASE_LEN])
{
  for (int i = 0; i < GOODIX53X5_FDT_BASE_LEN / 2; i++)
    {
      guint16 fdt_val = fdt_data[i * 2] | (fdt_data[i * 2 + 1] << 8);
      guint16 val = (guint16) ((fdt_val >> 1) + calib->delta_down);
      guint16 out_val = (guint16) ((val << 8) | val);

      if (i < 0xC && ((touch_flag >> i) & 1) == 0)
        out_val = (guint16) ((calib->delta_up << 8) | calib->delta_up);

      out[i * 2] = out_val & 0xFF;
      out[i * 2 + 1] = out_val >> 8;
    }
}

/* --- Frame quality scoring (settling-capture selection) --------------------
 *
 * What actually predicts a MATCHABLE frame -- verified offline against the SIGFM
 * matcher's own keypoint count -- is RIDGE SHARPNESS, not contact area. Contact
 * area saturates: the FDT only fires once the finger is substantially down, so
 * almost every frame reads as "covered". A first-touch graze or off-centre press
 * makes a big SATURATED slab with few real ridges; a well-seated finger makes
 * fine ridge/valley structure.
 *
 * We measure sharpness as the mean gradient magnitude of the residual over the
 * central region, normalised by the frame's dynamic range (the very range
 * gx_build_image stretches to 0..255). That normalisation is what penalises
 * saturation: an edge slab has a huge range so its post-stretch gradient
 * collapses, while a clean fingerprint keeps a high value; empty frames have
 * ~zero gradient. So ONE number separates all three. Offline (post-stretch):
 * good frames ~5.4-6.3, grazes ~3.4-3.8, empty ~0; keypoints 116-170 vs 36-58.
 * Cheap: one pass over the residual, no image build, no sqrt. */
#define GX_SCORE_MARGIN 0.20   /* ignore this fraction of each edge; score the
                                * central ~60% x 60% where a real press lands  */
#define GX_SHARP_GATE   4.5    /* sharp >= this: frame is clearly good -> submit
                                * it now (good frames >5.3, grazes <3.8)        */

typedef GoodixFrameScore GxFrameScore; /* see goodix_capture.h */

/* Settling loop: instead of grabbing one frame at the instant of first contact
 * (a graze), keep capturing while the finger settles and submit a well-placed
 * frame. Modelled on the in-tree elan.c capture loop (CAPTURE_CHECK_ENOUGH_
 * FRAMES self-looping under a max, with a per-frame quality discard). Bounded by
 * BOTH a wall-clock budget and a frame cap so a slow/stuck device can't stretch
 * it. Because every USB read here is synchronous, we re-enter via a *delayed*
 * jump (unlike elan's async command loop) so the stack unwinds and the main loop
 * runs between frames. */
#define GX_SETTLE_BUDGET_US   1800000  /* ~1.8 s max settling window (us)       */
#define GX_SETTLE_PACING_MS   100      /* yield+sample spacing between frames    */
#define GX_SETTLE_MAX_FRAMES  30       /* hard cap on captures (elan-style)     */

typedef struct
{
  guint16 *best_px;     /* copy of the best-scoring raw frame so far           */
  gboolean have_best;
  double   best_score;
  gint64   start_us;    /* monotonic time the settling window opened (0=unset) */
  int      frames;      /* frames captured this scan                           */
} GxSettle;

static void
gx_settle_free (gpointer data)
{
  GxSettle *st = data;

  g_free (st->best_px);
  g_free (st);
}

/* Preprocess a raw sensor frame into the ridge-signal residual that both the
 * final image build and the coverage score consume: background subtraction
 * (cancels the sensor's fixed 2D pattern noise) followed by per-row mean removal
 * (kills the row-DC banding). The score and the image MUST see identical
 * preprocessing -- the coverage noise floor is calibrated against this exact
 * residual -- so it lives in one place. Fills diff[] (GOODIX53X5_SENSOR_PIXELS
 * ints). */
static void
gx_compute_diff (FpiDeviceGoodixTls53x5 *self, const guint16 *px,
                 int diff[GOODIX53X5_SENSOR_PIXELS])
{
  goodix_frame_residual (px, self->calib_image_valid ? self->calib_image : NULL,
                         GOODIX53X5_SENSOR_WIDTH, GOODIX53X5_SENSOR_HEIGHT,
                         diff);
}
/* Score one frame's match quality. Returns sharpness (higher = better; gate at
 * GX_SHARP_GATE) and, if out != NULL, the sub-metrics used for logging/tuning.
 * Runs gx_compute_diff itself so the settling loop can score a candidate without
 * building the full FpImage (it scores many, builds one). */
static double
gx_score_frame (FpiDeviceGoodixTls53x5 *self, const guint16 *px,
                GxFrameScore *out)
{
  int diff[GOODIX53X5_SENSOR_PIXELS];

  gx_compute_diff (self, px, diff);
  return goodix_frame_score (diff, GOODIX53X5_SENSOR_WIDTH,
                             GOODIX53X5_SENSOR_HEIGHT, GX_SCORE_MARGIN, out);
}

static FpImage *
gx_build_image (FpiDeviceGoodixTls53x5 *self, const guint16 *px)
{
  FpImage *img = fp_image_new (GOODIX53X5_SENSOR_WIDTH, GOODIX53X5_SENSOR_HEIGHT);
  const int w = GOODIX53X5_SENSOR_WIDTH;
  const int h = GOODIX53X5_SENSOR_HEIGHT;
  int diff[GOODIX53X5_SENSOR_PIXELS];

  gx_compute_diff (self, px, diff);
  goodix_stretch_8bit (diff, GOODIX53X5_SENSOR_PIXELS, img->data);

  /* GX_DUMP: dump each processed frame (numbered) for offline tuning. */
  {
    const char *dir = gx_test_env ("GX_DUMP");
    if (dir)
      {
        static int counter = 0;
        char *path = g_strdup_printf ("%s/frame_%03d.pgm", dir, counter++);
        FILE *f = fopen (path, "wb");
        if (f)
          {
            fprintf (f, "P5\n%d %d\n255\n", w, h);
            fwrite (img->data, 1, GOODIX53X5_SENSOR_PIXELS, f);
            fclose (f);
          }
        g_free (path);
      }
  }
  return img;
}

enum scan_states {
  SCAN_POWER_ON,    /* ec_control on + arm finger-down detection    */
  SCAN_WAIT_DOWN,   /* block until finger-down event                */
  SCAN_SETTLE,      /* loop: capture + score until well-placed      */
  SCAN_NUM_STATES,
};

/* SCAN_WAIT_DOWN finished: a finger landed (or the wait failed). */
static void
scan_finger_down (FpDevice *dev, FpiSsm *ssm, const guint8 *fdt,
                  guint16 touch_flag, GError *error)
{
  FpiDeviceGoodixTls53x5 *self = FPI_DEVICE_GOODIXTLS53X5 (dev);
  GxSettle *st;

  if (self->deactivating)
    {
      g_clear_error (&error);
      fpi_ssm_mark_completed (ssm); /* libfprint asked us to stop */
      return;
    }
  if (error && self->fake_finger &&
      g_error_matches (error, G_USB_DEVICE_ERROR, G_USB_DEVICE_ERROR_TIMED_OUT))
    {
      g_clear_error (&error);
      self->fake_touch_active = TRUE;
      self->fake_touches++;
      fp_info ("test: fake touch %u of synthetic finger %u",
               self->fake_touches, self->fake_finger);
    }
  else if (error)
    {
      fpi_ssm_mark_failed (ssm, error);
      return;
    }
  else
    {
      gx_generate_fdt_up_base (fdt, touch_flag, &self->calib,
                               self->fdt_base_up);
    }
  fpi_image_device_report_finger_status (FP_IMAGE_DEVICE (dev), TRUE);

  /* Open the settling window that SCAN_SETTLE loops over. Attached to the
   * SSM so it is freed automatically on completion, failure, or cancel. */
  st = g_new0 (GxSettle, 1);
  st->best_px = g_malloc (GOODIX53X5_SENSOR_PIXELS * sizeof (guint16));
  fpi_ssm_set_data (ssm, st, gx_settle_free);
  fpi_ssm_next_state (ssm);
}

static void
scan_run_state (FpiSsm *ssm, FpDevice *dev)
{
  FpiDeviceGoodixTls53x5 *self = FPI_DEVICE_GOODIXTLS53X5 (dev);
  FpImageDevice *img_dev = FP_IMAGE_DEVICE (dev);
  GError *error = NULL;

  if (self->deactivating)
    {
      fpi_ssm_mark_completed (ssm); /* libfprint asked us to stop */
      return;
    }

  switch (fpi_ssm_get_cur_state (ssm))
    {
    case SCAN_POWER_ON:
      if (!gx_ec_control (dev, TRUE, &error))
        goto fail;
      if (!gx_fdt_arm (dev, GX_FDT_DOWN, self->fdt_base_down, &error))
        goto fail;
      /* Yield to the main loop before the long finger-down wait. Every USB
       * transfer in this driver is synchronous, so fpi_ssm_next_state() would
       * run the wait on this same call stack -- meaning fp_device_verify() does
       * not return until the finger is pressed. fprintd would then send its
       * "Verify started" (VerifyStart) reply late, and pam_fprintd, still
       * blocked in that call, drops the match result as an "Unexpected
       * VerifyResult" and times out (Launchpad #1956885). Deferring the next
       * state to a timeout unwinds the stack so fp_device_verify() returns and
       * the client is armed BEFORE the finger is pressed. */
      fpi_ssm_next_state_delayed (ssm, 1);
      return;

    case SCAN_WAIT_DOWN:
      /* Wait for the user to touch, however long it takes; resumes in
       * scan_finger_down(). */
      gx_fdt_wait_async (dev, ssm, GX_FDT_DOWN,
                         self->fake_finger ? GX_TEST_TOUCH_MS
                                           : GX_FINGER_TIMEOUT,
                         scan_finger_down);
      return;

    case SCAN_SETTLE:
      {
        GxSettle *st = fpi_ssm_get_data (ssm);
        GxFrameScore sc;
        guint16 *px;
        gint64 now;
        long elapsed_ms;
        double sharp;

        /* First entry: open the window. Frame reads are short blocking
         * transfers; a cancel is noticed between frames (below). */
        if (st->start_us == 0)
          st->start_us = g_get_monotonic_time ();

        /* Catch a cancel that landed during the inter-frame pacing gap, where no
         * transfer is in flight to surface the CANCELLED error itself. */
        if (g_cancellable_is_cancelled (fpi_device_get_cancellable (dev)))
          {
            error = g_error_new_literal (G_IO_ERROR, G_IO_ERROR_CANCELLED,
                                         "cancelled while settling");
            goto settle_fail;
          }

        px = g_malloc (GOODIX53X5_SENSOR_PIXELS * sizeof (guint16));
        if (!gx_get_image (dev, TRUE, TRUE, TRUE, TRUE, px, &error))
          {
            g_free (px);
            goto settle_fail;
          }
        if (self->fake_touch_active && !self->fake_graze &&
            self->calib_image_valid)
          {
            /* Each touch lands a little differently, like a real finger. */
            const guint n = self->fake_touches;

            goodix_synth_frame (self->calib_image, GOODIX53X5_SENSOR_WIDTH,
                                GOODIX53X5_SENSOR_HEIGHT, self->fake_finger,
                                (int) (n * 5 % 13) - 6, (int) (n * 3 % 9) - 4,
                                n * 7919u + (guint) st->frames, px);
          }

        sharp = gx_score_frame (self, px, &sc);
        st->frames++;
        now = g_get_monotonic_time ();
        elapsed_ms = (long) ((now - st->start_us) / 1000);
        fp_dbg ("settle frame %d @%ldms: sharp=%.2f cmean=%d cmax=%d range=%d "
                "best=%.2f",
                st->frames, elapsed_ms, sharp, sc.center_mean, sc.center_max,
                sc.range, st->best_score);

        /* Early exit: a clearly-good frame -> submit it now. Low latency, and
         * it stays near the user's initial placement so a 2 s settle can't let
         * the finger drift off the enrolled spot before we capture. */
        if (sharp >= GX_SHARP_GATE)
          {
            FpImage *img;
            fp_dbg ("settle: frame %d cleared gate (sharp=%.2f), submitting",
                    st->frames, sharp);
            img = gx_build_image (self, px);
            g_free (px);
            fpi_image_device_image_captured (img_dev, img);
            fpi_ssm_next_state (ssm);
            return;
          }

        /* Otherwise remember the sharpest frame in case none clears the gate. */
        if (!st->have_best || sharp > st->best_score)
          {
            st->best_score = sharp;
            memcpy (st->best_px, px,
                    GOODIX53X5_SENSOR_PIXELS * sizeof (guint16));
            st->have_best = TRUE;
          }
        g_free (px);

        /* Budget or frame cap reached and nothing cleared the gate: submit the
         * sharpest frame we saw (best-effort; on verify a poor frame just yields
         * a no-match and fprintd retries). */
        if ((now - st->start_us) >= GX_SETTLE_BUDGET_US
            || st->frames >= GX_SETTLE_MAX_FRAMES)
          {
            FpImage *img;
            fp_dbg ("settle done: %d frames, no frame cleared gate; "
                    "submitting best sharp=%.2f", st->frames, st->best_score);
            img = gx_build_image (self, st->best_px);
            fpi_image_device_image_captured (img_dev, img);
            fpi_ssm_next_state (ssm);
            return;
          }

        /* Keep settling: unwind to the main loop, then re-enter this state. The
         * delay both yields (so cancel/timeout are serviced) and paces sampling
         * so the user has time to shift the finger into place. */
        fpi_ssm_jump_to_state_delayed (ssm, SCAN_SETTLE, GX_SETTLE_PACING_MS);
        return;
      }
    }

  fpi_ssm_next_state (ssm);
  return;

settle_fail:
fail:
  fpi_ssm_mark_failed (ssm, error);
}

static void gx_finish_deactivate (FpDevice *dev);

/* A session state machine (scan or finger-off) ended. */
static void
gx_session_ssm_done (FpDevice *dev, GError *error)
{
  FpiDeviceGoodixTls53x5 *self = FPI_DEVICE_GOODIXTLS53X5 (dev);

  /* Deactivation was requested: whatever ended this machine (cancel, or a
   * late result) is moot. Finish deactivating once both machines are gone. */
  if (self->deactivating)
    {
      g_clear_error (&error);
      if (!self->scan_ssm && !self->off_ssm)
        gx_finish_deactivate (dev);
      return;
    }

  if (!error)
    return;

  /* A cancelled finger-wait means fprintd is tearing the action down (cancel
   * or timeout). libfprint deactivates us explicitly in that path, so escalating
   * to a session error here is redundant and, once the action has already been
   * completed, trips the `current_action != NONE` assertion. Swallow it. */
  if (g_error_matches (error, G_IO_ERROR, G_IO_ERROR_CANCELLED))
    {
      g_error_free (error);
      return;
    }

  fpi_image_device_session_error (FP_IMAGE_DEVICE (dev), error);
}

static void
scan_complete (FpiSsm *ssm, FpDevice *dev, GError *error)
{
  FPI_DEVICE_GOODIXTLS53X5 (dev)->scan_ssm = NULL;
  gx_session_ssm_done (dev, error);
}

static void
off_complete (FpiSsm *ssm, FpDevice *dev, GError *error)
{
  FPI_DEVICE_GOODIXTLS53X5 (dev)->off_ssm = NULL;
  gx_session_ssm_done (dev, error);
}

/* Finger-off: arm UP detection, block until the finger lifts, report off. */
enum finger_off_states {
  OFF_ARM,
  OFF_WAIT,
  OFF_NUM_STATES,
};

/* OFF_WAIT finished: the finger lifted (or the wait failed). */
static void
off_finger_up (FpDevice *dev, FpiSsm *ssm, const guint8 *fdt,
               guint16 touch_flag, GError *error)
{
  FpiDeviceGoodixTls53x5 *self = FPI_DEVICE_GOODIXTLS53X5 (dev);

  if (self->deactivating)
    {
      g_clear_error (&error);
      fpi_ssm_mark_completed (ssm); /* libfprint asked us to stop */
      return;
    }
  if (error && self->fake_touch_active &&
      g_error_matches (error, G_USB_DEVICE_ERROR, G_USB_DEVICE_ERROR_TIMED_OUT))
    g_clear_error (&error);  /* the fake finger "lifted" */
  else if (error)
    {
      fpi_ssm_mark_failed (ssm, error);
      return;
    }
  else
    /* wait_for_finger_up() refreshes the down base from this event. */
    goodix_generate_fdt_base (fdt, GOODIX53X5_FDT_BASE_LEN,
                              self->fdt_base_down);
  self->fake_touch_active = FALSE;
  /* May deactivate right here (verify ends once the finger is off); that
   * completes when this machine does, just below. */
  fpi_image_device_report_finger_status (FP_IMAGE_DEVICE (dev), FALSE);
  fpi_ssm_next_state (ssm);
}

static void
finger_off_run_state (FpiSsm *ssm, FpDevice *dev)
{
  FpiDeviceGoodixTls53x5 *self = FPI_DEVICE_GOODIXTLS53X5 (dev);
  GError *error = NULL;

  if (self->deactivating)
    {
      fpi_ssm_mark_completed (ssm); /* libfprint asked us to stop */
      return;
    }

  switch (fpi_ssm_get_cur_state (ssm))
    {
    case OFF_ARM:
      /* A fake touch has no real lift to detect; OFF_WAIT times out instead. */
      if (!self->fake_touch_active &&
          !gx_fdt_arm (dev, GX_FDT_UP, self->fdt_base_up, &error))
        goto fail;
      break;

    case OFF_WAIT:
      /* Wait for the finger to lift; resumes in off_finger_up(). */
      gx_fdt_wait_async (dev, ssm, GX_FDT_UP,
                         self->fake_touch_active ? GX_TEST_LIFT_MS
                                                 : GX_FINGER_TIMEOUT,
                         off_finger_up);
      return;
    }

  fpi_ssm_next_state (ssm);
  return;

fail:
  fpi_ssm_mark_failed (ssm, error);
}

static void
dev_change_state (FpImageDevice *img_dev, FpiImageDeviceState state)
{
  FpDevice *dev = FP_DEVICE (img_dev);
  FpiDeviceGoodixTls53x5 *self = FPI_DEVICE_GOODIXTLS53X5 (img_dev);

  /* Store the machine before starting it: it may complete synchronously. */
  if (state == FPI_IMAGE_DEVICE_STATE_AWAIT_FINGER_ON)
    {
      self->scan_ssm = fpi_ssm_new (dev, scan_run_state, SCAN_NUM_STATES);
      fpi_ssm_start (self->scan_ssm, scan_complete);
    }
  else if (state == FPI_IMAGE_DEVICE_STATE_AWAIT_FINGER_OFF)
    {
      self->off_ssm = fpi_ssm_new (dev, finger_off_run_state, OFF_NUM_STATES);
      fpi_ssm_start (self->off_ssm, off_complete);
    }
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
gx_finish_deactivate (FpDevice *dev)
{
  FpiDeviceGoodixTls53x5 *self = FPI_DEVICE_GOODIXTLS53X5 (dev);
  GError *err = NULL;

  /* Leave the sensor idle, as the reference does at the end of a session:
   * sleep mode, analog side off. Otherwise finger detection stays armed and
   * a touch between sessions queues a stray event for the next one. Best
   * effort: this must never fail the deactivation. */
  if (!gx_set_sleep_mode (dev, &err) || !gx_ec_control (dev, FALSE, &err))
    {
      fp_dbg ("leaving sensor idle failed: %s", err->message);
      g_clear_error (&err);
    }
  self->gtls_up = FALSE;
  self->deactivating = FALSE;
  fpi_image_device_deactivate_complete (FP_IMAGE_DEVICE (dev), NULL);
}

static void
dev_deactivate (FpImageDevice *img_dev)
{
  FpiDeviceGoodixTls53x5 *self = FPI_DEVICE_GOODIXTLS53X5 (img_dev);

  /* A scan or finger-off machine may still be running, typically blocked in
   * a finger wait (e.g. enrollment's last stage deactivates while the
   * finger-off wait has just started). Releasing the device under it made
   * that wait fail with "device was disconnected" after deactivation and
   * report a session error on an inactive device. Instead end the wait and
   * let gx_session_ssm_done() finish deactivating. */
  self->deactivating = TRUE;
  if (self->scan_ssm || self->off_ssm)
    {
      fp_dbg ("deactivate: letting the running %s step end first",
              self->off_ssm ? "finger-lift" : "scan");
      if (self->wait_cancel)
        g_cancellable_cancel (self->wait_cancel);
      return;
    }
  gx_finish_deactivate (FP_DEVICE (img_dev));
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
  /* The 108x88 sensor sees only ~5x4 mm of the finger, so each template image
   * covers a small patch. 30 stages (with the user shifting placement between
   * touches, tip included) cover enough of the finger that a later press lands
   * on enrolled ridges: 12 left many verify touches with no overlap at all,
   * and 20 still missed tip-first touches. More stages also means more chances
   * for a chance match, which the matcher's scale check keeps in bounds. */
  dev_class->nr_enroll_stages = 30;
  {
    const char *stages = gx_test_env ("GX_TEST_ENROLL_STAGES");

    if (stages)
      dev_class->nr_enroll_stages = CLAMP (atoi (stages), 1, 30);
  }
  dev_class->scan_type = FP_SCAN_TYPE_PRESS;

  img_class->img_width = GOODIX53X5_SENSOR_WIDTH;
  img_class->img_height = GOODIX53X5_SENSOR_HEIGHT;
  /* NBIS minutiae matching fails on this small, noisy sensor (score 0). Use the
   * SIGFM image-feature matcher instead, which is designed for it. The threshold
   * is the SIGFM score = count of RANSAC inliers under a partial-affine fit of
   * the ratio-tested SIFT matches (see sigfm_match_score). Measured offline on
   * real captures from this unit: different-finger comparisons top out at 3
   * inliers, genuine presses reach 15-50, so 5 rejects every impostor with a
   * safe margin while accepting good genuine presses. */
  img_class->bz3_threshold = 5;
  img_class->algorithm = FPI_DEVICE_ALGO_SIGFM;

  img_class->img_open = dev_init;
  img_class->img_close = dev_deinit;
  img_class->activate = dev_activate;
  img_class->deactivate = dev_deactivate;
  img_class->change_state = dev_change_state;

  fpi_device_class_auto_initialize_features (dev_class);
}
