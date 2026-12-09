/*
 * Goodix "wrapless" protocol framing (53x5 / GF5288 family, e.g. 27c6:5395)
 *
 * Ported from the goodix-fp-linux-dev reference (wrapless.py). The 53x5 sensors
 * use a flat single-layer packet, unlike the two-layer "wrapped" framing used by
 * the 51x0 driver (goodix_proto.c).
 *
 * On-wire message layout (before USB chunking):
 *   [0]      command_byte = (category << 4) | (command << 1)
 *   [1..2]   length (LE16) = payload_len + 1
 *   [3..]    payload
 *   [last]   checksum = use_checksum ? ((0xAA - sum(all prior bytes)) & 0xFF) : 0x88
 */
#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define GOODIX_WL_USB_CHUNK_SIZE 0x40

/* Max header + checksum overhead around a payload. */
#define GOODIX_WL_FRAME_OVERHEAD 4

/* Encode a message into a single contiguous frame (header + payload + checksum),
 * NOT yet split into USB chunks. `out` must hold at least
 * payload_len + GOODIX_WL_FRAME_OVERHEAD bytes. Returns the frame length. */
size_t goodix_wl_encode_frame (uint8_t category, uint8_t command,
                               const uint8_t *payload, uint16_t payload_len,
                               bool use_checksum, uint8_t *out);

/* Parse a fully-reassembled frame. On success returns true and sets the out
 * params; `payload` points into `frame`. Validates the checksum (0x88 means
 * "unchecked" and is accepted). */
bool goodix_wl_decode_frame (const uint8_t *frame, size_t frame_len,
                             uint8_t *category, uint8_t *command,
                             const uint8_t **payload, uint16_t *payload_len);

/* Finger-detection (FDT) messages: category 0x3, command 1 = finger-down
 * event, 2 = finger-up event, 3 = manual read reply. */
#define GOODIX_WL_FDT_CATEGORY 0x3
#define GOODIX_WL_FDT_DOWN 1
#define GOODIX_WL_FDT_UP 2

/* True if a received message is a finger-down/up event that cannot be the
 * reply being waited for (exp_category/exp_command). The sensor can emit such
 * an event after the wait for it ended (e.g. a touch between sessions); it is
 * never a command's reply and should be dropped, not treated as an error. */
bool goodix_wl_is_stray_fdt_event (uint8_t category, uint8_t command,
                                   uint8_t exp_category, uint8_t exp_command);
