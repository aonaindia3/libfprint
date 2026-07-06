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
