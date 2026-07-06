/*
 * Goodix "wrapless" USB chunking transport (53x5 / GF5288, e.g. 27c6:5395).
 *
 * Sits on top of goodix_wl_encode_frame/decode_frame. Ported from wrapless.py
 * (_send_message_to_device chunk split + USBProtocol.write padding, and
 * _recv_message_from_device reassembly).
 *
 * On the wire, a framed message is split into fixed 0x40-byte USB packets:
 *   - packet 0 carries the first 0x40 bytes of the frame verbatim;
 *   - each following packet starts with (command_byte | 1) then up to 0x3F more
 *     frame bytes;
 *   - every packet is zero-padded to exactly 0x40 bytes.
 * Reassembly reads the header (command_byte + LE16 size) from packet 0, then
 * appends continuation packets (validating their continuation byte) until the
 * whole frame is present.
 */
#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "goodix_wrapless.h"

/* Largest frame we accept: max LE16 payload + framing overhead. */
#define GOODIX_WL_MAX_FRAME (0xFFFF + GOODIX_WL_FRAME_OVERHEAD)

/* Number of 0x40 USB packets a frame of `frame_len` bytes splits into. */
size_t goodix_wl_num_chunks (size_t frame_len);

/* Split a complete frame into the exact byte stream written to the OUT
 * endpoint: N packets of 0x40 bytes each (continuation bytes inserted,
 * zero-padded). `out` must hold goodix_wl_num_chunks(frame_len) * 0x40 bytes.
 * Returns the number of bytes written. */
size_t goodix_wl_split_chunks (const uint8_t *frame, size_t frame_len,
                               uint8_t *out);

/* --- streaming reassembler for the IN endpoint --- */

typedef enum
{
  GOODIX_WL_REASM_ERROR = -1, /* malformed / overflow                */
  GOODIX_WL_REASM_MORE = 0,   /* need more chunks                    */
  GOODIX_WL_REASM_DONE = 1,   /* frame complete in buf[0..frame_len) */
} GoodixWlReasmStatus;

typedef struct
{
  uint8_t *buf;         /* caller-owned accumulation buffer */
  size_t cap;           /* capacity of buf                  */
  size_t len;           /* bytes accumulated so far         */
  uint8_t command_byte; /* from header (packet 0, byte 0)   */
  size_t message_size;  /* from header (LE16 at bytes 1..2) */
  bool have_header;
} GoodixWlReasm;

/* Initialise a reassembler over a caller-owned buffer (>= expected frame). */
void goodix_wl_reasm_init (GoodixWlReasm *r, uint8_t *buf, size_t cap);

/* Feed one received USB packet (typically 0x40 bytes). On DONE, r->buf holds a
 * complete frame of length r->len, ready for goodix_wl_decode_frame. */
GoodixWlReasmStatus goodix_wl_reasm_feed (GoodixWlReasm *r,
                                          const uint8_t *chunk,
                                          size_t chunk_len);
