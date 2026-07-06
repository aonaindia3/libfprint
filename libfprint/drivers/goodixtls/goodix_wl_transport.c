/*
 * Goodix "wrapless" USB chunking transport. See goodix_wl_transport.h.
 */
#include "goodix_wl_transport.h"

#include <string.h>

#define CHUNK GOODIX_WL_USB_CHUNK_SIZE /* 0x40 */

size_t
goodix_wl_num_chunks (size_t frame_len)
{
  if (frame_len <= CHUNK)
    return frame_len == 0 ? 0 : 1;

  /* First packet holds CHUNK bytes; each continuation holds CHUNK-1 bytes. */
  size_t rest = frame_len - CHUNK;
  return 1 + (rest + (CHUNK - 1) - 1) / (CHUNK - 1);
}

size_t
goodix_wl_split_chunks (const uint8_t *frame, size_t frame_len, uint8_t *out)
{
  uint8_t command_byte = frame_len > 0 ? frame[0] : 0;
  size_t in_pos = 0;
  size_t out_pos = 0;
  bool is_first = true;

  while (in_pos < frame_len)
    {
      uint8_t *pkt = out + out_pos;
      size_t take;

      memset (pkt, 0, CHUNK); /* zero-pad the whole packet up front */

      if (is_first)
        {
          take = frame_len - in_pos;
          if (take > CHUNK)
            take = CHUNK;
          memcpy (pkt, frame + in_pos, take);
          in_pos += take;
          is_first = false;
        }
      else
        {
          take = frame_len - in_pos;
          if (take > CHUNK - 1)
            take = CHUNK - 1;
          pkt[0] = (uint8_t) (command_byte | 1);
          memcpy (pkt + 1, frame + in_pos, take);
          in_pos += take;
        }

      out_pos += CHUNK;
    }

  return out_pos;
}

void
goodix_wl_reasm_init (GoodixWlReasm *r, uint8_t *buf, size_t cap)
{
  r->buf = buf;
  r->cap = cap;
  r->len = 0;
  r->command_byte = 0;
  r->message_size = 0;
  r->have_header = false;
}

GoodixWlReasmStatus
goodix_wl_reasm_feed (GoodixWlReasm *r, const uint8_t *chunk, size_t chunk_len)
{
  const uint8_t *src;
  size_t n;

  if (!r->have_header)
    {
      if (chunk_len < 3)
        return GOODIX_WL_REASM_ERROR; /* header must fit in packet 0 */
      if (chunk_len > r->cap)
        return GOODIX_WL_REASM_ERROR;

      memcpy (r->buf, chunk, chunk_len);
      r->len = chunk_len;
      r->command_byte = r->buf[0];
      r->message_size = (size_t) r->buf[1] | ((size_t) r->buf[2] << 8);
      r->have_header = true;
    }
  else
    {
      if (chunk_len < 1)
        return GOODIX_WL_REASM_ERROR;

      /* Continuation byte must have bit0 set and otherwise match. */
      if ((chunk[0] & 1) == 0
          || (chunk[0] & 0xFE) != (r->command_byte & 0xFE))
        return GOODIX_WL_REASM_ERROR;

      src = chunk + 1;
      n = chunk_len - 1;
      if (r->len + n > r->cap)
        return GOODIX_WL_REASM_ERROR;

      memcpy (r->buf + r->len, src, n);
      r->len += n;
    }

  /* Done once the whole declared frame is present. Frame layout is
   * command_byte + LE16 length + payload + checksum = message_size + 3 bytes.
   *
   * NB: the Python reference stops at message_size + 1 (`len(data)-1 <
   * message_size`), which under-reads by up to 2 bytes when the first 0x40
   * packet lands on message_size in {62,63} (65/66-byte frames) — the trailing
   * checksum then sits in a packet that is never read. We wait for the full
   * frame instead, which is strictly more robust and still terminates after a
   * single packet for any frame that fits in 0x40 bytes. */
  size_t frame_len = r->message_size + 3;
  if (r->len >= frame_len)
    {
      r->len = frame_len; /* trim trailing zero padding from the last packet */
      return GOODIX_WL_REASM_DONE;
    }

  return GOODIX_WL_REASM_MORE;
}
