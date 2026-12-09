/*
 * Goodix "wrapless" protocol framing (53x5 / GF5288 family).
 * See goodix_wrapless.h for the wire layout. Ported from wrapless.py.
 */
#include "goodix_wrapless.h"

#include <string.h>

static uint8_t
goodix_wl_checksum (const uint8_t *data, size_t len)
{
  unsigned int sum = 0;

  for (size_t i = 0; i < len; i++)
    sum += data[i];

  /* Mirrors Python precedence: (0xAA - sum) & 0xFF. */
  return (uint8_t) ((0xAA - sum) & 0xFF);
}

size_t
goodix_wl_encode_frame (uint8_t category, uint8_t command,
                        const uint8_t *payload, uint16_t payload_len,
                        bool use_checksum, uint8_t *out)
{
  uint8_t command_byte = (uint8_t) ((category << 4) | (command << 1));
  uint16_t length = (uint16_t) (payload_len + 1);
  size_t pos = 0;

  out[pos++] = command_byte;
  out[pos++] = (uint8_t) (length & 0xFF);
  out[pos++] = (uint8_t) ((length >> 8) & 0xFF);

  if (payload_len)
    memcpy (out + pos, payload, payload_len);
  pos += payload_len;

  out[pos] = use_checksum ? goodix_wl_checksum (out, pos) : 0x88;
  pos++;

  return pos;
}

bool
goodix_wl_decode_frame (const uint8_t *frame, size_t frame_len,
                        uint8_t *category, uint8_t *command,
                        const uint8_t **payload, uint16_t *payload_len)
{
  uint8_t command_byte;
  uint16_t message_size;
  uint8_t msg_checksum;

  if (frame_len < GOODIX_WL_FRAME_OVERHEAD)
    return false;

  command_byte = frame[0];
  message_size = (uint16_t) (frame[1] | (frame[2] << 8));

  /* frame must contain: command_byte + message_size bytes (payload + checksum),
   * i.e. total 3 + message_size, and message_size >= 1 (checksum). */
  if (message_size < 1 || frame_len < (size_t) (message_size + 3))
    return false;

  msg_checksum = frame[message_size + 2];
  if (msg_checksum != 0x88)
    {
      uint8_t expected = goodix_wl_checksum (frame, message_size + 2);
      if (msg_checksum != expected)
        return false;
    }

  *category = (uint8_t) (command_byte >> 4);
  *command = (uint8_t) ((command_byte & 0xF) >> 1);
  *payload = frame + 3;
  *payload_len = (uint16_t) (message_size - 1);

  return true;
}

bool
goodix_wl_is_stray_fdt_event (uint8_t category, uint8_t command,
                              uint8_t exp_category, uint8_t exp_command)
{
  if (category != GOODIX_WL_FDT_CATEGORY)
    return false;
  if (command != GOODIX_WL_FDT_DOWN && command != GOODIX_WL_FDT_UP)
    return false; /* e.g. a manual-read reply: never unsolicited */
  return !(exp_category == category && exp_command == command);
}
