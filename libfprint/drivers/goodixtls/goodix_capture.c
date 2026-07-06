/*
 * Goodix 53x5 image decode + capture-support helpers. See goodix_capture.h.
 */
#include "goodix_capture.h"

size_t
goodix_decode_image_npixels (size_t len)
{
  return (len / 6) * 4;
}

void
goodix_decode_image (const uint8_t *data, size_t len, uint16_t *out)
{
  size_t o = 0;

  for (size_t i = 0; i + 6 <= len; i += 6)
    {
      const uint8_t *c = data + i;
      out[o++] = (uint16_t) (((c[0] & 0x0F) << 8) + c[1]);
      out[o++] = (uint16_t) ((c[3] << 4) + (c[0] >> 4));
      out[o++] = (uint16_t) (((c[5] & 0x0F) << 8) + c[2]);
      out[o++] = (uint16_t) ((c[4] << 4) + (c[5] >> 4));
    }
}

bool
goodix_is_fdt_base_valid (const uint8_t *fdt1, const uint8_t *fdt2, size_t len,
                          int max_delta)
{
  for (size_t i = 0; i + 1 < len; i += 2)
    {
      unsigned v1 = (unsigned) fdt1[i] | ((unsigned) fdt1[i + 1] << 8);
      unsigned v2 = (unsigned) fdt2[i] | ((unsigned) fdt2[i + 1] << 8);
      int delta = (int) (v2 >> 1) - (int) (v1 >> 1);
      if (delta < 0)
        delta = -delta;
      if (delta > max_delta)
        return false;
    }
  return true;
}

void
goodix_generate_fdt_base (const uint8_t *fdt, size_t len, uint8_t *out)
{
  for (size_t i = 0; i + 1 < len; i += 2)
    {
      uint32_t v = (uint32_t) fdt[i] | ((uint32_t) fdt[i + 1] << 8);
      uint32_t base = ((v & 0xFFFE) * 0x80) | (v >> 1);
      out[i] = (uint8_t) (base & 0xFF);
      out[i + 1] = (uint8_t) ((base >> 8) & 0xFF);
    }
}

uint64_t
goodix_base_img_diff_sum (const uint16_t *img1, const uint16_t *img2)
{
  uint64_t diff_sum = 0;

  for (int row = 2; row < GOODIX53X5_SENSOR_HEIGHT - 2; row++)
    for (int col = 2; col < GOODIX53X5_SENSOR_WIDTH - 2; col++)
      {
        int off = row * GOODIX53X5_SENSOR_WIDTH + col;
        int d = (int) img2[off] - (int) img1[off];
        diff_sum += (uint64_t) (d < 0 ? -d : d);
      }
  return diff_sum;
}

bool
goodix_validate_base_img (const uint16_t *img1, const uint16_t *img2,
                          double threshold)
{
  uint64_t diff_sum = goodix_base_img_diff_sum (img1, img2);
  double count = (double) ((GOODIX53X5_SENSOR_HEIGHT - 4) *
                           (GOODIX53X5_SENSOR_WIDTH - 4));
  double avg = (double) diff_sum / count;

  return avg <= threshold;
}
