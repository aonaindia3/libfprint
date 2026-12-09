/*
 * Goodix 53x5 image decode + capture-support helpers. See goodix_capture.h.
 */
#include "goodix_capture.h"

#include <math.h>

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

int
goodix_fdt_max_delta (const uint8_t *fdt1, const uint8_t *fdt2, size_t len)
{
  int max = 0;

  for (size_t i = 0; i + 1 < len; i += 2)
    {
      unsigned v1 = (unsigned) fdt1[i] | ((unsigned) fdt1[i + 1] << 8);
      unsigned v2 = (unsigned) fdt2[i] | ((unsigned) fdt2[i + 1] << 8);
      int delta = (int) (v2 >> 1) - (int) (v1 >> 1);
      if (delta < 0)
        delta = -delta;
      if (delta > max)
        max = delta;
    }
  return max;
}

bool
goodix_is_fdt_base_valid (const uint8_t *fdt1, const uint8_t *fdt2, size_t len,
                          int max_delta)
{
  return goodix_fdt_max_delta (fdt1, fdt2, len) <= max_delta;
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

void
goodix_frame_residual (const uint16_t *px, const uint16_t *base, int w, int h,
                       int *diff)
{
  for (int i = 0; i < w * h; i++)
    diff[i] = base ? (int) px[i] - (int) base[i] : (int) px[i];

  for (int y = 0; y < h; y++)
    {
      long sum = 0;
      for (int x = 0; x < w; x++)
        sum += diff[y * w + x];
      int mean = (int) (sum / w);
      for (int x = 0; x < w; x++)
        diff[y * w + x] -= mean;
    }
}

double
goodix_frame_score (const int *diff, int w, int h, double margin,
                    GoodixFrameScore *out)
{
  const int x0 = (int) (w * margin), x1 = w - x0;
  const int y0 = (int) (h * margin), y1 = h - y0;
  int lo, hi, range;
  long cn = 0, csum = 0, gsum = 0, gn = 0;
  int cmax = 0;
  double sharp;

  lo = hi = diff[0];
  for (int i = 0; i < w * h; i++)
    {
      if (diff[i] < lo)
        lo = diff[i];
      if (diff[i] > hi)
        hi = diff[i];
    }
  range = hi - lo;
  if (range < 1)
    range = 1;

  for (int y = y0; y < y1; y++)
    for (int x = x0; x < x1; x++)
      {
        int d = diff[y * w + x];
        int a = d < 0 ? -d : d;

        csum += a;
        if (a > cmax)
          cmax = a;
        cn++;
        if (x + 1 < x1)
          {
            int g = diff[y * w + x + 1] - d;
            gsum += g < 0 ? -g : g;
            gn++;
          }
        if (y + 1 < y1)
          {
            int g = diff[(y + 1) * w + x] - d;
            gsum += g < 0 ? -g : g;
            gn++;
          }
      }

  sharp = gn ? ((double) gsum / (double) gn) * 255.0 / (double) range : 0.0;
  if (out)
    {
      out->sharp = sharp;
      out->center_mean = cn ? (int) (csum / cn) : 0;
      out->center_max = cmax;
      out->range = range;
    }
  return sharp;
}

void
goodix_stretch_8bit (const int *diff, int n, uint8_t *out)
{
  int lo = diff[0], hi = diff[0];

  for (int i = 1; i < n; i++)
    {
      if (diff[i] < lo)
        lo = diff[i];
      if (diff[i] > hi)
        hi = diff[i];
    }
  int range = hi - lo;
  if (range < 1)
    range = 1;
  for (int i = 0; i < n; i++)
    out[i] = (uint8_t) ((long) (diff[i] - lo) * 255 / range);
}

/* Deterministic hash -> [-1, 1]. */
static double
synth_hash (uint32_t seed, int x, int y)
{
  uint32_t h = seed * 0x9E3779B1u ^ (uint32_t) x * 0x85EBCA77u ^ (uint32_t) y * 0xC2B2AE3Du;

  h ^= h >> 15;
  h *= 0x2C1B3C6Du;
  h ^= h >> 12;
  h *= 0x297A2D39u;
  h ^= h >> 15;
  return (double) h / 2147483647.5 - 1.0;
}

/* Smooth value noise at (x, y): 5x5 average of the hash lattice. Fixed in
 * finger coordinates, so it moves with the finger. */
static double
synth_texture (uint32_t seed, int x, int y)
{
  double s = 0;

  for (int j = -2; j <= 2; j++)
    for (int i = -2; i <= 2; i++)
      s += synth_hash (seed, x + i, y + j);
  return s / 5.0; /* ~unit variance */
}

void
goodix_synth_frame (const uint16_t *base, int w, int h, uint32_t finger,
                    int dx, int dy, uint32_t noise_seed, uint16_t *out)
{
  /* Ridge flow: a dominant direction bent by a few slow waves, all chosen by
   * the finger seed; ~8 px ridge period like the real sensor. */
  const double pi = 3.14159265358979;
  const double t = pi * (synth_hash (finger, 1, 0) + 1.0) / 2.0;
  const double ct = cos (t), st = sin (t);
  const double a1 = 3.0 + 2.0 * synth_hash (finger, 2, 0);
  const double a2 = 3.0 + 2.0 * synth_hash (finger, 3, 0);
  const double f1 = 0.035 + 0.015 * synth_hash (finger, 4, 0);
  const double f2 = 0.035 + 0.015 * synth_hash (finger, 5, 0);
  const double p1 = pi * synth_hash (finger, 6, 0);
  const double p2 = pi * synth_hash (finger, 7, 0);

  for (int y = 0; y < h; y++)
    for (int x = 0; x < w; x++)
      {
        const int fx = x + dx, fy = y + dy; /* finger coordinates */
        double phase = 2.0 * pi * (fx * ct + fy * st) / 8.0
                       + a1 * sin (f1 * fx + p1) + a2 * sin (f2 * fy + p2);
        double v = sin (phase) + 0.8 * synth_texture (finger, fx, fy)
                   + 0.25 * synth_hash (noise_seed, x, y);
        long px = (long) base[y * w + x] + (long) (120.0 * v);

        out[y * w + x] = (uint16_t) (px < 0 ? 0 : px > 4095 ? 4095 : px);
      }
}
