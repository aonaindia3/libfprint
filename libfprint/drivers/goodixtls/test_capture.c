/* Unit test for goodix_capture, golden vectors from gen_capture_vectors.py.
 * Build: gcc -Wall -Wextra test_capture.c goodix_capture.c -o test_capture */
#include "goodix_capture.h"

#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int failures = 0;

static void
parse_hex (const char *hex, uint8_t *out, size_t n)
{
  for (size_t i = 0; i < n; i++)
    {
      unsigned v;
      sscanf (hex + i * 2, "%2x", &v);
      out[i] = (uint8_t) v;
    }
}

#define CHECK(cond, name) do {                          \
    if (cond) printf ("  PASS %s\n", name);             \
    else { printf ("  FAIL %s\n", name); failures++; }  \
  } while (0)

int
main (void)
{
  printf ("capture-support tests (golden vectors from Python):\n");

  /* decode_image: 24 raw bytes -> 16 pixels */
  {
    uint8_t raw[24];
    parse_hex ("052a4f7499bee3082d52779cc1e60b30557a9fc4e90e3358", raw, 24);
    static const uint16_t exp[16] = { 1322, 1856, 3663, 2459, 776,  1326,
                                      3117, 1913, 486,  780,  2571, 1367,
                                      4036, 233,  2281, 821 };
    uint16_t px[16];
    CHECK (goodix_decode_image_npixels (24) == 16, "decode npixels(24)==16");
    goodix_decode_image (raw, 24, px);
    CHECK (memcmp (px, exp, sizeof exp) == 0, "decode_image 16 pixels");
  }

  /* full-size: 14256 bytes -> 9504 pixels, spot-check samples */
  {
    uint8_t *full = malloc (14256);
    uint16_t *px = malloc (9504 * sizeof (uint16_t));
    for (int i = 0; i < 14256; i++)
      full[i] = (uint8_t) ((i * 131 + 7) & 0xFF);
    CHECK (goodix_decode_image_npixels (14256) == GOODIX53X5_SENSOR_PIXELS,
           "decode npixels == 9504");
    goodix_decode_image (full, 14256, px);
    CHECK (px[0] == 1930 && px[1] == 2304 && px[2] == 1549 && px[3] == 313 &&
               px[9500] == 1416 && px[9503] == 281,
           "decode_image full-size samples");
    free (full);
    free (px);
  }

  /* generate_fdt_base */
  {
    uint8_t in[12], out[12], exp[12];
    parse_hex ("020000014400aa0010008000", in, 12);
    parse_hex ("010180802222555508084040", exp, 12);
    goodix_generate_fdt_base (in, 12, out);
    CHECK (memcmp (out, exp, 12) == 0, "generate_fdt_base");
  }

  /* is_fdt_base_valid */
  {
    uint8_t a[8], b[8];
    uint16_t av[4] = { 100, 200, 300, 400 }, bv[4] = { 104, 210, 302, 500 };
    for (int i = 0; i < 4; i++)
      {
        a[i * 2] = av[i] & 0xFF; a[i * 2 + 1] = av[i] >> 8;
        b[i * 2] = bv[i] & 0xFF; b[i * 2 + 1] = bv[i] >> 8;
      }
    CHECK (goodix_is_fdt_base_valid (a, b, 8, 10) == false, "fdt_valid delta10");
    CHECK (goodix_is_fdt_base_valid (a, b, 8, 60) == true, "fdt_valid delta60");
    CHECK (goodix_fdt_max_delta (a, b, 8) == 50, "fdt_max_delta == 50");
    CHECK (goodix_is_fdt_base_valid (a, b, 8, 50) == true &&
           goodix_is_fdt_base_valid (a, b, 8, 49) == false,
           "fdt_valid boundary is max_delta inclusive");
  }

  /* validate_base_img: known interior diff_sum 118300, avg ~13.54 */
  {
    uint16_t *img1 = malloc (GOODIX53X5_SENSOR_PIXELS * sizeof (uint16_t));
    uint16_t *img2 = malloc (GOODIX53X5_SENSOR_PIXELS * sizeof (uint16_t));
    for (int i = 0; i < GOODIX53X5_SENSOR_PIXELS; i++)
      {
        img1[i] = (uint16_t) ((i * 3) % 4096);
        img2[i] = (uint16_t) ((i * 3 + 7) % 4096);
      }
    CHECK (goodix_base_img_diff_sum (img1, img2) == 118300,
           "base_img_diff_sum == 118300");
    CHECK (goodix_validate_base_img (img1, img2, 14.0) == true,
           "validate_base_img avg<=14 valid");
    CHECK (goodix_validate_base_img (img1, img2, 13.0) == false,
           "validate_base_img avg>13 invalid");
    free (img1);
    free (img2);
  }

  printf ("frame residual + settle-loop score:\n");
  {
    const int w = GOODIX53X5_SENSOR_WIDTH, h = GOODIX53X5_SENSOR_HEIGHT, n = w * h;
    const double margin = 0.20, gate = 4.5; /* GX_SCORE_MARGIN, GX_SHARP_GATE */
    uint16_t *base = malloc (n * sizeof *base), *px = malloc (n * sizeof *px);
    int *d = malloc (n * sizeof *d);
    unsigned seed = 12345;
    GoodixFrameScore sc;
    bool all_zero = true, any_nonzero = false;

    /* sensor-like fixed pattern: every pixel its own offset */
    for (int i = 0; i < n; i++)
      {
        seed = seed * 1103515245u + 12345u;
        base[i] = 1000 + (seed >> 16) % 400;
      }

    /* no finger: frame = baseline + per-row DC offset -> residual exactly 0 */
    for (int y = 0; y < h; y++)
      for (int x = 0; x < w; x++)
        px[y * w + x] = base[y * w + x] + 5 + 37 * (y % 3);
    goodix_frame_residual (px, base, w, h, d);
    for (int i = 0; i < n; i++)
      all_zero &= d[i] == 0;
    CHECK (all_zero, "residual: baseline + row offsets cancel to 0");
    goodix_frame_residual (px, NULL, w, h, d);
    for (int i = 0; i < n; i++)
      any_nonzero |= d[i] != 0;
    CHECK (any_nonzero, "residual: without baseline the fixed pattern stays");

    /* empty frame */
    memset (d, 0, n * sizeof *d);
    CHECK (goodix_frame_score (d, w, h, margin, &sc) == 0.0 && sc.range == 1,
           "score: empty frame scores 0 (range clamped to 1)");

    /* ridges across the whole pad (period 8 px, like real ridges) */
    double s50, s200, sgraze, ssat;
    for (int y = 0; y < h; y++)
      for (int x = 0; x < w; x++)
        d[y * w + x] = (int) lround (50 * sin (2 * M_PI * (x + 0.3 * y) / 8.0));
    s50 = goodix_frame_score (d, w, h, margin, &sc);
    CHECK (s50 >= gate, "score: full ridged press clears the 4.5 gate");
    CHECK (sc.center_mean > 0 && sc.center_max >= 45,
           "score: centre contact metrics see the ridges");
    for (int i = 0; i < n; i++)
      d[i] *= 4;
    s200 = goodix_frame_score (d, w, h, margin, NULL);
    CHECK (fabs (s200 - s50) < 0.03 * s50,
           "score: independent of signal amplitude (contrast-normalised)");

    /* graze: ridges only along the left edge, centre untouched */
    for (int y = 0; y < h; y++)
      for (int x = 0; x < w; x++)
        d[y * w + x] = x < 15 ? (int) lround (50 * sin (2 * M_PI * x / 8.0)) : 0;
    sgraze = goodix_frame_score (d, w, h, margin, NULL);
    CHECK (sgraze < gate, "score: edge-only graze stays below the gate");

    /* saturation: one blown-out pixel stretches the range, crushing contrast */
    for (int y = 0; y < h; y++)
      for (int x = 0; x < w; x++)
        d[y * w + x] = (int) lround (50 * sin (2 * M_PI * (x + 0.3 * y) / 8.0));
    d[0] = 50 * 40;
    ssat = goodix_frame_score (d, w, h, margin, NULL);
    CHECK (ssat < s50 / 10, "score: a saturated pixel is penalised via range");
    printf ("    (sharp: full %.1f, x4 %.1f, graze %.2f, saturated %.2f)\n",
            s50, s200, sgraze, ssat);
    free (base);
    free (px);
    free (d);
  }

  printf ("8-bit stretch + synthetic test frames:\n");
  {
    const int w = GOODIX53X5_SENSOR_WIDTH, h = GOODIX53X5_SENSOR_HEIGHT, n = w * h;
    int d4[4] = { -50, 0, 25, 150 }, flat[4] = { 7, 7, 7, 7 };
    uint8_t o4[4];
    uint16_t *base = malloc (n * sizeof *base), *a = malloc (n * sizeof *a);
    uint16_t *b = malloc (n * sizeof *b), *c = malloc (n * sizeof *c);
    int *d = malloc (n * sizeof *d);
    long diff_same = 0, diff_other = 0, diff_shift = 0;

    goodix_stretch_8bit (d4, 4, o4);
    CHECK (o4[0] == 0 && o4[3] == 255 && o4[1] == 63 && o4[2] == 95,
           "stretch: min->0, max->255, linear in between");
    goodix_stretch_8bit (flat, 4, o4);
    CHECK (o4[0] == 0 && o4[3] == 0, "stretch: flat residual -> all 0");

    for (int i = 0; i < n; i++)
      base[i] = 1000 + (i * 37) % 300;
    goodix_synth_frame (base, w, h, 21, 0, 0, 1, a);
    goodix_synth_frame (base, w, h, 21, 0, 0, 1, b);
    CHECK (memcmp (a, b, n * sizeof *a) == 0, "synth: deterministic");
    goodix_synth_frame (base, w, h, 21, 0, 0, 2, b);   /* new sensor noise */
    goodix_synth_frame (base, w, h, 22, 0, 0, 1, c);   /* other finger */
    for (int i = 0; i < n; i++)
      {
        diff_same += labs ((long) a[i] - b[i]);
        diff_other += labs ((long) a[i] - c[i]);
      }
    CHECK (diff_same * 4 < diff_other,
           "synth: noise changes a touch far less than another finger does");
    /* finger moved 3 px right: pixel x+3 of the old touch is pixel x now */
    goodix_synth_frame (base, w, h, 21, 3, 0, 1, b);
    for (int y = 0; y < h; y++)
      for (int x = 0; x + 3 < w; x++)
        diff_shift += labs (((long) a[y * w + x + 3] - base[y * w + x + 3]) -
                            ((long) b[y * w + x] - base[y * w + x]));
    CHECK (diff_shift * 4 < diff_other, "synth: ridges move with the finger");
    goodix_frame_residual (a, base, w, h, d);
    CHECK (goodix_frame_score (d, w, h, 0.20, NULL) >= 4.5,
           "synth: a synthetic touch clears the settle gate");
    free (base); free (a); free (b); free (c); free (d);
  }

  printf ("\n%s (%d failure%s)\n", failures ? "TESTS FAILED" : "ALL TESTS PASSED",
          failures, failures == 1 ? "" : "s");
  return failures ? 1 : 0;
}
