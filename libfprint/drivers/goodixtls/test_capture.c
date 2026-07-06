/* Unit test for goodix_capture, golden vectors from gen_capture_vectors.py.
 * Build: gcc -Wall -Wextra test_capture.c goodix_capture.c -o test_capture */
#include "goodix_capture.h"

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

  printf ("\n%s (%d failure%s)\n", failures ? "TESTS FAILED" : "ALL TESTS PASSED",
          failures, failures == 1 ? "" : "s");
  return failures ? 1 : 0;
}
