/* Unit test for goodix_gtls_data (sensor-data decrypt path). Primitive vectors
 * are embedded; the full decrypt runs against a forward-built valid message in
 * testdata/ (see gen_gtls_data_vectors.py). CRC/AES/GEA vectors are checked
 * against published or Python-reference values.
 * Build: gcc -Wall -Wextra test_gtls_data.c goodix_gtls_data.c goodix_gtls.c -o t */
#include "goodix_gtls_data.h"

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

static int
hexeq (const char *name, const uint8_t *got, const char *exp_hex)
{
  size_t n = strlen (exp_hex) / 2;
  uint8_t exp[64];
  parse_hex (exp_hex, exp, n);
  if (memcmp (got, exp, n) == 0)
    {
      printf ("  PASS %s\n", name);
      return 1;
    }
  printf ("  FAIL %s\n    got ", name);
  for (size_t i = 0; i < n; i++)
    printf ("%02x", got[i]);
  printf ("\n    exp %s\n", exp_hex);
  failures++;
  return 0;
}

static uint8_t *
read_file (const char *path, size_t *len)
{
  FILE *f = fopen (path, "rb");
  if (!f)
    return NULL;
  fseek (f, 0, SEEK_END);
  long sz = ftell (f);
  fseek (f, 0, SEEK_SET);
  uint8_t *buf = malloc (sz);
  if (fread (buf, 1, sz, f) != (size_t) sz)
    {
      free (buf);
      fclose (f);
      return NULL;
    }
  fclose (f);
  *len = (size_t) sz;
  return buf;
}

int
main (void)
{
  printf ("gtls data-path primitives:\n");

  /* decode_u32 */
  {
    uint8_t d[4];
    parse_hex ("11223344", d, 4);
    unsigned got = goodix_decode_u32 (d);
    if (got == 0x33441122u)
      printf ("  PASS decode_u32 0x%08x\n", got);
    else
      { printf ("  FAIL decode_u32 got 0x%08x exp 0x33441122\n", got); failures++; }
  }

  /* CRC-32/MPEG-2 check value */
  {
    uint32_t got = goodix_crc32_mpeg2 ((const uint8_t *) "123456789", 9);
    if (got == 0x0376E6E7u)
      printf ("  PASS crc32_mpeg2 0x%08x\n", got);
    else
      { printf ("  FAIL crc32_mpeg2 got 0x%08x exp 0x0376e6e7\n", got); failures++; }
  }

  /* GEA stream cipher */
  {
    uint8_t in[16], out[16];
    parse_hex ("00112233445566778899aabbccddeeff", in, 16);
    goodix_gea_decrypt (0x12345678u, in, 16, out);
    hexeq ("gea_decrypt", out, "02abd7e38df96cb659eee58c45f281cd");
  }

  /* AES-128-CBC decrypt */
  {
    uint8_t key[16], iv[16], ct[32], out[32];
    parse_hex ("000102030405060708090a0b0c0d0e0f", key, 16);
    parse_hex ("101112131415161718191a1b1c1d1e1f", iv, 16);
    parse_hex ("f9a20cc59b05fa9abd2b260a89cc751d"
               "648b8e966eb707066e104cb8188bf327", ct, 32);
    goodix_aes128_cbc_decrypt (key, iv, ct, 32, out);
    hexeq ("aes128_cbc_decrypt", out,
           "6bc1bee22e409f96e93d7e117393172a"
           "ae2d8a571e03ac9c9eb76fac45af8e51");
  }

  printf ("\nfull sensor-data decrypt (forward-built golden message):\n");
  {
    GoodixGtlsKeys keys;
    memset (&keys, 0, sizeof keys);
    parse_hex ("01080f161d242b323940474e555c636a", keys.symmetric_key, 16);
    parse_hex ("03080d12171c21262b30353a3f44494e", keys.symmetric_iv, 16);
    parse_hex ("090c0f1215181b1e2124272a2d303336"
               "393c3f4245484b4e5154575a5d606366", keys.hmac_key, 32);

    size_t msg_len = 0, plain_len = 0;
    uint8_t *msg = read_file ("testdata/sensor_msg.bin", &msg_len);
    uint8_t *plain = read_file ("testdata/sensor_plain.bin", &plain_len);
    if (!msg || !plain)
      {
        printf ("  SKIP  testdata/sensor_{msg,plain}.bin missing "
                "(run gen_gtls_data_vectors.py)\n");
      }
    else
      {
        uint8_t *out = malloc (msg_len);
        uint32_t ctr = 0x1234;
        int n = goodix_gtls_decrypt_sensor_data (&keys, &ctr, msg, msg_len,
                                                 out, msg_len);
        if (n < 0)
          { printf ("  FAIL decrypt returned error\n"); failures++; }
        else if ((size_t) n != plain_len)
          { printf ("  FAIL decrypt len got %d exp %zu\n", n, plain_len);
            failures++; }
        else if (memcmp (out, plain, plain_len) != 0)
          {
            printf ("  FAIL decrypt plaintext mismatch at:");
            for (size_t i = 0; i < plain_len; i++)
              if (out[i] != plain[i]) { printf (" [%zu]", i); break; }
            printf ("\n"); failures++;
          }
        else if (ctr != 0x1235)
          { printf ("  FAIL server_counter got 0x%x exp 0x1235\n", ctr);
            failures++; }
        else
          printf ("  PASS decrypt %d bytes byte-identical, counter advanced\n", n);

        /* Tamper check: flipping a byte must fail the HMAC. */
        msg[100] ^= 0xFF;
        ctr = 0x1234;
        if (goodix_gtls_decrypt_sensor_data (&keys, &ctr, msg, msg_len, out,
                                             msg_len) < 0)
          printf ("  PASS tampered message rejected\n");
        else
          { printf ("  FAIL tampered message accepted\n"); failures++; }

        free (out);
      }
    free (msg);
    free (plain);
  }

  printf ("\n%s (%d failure%s)\n", failures ? "TESTS FAILED" : "ALL TESTS PASSED",
          failures, failures == 1 ? "" : "s");
  return failures ? 1 : 0;
}
