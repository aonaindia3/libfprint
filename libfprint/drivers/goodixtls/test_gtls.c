/* Unit test for goodix_gtls, golden vectors from gen_gtls_vectors.py (fixed
 * client/server randoms so the handshake crypto is deterministic offline).
 * The primitive sanity vectors are the published NIST/FIPS test vectors.
 * Build: gcc -Wall -Wextra test_gtls.c goodix_gtls.c -o test_gtls */
#include "goodix_gtls.h"

#include <stdio.h>
#include <string.h>

static int failures = 0;

static int
hexeq (const char *name, const uint8_t *got, const char *exp_hex)
{
  size_t n = strlen (exp_hex) / 2;
  uint8_t exp[64];
  for (size_t i = 0; i < n; i++)
    {
      unsigned v;
      sscanf (exp_hex + i * 2, "%2x", &v);
      exp[i] = (uint8_t) v;
    }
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

#define CHECKU(name, got, exp) do {                                     \
    if ((unsigned)(got) == (unsigned)(exp))                            \
      printf ("  PASS %-14s %u\n", name, (unsigned)(got));             \
    else { printf ("  FAIL %-14s got %u expected %u\n", name,          \
                   (unsigned)(got), (unsigned)(exp)); failures++; }    \
  } while (0)

int
main (void)
{
  uint8_t out[GOODIX_SHA256_LEN];

  const uint8_t psk[32] = { 0 };
  uint8_t client_random[32], server_random[32];
  for (int i = 0; i < 32; i++)
    {
      client_random[i] = (uint8_t) i;
      server_random[i] = (uint8_t) (0xff - i);
    }

  printf ("primitive sanity (published test vectors):\n");
  goodix_sha256 ((const uint8_t *) "abc", 3, out);
  hexeq ("sha256(\"abc\")", out,
         "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
  goodix_sha256 ((const uint8_t *) "", 0, out);
  hexeq ("sha256(\"\")", out,
         "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
  {
    uint8_t key[20];
    memset (key, 0x0b, sizeof key);
    goodix_hmac_sha256 (key, sizeof key, (const uint8_t *) "Hi There", 8, out);
    hexeq ("hmac(\"Hi There\")", out,
           "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7");
  }

  printf ("\ngtls handshake (fixed randoms):\n");
  goodix_gtls_psk_hash (psk, sizeof psk, out);
  hexeq ("psk_sha256", out,
         "66687aadf862bd776c8fc18b8e9f8e20089714856ee233b3902a591d0d5f2925");

  {
    uint8_t sk[0x44];
    uint8_t random_data[64];
    memcpy (random_data, client_random, 32);
    memcpy (random_data + 32, server_random, 32);
    goodix_gtls_derive_session_key (psk, sizeof psk, random_data, 64, sk,
                                    sizeof sk);
    hexeq ("session_key", sk,
           "54a3e8cca1fdcba0c53f96ba92e3980dbe94ff65d13134de9d8816f1828a67dd"
           "01a2950bb678cf758603452bd153ad9f2548d2b29587670245241993f6e84681"
           "eea4b27a");
  }

  {
    GoodixGtlsKeys keys;
    goodix_gtls_derive_keys (psk, sizeof psk, client_random, server_random,
                             &keys);
    hexeq ("symmetric_key", keys.symmetric_key,
           "54a3e8cca1fdcba0c53f96ba92e3980d");
    hexeq ("symmetric_iv", keys.symmetric_iv,
           "be94ff65d13134de9d8816f1828a67dd");
    hexeq ("hmac_key", keys.hmac_key,
           "01a2950bb678cf758603452bd153ad9f2548d2b29587670245241993f6e84681");
    CHECKU ("client_ctr", keys.client_counter, 42222);
    CHECKU ("server_ctr", keys.server_counter, 31410);

    goodix_gtls_client_identity (keys.hmac_key, client_random, server_random,
                                 out);
    hexeq ("client_identity", out,
           "dd980f5b1e0f13eee5cb2b99c589165826b8e89ff8f34d60b6bbbb872346a3b0");
  }

  printf ("\n%s (%d failure%s)\n", failures ? "TESTS FAILED" : "ALL TESTS PASSED",
          failures, failures == 1 ? "" : "s");
  return failures ? 1 : 0;
}
