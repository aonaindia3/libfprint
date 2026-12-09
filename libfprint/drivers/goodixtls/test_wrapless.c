/* Standalone unit test for goodix_wrapless framing.
 * Verifies byte-identical output against golden vectors captured from the
 * working Python reference (wrapless.py). Build:
 *   gcc -Wall -Wextra test_wrapless.c goodix_wrapless.c -o test_wrapless
 */
#include "goodix_wrapless.h"

#include <stdio.h>
#include <string.h>

static int failures = 0;

static void
hex (const uint8_t *d, size_t n, char *out)
{
  for (size_t i = 0; i < n; i++)
    sprintf (out + 2 * i, "%02x", d[i]);
  out[2 * n] = 0;
}

static void
check_encode (const char *name, uint8_t cat, uint8_t cmd,
              const uint8_t *pl, uint16_t pl_len, bool uc,
              const char *expect_hex)
{
  uint8_t out[512];
  char got[1024];
  size_t n = goodix_wl_encode_frame (cat, cmd, pl, pl_len, uc, out);

  hex (out, n, got);
  if (strcmp (got, expect_hex) == 0)
    {
      printf ("  PASS encode %-14s %s\n", name, got);
    }
  else
    {
      printf ("  FAIL encode %-14s\n    got:      %s\n    expected: %s\n",
              name, got, expect_hex);
      failures++;
    }

  /* Round-trip: decode what we encoded and confirm fields survive. */
  uint8_t d_cat, d_cmd;
  const uint8_t *d_pl;
  uint16_t d_pl_len;
  if (!goodix_wl_decode_frame (out, n, &d_cat, &d_cmd, &d_pl, &d_pl_len))
    {
      printf ("  FAIL decode %-14s (rejected valid frame)\n", name);
      failures++;
      return;
    }
  if (d_cat != cat || d_cmd != cmd || d_pl_len != pl_len ||
      (pl_len && memcmp (d_pl, pl, pl_len) != 0))
    {
      printf ("  FAIL decode %-14s (field mismatch: cat %u/%u cmd %u/%u len %u/%u)\n",
              name, d_cat, cat, d_cmd, cmd, d_pl_len, pl_len);
      failures++;
    }
  else
    {
      printf ("  PASS decode %-14s cat=%u cmd=%u len=%u\n", name, d_cat, d_cmd, d_pl_len);
    }
}

int
main (void)
{
  uint8_t zero2[2] = { 0x00, 0x00 };
  uint8_t deadbeef[4] = { 0xde, 0xad, 0xbe, 0xef };
  uint8_t seq70[70];
  for (int i = 0; i < 70; i++)
    seq70[i] = (uint8_t) i;

  printf ("wrapless framing tests (golden vectors from wrapless.py):\n");
  check_encode ("ping", 0x0, 0, zero2, 2, true, "0003000000a7");
  check_encode ("firmware_ver", 0xA, 4, zero2, 2, true, "a803000000ff");
  check_encode ("nochecksum", 0x2, 3, deadbeef, 4, false, "260500deadbeef88");
  check_encode ("longpayload", 0x3, 1, seq70, 70, true,
                "324700000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
                "202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f"
                "404142434445c2");

  /* decode must reject a corrupted checksum */
  uint8_t bad[] = { 0x00, 0x03, 0x00, 0x00, 0x00, 0xa6 }; /* a7 -> a6 */
  uint8_t c, cc; const uint8_t *p; uint16_t pl;
  if (goodix_wl_decode_frame (bad, sizeof bad, &c, &cc, &p, &pl))
    {
      printf ("  FAIL decode bad-checksum (accepted corrupt frame)\n");
      failures++;
    }
  else
    {
      printf ("  PASS decode bad-checksum (correctly rejected)\n");
    }

  /* Stray finger events: an FDT down/up event that is not the reply being
   * waited for must be recognised (and dropped by the driver); everything
   * else, including the awaited event and manual-read replies, must not. */
  {
    static const struct { uint8_t cat, cmd, ecat, ecmd; bool stray; const char *name; } cases[] = {
      { 0x3, 2, 0xB, 0, true,  "finger-up while awaiting ACK" },
      { 0x3, 1, 0xB, 0, true,  "finger-down while awaiting ACK" },
      { 0x3, 2, 0x3, 1, true,  "finger-up while awaiting finger-down" },
      { 0x3, 1, 0x3, 2, true,  "finger-down while awaiting finger-up" },
      { 0x3, 2, 0x3, 3, true,  "finger-up while awaiting manual FDT read" },
      { 0x3, 1, 0x3, 1, false, "awaited finger-down" },
      { 0x3, 2, 0x3, 2, false, "awaited finger-up" },
      { 0x3, 3, 0xB, 0, false, "manual FDT reply is never unsolicited" },
      { 0xB, 0, 0x3, 1, false, "ACK is not a finger event" },
      { 0x2, 0, 0x3, 1, false, "image reply is not a finger event" },
    };
    for (size_t i = 0; i < sizeof cases / sizeof cases[0]; i++)
      {
        bool got = goodix_wl_is_stray_fdt_event (cases[i].cat, cases[i].cmd,
                                                 cases[i].ecat, cases[i].ecmd);
        if (got == cases[i].stray)
          printf ("  PASS stray-event: %s\n", cases[i].name);
        else
          {
            printf ("  FAIL stray-event: %s (got %d)\n", cases[i].name, got);
            failures++;
          }
      }
  }

  printf ("\n%s (%d failure%s)\n", failures ? "TESTS FAILED" : "ALL TESTS PASSED",
          failures, failures == 1 ? "" : "s");
  return failures ? 1 : 0;
}
