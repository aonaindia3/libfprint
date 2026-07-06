/* Unit test for goodix_wl_transport, golden vectors from gen_chunk_vectors.py.
 * Verifies the split-into-0x40-packets producer byte-for-byte, and that the
 * streaming reassembler recovers the original frame from those packets.
 * Build: gcc -Wall -Wextra test_transport.c goodix_wl_transport.c \
 *            goodix_wrapless.c -o test_transport */
#include "goodix_wl_transport.h"

#include <stdio.h>
#include <string.h>

static int failures = 0;

static size_t
unhex (const char *hex, uint8_t *out)
{
  size_t n = strlen (hex) / 2;
  for (size_t i = 0; i < n; i++)
    {
      unsigned v;
      sscanf (hex + i * 2, "%2x", &v);
      out[i] = (uint8_t) v;
    }
  return n;
}

typedef struct
{
  const char *name;
  const char *frame_hex;
  const char *wire_hex;
} Case;

/* From gen_chunk_vectors.py (emitted verbatim as single-line hex). */
static const Case CASES[] = {
  { "ping",
    "0003000000a7",
    "0003000000a700000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000" },
  { "frame64",
    "323d00000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f303132333435363738393a3b51",
    "323d00000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f303132333435363738393a3b51" },
  { "frame65",
    "323e00000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c14",
    "323e00000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c33140000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000" },
  { "big200",
    "d2c90000070e151c232a31383f464d545b626970777e858c939aa1a8afb6bdc4cbd2d9e0e7eef5fc030a11181f262d343b424950575e656c737a81888f969da4abb2b9c0c7ced5dce3eaf1f8ff060d141b222930373e454c535a61686f767d848b9299a0a7aeb5bcc3cad1d8dfe6edf4fb020910171e252c333a41484f565d646b727980878e959ca3aab1b8bfc6cdd4dbe2e9f0f7fe050c131a21282f363d444b525960676e757c838a91989fa6adb4bbc2c9d0d7dee5ecf3fa01080f161d242b323940474e555c636a71eb",
    "d2c90000070e151c232a31383f464d545b626970777e858c939aa1a8afb6bdc4cbd2d9e0e7eef5fc030a11181f262d343b424950575e656c737a81888f969da4d3abb2b9c0c7ced5dce3eaf1f8ff060d141b222930373e454c535a61686f767d848b9299a0a7aeb5bcc3cad1d8dfe6edf4fb020910171e252c333a41484f565dd3646b727980878e959ca3aab1b8bfc6cdd4dbe2e9f0f7fe050c131a21282f363d444b525960676e757c838a91989fa6adb4bbc2c9d0d7dee5ecf3fa01080f16d31d242b323940474e555c636a71eb00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000" },
  { "nochecksum",
    "260500deadbeef88",
    "260500deadbeef880000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000" },
};

int
main (void)
{
  uint8_t frame[GOODIX_WL_MAX_FRAME];
  uint8_t wire[GOODIX_WL_MAX_FRAME + 64];
  uint8_t got[sizeof wire];
  uint8_t reasm_buf[GOODIX_WL_MAX_FRAME];

  printf ("transport chunking (golden vectors from gen_chunk_vectors.py):\n");

  for (size_t c = 0; c < sizeof CASES / sizeof CASES[0]; c++)
    {
      const Case *tc = &CASES[c];
      size_t frame_len = unhex (tc->frame_hex, frame);
      size_t wire_len = unhex (tc->wire_hex, wire);

      /* --- split producer --- */
      size_t exp_chunks = wire_len / 64;
      size_t n_chunks = goodix_wl_num_chunks (frame_len);
      size_t got_len = goodix_wl_split_chunks (frame, frame_len, got);

      if (n_chunks == exp_chunks && got_len == wire_len
          && memcmp (got, wire, wire_len) == 0)
        {
          printf ("  PASS split %-11s %zu chunk(s)\n", tc->name, n_chunks);
        }
      else
        {
          printf ("  FAIL split %-11s chunks %zu/%zu len %zu/%zu\n", tc->name,
                  n_chunks, exp_chunks, got_len, wire_len);
          failures++;
        }

      /* --- reassembler --- */
      GoodixWlReasm r;
      GoodixWlReasmStatus st = GOODIX_WL_REASM_MORE;
      goodix_wl_reasm_init (&r, reasm_buf, sizeof reasm_buf);
      for (size_t off = 0; off < wire_len; off += 64)
        {
          st = goodix_wl_reasm_feed (&r, wire + off, 64);
          if (st != GOODIX_WL_REASM_MORE)
            break;
        }

      if (st == GOODIX_WL_REASM_DONE && r.len == frame_len
          && memcmp (r.buf, frame, frame_len) == 0)
        {
          uint8_t cat, cmd;
          const uint8_t *payload;
          uint16_t plen;
          bool ok = goodix_wl_decode_frame (r.buf, r.len, &cat, &cmd, &payload,
                                            &plen);
          printf ("  PASS reasm %-11s -> frame %zuB%s\n", tc->name, r.len,
                  ok ? ", decodes" : " (decode FAILED!)");
          if (!ok)
            failures++;
        }
      else
        {
          printf ("  FAIL reasm %-11s status=%d len=%zu/%zu\n", tc->name, st,
                  r.len, frame_len);
          failures++;
        }
    }

  /* --- negative: bad continuation byte must be rejected --- */
  {
    GoodixWlReasm r;
    uint8_t p0[64] = { 0 };
    uint8_t p1[64] = { 0 };
    goodix_wl_reasm_init (&r, reasm_buf, sizeof reasm_buf);
    /* header: command_byte 0x32, size 0x100 (needs continuation) */
    p0[0] = 0x32;
    p0[1] = 0x00;
    p0[2] = 0x01;
    (void) goodix_wl_reasm_feed (&r, p0, 64);
    p1[0] = 0x40; /* wrong: bit0 clear, mismatched command_byte */
    GoodixWlReasmStatus st = goodix_wl_reasm_feed (&r, p1, 64);
    if (st == GOODIX_WL_REASM_ERROR)
      printf ("  PASS reasm bad-continuation (correctly rejected)\n");
    else
      {
        printf ("  FAIL reasm bad-continuation not rejected (st=%d)\n", st);
        failures++;
      }
  }

  printf ("\n%s (%d failure%s)\n", failures ? "TESTS FAILED" : "ALL TESTS PASSED",
          failures, failures == 1 ? "" : "s");
  return failures ? 1 : 0;
}
