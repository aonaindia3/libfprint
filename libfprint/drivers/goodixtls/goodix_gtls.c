/*
 * Goodix 53x5 GTLS handshake crypto. See goodix_gtls.h.
 *
 * SHA-256 is a compact public-domain-style implementation (FIPS 180-4).
 * HMAC and the PRF are ported directly from wrapless.py so the on-wire
 * behaviour is byte-identical to the working Python reference.
 */
#include "goodix_gtls.h"

#include <string.h>

/* ------------------------------------------------------------------ SHA-256 */

typedef struct
{
  uint32_t state[8];
  uint64_t bitlen;
  uint8_t buf[64];
  size_t buflen;
} Sha256Ctx;

static const uint32_t SHA256_K[64] = {
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1,
  0x923f82a4, 0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3,
  0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786,
  0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147,
  0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13,
  0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
  0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a,
  0x5b9cca4f, 0x682e6ff3, 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208,
  0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
};

#define ROTR(x, n) (((x) >> (n)) | ((x) << (32 - (n))))

static void
sha256_init (Sha256Ctx *c)
{
  c->state[0] = 0x6a09e667;
  c->state[1] = 0xbb67ae85;
  c->state[2] = 0x3c6ef372;
  c->state[3] = 0xa54ff53a;
  c->state[4] = 0x510e527f;
  c->state[5] = 0x9b05688c;
  c->state[6] = 0x1f83d9ab;
  c->state[7] = 0x5be0cd19;
  c->bitlen = 0;
  c->buflen = 0;
}

static void
sha256_block (Sha256Ctx *c, const uint8_t *p)
{
  uint32_t w[64];
  uint32_t a, b, d, e, f, g, h, s0, s1, ch, maj, t1, t2;
  uint32_t cc;
  int i;

  for (i = 0; i < 16; i++)
    w[i] = (uint32_t) p[i * 4] << 24 | (uint32_t) p[i * 4 + 1] << 16 |
           (uint32_t) p[i * 4 + 2] << 8 | (uint32_t) p[i * 4 + 3];
  for (i = 16; i < 64; i++)
    {
      s0 = ROTR (w[i - 15], 7) ^ ROTR (w[i - 15], 18) ^ (w[i - 15] >> 3);
      s1 = ROTR (w[i - 2], 17) ^ ROTR (w[i - 2], 19) ^ (w[i - 2] >> 10);
      w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }

  a = c->state[0];
  b = c->state[1];
  cc = c->state[2];
  d = c->state[3];
  e = c->state[4];
  f = c->state[5];
  g = c->state[6];
  h = c->state[7];

  for (i = 0; i < 64; i++)
    {
      s1 = ROTR (e, 6) ^ ROTR (e, 11) ^ ROTR (e, 25);
      ch = (e & f) ^ (~e & g);
      t1 = h + s1 + ch + SHA256_K[i] + w[i];
      s0 = ROTR (a, 2) ^ ROTR (a, 13) ^ ROTR (a, 22);
      maj = (a & b) ^ (a & cc) ^ (b & cc);
      t2 = s0 + maj;
      h = g;
      g = f;
      f = e;
      e = d + t1;
      d = cc;
      cc = b;
      b = a;
      a = t1 + t2;
    }

  c->state[0] += a;
  c->state[1] += b;
  c->state[2] += cc;
  c->state[3] += d;
  c->state[4] += e;
  c->state[5] += f;
  c->state[6] += g;
  c->state[7] += h;
}

static void
sha256_update (Sha256Ctx *c, const uint8_t *data, size_t len)
{
  c->bitlen += (uint64_t) len * 8;
  while (len > 0)
    {
      size_t n = 64 - c->buflen;
      if (n > len)
        n = len;
      memcpy (c->buf + c->buflen, data, n);
      c->buflen += n;
      data += n;
      len -= n;
      if (c->buflen == 64)
        {
          sha256_block (c, c->buf);
          c->buflen = 0;
        }
    }
}

static void
sha256_final (Sha256Ctx *c, uint8_t out[32])
{
  uint64_t bitlen = c->bitlen;
  uint8_t pad = 0x80;
  uint8_t lenbuf[8];
  int i;

  sha256_update (c, &pad, 1);
  pad = 0x00;
  while (c->buflen != 56)
    sha256_update (c, &pad, 1);

  for (i = 0; i < 8; i++)
    lenbuf[i] = (uint8_t) (bitlen >> (56 - i * 8));
  sha256_update (c, lenbuf, 8);

  for (i = 0; i < 8; i++)
    {
      out[i * 4] = (uint8_t) (c->state[i] >> 24);
      out[i * 4 + 1] = (uint8_t) (c->state[i] >> 16);
      out[i * 4 + 2] = (uint8_t) (c->state[i] >> 8);
      out[i * 4 + 3] = (uint8_t) (c->state[i]);
    }
}

void
goodix_sha256 (const uint8_t *data, size_t len, uint8_t out[GOODIX_SHA256_LEN])
{
  Sha256Ctx c;
  sha256_init (&c);
  sha256_update (&c, data, len);
  sha256_final (&c, out);
}

/* -------------------------------------------------------------- HMAC-SHA256 */

void
goodix_hmac_sha256 (const uint8_t *key, size_t key_len, const uint8_t *data,
                    size_t data_len, uint8_t out[GOODIX_SHA256_LEN])
{
  uint8_t k[64];
  uint8_t ipad[64], opad[64];
  uint8_t inner[GOODIX_SHA256_LEN];
  Sha256Ctx c;
  int i;

  memset (k, 0, sizeof k);
  if (key_len > 64)
    goodix_sha256 (key, key_len, k); /* keys >64B are hashed first */
  else
    memcpy (k, key, key_len);

  for (i = 0; i < 64; i++)
    {
      ipad[i] = k[i] ^ 0x36;
      opad[i] = k[i] ^  0x5c;
    }

  sha256_init (&c);
  sha256_update (&c, ipad, 64);
  sha256_update (&c, data, data_len);
  sha256_final (&c, inner);

  sha256_init (&c);
  sha256_update (&c, opad, 64);
  sha256_update (&c, inner, GOODIX_SHA256_LEN);
  sha256_final (&c, out);
}

/* --------------------------------------------------------------------- GTLS */

void
goodix_gtls_derive_session_key (const uint8_t *psk, size_t psk_len,
                                const uint8_t *random_data, size_t random_len,
                                uint8_t *out, size_t out_len)
{
  static const char label[] = "master secret"; /* 13 bytes, no NUL */
  const size_t label_len = sizeof label - 1;
  size_t seed_len = label_len + random_len;
  uint8_t seed[13 + 64];
  uint8_t a[GOODIX_SHA256_LEN];
  uint8_t block_in[GOODIX_SHA256_LEN + sizeof seed];
  uint8_t block[GOODIX_SHA256_LEN];
  size_t produced = 0;

  /* seed = "master secret" || random_data */
  memcpy (seed, label, label_len);
  memcpy (seed + label_len, random_data, random_len);

  /* A(1) = HMAC(psk, seed); then A(i) = HMAC(psk, A(i-1)). */
  goodix_hmac_sha256 (psk, psk_len, seed, seed_len, a);

  while (produced < out_len)
    {
      size_t n;

      /* block = HMAC(psk, A || seed) */
      memcpy (block_in, a, GOODIX_SHA256_LEN);
      memcpy (block_in + GOODIX_SHA256_LEN, seed, seed_len);
      goodix_hmac_sha256 (psk, psk_len, block_in,
                          GOODIX_SHA256_LEN + seed_len, block);

      n = out_len - produced;
      if (n > GOODIX_SHA256_LEN)
        n = GOODIX_SHA256_LEN;
      memcpy (out + produced, block, n);
      produced += n;

      /* Advance A for the next iteration. */
      goodix_hmac_sha256 (psk, psk_len, a, GOODIX_SHA256_LEN, a);
    }
}

void
goodix_gtls_derive_keys (const uint8_t *psk, size_t psk_len,
                         const uint8_t client_random[32],
                         const uint8_t server_random[32], GoodixGtlsKeys *out)
{
  uint8_t random_data[64];
  uint8_t sk[0x44];

  memcpy (random_data, client_random, 32);
  memcpy (random_data + 32, server_random, 32);

  goodix_gtls_derive_session_key (psk, psk_len, random_data, 64, sk,
                                  sizeof sk);

  memcpy (out->symmetric_key, sk, 16);
  memcpy (out->symmetric_iv, sk + 16, 16);
  memcpy (out->hmac_key, sk + 32, 32);
  out->client_counter = (uint16_t) (sk[0x40] | (sk[0x41] << 8));
  out->server_counter = (uint16_t) (sk[0x42] | (sk[0x43] << 8));
}

void
goodix_gtls_client_identity (const uint8_t hmac_key[32],
                             const uint8_t client_random[32],
                             const uint8_t server_random[32],
                             uint8_t out[GOODIX_SHA256_LEN])
{
  uint8_t msg[64];
  memcpy (msg, client_random, 32);
  memcpy (msg + 32, server_random, 32);
  goodix_hmac_sha256 (hmac_key, 32, msg, sizeof msg, out);
}

void
goodix_gtls_psk_hash (const uint8_t *psk, size_t psk_len,
                      uint8_t out[GOODIX_SHA256_LEN])
{
  goodix_sha256 (psk, psk_len, out);
}
