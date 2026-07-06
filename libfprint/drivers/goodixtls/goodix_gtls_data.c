/*
 * Goodix 53x5 GTLS sensor-data decryption. See goodix_gtls_data.h.
 * Ported from wrapless.py (decrypt_sensor_data / _gea_decrypt / decode_u32).
 */
#include "goodix_gtls_data.h"

#include <string.h>

/* Block layout constants from decrypt_sensor_data. */
#define GEA_BLOCK0 0x3A7
#define GEA_BLOCK  0x3F0
#define GEA_NBLOCKS 15
#define GEA_PREFIX_BLOCKS_LEN (GEA_BLOCK0 + GEA_BLOCK * 13)
#define HMAC_TAIL 0x400

/* ---------------------------------------------------------------- AES-128 */

static const uint8_t AES_SBOX[256] = {
  0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b,
  0xfe, 0xd7, 0xab, 0x76, 0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0,
  0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0, 0xb7, 0xfd, 0x93, 0x26,
  0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
  0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2,
  0xeb, 0x27, 0xb2, 0x75, 0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0,
  0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84, 0x53, 0xd1, 0x00, 0xed,
  0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
  0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f,
  0x50, 0x3c, 0x9f, 0xa8, 0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5,
  0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2, 0xcd, 0x0c, 0x13, 0xec,
  0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
  0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee, 0xb8, 0x14,
  0xde, 0x5e, 0x0b, 0xdb, 0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c,
  0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79, 0xe7, 0xc8, 0x37, 0x6d,
  0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
  0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f,
  0x4b, 0xbd, 0x8b, 0x8a, 0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e,
  0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e, 0xe1, 0xf8, 0x98, 0x11,
  0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
  0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f,
  0xb0, 0x54, 0xbb, 0x16,
};

static uint8_t AES_INV_SBOX[256];
static int aes_tables_ready = 0;

static void
aes_init_tables (void)
{
  if (aes_tables_ready)
    return;
  for (int i = 0; i < 256; i++)
    AES_INV_SBOX[AES_SBOX[i]] = (uint8_t) i;
  aes_tables_ready = 1;
}

static uint8_t
gf_mul (uint8_t a, uint8_t b)
{
  uint8_t p = 0;
  for (int i = 0; i < 8; i++)
    {
      if (b & 1)
        p ^= a;
      uint8_t hi = a & 0x80;
      a = (uint8_t) (a << 1);
      if (hi)
        a ^= 0x1b;
      b >>= 1;
    }
  return p;
}

/* AES-128 key expansion: 11 round keys, 176 bytes. */
static void
aes128_key_expansion (const uint8_t key[16], uint8_t rk[176])
{
  static const uint8_t rcon[10] = { 0x01, 0x02, 0x04, 0x08, 0x10,
                                    0x20, 0x40, 0x80, 0x1b, 0x36 };
  memcpy (rk, key, 16);
  for (int i = 16, r = 0; i < 176; i += 4)
    {
      uint8_t t[4];
      memcpy (t, rk + i - 4, 4);
      if (i % 16 == 0)
        {
          uint8_t tmp = t[0];
          t[0] = (uint8_t) (AES_SBOX[t[1]] ^ rcon[r++]);
          t[1] = AES_SBOX[t[2]];
          t[2] = AES_SBOX[t[3]];
          t[3] = AES_SBOX[tmp];
        }
      for (int j = 0; j < 4; j++)
        rk[i + j] = (uint8_t) (rk[i - 16 + j] ^ t[j]);
    }
}

static void
aes128_decrypt_block (const uint8_t rk[176], const uint8_t in[16],
                      uint8_t out[16])
{
  uint8_t s[16];
  memcpy (s, in, 16);

  /* AddRoundKey (round 10) */
  for (int i = 0; i < 16; i++)
    s[i] ^= rk[160 + i];

  for (int round = 9; round >= 0; round--)
    {
      /* InvShiftRows */
      uint8_t t[16];
      static const int inv_shift[16] = { 0, 13, 10, 7, 4, 1, 14, 11,
                                         8, 5, 2, 15, 12, 9, 6, 3 };
      for (int i = 0; i < 16; i++)
        t[i] = s[inv_shift[i]];
      /* InvSubBytes */
      for (int i = 0; i < 16; i++)
        s[i] = AES_INV_SBOX[t[i]];
      /* AddRoundKey */
      for (int i = 0; i < 16; i++)
        s[i] ^= rk[round * 16 + i];
      /* InvMixColumns (skip on the final round 0) */
      if (round != 0)
        {
          for (int c = 0; c < 4; c++)
            {
              uint8_t *col = s + c * 4;
              uint8_t a0 = col[0], a1 = col[1], a2 = col[2], a3 = col[3];
              col[0] = (uint8_t) (gf_mul (a0, 14) ^ gf_mul (a1, 11) ^
                                  gf_mul (a2, 13) ^ gf_mul (a3, 9));
              col[1] = (uint8_t) (gf_mul (a0, 9) ^ gf_mul (a1, 14) ^
                                  gf_mul (a2, 11) ^ gf_mul (a3, 13));
              col[2] = (uint8_t) (gf_mul (a0, 13) ^ gf_mul (a1, 9) ^
                                  gf_mul (a2, 14) ^ gf_mul (a3, 11));
              col[3] = (uint8_t) (gf_mul (a0, 11) ^ gf_mul (a1, 13) ^
                                  gf_mul (a2, 9) ^ gf_mul (a3, 14));
            }
        }
    }
  memcpy (out, s, 16);
}

void
goodix_aes128_cbc_decrypt (const uint8_t key[16], const uint8_t iv[16],
                           const uint8_t *in, size_t len, uint8_t *out)
{
  uint8_t rk[176];
  uint8_t prev[16], cur[16], dec[16];

  aes_init_tables ();
  aes128_key_expansion (key, rk);
  memcpy (prev, iv, 16);

  for (size_t off = 0; off < len; off += 16)
    {
      memcpy (cur, in + off, 16); /* save ciphertext before possible aliasing */
      aes128_decrypt_block (rk, cur, dec);
      for (int i = 0; i < 16; i++)
        out[off + i] = (uint8_t) (dec[i] ^ prev[i]);
      memcpy (prev, cur, 16);
    }
}

/* --------------------------------------------------------- CRC-32/MPEG-2 */

uint32_t
goodix_crc32_mpeg2 (const uint8_t *data, size_t len)
{
  uint32_t crc = 0xFFFFFFFFu;
  for (size_t i = 0; i < len; i++)
    {
      crc ^= (uint32_t) data[i] << 24;
      for (int b = 0; b < 8; b++)
        crc = (crc & 0x80000000u) ? (crc << 1) ^ 0x04C11DB7u : (crc << 1);
    }
  return crc;
}

uint32_t
goodix_decode_u32 (const uint8_t d[4])
{
  /* Reference decode_u32: d[0]*0x100 + d[1] + d[2]*0x1000000 + d[3]*0x10000 */
  return (uint32_t) d[1] | ((uint32_t) d[0] << 8) | ((uint32_t) d[3] << 16) |
         ((uint32_t) d[2] << 24);
}

/* --------------------------------------------------------- GEA stream cipher */

void
goodix_gea_decrypt (uint32_t key, const uint8_t *in, size_t len, uint8_t *out)
{
  for (size_t idx = 0; idx + 1 < len; idx += 2)
    {
      uint32_t uVar3 = (key >> 1) ^ key;
      uint32_t uVar2 =
          (((((((((key >> 0xF & 0x2000) | (key & 0x1000000)) >> 1 |
                 (key & 0x20000)) >> 2 |
                (key & 0x1000)) >> 3 |
               ((key >> 7 ^ key) & 0x80000)) >> 1 |
              ((key >> 0xF ^ key) & 0x4000)) >> 2 |
             (key & 0x2000)) >> 2 |
            (uVar3 & 0x40) | (key & 0x20)) >> 1) |
          ((key >> 9 ^ key << 8) & 0x800) | ((key >> 0x14 ^ key * 2) & 4) |
          ((key * 8 ^ key >> 0x10) & 0x4000) |
          ((key >> 2 ^ key >> 0x10) & 0x80) |
          ((key << 6 ^ key >> 7) & 0x100) | ((key & 0x100) << 7);
      uint32_t uVar1 = key & 0xFFFF;

      key = ((key ^ (((uVar3 >> 0x14) ^ key) >> 10)) << 0x1F) | (key >> 1);

      uint32_t input_element = (uint32_t) in[idx] | ((uint32_t) in[idx + 1] << 8);
      uint32_t stream_val =
          ((uVar2 >> 8) & 0xFFFF) + ((uVar2 & 0xFF) | (uVar1 & 1)) * 0x100;
      uint32_t o = input_element ^ stream_val;
      out[idx] = (uint8_t) (o & 0xFF);
      out[idx + 1] = (uint8_t) ((o >> 8) & 0xFF);
    }
}

/* --------------------------------------------------- full sensor-data decrypt */

int
goodix_gtls_decrypt_sensor_data (const GoodixGtlsKeys *keys,
                                 uint32_t *server_counter, const uint8_t *msg,
                                 size_t msg_len, uint8_t *out, size_t out_cap)
{
  if (msg_len < 8 + 0x20)
    return -1;

  uint32_t data_type = (uint32_t) msg[0] | ((uint32_t) msg[1] << 8) |
                       ((uint32_t) msg[2] << 16) | ((uint32_t) msg[3] << 24);
  if (data_type != 0xAA01)
    return -1;

  uint32_t reported_len = (uint32_t) msg[4] | ((uint32_t) msg[5] << 8) |
                          ((uint32_t) msg[6] << 16) | ((uint32_t) msg[7] << 24);
  if (reported_len != msg_len)
    return -1;

  const uint8_t *enc = msg + 8;
  size_t enc_len = msg_len - 8 - 0x20;
  const uint8_t *payload_hmac = msg + msg_len - 0x20;

  if (enc_len < GEA_PREFIX_BLOCKS_LEN)
    return -1;

  /* De-interleave the 15 blocks; odd blocks are AES-128-CBC (IV reset each). */
  size_t gea_len = enc_len; /* copy + AES both preserve length */
  if (gea_len > out_cap)
    return -1;
  uint8_t *gea = out; /* build into out, then GEA-decrypt in place at the end */

  size_t in_off = 0, out_off = 0;
  for (int block = 0; block < GEA_NBLOCKS; block++)
    {
      size_t n;
      if (block == 0)
        n = GEA_BLOCK0;
      else if (block == GEA_NBLOCKS - 1)
        n = enc_len - in_off; /* block 14 = the rest */
      else
        n = GEA_BLOCK;

      if (in_off + n > enc_len)
        return -1;

      if (block % 2 == 0)
        {
          memcpy (gea + out_off, enc + in_off, n);
        }
      else
        {
          if (n % 16 != 0)
            return -1;
          goodix_aes128_cbc_decrypt (keys->symmetric_key, keys->symmetric_iv,
                                     enc + in_off, n, gea + out_off);
        }
      in_off += n;
      out_off += n;
    }

  /* Sanity: matches the Python assert before block 14. */
  if (out_off != gea_len)
    return -1;

  /* HMAC over LE32(server_counter) || last 0x400 bytes of gea data. */
  {
    uint8_t hmac_in[4 + HMAC_TAIL];
    uint32_t ctr = *server_counter;
    size_t tail = gea_len < HMAC_TAIL ? gea_len : HMAC_TAIL;
    uint8_t computed[GOODIX_SHA256_LEN];

    hmac_in[0] = (uint8_t) (ctr & 0xFF);
    hmac_in[1] = (uint8_t) ((ctr >> 8) & 0xFF);
    hmac_in[2] = (uint8_t) ((ctr >> 16) & 0xFF);
    hmac_in[3] = (uint8_t) ((ctr >> 24) & 0xFF);
    memcpy (hmac_in + 4, gea + gea_len - tail, tail);

    goodix_hmac_sha256 (keys->hmac_key, 32, hmac_in, 4 + tail, computed);
    if (memcmp (computed, payload_hmac, GOODIX_SHA256_LEN) != 0)
      return -1;
  }

  *server_counter = (*server_counter + 1) & 0xFFFFFFFFu;

  /* Drop 5 lead bytes, verify trailing CRC-32/MPEG-2. */
  if (gea_len < 5 + 4)
    return -1;
  size_t body_len = gea_len - 5;
  uint8_t *body = gea + 5;

  uint32_t msg_crc = goodix_decode_u32 (body + body_len - 4);
  body_len -= 4;
  uint32_t calc_crc = goodix_crc32_mpeg2 (body, body_len);
  if (calc_crc != msg_crc)
    return -1;

  /* GEA-decrypt with symmetric_key[:4] (LE32). */
  if (body_len % 2 != 0)
    return -1;
  uint32_t gea_key = (uint32_t) keys->symmetric_key[0] |
                     ((uint32_t) keys->symmetric_key[1] << 8) |
                     ((uint32_t) keys->symmetric_key[2] << 16) |
                     ((uint32_t) keys->symmetric_key[3] << 24);
  goodix_gea_decrypt (gea_key, body, body_len, body);

  /* Move plaintext to the front of out. */
  memmove (out, body, body_len);
  return (int) body_len;
}
