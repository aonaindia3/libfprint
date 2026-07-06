/*
 * Goodix 53x5 GTLS sensor-data path: decryption of the 0xAA01 image messages.
 * Ported from wrapless.py GTLSContext.decrypt_sensor_data / _gea_decrypt /
 * decode_u32, plus AES-128-CBC and CRC-32/MPEG-2.
 *
 * A sensor-data message is:
 *   [0..3]   LE32 data_type   (must be 0xAA01)
 *   [4..7]   LE32 msg_length  (== len(message))
 *   [8..]    encrypted_payload
 *   [-0x20:] HMAC-SHA256 over LE32(server_counter) || last 0x400 bytes of the
 *            de-interleaved data
 * The payload is de-interleaved into 15 blocks; odd blocks are AES-128-CBC
 * (key/iv from the handshake, IV reset per block), even blocks pass through.
 * The result has 5 lead bytes discarded and a trailing CRC-32/MPEG-2, then is
 * decrypted with the GEA stream cipher keyed by symmetric_key[:4].
 *
 * These crypto primitives are self-contained so this golden-vector tests with
 * plain gcc; the driver may later swap AES for NSS.
 */
#pragma once

#include <stddef.h>
#include <stdint.h>

#include "goodix_gtls.h"

/* --- primitives (exposed for testing) --- */

/* AES-128 CBC decrypt in place-safe form. key/iv are 16 bytes; len must be a
 * multiple of 16. out may alias in. */
void goodix_aes128_cbc_decrypt (const uint8_t key[16], const uint8_t iv[16],
                                const uint8_t *in, size_t len, uint8_t *out);

/* CRC-32/MPEG-2 (poly 0x04C11DB7, init 0xFFFFFFFF, no reflect, no final xor). */
uint32_t goodix_crc32_mpeg2 (const uint8_t *data, size_t len);

/* The reference's decode_u32: bytes ordered [1,0,3,2] into a u32. */
uint32_t goodix_decode_u32 (const uint8_t d[4]);

/* GEA stream cipher (XOR keystream; encrypt == decrypt). gea_key is the LE32
 * seed (symmetric_key[:4]); len must be even. out may alias in. */
void goodix_gea_decrypt (uint32_t gea_key, const uint8_t *in, size_t len,
                         uint8_t *out);

/* --- full sensor-data decrypt --- */

/* Decrypt one 0xAA01 message. On success writes the plaintext to out (needs
 * up to msg_len bytes), returns its length, and increments *server_counter.
 * Returns -1 on any check failure (type/length/HMAC/CRC/size). */
int goodix_gtls_decrypt_sensor_data (const GoodixGtlsKeys *keys,
                                     uint32_t *server_counter,
                                     const uint8_t *msg, size_t msg_len,
                                     uint8_t *out, size_t out_cap);
