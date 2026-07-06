/*
 * Goodix 53x5 (GF5288) GTLS handshake crypto. Ported from wrapless.py
 * (GTLSContext / _derive_session_key) and driver_53x5.py (PSK).
 *
 * This is the pure-crypto core of the handshake: the TLS-PRF session-key
 * derivation, the key split, the client-identity HMAC, and the PSK hash.
 * SHA-256 / HMAC-SHA-256 are bundled self-contained so this builds and can be
 * golden-vector tested with plain gcc (no NSS/glib). The libfprint driver may
 * later swap these for NSS, but the byte-exact behaviour is pinned here.
 */
#pragma once

#include <stddef.h>
#include <stdint.h>

#define GOODIX_SHA256_LEN 32

/* Session-key material as split from the 0x44-byte PRF output. */
typedef struct
{
  uint8_t symmetric_key[16]; /* AES-128 key for sensor data      */
  uint8_t symmetric_iv[16];  /* AES-CBC IV                        */
  uint8_t hmac_key[32];      /* HMAC-SHA256 key                   */
  uint16_t client_counter;   /* initial HMAC counter (client, LE) */
  uint16_t server_counter;   /* initial HMAC counter (server, LE) */
} GoodixGtlsKeys;

/* --- primitives (exposed for testing / reuse) --- */

/* One-shot SHA-256. out must hold 32 bytes. */
void goodix_sha256 (const uint8_t *data, size_t len,
                    uint8_t out[GOODIX_SHA256_LEN]);

/* One-shot HMAC-SHA-256. out must hold 32 bytes. */
void goodix_hmac_sha256 (const uint8_t *key, size_t key_len,
                         const uint8_t *data, size_t data_len,
                         uint8_t out[GOODIX_SHA256_LEN]);

/* --- GTLS handshake --- */

/* TLS-style PRF: seed = "master secret" + random_data; then repeatedly
 * A = HMAC(psk, A) and append HMAC(psk, A + seed) until out_len bytes.
 * random_data is normally client_random(32) || server_random(32). */
void goodix_gtls_derive_session_key (const uint8_t *psk, size_t psk_len,
                                     const uint8_t *random_data,
                                     size_t random_len,
                                     uint8_t *out, size_t out_len);

/* Derive and split the 0x44-byte session key from psk + the two randoms
 * (each 32 bytes). */
void goodix_gtls_derive_keys (const uint8_t *psk, size_t psk_len,
                              const uint8_t client_random[32],
                              const uint8_t server_random[32],
                              GoodixGtlsKeys *out);

/* client_identity = HMAC(hmac_key, client_random || server_random). This is
 * both what we send in FF03 and what must match the server_identity. */
void goodix_gtls_client_identity (const uint8_t hmac_key[32],
                                  const uint8_t client_random[32],
                                  const uint8_t server_random[32],
                                  uint8_t out[GOODIX_SHA256_LEN]);

/* SHA-256 of the PSK, as compared against the sensor's read_psk_hash(). */
void goodix_gtls_psk_hash (const uint8_t *psk, size_t psk_len,
                           uint8_t out[GOODIX_SHA256_LEN]);
