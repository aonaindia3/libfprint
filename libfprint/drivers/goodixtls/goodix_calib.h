/*
 * Goodix 53x5 (GF5288) sensor calibration: OTP validation/decode, calibration
 * parameter derivation, and config-blob patching + checksum.
 * Ported from driver_53x5.py (check_sensor / fix_config_checksum /
 * replace_value_in_section / upload_config).
 */
#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define GOODIX53X5_OTP_LEN 32
#define GOODIX53X5_CONFIG_LEN 256

typedef struct
{
  uint16_t tcode;
  uint16_t delta_fdt;
  uint16_t delta_down;
  uint16_t delta_up;
  uint16_t delta_img;
  uint16_t delta_nav;
  uint16_t dac_h;
  uint16_t dac_l;
  uint16_t dac_delta;
} GoodixCalibParams;

/* OTP integrity hash over the 31 non-hash bytes (otp[:25] + otp[26:]). */
uint8_t goodix_otp_hash (const uint8_t *data, size_t len);

/* Validate a 32-byte OTP: recompute the hash at index 25 and compare. */
bool goodix_otp_valid (const uint8_t otp[GOODIX53X5_OTP_LEN]);

/* Derive calibration parameters from a 32-byte OTP (check_sensor math). */
void goodix_calib_from_otp (const uint8_t otp[GOODIX53X5_OTP_LEN],
                            GoodixCalibParams *out);

/* Recompute and store the 2-byte trailing checksum of a config blob in place. */
void goodix_config_fix_checksum (uint8_t *config, size_t len);

/* Patch the LE16 value of the entry tagged `tag` within section `section_num`. */
void goodix_config_replace_value (uint8_t *config, uint8_t section_num,
                                  uint16_t tag, uint16_t value);

/* Build the final 256-byte config to upload: start from the default template,
 * apply calibration (tcode/dac_l/delta_down), fix checksum. */
void goodix_build_upload_config (const GoodixCalibParams *p,
                                 uint8_t out[GOODIX53X5_CONFIG_LEN]);
