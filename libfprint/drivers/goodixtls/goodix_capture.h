/*
 * Goodix 53x5 image decode + capture-support helpers. Ported from tool.py
 * (decode_image) and driver_53x5.py (is_fdt_base_valid / validate_base_img /
 * generate_fdt_base). These are the pure, hardware-independent parts of the
 * capture path; the actual frame grab / FDT wait live in the device driver.
 */
#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define GOODIX53X5_SENSOR_WIDTH 108
#define GOODIX53X5_SENSOR_HEIGHT 88
#define GOODIX53X5_SENSOR_PIXELS \
  (GOODIX53X5_SENSOR_WIDTH * GOODIX53X5_SENSOR_HEIGHT) /* 9504 */

/* Number of 12-bit pixels produced by decoding `len` raw bytes. Every 6 bytes
 * carry 4 pixels; `len` must be a multiple of 6. */
size_t goodix_decode_image_npixels (size_t len);

/* Decode packed 12-bit sensor data (6 bytes -> 4 pixels) into `out`, which must
 * hold goodix_decode_image_npixels(len) uint16 values (each 0..4095). */
void goodix_decode_image (const uint8_t *data, size_t len, uint16_t *out);

/* Compare two FDT buffers (LE16 values): return false if any |(v2>>1)-(v1>>1)|
 * exceeds max_delta. len is the byte length (must be even, both equal). */
bool goodix_is_fdt_base_valid (const uint8_t *fdt1, const uint8_t *fdt2,
                               size_t len, int max_delta);

/* Transform raw FDT data into an FDT base: for each LE16 value,
 * out = ((v & 0xFFFE) * 0x80 | v >> 1), stored LE16 (low 16 bits). */
void goodix_generate_fdt_base (const uint8_t *fdt, size_t len, uint8_t *out);

/* Sum of |img2-img1| over the interior window (rows/cols 2..N-3), exactly as
 * validate_base_img. Both images are SENSOR_PIXELS long, row-major. */
uint64_t goodix_base_img_diff_sum (const uint16_t *img1, const uint16_t *img2);

/* True if the interior average difference is within threshold (i.e. the base
 * image is considered valid / stable). */
bool goodix_validate_base_img (const uint16_t *img1, const uint16_t *img2,
                               double threshold);

/* Ridge-signal residual of a raw frame, shared by the settle-loop score and
 * the final image: subtract the no-finger baseline (cancels the sensor's fixed
 * 2D pattern; skipped if base is NULL), then remove each row's mean (kills the
 * per-row DC banding). Writes w*h ints to diff. */
void goodix_frame_residual (const uint16_t *px, const uint16_t *base, int w,
                            int h, int *diff);

typedef struct
{
  double sharp;       /* normalised ridge-gradient energy = match quality    */
  int    center_mean; /* mean |residual| over the centre (contact strength)  */
  int    center_max;  /* max  |residual| over the centre                     */
  int    range;       /* full-frame residual range (stretch denominator)     */
} GoodixFrameScore;

/* Score a residual for match quality: mean absolute gradient over the central
 * region (ignoring `margin` of each edge), scaled by 255 / full-frame range,
 * i.e. the ridge contrast after the image is stretched to 8 bits. Saturated
 * frames (a few huge residuals) are penalised through the range. Returns
 * sharp; fills out (may be NULL). */
double goodix_frame_score (const int *diff, int w, int h, double margin,
                           GoodixFrameScore *out);

/* Contrast-stretch a residual to the full 8-bit range (the image handed to
 * the matcher). A flat residual maps to 0. */
void goodix_stretch_8bit (const int *diff, int n, uint8_t *out);

/* Test support: a synthetic finger touch, for exercising the capture, enroll
 * and verify paths with no finger on the sensor. Writes base + a ridge
 * pattern to out (w*h raw pixels). The pattern belongs to `finger` (same
 * finger, same ridges and pores), lands shifted by (dx, dy) pixels, and gets
 * fresh sensor-like noise from `noise_seed`. Contains no biometric data. */
void goodix_synth_frame (const uint16_t *base, int w, int h, uint32_t finger,
                         int dx, int dy, uint32_t noise_seed, uint16_t *out);

/* Largest per-zone difference between two FDT readings, in the units
 * goodix_is_fdt_base_valid() compares against max_delta (for diagnostics). */
int goodix_fdt_max_delta (const uint8_t *fdt1, const uint8_t *fdt2, size_t len);
