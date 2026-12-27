#pragma once

#include <stdbool.h>
#include <stdint.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

// Minimum entropy_len of 44 bytes
bool csprng_init(const uint8_t *entropy, size_t entropy_len);
bool csprng_reseed(const uint8_t *entropy, size_t entropy_len);
bool csprng_random(uint8_t *out, size_t len);

// Just a nice function to have
void secure_zero(void *ptr, size_t size);

#ifdef __cplusplus
}
#endif