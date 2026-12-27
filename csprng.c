#include "inc/chacha20.h"
#include <stdbool.h>
#include <string.h>

static bool isinit = false;
static struct chacha20_context csprng_state;

// Compilers (generally) shouldn't optimize this away
// No promises tho :P
void secure_zero(void *ptr, size_t size) {
	if (ptr == NULL || size == 0) {
		return;
	}

	volatile uint8_t *p = (volatile uint8_t *)ptr;
	while (size--) {
		*p++ = 0;
	}
}

bool csprng_init(const uint8_t *entropy, size_t entropy_len) {
	if (isinit) {
		return true;
	}

	if (entropy == NULL || entropy_len < (CHACHA20_KEY_SIZE + CHACHA20_NONCE_SIZE)) {
		return false;
	}

	uint8_t key[CHACHA20_KEY_SIZE];
	uint8_t nonce[CHACHA20_NONCE_SIZE];

	memcpy(key, entropy, CHACHA20_KEY_SIZE);
	memcpy(nonce, entropy + CHACHA20_KEY_SIZE, CHACHA20_NONCE_SIZE);

	enum chacha20_status status =
		chacha20_rfc8439_init_context(&csprng_state, key, nonce, 0);

	secure_zero(key, sizeof(key));
	secure_zero(nonce, sizeof(nonce));

	if (status != CHACHA20_OK) {
		secure_zero(&csprng_state, sizeof(csprng_state));
		isinit = false;
		return false;
	}

	isinit = true;
	return true;
}

bool csprng_reseed(const uint8_t *entropy, size_t entropy_len) {
	if (!isinit || entropy == NULL || entropy_len == 0) {
		return false;
	}

	struct chacha20_context next_state = csprng_state;

	uint8_t mask[CHACHA20_KEY_SIZE + CHACHA20_NONCE_SIZE];
	secure_zero(mask, sizeof(mask));

	if (chacha20_rfc8439_xor(&next_state, mask, sizeof(mask)) != CHACHA20_OK) {
		secure_zero(mask, sizeof(mask));
		secure_zero(&next_state, sizeof(next_state));
		return false;
	}

	uint8_t key[CHACHA20_KEY_SIZE];
	uint8_t nonce[CHACHA20_NONCE_SIZE];
	memcpy(key, mask, CHACHA20_KEY_SIZE);
	memcpy(nonce, mask + CHACHA20_KEY_SIZE, CHACHA20_NONCE_SIZE);
	secure_zero(mask, sizeof(mask));

	for (size_t offset = 0; offset < entropy_len; offset += CHACHA20_KEY_SIZE) {
		size_t chunk = entropy_len - offset;
		if (chunk > CHACHA20_KEY_SIZE) {
			chunk = CHACHA20_KEY_SIZE;
		}

		uint8_t pad[CHACHA20_KEY_SIZE];
		memcpy(pad, entropy + offset, chunk);
		if (chunk < CHACHA20_KEY_SIZE) {
			secure_zero(pad + chunk, CHACHA20_KEY_SIZE - chunk);
		}

		if (chacha20_rfc8439_xor(&next_state, pad, sizeof(pad)) != CHACHA20_OK) {
			secure_zero(pad, sizeof(pad));
			secure_zero(key, sizeof(key));
			secure_zero(nonce, sizeof(nonce));
			secure_zero(&next_state, sizeof(next_state));
			return false;
		}

		for (size_t i = 0; i < CHACHA20_KEY_SIZE; i++) {
			key[i] ^= pad[i];
		}
		secure_zero(pad, sizeof(pad));

		uint64_t seq = (uint64_t)(offset / CHACHA20_KEY_SIZE) + 1u;
		for (size_t i = 0; i < CHACHA20_NONCE_SIZE && i < sizeof(seq); i++) {
			nonce[i] ^= (uint8_t)((seq >> (i * 8u)) & 0xFFu);
		}

		if (chacha20_rfc8439_init_context(&next_state, key, nonce, 0) != CHACHA20_OK) {
			secure_zero(key, sizeof(key));
			secure_zero(nonce, sizeof(nonce));
			secure_zero(&next_state, sizeof(next_state));
			return false;
		}
	}

	secure_zero(key, sizeof(key));
	secure_zero(nonce, sizeof(nonce));
	csprng_state = next_state;
	secure_zero(&next_state, sizeof(next_state));
	return true;
}

bool csprng_random(uint8_t *out, size_t len) {
	if (!isinit || out == NULL || len == 0) {
		return false;
	}

	secure_zero(out, len);

	enum chacha20_status status = chacha20_rfc8439_xor(&csprng_state, out, len);
	if (status != CHACHA20_OK) {
		secure_zero(out, len);
		if (status == CHACHA20_ERR_COUNTER_EXHAUSTED) {
			secure_zero(&csprng_state, sizeof(csprng_state));
			isinit = false;
		}
		return false;
	}

	uint8_t next[CHACHA20_KEY_SIZE + CHACHA20_NONCE_SIZE];
	secure_zero(next, sizeof(next));

	if (chacha20_rfc8439_xor(&csprng_state, next, sizeof(next)) != CHACHA20_OK) {
		secure_zero(next, sizeof(next));
		secure_zero(out, len);
		secure_zero(&csprng_state, sizeof(csprng_state));
		isinit = false;
		return false;
	}

	uint8_t key[CHACHA20_KEY_SIZE];
	uint8_t nonce[CHACHA20_NONCE_SIZE];
	memcpy(key, next, CHACHA20_KEY_SIZE);
	memcpy(nonce, next + CHACHA20_KEY_SIZE, CHACHA20_NONCE_SIZE);
	secure_zero(next, sizeof(next));

	status = chacha20_rfc8439_init_context(&csprng_state, key, nonce, 0);
	secure_zero(key, sizeof(key));
	secure_zero(nonce, sizeof(nonce));

	if (status != CHACHA20_OK) {
		secure_zero(out, len);
		secure_zero(&csprng_state, sizeof(csprng_state));
		isinit = false;
		return false;
	}

	return true;
}