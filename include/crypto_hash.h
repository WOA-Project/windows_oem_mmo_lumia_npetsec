//
// crypto_hash.h
//
// Message digest library (SHA-1/256/384/512) statically linked into the
// original (crypto_hash.cpp).
//

#ifndef NPETSEC_CRYPTO_HASH_H
#define NPETSEC_CRYPTO_HASH_H

#include <stdint.h>

namespace npetsec {

//
// Statically linked message digest library (original 0x32abc..0x32e70 and
// the SHA engines at 0x35fd8..0x387d8).
//
// A context is caller-allocated with the size reported by hash_context_size and
// starts with the algorithm identifier; SHA-1/SHA-256 state follows at +4,
// SHA-384/SHA-512 state at +8.  Every call returns HASH_STATUS_SUCCESS (2) or
// one of the HRESULT-style failures below.
//

enum HashAlgorithm : uint32_t {
    HashSha1 = 0x01,
    HashSha256 = 0x02,
    HashSha384 = 0x04,
    HashSha512 = 0x08
};

#define HASH_STATUS_SUCCESS 2u
#define HASH_STATUS_FAILURE 0x80000000u
#define HASH_STATUS_INVALID_PARAMETER 0x80000002u
#define HASH_STATUS_INVALID_LENGTH 0x80000004u
#define HASH_STATUS_UNSUPPORTED 0x80030001u

#define HASH_MAX_DIGEST_SIZE 0x40

//
// hash_final output selection: the leading or trailing bytes of the digest.
//

#define HASH_OUTPUT_LEADING 0
#define HASH_OUTPUT_TRAILING 8

uint32_t hash_digest_size(uint32_t *digest_size, uint32_t algorithm);
uint32_t hash_context_size(uint32_t *context_size, uint32_t algorithm);
uint32_t hash_init(void *context, uint32_t algorithm);
uint32_t hash_update(void *context, const void *data, uint32_t size);
uint32_t hash_final(void *context, void *digest, uint32_t capacity, uint32_t output);

}

#endif
