//
// SHA-1 / SHA-256 / SHA-384 / SHA-512 as statically linked into the original.
//
// The engines keep the original context layouts and their quirks:
//
//  - The message length is a 32-bit byte counter for SHA-1, SHA-256 and
//    SHA-384 (only SHA-512 carries into a second word), so inputs of 4 GiB
//    or more wrap.
//
//  - For SHA-384 and SHA-512 the upper 64 bits of the 128-bit length field
//    receive (byte count >> 29) instead of (byte count >> 61), and SHA-384
//    truncates the lower 64 bits to 32.  Digests are therefore standard only
//    for inputs below 512 MiB.
//
//  - Each input block is buffered as bytes and converted in place to host
//    words before compression; the length is then stored as host words.
//
//  - SHA-256 reinitializes its context after producing a digest; the other
//    engines leave a zeroed context.
//

#include "crypto_hash.h"
#include <stddef.h>
#include <string.h>

namespace npetsec {

namespace {

struct Sha1State {                      // 0x58 bytes at context+4
    uint32_t state[5];
    uint32_t count;
    unsigned char block[64];
};

struct Sha256State {                    // 0x64 bytes at context+4
    uint32_t state[8];
    uint32_t count;
    unsigned char block[64];
};

struct Sha512State {                    // 0xc8 bytes at context+8
    uint64_t state[8];
    uint32_t count;
    uint32_t count_high;                // only maintained by SHA-512
    unsigned char block[128];
};

static_assert(sizeof(Sha1State) == 0x58, "SHA-1 context layout");
static_assert(sizeof(Sha256State) == 0x64, "SHA-256 context layout");
static_assert(sizeof(Sha512State) == 0xc8, "SHA-512 context layout");

inline uint32_t rotr32(uint32_t value, unsigned count)
{
    return (value >> count) | (value << (32 - count));
}

inline uint32_t rotl32(uint32_t value, unsigned count)
{
    return (value << count) | (value >> (32 - count));
}

inline uint64_t rotr64(uint64_t value, unsigned count)
{
    return (value >> count) | (value << (64 - count));
}

//
// Original 0x3cffc / 0x3cf70: in-place big-endian word conversion.
//

void swap_words32(unsigned char *bytes, uint32_t size)
{
    for (uint32_t offset = 0; offset + 4 <= size; offset += 4) {
        const uint32_t word = (uint32_t)bytes[offset] << 24 | (uint32_t)bytes[offset + 1] << 16 |
                              (uint32_t)bytes[offset + 2] << 8 | bytes[offset + 3];
        memcpy(bytes + offset, &word, sizeof(word));
    }
}

//
// Original 0x3cf70.
//
void swap_words64(unsigned char *bytes, uint32_t size)
{
    for (uint32_t offset = 0; offset + 8 <= size; offset += 8) {
        uint64_t word = 0;

        for (unsigned index = 0; index != 8; ++index) {
            word = word << 8 | bytes[offset + index];
        }

        memcpy(bytes + offset, &word, sizeof(word));
    }
}

uint32_t word32(const unsigned char *block, unsigned index)
{
    uint32_t value;
    memcpy(&value, block + index * 4, sizeof(value));
    return value;
}

uint64_t word64(const unsigned char *block, unsigned index)
{
    uint64_t value;
    memcpy(&value, block + index * 8, sizeof(value));
    return value;
}

void set_word32(unsigned char *block, unsigned index, uint32_t value)
{
    memcpy(block + index * 4, &value, sizeof(value));
}

void set_word64(unsigned char *block, unsigned index, uint64_t value)
{
    memcpy(block + index * 8, &value, sizeof(value));
}

//
// SHA-1 (original 0x36928 init, 0x36998 update, 0x36a38 final, 0x35fd8
// compression).
//

void sha1_compress(Sha1State *sha)
{
    uint32_t w[80];

    for (unsigned t = 0; t != 16; ++t) {
        w[t] = word32(sha->block, t);
    }

    for (unsigned t = 16; t != 80; ++t) {
        w[t] = rotl32(w[t - 3] ^ w[t - 8] ^ w[t - 14] ^ w[t - 16], 1);
    }

    uint32_t a = sha->state[0], b = sha->state[1], c = sha->state[2];
    uint32_t d = sha->state[3], e = sha->state[4];

    for (unsigned t = 0; t != 80; ++t) {
        uint32_t f, k;

        if (t < 20) {
            f = (b & c) | (~b & d);
            k = 0x5a827999;
        } else if (t < 40) {
            f = b ^ c ^ d;
            k = 0x6ed9eba1;
        } else if (t < 60) {
            f = (b & c) | (b & d) | (c & d);
            k = 0x8f1bbcdc;
        } else {
            f = b ^ c ^ d;
            k = 0xca62c1d6;
        }

        const uint32_t temp = rotl32(a, 5) + f + e + k + w[t];
        e = d;
        d = c;
        c = rotl32(b, 30);
        b = a;
        a = temp;
    }

    sha->state[0] += a;
    sha->state[1] += b;
    sha->state[2] += c;
    sha->state[3] += d;
    sha->state[4] += e;
}

//
// Original 0x36928.
//
void sha1_init(Sha1State *sha)
{
    memset(sha, 0, sizeof(*sha));
    sha->state[0] = 0x67452301;
    sha->state[1] = 0xefcdab89;
    sha->state[2] = 0x98badcfe;
    sha->state[3] = 0x10325476;
    sha->state[4] = 0xc3d2e1f0;
    sha->count = 0;
}

//
// Original 0x36998.
//
void sha1_update(Sha1State *sha, const unsigned char *data, uint32_t size)
{
    uint32_t used = sha->count & 0x3f;
    sha->count += size;

    for (uint32_t index = 0; index < size; ++index) {
        sha->block[used++] = data[index];

        if (used == 0x40) {
            swap_words32(sha->block, 0x40);
            sha1_compress(sha);
            used = 0;
        }
    }
}

//
// Original 0x36a38.
//
void sha1_final(Sha1State *sha, unsigned char *digest)
{
    const uint32_t used = sha->count & 0x3f;
    sha->block[used] = 0x80;

    if (used + 1 < 0x39) {
        memset(sha->block + used + 1, 0, 0x38 - (used + 1));
    } else {
        memset(sha->block + used + 1, 0, 0x40 - (used + 1));
        swap_words32(sha->block, 0x40);
        sha1_compress(sha);
        memset(sha->block, 0, 0x38);
    }

    swap_words32(sha->block, 0x40);
    set_word32(sha->block, 14, sha->count >> 29);
    set_word32(sha->block, 15, sha->count << 3);
    sha1_compress(sha);

    for (unsigned index = 0; index != 5; ++index) {
        set_word32(digest, index, sha->state[index]);
    }

    swap_words32(digest, 0x14);
    memset(sha->state, 0, sizeof(sha->state));
    sha->count = 0;
    memset(sha->block, 0, sizeof(sha->block));
}

//
// SHA-256 (original 0x384bc init, 0x38564 update, 0x387d8 final, 0x38194
// compression).
//

const uint32_t sha256_constants[64] = {
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
    0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
    0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
    0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
    0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
    0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
    0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
    0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
    0xc67178f2
};

//
// Original 0x38194.
//
void sha256_compress(Sha256State *sha)
{
    uint32_t w[64];

    for (unsigned t = 0; t != 16; ++t) {
        w[t] = word32(sha->block, t);
    }

    for (unsigned t = 16; t != 64; ++t) {
        const uint32_t s0 = rotr32(w[t - 15], 7) ^ rotr32(w[t - 15], 18) ^ (w[t - 15] >> 3);
        const uint32_t s1 = rotr32(w[t - 2], 17) ^ rotr32(w[t - 2], 19) ^ (w[t - 2] >> 10);
        w[t] = w[t - 16] + s0 + w[t - 7] + s1;
    }

    uint32_t v[8];
    memcpy(v, sha->state, sizeof(v));

    for (unsigned t = 0; t != 64; ++t) {
        const uint32_t s1 = rotr32(v[4], 6) ^ rotr32(v[4], 11) ^ rotr32(v[4], 25);
        const uint32_t ch = (v[4] & v[5]) ^ (~v[4] & v[6]);
        const uint32_t temp1 = v[7] + s1 + ch + sha256_constants[t] + w[t];
        const uint32_t s0 = rotr32(v[0], 2) ^ rotr32(v[0], 13) ^ rotr32(v[0], 22);
        const uint32_t maj = (v[0] & v[1]) ^ (v[0] & v[2]) ^ (v[1] & v[2]);
        memmove(v + 1, v, 7 * sizeof(v[0]));
        v[4] += temp1;
        v[0] = temp1 + s0 + maj;
    }

    for (unsigned index = 0; index != 8; ++index) {
        sha->state[index] += v[index];
    }
}

//
// Original 0x384bc.
//
void sha256_init(Sha256State *sha)
{
    static const uint32_t initial[8] = {0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
                                        0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19};
    memset(sha, 0, sizeof(*sha));
    memcpy(sha->state, initial, sizeof(initial));
    sha->count = 0;
    memset(sha->block, 0, sizeof(sha->block));
}

//
// Original 0x38564.
//
void sha256_update(Sha256State *sha, const unsigned char *data, uint32_t size)
{
    uint32_t used = sha->count & 0x3f;
    sha->count += size;

    for (uint32_t index = 0; index < size; ++index) {
        sha->block[used++] = data[index];

        if (used == 0x40) {
            swap_words32(sha->block, 0x40);
            sha256_compress(sha);
            used = 0;
        }
    }
}

//
// Original 0x387d8.
//
void sha256_final(Sha256State *sha, unsigned char *digest)
{
    const uint32_t used = sha->count & 0x3f;
    sha->block[used] = 0x80;

    if (used + 1 < 0x39) {
        memset(sha->block + used + 1, 0, 0x38 - (used + 1));
    } else {
        memset(sha->block + used + 1, 0, 0x40 - (used + 1));
        swap_words32(sha->block, 0x40);
        sha256_compress(sha);
        memset(sha->block, 0, 0x38);
    }

    swap_words32(sha->block, 0x40);
    set_word32(sha->block, 14, sha->count >> 29);
    set_word32(sha->block, 15, sha->count << 3);
    sha256_compress(sha);

    for (unsigned index = 0; index != 8; ++index) {
        set_word32(digest, index, sha->state[index]);
    }

    swap_words32(digest, 0x20);
    memset(sha->state, 0, sizeof(sha->state));
    sha->count = 0;
    memset(sha->block, 0, sizeof(sha->block));
    sha256_init(sha);
}

//
// SHA-384 / SHA-512 (original 0x38078/0x37388 init, 0x37eb8/0x37144 update,
// 0x37d58/0x371fc final, 0x376a8/0x36b70 compression).
//

const uint64_t sha512_constants[80] = {
    0x428a2f98d728ae22ull, 0x7137449123ef65cdull, 0xb5c0fbcfec4d3b2full, 0xe9b5dba58189dbbcull,
    0x3956c25bf348b538ull, 0x59f111f1b605d019ull, 0x923f82a4af194f9bull, 0xab1c5ed5da6d8118ull,
    0xd807aa98a3030242ull, 0x12835b0145706fbeull, 0x243185be4ee4b28cull, 0x550c7dc3d5ffb4e2ull,
    0x72be5d74f27b896full, 0x80deb1fe3b1696b1ull, 0x9bdc06a725c71235ull, 0xc19bf174cf692694ull,
    0xe49b69c19ef14ad2ull, 0xefbe4786384f25e3ull, 0x0fc19dc68b8cd5b5ull, 0x240ca1cc77ac9c65ull,
    0x2de92c6f592b0275ull, 0x4a7484aa6ea6e483ull, 0x5cb0a9dcbd41fbd4ull, 0x76f988da831153b5ull,
    0x983e5152ee66dfabull, 0xa831c66d2db43210ull, 0xb00327c898fb213full, 0xbf597fc7beef0ee4ull,
    0xc6e00bf33da88fc2ull, 0xd5a79147930aa725ull, 0x06ca6351e003826full, 0x142929670a0e6e70ull,
    0x27b70a8546d22ffcull, 0x2e1b21385c26c926ull, 0x4d2c6dfc5ac42aedull, 0x53380d139d95b3dfull,
    0x650a73548baf63deull, 0x766a0abb3c77b2a8ull, 0x81c2c92e47edaee6ull, 0x92722c851482353bull,
    0xa2bfe8a14cf10364ull, 0xa81a664bbc423001ull, 0xc24b8b70d0f89791ull, 0xc76c51a30654be30ull,
    0xd192e819d6ef5218ull, 0xd69906245565a910ull, 0xf40e35855771202aull, 0x106aa07032bbd1b8ull,
    0x19a4c116b8d2d0c8ull, 0x1e376c085141ab53ull, 0x2748774cdf8eeb99ull, 0x34b0bcb5e19b48a8ull,
    0x391c0cb3c5c95a63ull, 0x4ed8aa4ae3418acbull, 0x5b9cca4f7763e373ull, 0x682e6ff3d6b2b8a3ull,
    0x748f82ee5defb2fcull, 0x78a5636f43172f60ull, 0x84c87814a1f0ab72ull, 0x8cc702081a6439ecull,
    0x90befffa23631e28ull, 0xa4506cebde82bde9ull, 0xbef9a3f7b2c67915ull, 0xc67178f2e372532bull,
    0xca273eceea26619cull, 0xd186b8c721c0c207ull, 0xeada7dd6cde0eb1eull, 0xf57d4f7fee6ed178ull,
    0x06f067aa72176fbaull, 0x0a637dc5a2c898a6ull, 0x113f9804bef90daeull, 0x1b710b35131c471bull,
    0x28db77f523047d84ull, 0x32caab7b40c72493ull, 0x3c9ebe0a15c9bebcull, 0x431d67c49c100d4cull,
    0x4cc5d4becb3e42b6ull, 0x597f299cfc657e2aull, 0x5fcb6fab3ad6faecull, 0x6c44198c4a475817ull
};

void sha512_compress(Sha512State *sha)
{
    uint64_t w[80];

    for (unsigned t = 0; t != 16; ++t) {
        w[t] = word64(sha->block, t);
    }

    for (unsigned t = 16; t != 80; ++t) {
        const uint64_t s0 = rotr64(w[t - 15], 1) ^ rotr64(w[t - 15], 8) ^ (w[t - 15] >> 7);
        const uint64_t s1 = rotr64(w[t - 2], 19) ^ rotr64(w[t - 2], 61) ^ (w[t - 2] >> 6);
        w[t] = w[t - 16] + s0 + w[t - 7] + s1;
    }

    uint64_t v[8];
    memcpy(v, sha->state, sizeof(v));

    for (unsigned t = 0; t != 80; ++t) {
        const uint64_t s1 = rotr64(v[4], 14) ^ rotr64(v[4], 18) ^ rotr64(v[4], 41);
        const uint64_t ch = (v[4] & v[5]) ^ (~v[4] & v[6]);
        const uint64_t temp1 = v[7] + s1 + ch + sha512_constants[t] + w[t];
        const uint64_t s0 = rotr64(v[0], 28) ^ rotr64(v[0], 34) ^ rotr64(v[0], 39);
        const uint64_t maj = (v[0] & v[1]) ^ (v[0] & v[2]) ^ (v[1] & v[2]);
        memmove(v + 1, v, 7 * sizeof(v[0]));
        v[4] += temp1;
        v[0] = temp1 + s0 + maj;
    }

    for (unsigned index = 0; index != 8; ++index) {
        sha->state[index] += v[index];
    }
}

//
// Original 0x376a8.
//
void sha384_block(Sha512State *sha)
{
    sha512_compress(sha);
}

//
// Original 0x36b70.
//
void sha512_block(Sha512State *sha)
{
    sha512_compress(sha);
}

//
// Original 0x38078.
//
void sha384_init(Sha512State *sha)
{
    static const uint64_t initial[8] = {
        0xcbbb9d5dc1059ed8ull, 0x629a292a367cd507ull, 0x9159015a3070dd17ull,
        0x152fecd8f70e5939ull, 0x67332667ffc00b31ull, 0x8eb44a8768581511ull,
        0xdb0c2e0d64f98fa7ull, 0x47b5481dbefa4fa4ull};
    memset(sha, 0, sizeof(*sha));
    memcpy(sha->state, initial, sizeof(initial));
    sha->count = 0;
    memset(sha->block, 0, 0x40);
}

//
// Original 0x37388.
//
void sha512_init(Sha512State *sha)
{
    static const uint64_t initial[8] = {
        0x6a09e667f3bcc908ull, 0xbb67ae8584caa73bull, 0x3c6ef372fe94f82bull,
        0xa54ff53a5f1d36f1ull, 0x510e527fade682d1ull, 0x9b05688c2b3e6c1full,
        0x1f83d9abfb41bd6bull, 0x5be0cd19137e2179ull};
    memset(sha, 0, sizeof(*sha));
    memcpy(sha->state, initial, sizeof(initial));
    sha->count = 0;
    sha->count_high = 0;
    memset(sha->block, 0, 0x40);
}

//
// Original 0x37eb8.
//
void sha384_update(Sha512State *sha, const unsigned char *data, uint32_t size)
{
    uint32_t used = sha->count & 0x7f;
    sha->count += size;

    for (uint32_t index = 0; index < size; ++index) {
        sha->block[used++] = data[index];

        if (used == 0x80) {
            swap_words64(sha->block, 0x80);
            sha384_block(sha);
            used = 0;
        }
    }
}

//
// Original 0x37144.
//
void sha512_update(Sha512State *sha, const unsigned char *data, uint32_t size)
{
    uint32_t used = sha->count & 0x7f;
    const uint32_t previous = sha->count;
    sha->count = previous + size;
    sha->count_high += sha->count < previous ? 1 : 0;

    for (uint32_t index = 0; index < size; ++index) {
        sha->block[used++] = data[index];

        if (used == 0x80) {
            swap_words64(sha->block, 0x80);
            sha512_block(sha);
            used = 0;
        }
    }
}

void pad512(Sha512State *sha, void (*compress)(Sha512State *))
{
    const uint32_t used = sha->count & 0x7f;
    sha->block[used] = 0x80;
    memset(sha->block + used + 1, 0, 0x80 - (used + 1));

    if (used + 1 >= 0x71) {
        swap_words64(sha->block, 0x80);
        compress(sha);
        memset(sha->block, 0, 0x70);
    }

    swap_words64(sha->block, 0x80);
}

//
// Original 0x37d58.
//
void sha384_final(Sha512State *sha, unsigned char *digest)
{
    pad512(sha, sha384_block);
    set_word64(sha->block, 14, sha->count >> 29);
    set_word64(sha->block, 15, static_cast<uint32_t>(sha->count << 3));
    sha384_block(sha);

    for (unsigned index = 0; index != 6; ++index) {
        set_word64(digest, index, sha->state[index]);
    }

    //
    // The conversion covers 0x40 bytes: the two words past the SHA-384
    // digest belong to the caller's 0x40-byte buffer.
    //

    swap_words64(digest, 0x40);
    memset(sha->state, 0, sizeof(sha->state));
    sha->count = 0;
    memset(sha->block, 0, sizeof(sha->block));
}

//
// Original 0x371fc.
//
void sha512_final(Sha512State *sha, unsigned char *digest)
{
    pad512(sha, sha512_block);
    const uint64_t count = (uint64_t)sha->count_high << 32 | sha->count;
    set_word64(sha->block, 14, count >> 29);
    set_word64(sha->block, 15, count << 3);
    sha512_block(sha);

    for (unsigned index = 0; index != 8; ++index) {
        set_word64(digest, index, sha->state[index]);
    }

    swap_words64(digest, 0x40);
    memset(sha->state, 0, sizeof(sha->state));
    sha->count = 0;
    sha->count_high = 0;
    memset(sha->block, 0, sizeof(sha->block));
}

unsigned char *at(void *context, size_t offset)
{
    return static_cast<unsigned char *>(context) + offset;
}

Sha1State *sha1(void *context)
{
    return reinterpret_cast<Sha1State *>(at(context, 4));
}

Sha256State *sha256(void *context)
{
    return reinterpret_cast<Sha256State *>(at(context, 4));
}

Sha512State *sha512(void *context)
{
    return reinterpret_cast<Sha512State *>(at(context, 8));
}

}

//
// Original 0x32abc: digest size of an algorithm.
//
uint32_t hash_digest_size(uint32_t *digest_size, uint32_t algorithm)
{
    if (!digest_size) {
        return HASH_STATUS_INVALID_PARAMETER;
    }

    switch (algorithm) {
    case HashSha1:
        *digest_size = 0x14;
        break;
    case HashSha256:
        *digest_size = 0x20;
        break;
    case HashSha384:
        *digest_size = 0x30;
        break;
    case HashSha512:
        *digest_size = 0x40;
        break;
    default:
        return HASH_STATUS_UNSUPPORTED;
    }

    return HASH_STATUS_SUCCESS;
}

//
// Original 0x32b38: context size of an algorithm.  The library also sizes
// contexts for identifiers 0x10..0x80, which no engine here initializes.
//
uint32_t hash_context_size(uint32_t *context_size, uint32_t algorithm)
{
    if (!context_size) {
        return HASH_STATUS_INVALID_PARAMETER;
    }

    switch (algorithm) {
    case HashSha1:
        *context_size = 0x5c;
        break;
    case HashSha256:
        *context_size = 0x68;
        break;
    case HashSha384:
    case HashSha512:
        *context_size = 0xd0;
        break;
    case 0x10:
        *context_size = 0x9c;
        break;
    case 0x20:
        *context_size = 0xa8;
        break;
    case 0x40:
    case 0x80:
        *context_size = 0x150;
        break;
    default:
        return HASH_STATUS_UNSUPPORTED;
    }

    return HASH_STATUS_SUCCESS;
}

//
// Original 0x32bf8: initialize.  The identifier is stored before it is
// validated.
//
uint32_t hash_init(void *context, uint32_t algorithm)
{
    if (!context) {
        return HASH_STATUS_INVALID_PARAMETER;
    }

    *static_cast<uint32_t *>(context) = algorithm;

    switch (algorithm) {
    case HashSha1:
        sha1_init(sha1(context));
        break;
    case HashSha256:
        sha256_init(sha256(context));
        break;
    case HashSha384:
        sha384_init(sha512(context));
        break;
    case HashSha512:
        sha512_init(sha512(context));
        break;
    default:
        return HASH_STATUS_UNSUPPORTED;
    }

    return HASH_STATUS_SUCCESS;
}

//
// Original 0x32c88: update.  An empty update succeeds before the data
// pointer is checked.
//
uint32_t hash_update(void *context, const void *data, uint32_t size)
{
    if (!context) {
        return HASH_STATUS_INVALID_PARAMETER;
    }

    if (size == 0) {
        return HASH_STATUS_SUCCESS;
    }

    if (!data) {
        return HASH_STATUS_INVALID_PARAMETER;
    }

    const unsigned char *bytes = static_cast<const unsigned char *>(data);

    switch (*static_cast<uint32_t *>(context)) {
    case HashSha1:
        sha1_update(sha1(context), bytes, size);
        break;
    case HashSha256:
        sha256_update(sha256(context), bytes, size);
        break;
    case HashSha384:
        sha384_update(sha512(context), bytes, size);
        break;
    case HashSha512:
        sha512_update(sha512(context), bytes, size);
        break;
    default:
        return HASH_STATUS_FAILURE;
    }

    return HASH_STATUS_SUCCESS;
}

//
// Original 0x32d3c: finish and copy min(capacity, digest size) bytes, taken
// from the front (HASH_OUTPUT_LEADING) or the back (HASH_OUTPUT_TRAILING)
// of the digest.  Any other selector copies nothing but still succeeds.
//
uint32_t hash_final(void *context, void *digest, uint32_t capacity, uint32_t output)
{
    if (!context || !digest) {
        return HASH_STATUS_INVALID_PARAMETER;
    }

    if (capacity == 0 || capacity > HASH_MAX_DIGEST_SIZE) {
        return HASH_STATUS_INVALID_LENGTH;
    }

    const uint32_t algorithm = *static_cast<uint32_t *>(context);
    uint32_t digest_size;
    const uint32_t status = hash_digest_size(&digest_size, algorithm);

    if (status & 0x80000000u) {
        return status;
    }

    const uint32_t copied = capacity < digest_size ? capacity : digest_size;
    unsigned char full[HASH_MAX_DIGEST_SIZE];
    memset(full, 0, sizeof(full));

    switch (algorithm) {
    case HashSha1:
        sha1_final(sha1(context), full);
        break;
    case HashSha256:
        sha256_final(sha256(context), full);
        break;
    case HashSha384:
        sha384_final(sha512(context), full);
        break;
    case HashSha512:
        sha512_final(sha512(context), full);
        break;
    default:
        return HASH_STATUS_FAILURE;
    }

    if (output == HASH_OUTPUT_LEADING) {
        memcpy(digest, full, copied);
    } else if (output == HASH_OUTPUT_TRAILING) {
        memcpy(digest, full + (digest_size - copied), copied);
    }

    return HASH_STATUS_SUCCESS;
}

}
