/*
 * gf256.h - GF(2^8) arithmetic (poly 0x11D), deterministic Cauchy coefficient mapping,
 * and portable SipHash-2-4 PRF/MAC. Zero external dependencies, portable C11 (MSVC & GCC/Clang).
 */
#ifndef SWFEC_GF256_H
#define SWFEC_GF256_H

#include <stddef.h>
#include <stdint.h>

#define GF256_POLY 0x11Du

extern uint8_t g_gf256_mul[256][256];
extern uint8_t g_gf256_inv[256];
extern int g_gf256_ready;

static inline uint8_t gf256_mul_slow(uint8_t a, uint8_t b) {
    uint16_t p = 0;
    uint16_t aa = a;
    uint16_t bb = b;
    for (int i = 0; i < 8; ++i) {
        if (bb & 1u) {
            p ^= aa;
        }
        uint16_t hi = aa & 0x80u;
        aa <<= 1u;
        if (hi) {
            aa ^= GF256_POLY;
        }
        bb >>= 1u;
    }
    return (uint8_t)(p & 0xFFu);
}

static inline void gf256_init(void) {
    if (g_gf256_ready) {
        return;
    }
    uint8_t exp_tbl[512];
    uint8_t log_tbl[256];
    uint8_t x = 1;
    for (int i = 0; i < 255; ++i) {
        exp_tbl[i] = x;
        exp_tbl[i + 255] = x;
        log_tbl[x] = (uint8_t)i;
        x = gf256_mul_slow(x, 0x02u);
    }
    log_tbl[0] = 0;
    g_gf256_inv[0] = 0;
    for (int i = 1; i < 256; ++i) {
        int li = log_tbl[i];
        g_gf256_inv[i] = exp_tbl[255 - li];
    }
    for (int a = 0; a < 256; ++a) {
        g_gf256_mul[a][0] = 0;
        g_gf256_mul[0][a] = 0;
    }
    for (int a = 1; a < 256; ++a) {
        int la = log_tbl[a];
        for (int b = 1; b < 256; ++b) {
            g_gf256_mul[a][b] = exp_tbl[la + log_tbl[b]];
        }
    }
    g_gf256_ready = 1;
}

static inline uint8_t gf256_mul(uint8_t a, uint8_t b) {
    return g_gf256_mul[a][b];
}

static inline uint8_t gf256_inv(uint8_t a) {
    return g_gf256_inv[a];
}

static inline void gf256_vec_fma(uint8_t *dst, const uint8_t *src, uint8_t coeff, size_t len) {
    if (coeff == 0u) {
        return;
    }
    if (coeff == 1u) {
        for (size_t i = 0; i < len; ++i) {
            dst[i] ^= src[i];
        }
        return;
    }
    const uint8_t *row = g_gf256_mul[coeff];
    for (size_t i = 0; i < len; ++i) {
        dst[i] ^= row[src[i]];
    }
}

static inline void gf256_vec_scale(uint8_t *dst, uint8_t coeff, size_t len) {
    if (coeff == 1u) {
        return;
    }
    const uint8_t *row = g_gf256_mul[coeff];
    for (size_t i = 0; i < len; ++i) {
        dst[i] = row[dst[i]];
    }
}

/*
 * Deterministic Cauchy / Tetrys-2009 systematic MDS coefficient over GF(2^8).
 * Disjoint node sets: x_i in [128..255], y_j in [0..127] => (x_i ^ y_j) in [128..255], never 0.
 * Every square submatrix with distinct y_j (active span < 128) and distinct x_i is invertible.
 */
static inline uint8_t swfec_cauchy_coeff(uint8_t repair_id, uint32_t esi) {
    uint8_t x_i = (uint8_t)(0x80u | (repair_id & 0x7Fu));
    uint8_t y_j = (uint8_t)(esi & 0x7Fu);
    return gf256_inv((uint8_t)(x_i ^ y_j));
}

/* Portable SipHash-2-4 (streaming + one-shot) for header masking and full-packet 8B MAC. */
static inline uint64_t sip_rotl64(uint64_t x, int b) {
    return (x << b) | (x >> (64 - b));
}

static inline uint64_t sip_load_le64(const uint8_t *p) {
    return ((uint64_t)p[0])       | ((uint64_t)p[1] << 8)  |
           ((uint64_t)p[2] << 16) | ((uint64_t)p[3] << 24) |
           ((uint64_t)p[4] << 32) | ((uint64_t)p[5] << 40) |
           ((uint64_t)p[6] << 48) | ((uint64_t)p[7] << 56);
}

static inline void sip_store_le64(uint8_t *p, uint64_t v) {
    p[0] = (uint8_t)(v & 0xFFu);
    p[1] = (uint8_t)((v >> 8) & 0xFFu);
    p[2] = (uint8_t)((v >> 16) & 0xFFu);
    p[3] = (uint8_t)((v >> 24) & 0xFFu);
    p[4] = (uint8_t)((v >> 32) & 0xFFu);
    p[5] = (uint8_t)((v >> 40) & 0xFFu);
    p[6] = (uint8_t)((v >> 48) & 0xFFu);
    p[7] = (uint8_t)((v >> 56) & 0xFFu);
}

#define SIPROUND_STATE(v0, v1, v2, v3)          \
    do {                                        \
        (v0) += (v1); (v1) = sip_rotl64((v1), 13); (v1) ^= (v0); (v0) = sip_rotl64((v0), 32); \
        (v2) += (v3); (v3) = sip_rotl64((v3), 16); (v3) ^= (v2);                              \
        (v0) += (v3); (v3) = sip_rotl64((v3), 21); (v3) ^= (v0);                              \
        (v2) += (v1); (v1) = sip_rotl64((v1), 17); (v1) ^= (v2); (v2) = sip_rotl64((v2), 32); \
    } while (0)

typedef struct siphash24_ctx_s {
    uint64_t v0, v1, v2, v3;
    uint8_t  tail[8];
    size_t   tail_len;
    size_t   total_len;
} siphash24_ctx_t;

static inline void siphash24_init(siphash24_ctx_t *ctx, const uint8_t key[16]) {
    uint64_t k0 = sip_load_le64(key);
    uint64_t k1 = sip_load_le64(key + 8);
    ctx->v0 = 0x736f6d6570736575ULL ^ k0;
    ctx->v1 = 0x646f72616e646f6dULL ^ k1;
    ctx->v2 = 0x6c7967656e657261ULL ^ k0;
    ctx->v3 = 0x7465646279746573ULL ^ k1;
    ctx->tail_len = 0u;
    ctx->total_len = 0u;
}

static inline void siphash24_update(siphash24_ctx_t *ctx, const uint8_t *data, size_t len) {
    if (!data || len == 0u) return;
    ctx->total_len += len;
    if (ctx->tail_len > 0u && ctx->tail_len < 8u) {
        size_t need = 8u - ctx->tail_len;
        if (len < need) {
            for (size_t i = 0; i < len && ctx->tail_len + i < 8u; ++i) ctx->tail[ctx->tail_len + i] = data[i];
            ctx->tail_len += len;
            return;
        }
        for (size_t i = 0; i < need && ctx->tail_len + i < 8u; ++i) ctx->tail[ctx->tail_len + i] = data[i];
        uint64_t m = sip_load_le64(ctx->tail);
        ctx->v3 ^= m;
        SIPROUND_STATE(ctx->v0, ctx->v1, ctx->v2, ctx->v3);
        SIPROUND_STATE(ctx->v0, ctx->v1, ctx->v2, ctx->v3);
        ctx->v0 ^= m;
        ctx->tail_len = 0u;
        data += need;
        len -= need;
    }
    while (len >= 8u) {
        uint64_t m = sip_load_le64(data);
        ctx->v3 ^= m;
        SIPROUND_STATE(ctx->v0, ctx->v1, ctx->v2, ctx->v3);
        SIPROUND_STATE(ctx->v0, ctx->v1, ctx->v2, ctx->v3);
        ctx->v0 ^= m;
        data += 8u;
        len -= 8u;
    }
    for (size_t i = 0; i < len; ++i) ctx->tail[i] = data[i];
    ctx->tail_len = len;
}

static inline uint64_t siphash24_final(siphash24_ctx_t *ctx) {
    uint64_t b = ((uint64_t)(ctx->total_len & 0xFFu)) << 56;
    switch (ctx->tail_len) {
        case 7: b |= ((uint64_t)ctx->tail[6]) << 48; /* fallthrough */
        case 6: b |= ((uint64_t)ctx->tail[5]) << 40; /* fallthrough */
        case 5: b |= ((uint64_t)ctx->tail[4]) << 32; /* fallthrough */
        case 4: b |= ((uint64_t)ctx->tail[3]) << 24; /* fallthrough */
        case 3: b |= ((uint64_t)ctx->tail[2]) << 16; /* fallthrough */
        case 2: b |= ((uint64_t)ctx->tail[1]) << 8;  /* fallthrough */
        case 1: b |= ((uint64_t)ctx->tail[0]);       /* fallthrough */
        default: break;
    }
    ctx->v3 ^= b;
    SIPROUND_STATE(ctx->v0, ctx->v1, ctx->v2, ctx->v3);
    SIPROUND_STATE(ctx->v0, ctx->v1, ctx->v2, ctx->v3);
    ctx->v0 ^= b;
    ctx->v2 ^= 0xFFu;
    SIPROUND_STATE(ctx->v0, ctx->v1, ctx->v2, ctx->v3);
    SIPROUND_STATE(ctx->v0, ctx->v1, ctx->v2, ctx->v3);
    SIPROUND_STATE(ctx->v0, ctx->v1, ctx->v2, ctx->v3);
    SIPROUND_STATE(ctx->v0, ctx->v1, ctx->v2, ctx->v3);
    return ctx->v0 ^ ctx->v1 ^ ctx->v2 ^ ctx->v3;
}

static inline uint64_t siphash24_u64(const uint8_t key[16], const uint8_t *data, size_t len) {
    siphash24_ctx_t ctx;
    siphash24_init(&ctx, key);
    siphash24_update(&ctx, data, len);
    return siphash24_final(&ctx);
}

static inline int ct_memeq8(const uint8_t a[8], const uint8_t b[8]) {
    uint8_t diff = 0u;
    for (int i = 0; i < 8; ++i) diff |= (uint8_t)(a[i] ^ b[i]);
    return diff == 0u;
}

#endif /* SWFEC_GF256_H */
