/*
 * swfec.c - Deterministic Cauchy / Tetrys-2009 systematic sliding-window FEC (SW-FEC).
 * Bimodal Small (<=320B, 324B slot) and Large (>320B..1376B, 1380B slot) buckets,
 * full-packet 8B SipHash-2-4 MAC, zero random padding, SACK prefix pruning,
 * RFC 9265 pre-fade gating, and per-row safe pivot expiry.
 */
#include "swfec.h"
#include "gf256.h"

#include <stddef.h>
#include <stdlib.h>
#include <string.h>

uint8_t g_gf256_mul[256][256];
uint8_t g_gf256_inv[256];
int g_gf256_ready = 0;

static inline void put_be16(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)(v >> 8u);
    p[1] = (uint8_t)(v & 0xFFu);
}

static inline uint16_t get_be16(const uint8_t *p) {
    return (uint16_t)(((uint16_t)p[0] << 8u) | (uint16_t)p[1]);
}

static inline void put_be32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v >> 24u);
    p[1] = (uint8_t)((v >> 16u) & 0xFFu);
    p[2] = (uint8_t)((v >> 8u) & 0xFFu);
    p[3] = (uint8_t)(v & 0xFFu);
}

static inline uint32_t get_be32(const uint8_t *p) {
    return ((uint32_t)p[0] << 24u) |
           ((uint32_t)p[1] << 16u) |
           ((uint32_t)p[2] << 8u)  |
           ((uint32_t)p[3]);
}

static inline void put_be64(uint8_t *p, uint64_t v) {
    put_be32(p, (uint32_t)(v >> 32u));
    put_be32(p + 4, (uint32_t)(v & 0xFFFFFFFFu));
}

static inline uint64_t get_be64(const uint8_t *p) {
    return ((uint64_t)get_be32(p) << 32u) | (uint64_t)get_be32(p + 4);
}

static uint32_t fast_xorshift32(uint32_t *st) {
    uint32_t x = *st ? *st : 0x9E3779B9u;
    x ^= x << 13;
    x ^= x >> 17;
    x ^= x << 5;
    *st = x;
    return x;
}

static uint32_t clamp_w(uint32_t w) {
    if (w < 1u) return 1u;
    if (w > SWFEC_MAX_W) return SWFEC_MAX_W;
    return w;
}

static void derive_hdr_mask12(const uint8_t k_mask[16], const uint8_t salt[4], uint8_t out[12]) {
    uint8_t in[5];
    memcpy(in, salt, 4u);
    in[4] = 0x01u;
    uint64_t m0 = siphash24_u64(k_mask, in, 5u);
    in[4] = 0x02u;
    uint64_t m1 = siphash24_u64(k_mask, in, 5u);
    uint8_t b0[8], b1[8];
    sip_store_le64(b0, m0);
    sip_store_le64(b1, m1);
    memcpy(out, b0, 8u);
    memcpy(out + 8, b1, 4u);
}

static void compute_full_mac8(
    const uint8_t k_mac[16],
    const uint8_t wire_hdr16[16],
    const uint8_t *payload_and_pad,
    size_t tail_len,
    uint8_t out[8]
) {
    siphash24_ctx_t ctx;
    siphash24_init(&ctx, k_mac);
    siphash24_update(&ctx, wire_hdr16, 16u);
    if (tail_len > 0u && payload_and_pad) {
        siphash24_update(&ctx, payload_and_pad, tail_len);
    }
    sip_store_le64(out, siphash24_final(&ctx));
}

static void seal_packet(
    swfec_encoder_t *enc,
    uint8_t *wire,
    swfec_pkt_type_t type,
    uint8_t bucket_id,
    uint8_t pad_len,
    uint32_t session_id,
    uint32_t u32_a,
    uint8_t u8_b,
    uint8_t u8_c,
    size_t body_len
) {
    uint32_t r = fast_xorshift32(&enc->rng_state);
    put_be32(wire, r);
    uint8_t plain[SWFEC_PLAIN_HDR_SIZE];
    plain[0] = (uint8_t)((SWFEC_PROTO_VER << 4u) | ((uint8_t)type & 0x0Fu));
    plain[1] = (uint8_t)(((bucket_id & 1u) << 7u) | (((uint8_t)enc->mode & 0x07u) << 4u) | (pad_len & 0x0Fu));
    put_be32(plain + 2, session_id);
    put_be32(plain + 6, u32_a);
    plain[10] = u8_b;
    plain[11] = u8_c;

    uint8_t mask[12];
    derive_hdr_mask12(enc->k_mask, wire, mask);
    for (size_t i = 0; i < 12u; ++i) {
        wire[SWFEC_SALT_SIZE + i] = (uint8_t)(plain[i] ^ mask[i]);
    }
    for (size_t i = 0; i < pad_len; ++i) {
        wire[SWFEC_HDR_SIZE + body_len + i] = (uint8_t)(fast_xorshift32(&enc->rng_state) & 0xFFu);
    }
    compute_full_mac8(enc->k_mac, wire, wire + SWFEC_HDR_SIZE, body_len + pad_len, wire + 16);
}

/* Generic slot/row accessors supporting compact 260B Small and 1380B Large buffers. */
typedef struct slot_hdr_s {
    uint8_t  valid;
    uint32_t esi;
    uint16_t sym_len;
    uint64_t ts_ms;
} slot_hdr_t;

static inline uint8_t *slot_at(void *base, uint32_t stride, uint32_t idx) {
    return (uint8_t *)base + (size_t)idx * (size_t)stride;
}

static inline const uint8_t *cslot_at(const void *base, uint32_t stride, uint32_t idx) {
    return (const uint8_t *)base + (size_t)idx * (size_t)stride;
}

static inline uint8_t *slot_valid_p(uint8_t *s) { return s; }
static inline uint32_t *slot_esi_p(uint8_t *s, int is_small) {
    return is_small ? &((swfec_small_slot_t *)s)->esi : &((swfec_large_slot_t *)s)->esi;
}
static inline uint16_t *slot_len_p(uint8_t *s, int is_small) {
    return is_small ? &((swfec_small_slot_t *)s)->sym_len : &((swfec_large_slot_t *)s)->sym_len;
}
static inline uint64_t *slot_ts_p(uint8_t *s, int is_small) {
    return is_small ? &((swfec_small_slot_t *)s)->ts_ms : &((swfec_large_slot_t *)s)->ts_ms;
}
static inline uint8_t *slot_data_p(uint8_t *s, int is_small) {
    return is_small ? ((swfec_small_slot_t *)s)->data : ((swfec_large_slot_t *)s)->data;
}

static inline uint8_t *row_at(void *base, uint32_t stride, uint32_t idx) {
    return (uint8_t *)base + (size_t)idx * (size_t)stride;
}
static inline uint8_t *row_used_p(uint8_t *r, int is_small) {
    return is_small ? &((swfec_small_row_t *)r)->used : &((swfec_large_row_t *)r)->used;
}
static inline uint32_t *row_fss_p(uint8_t *r, int is_small) {
    return is_small ? &((swfec_small_row_t *)r)->fss : &((swfec_large_row_t *)r)->fss;
}
static inline uint8_t *row_coeff_p(uint8_t *r, int is_small) {
    return is_small ? ((swfec_small_row_t *)r)->coeff : ((swfec_large_row_t *)r)->coeff;
}
static inline uint16_t *row_len_p(uint8_t *r, int is_small) {
    return is_small ? &((swfec_small_row_t *)r)->sym_len : &((swfec_large_row_t *)r)->sym_len;
}
static inline uint64_t *row_ts_p(uint8_t *r, int is_small) {
    return is_small ? &((swfec_small_row_t *)r)->created_ms : &((swfec_large_row_t *)r)->created_ms;
}
static inline uint8_t *row_data_p(uint8_t *r, int is_small) {
    return is_small ? ((swfec_small_row_t *)r)->data : ((swfec_large_row_t *)r)->data;
}

static void store_coded_sym(
    void *ring,
    uint32_t ring_slots,
    uint32_t stride,
    int is_small,
    uint32_t esi,
    const uint8_t *sym,
    uint16_t sym_len,
    uint64_t now_ms
) {
    uint8_t *s = slot_at(ring, stride, esi % ring_slots);
    *slot_valid_p(s) = 1u;
    *slot_esi_p(s, is_small) = esi;
    *slot_len_p(s, is_small) = sym_len;
    *slot_ts_p(s, is_small) = now_ms;
    memcpy(slot_data_p(s, is_small), sym, sym_len);
}

static void store_source_payload(
    void *ring,
    uint32_t ring_slots,
    uint32_t stride,
    int is_small,
    uint32_t esi,
    const uint8_t *payload,
    uint16_t payload_len,
    uint64_t now_ms
) {
    uint8_t *s = slot_at(ring, stride, esi % ring_slots);
    *slot_valid_p(s) = 1u;
    *slot_esi_p(s, is_small) = esi;
    *slot_len_p(s, is_small) = (uint16_t)(SWFEC_CODED_PREFIX + payload_len);
    *slot_ts_p(s, is_small) = now_ms;
    uint8_t *d = slot_data_p(s, is_small);
    put_be16(d, payload_len);
    if (payload_len > 0u) memcpy(d + SWFEC_CODED_PREFIX, payload, payload_len);
}

static void bucket_clear_row(swfec_dec_bucket_t *b, int is_small, uint32_t idx) {
    uint8_t *r = row_at(b->rows, b->row_stride, idx);
    uint8_t *used = row_used_p(r, is_small);
    if (*used) {
        *used = 0u;
        if (b->active_rows > 0u) b->active_rows--;
    }
}

static int bucket_any_row_has_esi(const swfec_dec_bucket_t *b, int is_small, uint32_t esi) {
    if (b->active_rows == 0u) return 0;
    uint32_t seen = 0u;
    for (uint32_t i = 0; i < b->max_rows; ++i) {
        uint8_t *r = row_at(b->rows, b->row_stride, i);
        if (!(*row_used_p(r, is_small))) continue;
        uint32_t rfss = *row_fss_p(r, is_small);
        if (esi >= rfss && (esi - rfss) < SWFEC_MAX_EQ_SPAN && row_coeff_p(r, is_small)[esi - rfss] != 0u) {
            return 1;
        }
        seen++;
        if (seen >= b->active_rows) break;
    }
    return 0;
}

static const uint8_t *find_coded_sym(
    const void *ring,
    uint32_t ring_slots,
    uint32_t stride,
    int is_small,
    uint32_t esi,
    uint16_t *sym_len_out
) {
    const uint8_t *s = cslot_at(ring, stride, esi % ring_slots);
    uint8_t valid = *s;
    uint32_t sesi = is_small ? ((const swfec_small_slot_t *)s)->esi : ((const swfec_large_slot_t *)s)->esi;
    if (valid && sesi == esi) {
        if (sym_len_out) {
            *sym_len_out = is_small ? ((const swfec_small_slot_t *)s)->sym_len : ((const swfec_large_slot_t *)s)->sym_len;
        }
        return is_small ? ((const swfec_small_slot_t *)s)->data : ((const swfec_large_slot_t *)s)->data;
    }
    return NULL;
}

static void init_enc_bucket(swfec_enc_bucket_t *b, int is_small) {
    memset(b, 0, sizeof(*b));
    b->ring_slots = SWFEC_ENC_RING_SLOTS;
    b->slot_stride = is_small ? (uint32_t)sizeof(swfec_small_slot_t) : (uint32_t)sizeof(swfec_large_slot_t);
    b->max_sym_len = is_small ? (uint16_t)SWFEC_SMALL_CODED_MAX : (uint16_t)SWFEC_LARGE_CODED_MAX;
}

static void init_dec_bucket(swfec_dec_bucket_t *b, int is_small) {
    memset(b, 0, sizeof(*b));
    b->ring_slots = SWFEC_RING_SLOTS;
    b->max_rows = is_small ? SWFEC_MAX_ROWS_SMALL : SWFEC_MAX_ROWS_LARGE;
    b->slot_stride = is_small ? (uint32_t)sizeof(swfec_small_slot_t) : (uint32_t)sizeof(swfec_large_slot_t);
    b->row_stride = is_small ? (uint32_t)sizeof(swfec_small_row_t) : (uint32_t)sizeof(swfec_large_row_t);
    b->max_sym_len = is_small ? (uint16_t)SWFEC_SMALL_CODED_MAX : (uint16_t)SWFEC_LARGE_CODED_MAX;
}

void swfec_sid_ring_init(swfec_sid_ring_t *r, uint32_t *buf, uint32_t cap) {
    if (!r) return;
    r->buf = buf;
    r->cap = cap;
    r->idx = 0u;
    if (buf && cap > 0u) memset(buf, 0, sizeof(uint32_t) * cap);
}

int swfec_sid_ring_contains(const swfec_sid_ring_t *r, uint32_t sid) {
    if (sid == 0u || !r || !r->buf || r->cap == 0u) return (sid == 0u) ? 1 : 0;
    for (uint32_t i = 0; i < r->cap; ++i) {
        if (r->buf[i] == sid) return 1;
    }
    return 0;
}

void swfec_sid_ring_record(swfec_sid_ring_t *r, uint32_t sid) {
    if (sid == 0u || !r || !r->buf || r->cap == 0u) return;
    if (swfec_sid_ring_contains(r, sid)) return;
    r->buf[r->idx] = sid;
    r->idx = (r->idx + 1u) % r->cap;
}

void swfec_encoder_init(swfec_encoder_t *enc, swfec_mode_t mode, uint32_t window_w, const uint8_t psk[SWFEC_PSK_LEN]) {
    gf256_init();
    memset(enc, 0, sizeof(*enc));
    enc->mode = mode;
    enc->adaptive_level = SWFEC_MODE_PASSTHROUGH;
    enc->window_w = clamp_w(window_w);
    enc->session_id = 1u;
    enc->enc_max_age_ms = SWFEC_ENC_MAX_AGE_MS;
    enc->rng_state = 0xC0FFEE42u;
    if (psk) {
        memcpy(enc->k_mask, psk, 16u);
        memcpy(enc->k_mac, psk + 16, 16u);
    }
    init_enc_bucket(&enc->small_b, 1);
    init_enc_bucket(&enc->large_b, 0);
    enc->small_b.ring = enc->small_ring;
    enc->large_b.ring = enc->large_ring;
}

void swfec_encoder_set_max_age_ms(swfec_encoder_t *enc, uint64_t max_age_ms) {
    if (!enc) return;
    if (max_age_ms < 20ULL) max_age_ms = 20ULL;
    if (max_age_ms > SWFEC_ENC_MAX_AGE_MS) max_age_ms = SWFEC_ENC_MAX_AGE_MS;
    enc->enc_max_age_ms = max_age_ms;
}

void swfec_encoder_reset_peer_state(swfec_encoder_t *enc) {
    if (!enc) return;
    enc->has_peer_loss_base = 0u;
    enc->has_peer_ext_base = 0u;
    enc->last_peer_loss_events = 0u;
    enc->owd_win_idx = 0u;
    enc->owd_win_cnt = 0u;
    enc->owd_hist_cnt = 0u;
    enc->owd_jdelta_idx = 0u;
    enc->owd_jdelta_cnt = 0u;
    enc->last_prefade_ms = 0ULL;
    enc->fwd_owd_ema_ms = 0.0;
    enc->fwd_owd_min_ms = 0.0;
    enc->small_b.peer_sack_valid = 0u;
    enc->small_b.peer_sack_base = 0u;
    enc->small_b.peer_sack_mask = 0ULL;
    enc->small_b.peer_sack_rx_ms = 0ULL;
    enc->small_b.prefade_until_ms = 0ULL;
    enc->small_b.loss_streak = 0u;
    enc->small_b.last_raw_loss = 0u;
    enc->large_b.peer_sack_valid = 0u;
    enc->large_b.peer_sack_base = 0u;
    enc->large_b.peer_sack_mask = 0ULL;
    enc->large_b.peer_sack_rx_ms = 0ULL;
    enc->large_b.prefade_until_ms = 0ULL;
    enc->large_b.loss_streak = 0u;
    enc->large_b.last_raw_loss = 0u;
}

void swfec_encoder_set_session_id(swfec_encoder_t *enc, uint32_t session_id) {
    if (!enc) return;
    enc->session_id = (session_id != 0u) ? session_id : 1u;
}

void swfec_encoder_seed_rng(swfec_encoder_t *enc, uint32_t seed) {
    if (!enc) return;
    enc->rng_state = (seed != 0u) ? seed : 0xA5A55A5Au;
}

void swfec_encoder_set_mode(swfec_encoder_t *enc, swfec_mode_t mode, uint32_t window_w) {
    if (!enc) return;
    enc->mode = mode;
    enc->window_w = clamp_w(window_w);
    if (mode != SWFEC_MODE_ADAPTIVE) {
        enc->adaptive_level = mode;
    }
    enc->small_b.since_repair = 0u;
    enc->large_b.since_repair = 0u;
    enc->small_b.hist_count = 0u;
    enc->large_b.hist_count = 0u;
    uint8_t lv = (mode == SWFEC_MODE_1_1) ? 3u : ((mode == SWFEC_MODE_2_1) ? 1u : 0u);
    enc->small_b.level = enc->large_b.level = lv;
    enc->small_b.loss_streak = enc->large_b.loss_streak = 0u;
}

swfec_mode_t swfec_encoder_effective_mode(const swfec_encoder_t *enc) {
    if (!enc) return SWFEC_MODE_PASSTHROUGH;
    if (enc->mode == SWFEC_MODE_ADAPTIVE) {
        uint8_t lv = (enc->small_b.level >= enc->large_b.level) ? enc->small_b.level : enc->large_b.level;
        return (lv >= 3u) ? SWFEC_MODE_1_1 : ((lv >= 1u) ? SWFEC_MODE_2_1 : SWFEC_MODE_PASSTHROUGH);
    }
    return enc->mode;
}

void swfec_encoder_on_peer_feedback(swfec_encoder_t *enc, uint32_t peer_loss_events, uint64_t now_ms) {
    if (!enc || enc->mode != SWFEC_MODE_ADAPTIVE) return;
    if (!enc->has_peer_loss_base) {
        enc->has_peer_loss_base = 1u;
        enc->last_peer_loss_events = peer_loss_events;
        enc->last_loss_seen_ms = now_ms;
        return;
    }
    uint32_t delta = (uint32_t)(peer_loss_events - (uint32_t)enc->last_peer_loss_events);
    enc->last_peer_loss_events = peer_loss_events;
    swfec_mode_t prev = enc->adaptive_level;
    if (delta > 0u) {
        enc->last_loss_seen_ms = now_ms;
        if (delta >= 3u) {
            enc->adaptive_level = SWFEC_MODE_1_1;
        } else if (enc->adaptive_level == SWFEC_MODE_PASSTHROUGH) {
            enc->adaptive_level = SWFEC_MODE_2_1;
        }
    } else if (now_ms >= enc->last_loss_seen_ms && (now_ms - enc->last_loss_seen_ms) >= 650ULL) {
        if (enc->adaptive_level == SWFEC_MODE_1_1) {
            enc->adaptive_level = SWFEC_MODE_2_1;
            enc->last_loss_seen_ms = now_ms;
        } else if (enc->adaptive_level == SWFEC_MODE_2_1) {
            enc->adaptive_level = SWFEC_MODE_PASSTHROUGH;
            enc->last_loss_seen_ms = now_ms;
        }
    }
    if (prev == SWFEC_MODE_PASSTHROUGH && enc->adaptive_level != SWFEC_MODE_PASSTHROUGH) {
        enc->small_b.hist_count = 0u;
        enc->large_b.hist_count = 0u;
        enc->small_b.since_repair = 0u;
        enc->large_b.since_repair = 0u;
    }
    uint8_t lv = (enc->adaptive_level == SWFEC_MODE_1_1) ? 3u : ((enc->adaptive_level == SWFEC_MODE_2_1) ? 1u : 0u);
    enc->small_b.level = enc->large_b.level = lv;
}

static uint8_t popcnt16(uint16_t x) {
    uint8_t c = 0u;
    while (x) {
        c = (uint8_t)(c + (x & 1u));
        x = (uint16_t)(x >> 1u);
    }
    return c;
}

static void update_bucket_level(
    swfec_enc_bucket_t *b,
    int is_small,
    uint16_t delta,
    uint16_t gap_mask,
    double standing_q_ms,
    uint64_t now_ms
) {
    int congested = (standing_q_ms >= 14.0);
    /* Tier 0 (<=320B interactive) is exempt from the standing-queue 2:1 clamp;
     * Tier 1 (>320B bulk) remains clamped at <=2:1 per RFC 9265. */
    uint8_t max_lvl = (congested && !is_small) ? 1u : 3u;
    uint8_t prev_lv = b->level;
    uint8_t gap_bits = popcnt16(gap_mask);
    if (delta > 0u) {
        uint64_t since_prev = (now_ms >= b->last_loss_ms) ? (now_ms - b->last_loss_ms) : 0ULL;
        b->last_loss_ms = now_ms;
        if (since_prev <= 3000ULL) {
            if (b->loss_streak < 8u) b->loss_streak++;
        } else {
            b->loss_streak = 1u;
        }
        if (is_small) {
            if (delta >= 2u || gap_bits >= 2u || b->loss_streak >= 3u) {
                b->level = 3u;
            } else if (b->loss_streak == 2u) {
                if (b->level < 2u) b->level = 2u;
            } else if (b->level < 1u) {
                b->level = 1u;
            }
        } else {
            if (delta >= 3u || (delta >= 2u && (b->level >= 2u || gap_bits >= 2u)) ||
                (b->loss_streak >= 3u && b->level >= 2u)) {
                b->level = 3u;
            } else if (delta >= 2u || b->loss_streak == 2u) {
                if (b->level < 2u) b->level = 2u;
            } else if (b->level < 1u) {
                b->level = 1u;
            }
        }
        if (b->level > max_lvl) b->level = max_lvl;
        if (prev_lv == 0u && b->level >= 1u) {
            b->since_repair = 1u;
        }
        return;
    }
    if (b->level > max_lvl) b->level = max_lvl;
    if (is_small && now_ms < b->prefade_until_ms && standing_q_ms < 8.0 && b->level < 1u) {
        b->level = 1u;
        if (prev_lv == 0u) b->since_repair = 1u;
        return;
    }
    if (now_ms < b->last_loss_ms) return;
    uint64_t idle = now_ms - b->last_loss_ms;
    uint64_t h3 = (b->loss_streak >= 4u) ? 300ULL : 220ULL;
    uint64_t h2 = 420ULL;
    uint64_t h1;
    if (congested) {
        /* Do not pin 2:1 for 8000ms during pure bufferbloat with zero active loss. */
        h1 = (b->loss_streak == 0u) ? 1000ULL : (is_small ? 2500ULL : 5500ULL);
    } else {
        h1 = (b->loss_streak >= 2u) ? 1600ULL : 650ULL;
    }
    if (b->level == 3u && idle >= h3) {
        b->level = 2u;
        b->last_loss_ms = now_ms;
        if (b->loss_streak > 2u) b->loss_streak = (uint8_t)(b->loss_streak - 1u);
    } else if (b->level == 2u && idle >= h2) {
        b->level = 1u;
        b->last_loss_ms = now_ms;
    } else if (b->level == 1u && idle >= h1) {
        b->level = 0u;
        b->last_loss_ms = now_ms;
        b->loss_streak = 0u;
    } else if (b->level == 0u && idle >= 600ULL) {
        b->loss_streak = 0u;
    }
}

void swfec_encoder_on_peer_feedback_ex(swfec_encoder_t *enc, const swfec_decoder_t *dec, uint64_t now_ms) {
    if (!enc || !dec) return;
    if (dec->has_session && (!enc->has_peer_sid || dec->active_session_id != enc->last_peer_sid)) {
        swfec_encoder_reset_peer_state(enc);
        enc->has_peer_sid = 1u;
        enc->last_peer_sid = dec->active_session_id;
    }
    if (dec->peer_has_v3) {
        if (dec->peer_v3_flags & SWFEC_V3_FLAG_S_SACK_VALID) {
            enc->small_b.peer_sack_valid = 1u;
            enc->small_b.peer_sack_base = dec->peer_s_sack_base;
            enc->small_b.peer_sack_mask = dec->peer_s_sack_mask;
            enc->small_b.peer_sack_rx_ms = now_ms;
        }
        if (dec->peer_v3_flags & SWFEC_V3_FLAG_L_SACK_VALID) {
            enc->large_b.peer_sack_valid = 1u;
            enc->large_b.peer_sack_base = dec->peer_l_sack_base;
            enc->large_b.peer_sack_mask = dec->peer_l_sack_mask;
            enc->large_b.peer_sack_rx_ms = now_ms;
        }
    }
    if (enc->mode != SWFEC_MODE_ADAPTIVE) return;
    if (!dec->peer_has_ext) {
        swfec_encoder_on_peer_feedback(enc, dec->peer_rx_loss_events, now_ms);
        return;
    }
    double owd_ms = (double)dec->peer_echo_owd_delta_us / 1000.0;
    if (owd_ms < 0.0) owd_ms = 0.0;
    enc->owd_win_ts[enc->owd_win_idx] = now_ms;
    enc->owd_win_ms[enc->owd_win_idx] = owd_ms;
    enc->owd_win_idx = (uint8_t)((enc->owd_win_idx + 1u) % SWFEC_OWD_WIN_CAP);
    if (enc->owd_win_cnt < SWFEC_OWD_WIN_CAP) enc->owd_win_cnt++;
    double win_min = owd_ms;
    uint32_t valid_n = 0u;
    for (uint32_t i = 0; i < enc->owd_win_cnt; ++i) {
        if (now_ms >= enc->owd_win_ts[i] && (now_ms - enc->owd_win_ts[i]) <= 400ULL) {
            if (valid_n == 0u || enc->owd_win_ms[i] < win_min) win_min = enc->owd_win_ms[i];
            valid_n++;
        }
    }
    double standing_q_ms = (valid_n >= 2u) ? win_min : 0.0;
    enc->fwd_owd_min_ms = standing_q_ms;
    if (standing_q_ms >= 14.0) {
        enc->small_b.prefade_until_ms = 0ULL;
    }
    if (!enc->has_peer_ext_base) {
        enc->has_peer_ext_base = 1u;
        enc->fwd_owd_ema_ms = owd_ms;
        enc->small_b.last_raw_loss = dec->peer_s_raw;
        enc->large_b.last_raw_loss = dec->peer_l_raw;
        enc->small_b.last_loss_ms = enc->large_b.last_loss_ms = now_ms;
        enc->owd_hist_ms[0] = owd_ms;
        enc->owd_hist_cnt = 1u;
        return;
    }
    double prev_owd = enc->owd_hist_ms[0];
    double jdelta = (owd_ms >= prev_owd) ? (owd_ms - prev_owd) : (prev_owd - owd_ms);
    enc->owd_jdelta_ms[enc->owd_jdelta_idx] = jdelta;
    enc->owd_jdelta_idx = (uint8_t)((enc->owd_jdelta_idx + 1u) % 8u);
    if (enc->owd_jdelta_cnt < 8u) enc->owd_jdelta_cnt++;
    int high_j_cnt = 0;
    for (uint8_t i = 0; i < enc->owd_jdelta_cnt; ++i) {
        if (enc->owd_jdelta_ms[i] > 6.0) high_j_cnt++;
    }
    int steady_high_jitter = (enc->owd_jdelta_cnt >= 6u && high_j_cnt >= 4);
    int monotonic_ramp = (enc->owd_hist_cnt >= 4u &&
                          owd_ms > enc->owd_hist_ms[0] &&
                          enc->owd_hist_ms[0] > enc->owd_hist_ms[1] &&
                          enc->owd_hist_ms[1] > enc->owd_hist_ms[2]);
    double prev_min = enc->owd_hist_ms[0];
    for (uint8_t i = 1u; i < enc->owd_hist_cnt; ++i) {
        if (enc->owd_hist_ms[i] < prev_min) prev_min = enc->owd_hist_ms[i];
    }
    if (standing_q_ms < 8.0 &&
        !(dec->peer_v3_flags & SWFEC_V3_FLAG_REO_ACTIVE) &&
        !steady_high_jitter &&
        !monotonic_ramp &&
        (enc->last_prefade_ms == 0ULL || (now_ms >= enc->last_prefade_ms && (now_ms - enc->last_prefade_ms) >= 600ULL))) {
        int iat_trig = (dec->peer_has_v3 &&
                        (dec->peer_v3_flags & SWFEC_V3_FLAG_SMALL_STEADY) &&
                        dec->peer_small_iat_ratio_q8 >= 896u);
        int small_tx_live = (enc->small_b.last_tx_ms > 0ULL && now_ms >= enc->small_b.last_tx_ms &&
                             (now_ms - enc->small_b.last_tx_ms) <= 200ULL) ||
                            (dec->peer_has_v3 && (dec->peer_v3_flags & SWFEC_V3_FLAG_SMALL_ACTIVE));
        int owd_trig = (small_tx_live && enc->owd_hist_cnt >= 2u && prev_min < 6.0 &&
                        owd_ms >= 16.0 && (owd_ms - prev_owd) >= 14.0);
        if (iat_trig || owd_trig) {
            enc->stats.prefade_triggers++;
            enc->last_prefade_ms = now_ms;
            enc->small_b.prefade_until_ms = now_ms + 280ULL;
        }
    }
    enc->owd_hist_ms[3] = enc->owd_hist_ms[2];
    enc->owd_hist_ms[2] = enc->owd_hist_ms[1];
    enc->owd_hist_ms[1] = enc->owd_hist_ms[0];
    enc->owd_hist_ms[0] = owd_ms;
    if (enc->owd_hist_cnt < 4u) enc->owd_hist_cnt++;

    enc->fwd_owd_ema_ms += ((owd_ms > enc->fwd_owd_ema_ms) ? 0.45 : 0.20) * (owd_ms - enc->fwd_owd_ema_ms);
    uint16_t ds = (uint16_t)(dec->peer_s_raw - enc->small_b.last_raw_loss);
    uint16_t dl = (uint16_t)(dec->peer_l_raw - enc->large_b.last_raw_loss);
    enc->small_b.last_raw_loss = dec->peer_s_raw;
    enc->large_b.last_raw_loss = dec->peer_l_raw;
    update_bucket_level(&enc->small_b, 1, ds, dec->peer_s_gap, standing_q_ms, now_ms);
    update_bucket_level(&enc->large_b, 0, dl, dec->peer_l_gap, standing_q_ms, now_ms);
    if (dl > 0u && enc->small_b.level < 1u) {
        enc->small_b.level = 1u;
        enc->small_b.last_loss_ms = now_ms;
        enc->small_b.since_repair = 1u;
    }
    enc->adaptive_level = swfec_encoder_effective_mode(enc);
}

void swfec_decoder_init(swfec_decoder_t *dec, uint32_t window_w, uint64_t expiry_ms, const uint8_t psk[SWFEC_PSK_LEN]) {
    gf256_init();
    memset(dec, 0, sizeof(*dec));
    dec->window_w = clamp_w(window_w);
    dec->expiry_ms = (expiry_ms > 0u) ? expiry_ms : 80u;
    if (psk) {
        memcpy(dec->k_mask, psk, 16u);
        memcpy(dec->k_mac, psk + 16, 16u);
    }
    init_dec_bucket(&dec->small_b, 1);
    init_dec_bucket(&dec->large_b, 0);
    dec->small_b.hist = dec->small_hist;
    dec->small_b.rows = dec->small_rows;
    dec->large_b.hist = dec->large_hist;
    dec->large_b.rows = dec->large_rows;
    swfec_sid_ring_init(&dec->retired_ring, dec->retired_sids, SWFEC_RETIRED_SIDS_CAP);
}

void swfec_decoder_reset_stream(swfec_decoder_t *dec, owd_tracker_t *owd_opt) {
    if (!dec) return;
    dec->small_b.started = 0u;
    dec->small_b.win_base_esi = 0u;
    dec->small_b.max_seen_esi = 0u;
    dec->small_b.active_rows = 0u;
    dec->small_b.contig_next_esi = 0u;
    dec->small_b.deliv_started = 0u;
    dec->small_b.deliv_max_esi = 0u;
    dec->small_b.resync_streak = 0u;
    dec->small_b.last_rx_ms = 0ULL;
    memset(dec->small_b.deliv_bits, 0, sizeof(dec->small_b.deliv_bits));
    memset(dec->small_hist, 0, sizeof(dec->small_hist));
    memset(dec->small_rows, 0, sizeof(dec->small_rows));

    dec->large_b.started = 0u;
    dec->large_b.win_base_esi = 0u;
    dec->large_b.max_seen_esi = 0u;
    dec->large_b.active_rows = 0u;
    dec->large_b.contig_next_esi = 0u;
    dec->large_b.deliv_started = 0u;
    dec->large_b.deliv_max_esi = 0u;
    dec->large_b.resync_streak = 0u;
    dec->large_b.last_rx_ms = 0ULL;
    memset(dec->large_b.deliv_bits, 0, sizeof(dec->large_b.deliv_bits));
    memset(dec->large_hist, 0, sizeof(dec->large_hist));
    memset(dec->large_rows, 0, sizeof(dec->large_rows));

    dec->pt_started = 0u;
    dec->pt_max_seq = 0u;
    memset(dec->pt_bits, 0, sizeof(dec->pt_bits));
    dec->beacon_started = 0u;
    dec->last_any_src_rx_ms = 0ULL;
    dec->beacon_session_id = 0u;
    dec->beacon_max_seq = 0u;
    dec->peer_has_ext = 0u;
    dec->peer_has_v3 = 0u;
    dec->peer_s_sack_base = dec->peer_l_sack_base = 0u;
    dec->peer_s_sack_mask = dec->peer_l_sack_mask = 0ULL;
    dec->peer_small_iat_ratio_q8 = 0u;
    dec->peer_v3_flags = 0u;
    dec->small_b.raw_started = 0u;
    dec->small_b.raw_max_esi = dec->small_b.raw_checked_esi = 0u;
    memset(dec->small_b.raw_bits, 0, sizeof(dec->small_b.raw_bits));
    dec->small_b.reo_until_ms = 0ULL;
    memset(dec->small_b.rep_seen_used, 0, sizeof(dec->small_b.rep_seen_used));
    dec->small_b.rep_seen_idx = 0u;
    dec->small_b.last_src_rx_ms = 0ULL;
    dec->small_b.last_src_esi = 0u;
    dec->small_b.last_src_esi_ok = 0u;
    memset(dec->small_b.iat_ring_ms, 0, sizeof(dec->small_b.iat_ring_ms));
    dec->small_b.iat_ring_idx = 0u;
    dec->small_b.iat_ring_cnt = 0u;
    dec->small_b.steady_cnt = 0u;
    dec->small_b.peak_iat_ratio_q8 = 0u;
    dec->small_b.peak_iat_ts_ms = 0ULL;
    dec->large_b.raw_started = 0u;
    dec->large_b.raw_max_esi = dec->large_b.raw_checked_esi = 0u;
    memset(dec->large_b.raw_bits, 0, sizeof(dec->large_b.raw_bits));
    dec->large_b.reo_until_ms = 0ULL;
    memset(dec->large_b.rep_seen_used, 0, sizeof(dec->large_b.rep_seen_used));
    dec->large_b.rep_seen_idx = 0u;
    if (owd_opt) {
        owd_tracker_init(owd_opt);
    }
}

void owd_tracker_init(owd_tracker_t *owd) {
    if (!owd) return;
    memset(owd, 0, sizeof(*owd));
}

int swfec_parse_mode(const char *name, swfec_mode_t *mode_out) {
    if (!name || !mode_out) return -1;
    if (strcmp(name, "passthrough") == 0 || strcmp(name, "off") == 0) {
        *mode_out = SWFEC_MODE_PASSTHROUGH;
        return 0;
    }
    if (strcmp(name, "swfec_2_1") == 0) {
        *mode_out = SWFEC_MODE_2_1;
        return 0;
    }
    if (strcmp(name, "swfec_1_1") == 0) {
        *mode_out = SWFEC_MODE_1_1;
        return 0;
    }
    if (strcmp(name, "adaptive") == 0) {
        *mode_out = SWFEC_MODE_ADAPTIVE;
        return 0;
    }
    return -1;
}

const char *swfec_mode_name(swfec_mode_t mode) {
    switch (mode) {
        case SWFEC_MODE_PASSTHROUGH: return "passthrough";
        case SWFEC_MODE_2_1:         return "swfec_2_1";
        case SWFEC_MODE_1_1:         return "swfec_1_1";
        case SWFEC_MODE_ADAPTIVE:    return "adaptive";
        default:                     return "unknown";
    }
}

static int hex_nibble(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

int swfec_parse_psk_hex(const char *hex_str, uint8_t out[SWFEC_PSK_LEN]) {
    if (!hex_str || !out) return -1;
    if (strlen(hex_str) != SWFEC_PSK_LEN * 2u) return -1;
    for (size_t i = 0; i < SWFEC_PSK_LEN; ++i) {
        int hi = hex_nibble(hex_str[i * 2u]);
        int lo = hex_nibble(hex_str[i * 2u + 1u]);
        if (hi < 0 || lo < 0) return -1;
        out[i] = (uint8_t)((hi << 4) | lo);
    }
    return 0;
}

void swfec_secure_zero(void *p, size_t n) {
    volatile uint8_t *vp = (volatile uint8_t *)p;
    while (n--) *vp++ = 0u;
}

/* Derive independent 32B directional keys (c2s=1, s2c=2) from all 32B of master_psk. */
void swfec_derive_dir_psk(const uint8_t master_psk[SWFEC_PSK_LEN], uint8_t dir_tag, uint8_t out[SWFEC_PSK_LEN]) {
    const uint8_t *k_a = master_psk;
    const uint8_t *k_b = master_psk + 16;
    uint8_t msg[24];
    for (uint8_t blk = 0; blk < 4u; ++blk) {
        memcpy(msg, "SWD1A", 5u);
        msg[5] = 0x41u;
        msg[6] = dir_tag;
        msg[7] = blk;
        memcpy(msg + 8, k_b, 16u);
        uint64_t h1 = siphash24_u64(k_a, msg, sizeof(msg));

        msg[5] = 0x42u;
        memcpy(msg + 8, k_a, 16u);
        uint64_t h2 = siphash24_u64(k_b, msg, sizeof(msg));

        sip_store_le64(out + (size_t)blk * 8u, h1 ^ h2);
    }
    swfec_secure_zero(msg, sizeof(msg));
}

static int bitmap_is_set(uint8_t started, uint32_t max_v, const uint64_t bits[4], uint32_t v) {
    if (!started || v > max_v) return 0;
    uint32_t diff = max_v - v;
    if (diff >= 256u) return 1;
    return (int)((bits[diff >> 6u] >> (diff & 63u)) & 1ULL);
}

static void bitmap_mark(uint8_t *started, uint32_t *max_v, uint64_t bits[4], uint32_t v) {
    if (!(*started)) {
        *started = 1u;
        *max_v = v;
        bits[0] = 1ULL;
        return;
    }
    if (v > *max_v) {
        uint32_t diff = v - *max_v;
        if (diff >= 256u) {
            bits[0] = 0ULL;
            bits[1] = 0ULL;
            bits[2] = 0ULL;
            bits[3] = 0ULL;
        } else if (diff == 1u) {
            bits[3] = (bits[3] << 1u) | (bits[2] >> 63u);
            bits[2] = (bits[2] << 1u) | (bits[1] >> 63u);
            bits[1] = (bits[1] << 1u) | (bits[0] >> 63u);
            bits[0] = (bits[0] << 1u) | 1ULL;
            *max_v = v;
            return;
        } else {
            uint32_t ws = diff >> 6u;
            uint32_t bs = diff & 63u;
            for (int w = 3; w >= 0; --w) {
                uint32_t uw = (uint32_t)w;
                if (uw < ws) {
                    bits[uw] = 0ULL;
                } else if (bs == 0u) {
                    bits[uw] = bits[uw - ws];
                } else {
                    uint64_t lo = (uw > ws) ? (bits[uw - ws - 1u] >> (64u - bs)) : 0ULL;
                    bits[uw] = (bits[uw - ws] << bs) | lo;
                }
            }
        }
        *max_v = v;
        bits[0] |= 1ULL;
        return;
    }
    uint32_t diff = *max_v - v;
    if (diff < 256u) {
        bits[diff >> 6u] |= (1ULL << (diff & 63u));
    }
}

int swfec_encode_packet(
    swfec_encoder_t *enc,
    const uint8_t *payload,
    size_t len,
    uint64_t now_ms,
    swfec_out_pkt_t *out,
    int max_out
) {
    if (!enc || !payload || !out || max_out < 1 || len > SWFEC_MAX_PASSTHROUGH_PAYLOAD) {
        return -1;
    }

    /* Strictly > 1376B goes raw authenticated PKT_PASSTHROUGH (zero padding, counter++). */
    if (len > SWFEC_MAX_CODED_PAYLOAD) {
        if (SWFEC_HDR_SIZE + len > SWFEC_MAX_WIRE) return -1;
        uint32_t seq = enc->passthrough_seq++;
        memcpy(out[0].buf + SWFEC_HDR_SIZE, payload, len);
        seal_packet(enc, out[0].buf, PKT_PASSTHROUGH, SWFEC_BUCKET_LARGE, 0u,
                    enc->session_id, seq, (uint8_t)enc->window_w, 0u, len);
        out[0].len = SWFEC_HDR_SIZE + len;
        out[0].is_repair = 0u;
        out[0].bucket_id = SWFEC_BUCKET_LARGE;
        out[0].pad_len = 0u;
        enc->stats.oversize_passthrough++;
        enc->stats.tx_src++;
        return 1;
    }

    int is_small = (len <= SWFEC_SMALL_MAX_PAYLOAD);
    uint8_t bucket_id = is_small ? SWFEC_BUCKET_SMALL : SWFEC_BUCKET_LARGE;
    swfec_enc_bucket_t *b = is_small ? &enc->small_b : &enc->large_b;
    swfec_mode_t eff_mode = swfec_encoder_effective_mode(enc);
    uint32_t esi = b->next_esi++;
    b->last_tx_ms = now_ms;

    /* Source packet ALWAYS emitted immediately with 0 ms delay and zero random padding. */
    uint8_t pad_len = 0u;
    if (SWFEC_HDR_SIZE + len > SWFEC_MAX_WIRE) return -1;
    if (len > 0u) memcpy(out[0].buf + SWFEC_HDR_SIZE, payload, len);
    seal_packet(enc, out[0].buf, PKT_SOURCE, bucket_id, pad_len,
                enc->session_id, esi, (uint8_t)enc->window_w, 0u, len);
    out[0].len = SWFEC_HDR_SIZE + len;
    out[0].is_repair = 0u;
    out[0].bucket_id = bucket_id;
    out[0].pad_len = pad_len;
    enc->stats.tx_src++;
    if (is_small) enc->stats.tx_small_src++;
    else enc->stats.tx_large_src++;

    if (enc->mode != SWFEC_MODE_ADAPTIVE && eff_mode == SWFEC_MODE_PASSTHROUGH) {
        return 1;
    }

    /* Record coded symbol: [orig_len_be(2), payload] (no CRC16; outer 8B SipHash-2-4 covers packet). */
    uint8_t sym[SWFEC_LARGE_SLOT_BUF];
    put_be16(sym, (uint16_t)len);
    if (len > 0u) memcpy(sym + SWFEC_CODED_PREFIX, payload, len);
    uint16_t sym_len = (uint16_t)(SWFEC_CODED_PREFIX + len);
    store_coded_sym(b->ring, b->ring_slots, b->slot_stride, is_small, esi, sym, sym_len, now_ms);
    if (b->hist_count < b->ring_slots) {
        b->hist_count++;
    }

    uint8_t lv = (enc->mode == SWFEC_MODE_ADAPTIVE)
                     ? b->level
                     : ((eff_mode == SWFEC_MODE_1_1) ? 3u : ((eff_mode == SWFEC_MODE_2_1) ? 1u : 0u));
    if (lv == 0u) {
        return 1;
    }
    b->since_repair++;
    int emit = (lv == 3u) ? 1 : ((lv == 2u) ? ((b->since_repair % 3u) != 0u) : (b->since_repair >= 2u));
    if ((lv == 2u && b->since_repair >= 3u) || (lv != 2u && emit)) {
        b->since_repair = 0u;
    }
    if (!emit || max_out < 2) {
        return 1;
    }

    uint32_t win_len = b->hist_count;
    if (win_len > enc->window_w) win_len = enc->window_w;
    if (win_len > SWFEC_MAX_W) win_len = SWFEC_MAX_W;
    if (win_len == 0u) return 1;
    uint32_t fss = esi + 1u - win_len;
    uint64_t max_age_ms = (enc->enc_max_age_ms > 0ULL) ? enc->enc_max_age_ms : SWFEC_ENC_MAX_AGE_MS;
    while (win_len > 1u) {
        const uint8_t *lead = cslot_at(b->ring, b->slot_stride, fss % b->ring_slots);
        uint8_t lvalid = *lead;
        uint32_t lesi = is_small ? ((const swfec_small_slot_t *)lead)->esi : ((const swfec_large_slot_t *)lead)->esi;
        uint64_t lts = is_small ? ((const swfec_small_slot_t *)lead)->ts_ms : ((const swfec_large_slot_t *)lead)->ts_ms;
        if (!lvalid || lesi != fss || (now_ms > lts && (now_ms - lts) > max_age_ms)) {
            fss++;
            win_len--;
            continue;
        }
        break;
    }
    /* Wrap-safe RFC 9407 contiguous SACK prefix pruning: never omit interior holes. */
    if (b->peer_sack_valid && !(now_ms > b->peer_sack_rx_ms && (now_ms - b->peer_sack_rx_ms) > 500ULL)) {
        while (win_len > 1u) {
            int32_t sd = (int32_t)(fss - b->peer_sack_base);
            int sacked = 0;
            if (sd < 0 && sd >= -(int32_t)SWFEC_HARD_RETIRE_SPAN) {
                sacked = 1;
            } else if (sd >= 1 && sd <= 64) {
                sacked = (int)((b->peer_sack_mask >> (uint32_t)(sd - 1)) & 1ULL);
            }
            if (!sacked) break;
            fss++;
            win_len--;
            enc->stats.enc_sack_excluded++;
        }
    }
    uint8_t repair_id = (uint8_t)(b->next_repair_id++ & 0x7Fu);

    uint8_t *coded = out[1].buf + SWFEC_HDR_SIZE;
    memset(coded, 0, b->max_sym_len);
    uint16_t max_len = 0u;
    for (uint32_t k = 0; k < win_len; ++k) {
        uint32_t s_esi = fss + k;
        uint16_t slen = 0u;
        const uint8_t *sdata = find_coded_sym(b->ring, b->ring_slots, b->slot_stride, is_small, s_esi, &slen);
        if (!sdata) continue;
        if (slen > max_len) max_len = slen;
        uint8_t c = swfec_cauchy_coeff(repair_id, s_esi);
        gf256_vec_fma(coded, sdata, c, slen);
    }
    if (max_len < SWFEC_CODED_PREFIX) {
        return 1;
    }
    uint8_t rep_pad = 0u;
    if (SWFEC_HDR_SIZE + max_len > SWFEC_MAX_WIRE) {
        return 1;
    }
    seal_packet(enc, out[1].buf, PKT_REPAIR, bucket_id, rep_pad,
                enc->session_id, fss, (uint8_t)win_len, repair_id, max_len);
    out[1].len = SWFEC_HDR_SIZE + max_len;
    out[1].is_repair = 1u; /* Staggered repair delay applies ONLY to PKT_REPAIR */
    out[1].bucket_id = bucket_id;
    out[1].pad_len = rep_pad;
    enc->stats.tx_rep++;
    if (is_small) enc->stats.tx_small_rep++;
    else enc->stats.tx_large_rep++;
    return 2;
}

size_t swfec_encode_beacon(
    swfec_encoder_t *enc,
    uint32_t seq,
    uint64_t tx_us,
    uint32_t echo_owd_delta_us,
    uint32_t rx_loss_events,
    uint8_t *out,
    size_t out_cap
) {
    if (!enc || !out || out_cap < (SWFEC_HDR_SIZE + SWFEC_BEACON_BODY_SIZE + SWFEC_MAX_PAD)) {
        return 0u;
    }
    uint8_t *body = out + SWFEC_HDR_SIZE;
    put_be64(body, tx_us);
    put_be32(body + 8, echo_owd_delta_us);
    put_be32(body + 12, rx_loss_events);
    uint8_t pad_len = 0u;
    seal_packet(enc, out, PKT_OWD_BEACON, SWFEC_BUCKET_SMALL, pad_len,
                enc->session_id, seq, (uint8_t)enc->window_w, 0u, SWFEC_BEACON_BODY_SIZE);
    return SWFEC_HDR_SIZE + SWFEC_BEACON_BODY_SIZE;
}

uint16_t swfec_dec_gap_mask(const swfec_dec_bucket_t *b, uint64_t now_ms, uint32_t *base_out) {
    if (!b || !b->started || !b->deliv_started) {
        if (base_out) *base_out = 0u;
        return 0u;
    }
    uint32_t base = b->max_seen_esi;
    uint32_t rg = (now_ms < b->reo_until_ms) ? 3u : 1u;
    if (base_out) *base_out = base;
    uint16_t mask = 0u;
    for (uint32_t i = rg - 1u; i < 16u && base >= i + 1u; ++i) {
        uint32_t esi = base - (i + 1u);
        if (esi < b->win_base_esi) break;
        if (!bitmap_is_set(b->deliv_started, b->deliv_max_esi, b->deliv_bits, esi)) {
            mask |= (uint16_t)(1u << i);
        }
    }
    return mask;
}

size_t swfec_encode_beacon_ext(
    swfec_encoder_t *enc,
    const swfec_decoder_t *dec,
    uint32_t seq,
    uint64_t tx_us,
    uint32_t echo_owd_delta_us,
    uint64_t now_ms,
    uint8_t *out,
    size_t out_cap
) {
    if (!enc || !dec || !out || out_cap < (SWFEC_HDR_SIZE + SWFEC_BEACON_EXT_SIZE)) return 0u;
    uint32_t sb = 0u, lb = 0u;
    uint16_t sm = swfec_dec_gap_mask(&dec->small_b, now_ms, &sb);
    uint16_t lm = swfec_dec_gap_mask(&dec->large_b, now_ms, &lb);
    uint8_t *body = out + SWFEC_HDR_SIZE;
    put_be64(body, tx_us);
    put_be32(body + 8, echo_owd_delta_us);
    put_be32(body + 12, (uint32_t)dec->stats.loss_events);
    put_be32(body + 16, sb);
    put_be16(body + 20, sm);
    put_be16(body + 22, (uint16_t)dec->small_b.raw_loss_cnt);
    put_be32(body + 24, lb);
    put_be16(body + 28, lm);
    put_be16(body + 30, (uint16_t)dec->large_b.raw_loss_cnt);
    seal_packet(enc, out, PKT_OWD_BEACON, SWFEC_BUCKET_SMALL, 0u,
                enc->session_id, seq, (uint8_t)enc->window_w, 0u, SWFEC_BEACON_EXT_SIZE);
    return SWFEC_HDR_SIZE + SWFEC_BEACON_EXT_SIZE;
}

void swfec_dec_sack_snapshot(const swfec_dec_bucket_t *b, uint32_t *base_out, uint64_t *mask_out, uint8_t *valid_out) {
    if (!b || !b->started || !b->deliv_started) {
        if (base_out) *base_out = 0u;
        if (mask_out) *mask_out = 0ULL;
        if (valid_out) *valid_out = 0u;
        return;
    }
    uint32_t base = b->contig_next_esi;
    if ((int32_t)(b->win_base_esi - base) > 0) base = b->win_base_esi;
    for (uint32_t step = 0; step < SWFEC_RING_SLOTS; ++step) {
        if (!bitmap_is_set(b->deliv_started, b->deliv_max_esi, b->deliv_bits, base)) break;
        base++;
    }
    uint64_t mask = 0ULL;
    for (uint32_t i = 0; i < 64u; ++i) {
        if (bitmap_is_set(b->deliv_started, b->deliv_max_esi, b->deliv_bits, base + 1u + i)) {
            mask |= (1ULL << i);
        }
    }
    if (base_out) *base_out = base;
    if (mask_out) *mask_out = mask;
    if (valid_out) *valid_out = 1u;
}

size_t swfec_encode_beacon_v3(
    swfec_encoder_t *enc,
    const swfec_decoder_t *dec,
    uint32_t seq,
    uint64_t tx_us,
    uint32_t echo_owd_delta_us,
    uint64_t now_ms,
    uint8_t *out,
    size_t out_cap
) {
    if (!enc || !dec || !out || out_cap < (SWFEC_HDR_SIZE + SWFEC_BEACON_V3_SIZE)) return 0u;
    uint32_t sb = 0u, lb = 0u;
    uint16_t sm = swfec_dec_gap_mask(&dec->small_b, now_ms, &sb);
    uint16_t lm = swfec_dec_gap_mask(&dec->large_b, now_ms, &lb);
    uint32_t s_sack_base = 0u, l_sack_base = 0u;
    uint64_t s_sack_mask = 0ULL, l_sack_mask = 0ULL;
    uint8_t s_valid = 0u, l_valid = 0u;
    swfec_dec_sack_snapshot(&dec->small_b, &s_sack_base, &s_sack_mask, &s_valid);
    swfec_dec_sack_snapshot(&dec->large_b, &l_sack_base, &l_sack_mask, &l_valid);

    uint16_t flags = 0u;
    if (s_valid) flags |= SWFEC_V3_FLAG_S_SACK_VALID;
    if (l_valid) flags |= SWFEC_V3_FLAG_L_SACK_VALID;
    if (dec->small_b.steady_cnt >= 8u) flags |= SWFEC_V3_FLAG_SMALL_STEADY;
    if (now_ms < dec->small_b.reo_until_ms || now_ms < dec->large_b.reo_until_ms) {
        flags |= SWFEC_V3_FLAG_REO_ACTIVE;
    }
    if (dec->small_b.started && now_ms >= dec->small_b.last_rx_ms && (now_ms - dec->small_b.last_rx_ms) <= 200ULL) {
        flags |= SWFEC_V3_FLAG_SMALL_ACTIVE;
    }
    uint16_t iat_q8 = 0u;
    if (dec->small_b.peak_iat_ratio_q8 > 0u &&
        now_ms >= dec->small_b.peak_iat_ts_ms &&
        (now_ms - dec->small_b.peak_iat_ts_ms) <= 250ULL) {
        iat_q8 = dec->small_b.peak_iat_ratio_q8;
    }

    uint8_t *body = out + SWFEC_HDR_SIZE;
    put_be64(body, tx_us);
    put_be32(body + 8, echo_owd_delta_us);
    put_be32(body + 12, (uint32_t)dec->stats.loss_events);
    put_be32(body + 16, sb);
    put_be16(body + 20, sm);
    put_be16(body + 22, (uint16_t)dec->small_b.raw_loss_cnt);
    put_be32(body + 24, lb);
    put_be16(body + 28, lm);
    put_be16(body + 30, (uint16_t)dec->large_b.raw_loss_cnt);
    put_be32(body + 32, s_sack_base);
    put_be64(body + 36, s_sack_mask);
    put_be32(body + 44, l_sack_base);
    put_be64(body + 48, l_sack_mask);
    put_be16(body + 56, iat_q8);
    put_be16(body + 58, flags);
    seal_packet(enc, out, PKT_OWD_BEACON, SWFEC_BUCKET_SMALL, 0u,
                enc->session_id, seq, (uint8_t)enc->window_w, 0u, SWFEC_BEACON_V3_SIZE);
    return SWFEC_HDR_SIZE + SWFEC_BEACON_V3_SIZE;
}

int swfec_auth_and_parse(
    const uint8_t k_mask[16],
    const uint8_t k_mac[16],
    const uint8_t *wire,
    size_t wire_len,
    swfec_hdr_info_t *info_out
) {
    if (!k_mask || !k_mac || !wire || wire_len < SWFEC_HDR_SIZE || wire_len > SWFEC_MAX_WIRE) {
        return -1;
    }
    /* Constant-time full-packet 8B SipHash-2-4 verification over salt || masked_hdr || body || pad. */
    uint8_t expect_mac[8];
    compute_full_mac8(k_mac, wire, wire + SWFEC_HDR_SIZE, wire_len - SWFEC_HDR_SIZE, expect_mac);
    if (!ct_memeq8(expect_mac, wire + 16)) {
        return -1;
    }
    uint8_t mask[12];
    derive_hdr_mask12(k_mask, wire, mask);
    uint8_t plain[12];
    for (size_t i = 0; i < 12u; ++i) {
        plain[i] = (uint8_t)(wire[SWFEC_SALT_SIZE + i] ^ mask[i]);
    }
    uint8_t ver = (uint8_t)(plain[0] >> 4u);
    uint8_t typ = (uint8_t)(plain[0] & 0x0Fu);
    if (ver != SWFEC_PROTO_VER || typ < (uint8_t)PKT_SOURCE || typ > (uint8_t)PKT_PASSTHROUGH) {
        return -1;
    }
    uint8_t bucket_id = (uint8_t)((plain[1] >> 7u) & 1u);
    uint8_t mode_val = (uint8_t)((plain[1] >> 4u) & 0x07u);
    uint8_t pad_len = (uint8_t)(plain[1] & 0x0Fu);
    if (mode_val > (uint8_t)SWFEC_MODE_ADAPTIVE) return -1;
    if (pad_len != 0u) return -1;
    if (wire_len < SWFEC_HDR_SIZE) return -1;
    size_t body_len = wire_len - SWFEC_HDR_SIZE;

    uint32_t sid = get_be32(plain + 2);
    if (sid == 0u) return -1;
    uint32_t u32_a = get_be32(plain + 6);
    uint8_t u8_b = plain[10];
    uint8_t u8_c = plain[11];

    if (typ == PKT_OWD_BEACON) {
        if (body_len != SWFEC_BEACON_BODY_SIZE &&
            body_len != SWFEC_BEACON_EXT_SIZE &&
            body_len != SWFEC_BEACON_V3_SIZE) return -1;
    } else if (typ == PKT_PASSTHROUGH) {
        if (body_len > SWFEC_MAX_PASSTHROUGH_PAYLOAD) return -1;
    } else if (typ == PKT_SOURCE) {
        size_t max_src = (bucket_id == SWFEC_BUCKET_SMALL) ? SWFEC_SMALL_MAX_PAYLOAD : SWFEC_MAX_CODED_PAYLOAD;
        if (body_len > max_src) return -1;
    } else if (typ == PKT_REPAIR) {
        uint16_t max_sym = (bucket_id == SWFEC_BUCKET_SMALL) ? SWFEC_SMALL_CODED_MAX : SWFEC_LARGE_CODED_MAX;
        if (u8_b == 0u || u8_b > SWFEC_MAX_W || u8_c > 127u) return -1;
        if (body_len < SWFEC_CODED_PREFIX || body_len > max_sym) return -1;
        if (u32_a > UINT32_MAX - (uint32_t)(u8_b - 1u)) return -1;
    }

    if (info_out) {
        info_out->type = (swfec_pkt_type_t)typ;
        info_out->bucket_id = bucket_id;
        info_out->mode = (swfec_mode_t)mode_val;
        info_out->pad_len = pad_len;
        info_out->session_id = sid;
        info_out->u32_a = u32_a;
        info_out->u8_b = u8_b;
        info_out->u8_c = u8_c;
        info_out->body_len = body_len;
    }
    return 0;
}

/* Uniform working row on stack for Gauss-Jordan elimination (<=1380B). */
typedef struct work_row_s {
    uint8_t  used;
    uint32_t fss;
    uint8_t  coeff[SWFEC_MAX_EQ_SPAN];
    uint16_t sym_len;
    uint64_t created_ms;
    uint8_t  data[SWFEC_LARGE_SLOT_BUF];
} work_row_t;

static void load_work_row(work_row_t *dst, const swfec_dec_bucket_t *b, int is_small, uint32_t idx) {
    uint8_t *r = row_at(b->rows, b->row_stride, idx);
    dst->used = *row_used_p(r, is_small);
    dst->fss = *row_fss_p(r, is_small);
    dst->sym_len = *row_len_p(r, is_small);
    dst->created_ms = *row_ts_p(r, is_small);
    memcpy(dst->coeff, row_coeff_p(r, is_small), SWFEC_MAX_EQ_SPAN);
    if (dst->sym_len > 0u) memcpy(dst->data, row_data_p(r, is_small), dst->sym_len);
}

static void bucket_advance_contig(swfec_dec_bucket_t *b) {
    if (!b->started) return;
    if (b->contig_next_esi < b->win_base_esi) b->contig_next_esi = b->win_base_esi;
    if (!b->deliv_started) return;
    while (b->contig_next_esi <= b->deliv_max_esi &&
           bitmap_is_set(b->deliv_started, b->deliv_max_esi, b->deliv_bits, b->contig_next_esi)) {
        if (b->contig_next_esi == UINT32_MAX) break;
        b->contig_next_esi++;
    }
}

static void store_work_row(swfec_dec_bucket_t *b, int is_small, uint32_t idx, const work_row_t *src) {
    uint8_t *r = row_at(b->rows, b->row_stride, idx);
    uint8_t *used = row_used_p(r, is_small);
    uint8_t prev = *used;
    *used = src->used;
    if (!prev && src->used) {
        b->active_rows++;
    } else if (prev && !src->used && b->active_rows > 0u) {
        b->active_rows--;
    }
    *row_fss_p(r, is_small) = src->fss;
    *row_len_p(r, is_small) = src->sym_len;
    *row_ts_p(r, is_small) = src->created_ms;
    memcpy(row_coeff_p(r, is_small), src->coeff, SWFEC_MAX_EQ_SPAN);
    if (src->sym_len > 0u) memcpy(row_data_p(r, is_small), src->data, src->sym_len);
}

static int wrow_normalize_and_count(work_row_t *r) {
    uint32_t shift = 0u;
    while (shift < SWFEC_MAX_EQ_SPAN && r->coeff[shift] == 0u) shift++;
    if (shift >= SWFEC_MAX_EQ_SPAN) {
        r->used = 0u;
        return 0;
    }
    if (shift > 0u) {
        if (shift > UINT32_MAX - r->fss) {
            r->used = 0u;
            return 0;
        }
        memmove(r->coeff, r->coeff + shift, SWFEC_MAX_EQ_SPAN - shift);
        memset(r->coeff + (SWFEC_MAX_EQ_SPAN - shift), 0, shift);
        r->fss += shift;
    }
    int nz = 0;
    for (uint32_t k = 0; k < SWFEC_MAX_EQ_SPAN; ++k) {
        if (r->coeff[k] != 0u) nz++;
    }
    return nz;
}

static void wrow_eliminate_known(work_row_t *r, uint32_t esi, const uint8_t *sym, uint16_t sym_len, uint16_t max_sym) {
    if (!r->used || esi < r->fss || (esi - r->fss) >= SWFEC_MAX_EQ_SPAN) return;
    uint32_t idx = esi - r->fss;
    uint8_t c = r->coeff[idx];
    if (c == 0u) return;
    if (sym_len > max_sym) sym_len = max_sym;
    if (sym_len > r->sym_len) {
        memset(r->data + r->sym_len, 0, (size_t)(sym_len - r->sym_len));
        r->sym_len = sym_len;
    }
    gf256_vec_fma(r->data, sym, c, sym_len);
    r->coeff[idx] = 0u;
}

static int wrow_fma(work_row_t *dst, const work_row_t *src, uint8_t factor) {
    if (factor == 0u) return 0;
    uint32_t new_fss = (dst->fss < src->fss) ? dst->fss : src->fss;
    uint32_t dst_end = dst->fss;
    uint32_t src_end = src->fss;
    for (uint32_t k = 0; k < SWFEC_MAX_EQ_SPAN; ++k) {
        if (dst->coeff[k] != 0u && k <= UINT32_MAX - dst->fss) dst_end = dst->fss + k;
        if (src->coeff[k] != 0u && k <= UINT32_MAX - src->fss) src_end = src->fss + k;
    }
    uint32_t max_end = (dst_end > src_end) ? dst_end : src_end;
    if (max_end - new_fss >= SWFEC_MAX_EQ_SPAN) return -1;

    uint8_t new_coeff[SWFEC_MAX_EQ_SPAN];
    memset(new_coeff, 0, sizeof(new_coeff));
    for (uint32_t k = 0; k < SWFEC_MAX_EQ_SPAN; ++k) {
        if (dst->coeff[k] != 0u && k <= UINT32_MAX - dst->fss) {
            new_coeff[(dst->fss + k) - new_fss] ^= dst->coeff[k];
        }
        if (src->coeff[k] != 0u && k <= UINT32_MAX - src->fss) {
            new_coeff[(src->fss + k) - new_fss] ^= gf256_mul(factor, src->coeff[k]);
        }
    }
    dst->fss = new_fss;
    memcpy(dst->coeff, new_coeff, sizeof(new_coeff));
    if (src->sym_len > dst->sym_len) {
        memset(dst->data + dst->sym_len, 0, (size_t)(src->sym_len - dst->sym_len));
        dst->sym_len = src->sym_len;
    }
    gf256_vec_fma(dst->data, src->data, factor, src->sym_len);
    return 0;
}

static void retire_missing_up_to(swfec_dec_bucket_t *b, swfec_stats_t *stats, uint32_t new_base) {
    if (!b->started) {
        b->started = 1u;
        b->win_base_esi = new_base;
        b->contig_next_esi = new_base;
        return;
    }
    if (new_base <= b->win_base_esi) return;
    uint32_t gap = new_base - b->win_base_esi;
    uint32_t start = b->win_base_esi;
    if (gap > 256u) {
        uint32_t cap = new_base - 256u;
        uint32_t bulk = (b->max_seen_esi < cap)
                            ? ((b->max_seen_esi >= b->win_base_esi) ? (b->max_seen_esi - b->win_base_esi + 1u) : 0u)
                            : (gap - 256u);
        stats->expired_unrecovered += bulk;
        stats->loss_events += bulk;
        start = cap;
    }
    for (uint32_t esi = start; esi < new_base; ++esi) {
        if (esi <= b->max_seen_esi && !bitmap_is_set(b->deliv_started, b->deliv_max_esi, b->deliv_bits, esi)) {
            stats->expired_unrecovered++;
            stats->loss_events++;
        }
    }
    b->win_base_esi = new_base;
    bucket_advance_contig(b);
}

static void tick_bucket(swfec_dec_bucket_t *b, int is_small, swfec_stats_t *stats, uint64_t expiry_ms, uint64_t now_ms) {
    if (!b->started) return;

    /* 1. Hard retirement of missing ESIs strictly > 120 behind max_seen_esi (guarantees distinct y_j = esi & 0x7F). */
    uint32_t hard_base = (b->max_seen_esi > SWFEC_HARD_RETIRE_SPAN)
                             ? (b->max_seen_esi - SWFEC_HARD_RETIRE_SPAN)
                             : 0u;
    if (hard_base > b->win_base_esi) {
        retire_missing_up_to(b, stats, hard_base);
    }

    /* 2. Per-row expiry: drop ONLY rows older than expiry_ms OR referencing hard-retired ESIs.
     *    NEVER wipe younger active pivot rows! */
    uint32_t min_active_fss = UINT32_MAX;
    int any_active = 0;
    if (b->active_rows > 0u) {
        for (uint32_t i = 0; i < b->max_rows; ++i) {
            uint8_t *r = row_at(b->rows, b->row_stride, i);
            if (!(*row_used_p(r, is_small))) continue;
            uint32_t rfss = *row_fss_p(r, is_small);
            uint64_t rts = *row_ts_p(r, is_small);
            int expired = (now_ms > rts && (now_ms - rts) > expiry_ms);
            int below_hard = (rfss < b->win_base_esi);
            if (expired || below_hard) {
                bucket_clear_row(b, is_small, i);
                continue;
            }
            any_active = 1;
            if (rfss < min_active_fss) min_active_fss = rfss;
        }
    }

    /* 3. Advance win_base_esi safely only up to min_active_fss (or hard_base / idle bucket expiry when no active rows remain). */
    if (any_active) {
        if (min_active_fss > b->win_base_esi && min_active_fss <= hard_base) {
            retire_missing_up_to(b, stats, min_active_fss);
        }
    } else if (b->last_rx_ms > 0ULL && now_ms > b->last_rx_ms && (now_ms - b->last_rx_ms) > expiry_ms && b->max_seen_esi < UINT32_MAX) {
        retire_missing_up_to(b, stats, b->max_seen_esi + 1u);
    } else if (hard_base > b->win_base_esi) {
        retire_missing_up_to(b, stats, hard_base);
    }
}

void swfec_decoder_tick(swfec_decoder_t *dec, uint64_t now_ms) {
    if (!dec) return;
    tick_bucket(&dec->small_b, 1, &dec->stats, dec->expiry_ms, now_ms);
    tick_bucket(&dec->large_b, 0, &dec->stats, dec->expiry_ms, now_ms);
}

static int try_deliver_wrow(
    swfec_dec_bucket_t *b,
    int is_small,
    swfec_stats_t *stats,
    const work_row_t *r,
    uint64_t now_ms,
    swfec_deliver_fn deliver_cb,
    void *ctx,
    uint32_t *solved_esi_out
) {
    uint32_t solved_esi = r->fss;
    if (bitmap_is_set(b->deliv_started, b->deliv_max_esi, b->deliv_bits, solved_esi)) {
        return 0;
    }
    uint16_t slen = r->sym_len;
    if (slen < SWFEC_CODED_PREFIX || slen > b->max_sym_len) {
        stats->malformed++;
        return 0;
    }
    uint8_t inv = gf256_inv(r->coeff[0]);
    uint8_t tmp[SWFEC_LARGE_SLOT_BUF];
    memcpy(tmp, r->data, slen);
    if (inv != 1u) gf256_vec_scale(tmp, inv, slen);

    uint16_t orig_len = get_be16(tmp);
    uint16_t max_pay = is_small ? SWFEC_SMALL_MAX_PAYLOAD : SWFEC_MAX_CODED_PAYLOAD;
    if (orig_len > max_pay || (uint32_t)SWFEC_CODED_PREFIX + orig_len > slen) {
        stats->malformed++;
        return 0;
    }
    store_coded_sym(b->hist, b->ring_slots, b->slot_stride, is_small,
                    solved_esi, tmp, (uint16_t)(SWFEC_CODED_PREFIX + orig_len), now_ms);
    bitmap_mark(&b->deliv_started, &b->deliv_max_esi, b->deliv_bits, solved_esi);
    bucket_advance_contig(b);
    stats->delivered++;
    stats->recovered++;
    if (deliver_cb) {
        deliver_cb(tmp + SWFEC_CODED_PREFIX, orig_len, ctx);
    }
    if (solved_esi_out) *solved_esi_out = solved_esi;
    return 1;
}

static void solve_rref_bucket(
    swfec_dec_bucket_t *b,
    int is_small,
    swfec_stats_t *stats,
    const work_row_t *init_row,
    int has_init_known,
    uint32_t init_known_esi,
    uint64_t now_ms,
    swfec_deliver_fn deliver_cb,
    void *ctx
) {
    enum { KQ_CAP = 128u, RQ_CAP = 48u };
    uint32_t known_q[KQ_CAP];
    uint32_t k_head = 0u, k_tail = 0u, k_count = 0u;
    work_row_t row_q[RQ_CAP];
    uint32_t r_head = 0u, r_tail = 0u, r_count = 0u;

    if (has_init_known) {
        known_q[k_tail] = init_known_esi;
        k_tail = (k_tail + 1u) % KQ_CAP;
        k_count++;
    }
    if (init_row) {
        row_q[r_tail] = *init_row;
        r_tail = (r_tail + 1u) % RQ_CAP;
        r_count++;
    }

    uint32_t guard = 0u;
    while ((k_count > 0u || r_count > 0u) && guard < 512u) {
        guard++;
        if (k_count > 0u) {
            uint32_t kesi = known_q[k_head];
            k_head = (k_head + 1u) % KQ_CAP;
            k_count--;
            uint16_t klen = 0u;
            const uint8_t *kdata = find_coded_sym(b->hist, b->ring_slots, b->slot_stride, is_small, kesi, &klen);
            if (!kdata) continue;

            for (uint32_t i = 0; i < b->max_rows; ++i) {
                uint8_t *raw_r = row_at(b->rows, b->row_stride, i);
                if (!(*row_used_p(raw_r, is_small))) continue;
                work_row_t r;
                load_work_row(&r, b, is_small, i);
                uint32_t old_fss = r.fss;
                wrow_eliminate_known(&r, kesi, kdata, klen, b->max_sym_len);
                int nz = wrow_normalize_and_count(&r);
                if (nz == 0) {
                    bucket_clear_row(b, is_small, i);
                    continue;
                }
                if (nz == 1) {
                    bucket_clear_row(b, is_small, i);
                    uint32_t solved_esi = 0u;
                    if (try_deliver_wrow(b, is_small, stats, &r, now_ms, deliver_cb, ctx, &solved_esi) && k_count < KQ_CAP) {
                        known_q[k_tail] = solved_esi;
                        k_tail = (k_tail + 1u) % KQ_CAP;
                        k_count++;
                    }
                    continue;
                }
                if (r.fss != old_fss) {
                    /* Preserve original creation timestamp so shifted rows still expire on schedule. */
                    bucket_clear_row(b, is_small, i);
                    if (r_count < RQ_CAP) {
                        row_q[r_tail] = r;
                        r_tail = (r_tail + 1u) % RQ_CAP;
                        r_count++;
                    }
                } else {
                    store_work_row(b, is_small, i, &r);
                    if (stats && nz >= 1) {
                        stats->dec_sum_row_cols += (uint64_t)nz;
                        stats->dec_row_col_samples++;
                        if ((uint64_t)nz > stats->dec_max_active_cols) stats->dec_max_active_cols = (uint64_t)nz;
                    }
                }
            }
            continue;
        }

        work_row_t cand = row_q[r_head];
        r_head = (r_head + 1u) % RQ_CAP;
        r_count--;

        int unusable = 0;
        for (uint32_t k = 0; k < SWFEC_MAX_EQ_SPAN; ++k) {
            if (cand.coeff[k] == 0u) continue;
            if (k > UINT32_MAX - cand.fss) {
                unusable = 1;
                break;
            }
            uint32_t esi = cand.fss + k;
            uint16_t klen = 0u;
            const uint8_t *kdata = find_coded_sym(b->hist, b->ring_slots, b->slot_stride, is_small, esi, &klen);
            if (kdata) {
                wrow_eliminate_known(&cand, esi, kdata, klen, b->max_sym_len);
            } else if (bitmap_is_set(b->deliv_started, b->deliv_max_esi, b->deliv_bits, esi) || esi < b->win_base_esi) {
                unusable = 1;
                break;
            }
        }
        if (unusable) continue;

        int nz = wrow_normalize_and_count(&cand);
        if (nz == 0) continue;

        int span_fail = 0;
        for (uint32_t iter = 0; iter < b->max_rows && nz >= 2; ++iter) {
            int matched = 0;
            for (uint32_t i = 0; i < b->max_rows; ++i) {
                uint8_t *raw_p = row_at(b->rows, b->row_stride, i);
                if (!(*row_used_p(raw_p, is_small))) continue;
                uint32_t pfss = *row_fss_p(raw_p, is_small);
                if (pfss < cand.fss || (pfss - cand.fss) >= SWFEC_MAX_EQ_SPAN) continue;
                uint8_t c_at_p = cand.coeff[pfss - cand.fss];
                if (c_at_p == 0u) continue;
                work_row_t p;
                load_work_row(&p, b, is_small, i);
                uint8_t factor = gf256_mul(c_at_p, gf256_inv(p.coeff[0]));
                if (wrow_fma(&cand, &p, factor) != 0) {
                    span_fail = 1;
                    break;
                }
                if (p.created_ms > 0ULL && (cand.created_ms == 0ULL || p.created_ms < cand.created_ms)) {
                    cand.created_ms = p.created_ms;
                }
                nz = wrow_normalize_and_count(&cand);
                matched = 1;
                break;
            }
            if (span_fail || !matched || nz == 0) break;
        }
        if (span_fail || nz == 0) continue;

        if (nz == 1) {
            uint32_t solved_esi = 0u;
            if (try_deliver_wrow(b, is_small, stats, &cand, now_ms, deliver_cb, ctx, &solved_esi) && k_count < KQ_CAP) {
                known_q[k_tail] = solved_esi;
                k_tail = (k_tail + 1u) % KQ_CAP;
                k_count++;
            }
            continue;
        }

        uint8_t lead_inv = gf256_inv(cand.coeff[0]);
        if (lead_inv != 1u) {
            for (uint32_t k = 0; k < SWFEC_MAX_EQ_SPAN; ++k) cand.coeff[k] = gf256_mul(cand.coeff[k], lead_inv);
            gf256_vec_scale(cand.data, lead_inv, cand.sym_len);
        }

        int free_idx = -1;
        uint32_t oldest_idx = 0u;
        uint32_t oldest_fss = UINT32_MAX;
        for (uint32_t i = 0; i < b->max_rows; ++i) {
            uint8_t *raw_r = row_at(b->rows, b->row_stride, i);
            if (!(*row_used_p(raw_r, is_small))) {
                free_idx = (int)i;
                break;
            }
            uint32_t rfss = *row_fss_p(raw_r, is_small);
            if (rfss < oldest_fss) {
                oldest_fss = rfss;
                oldest_idx = i;
            }
        }
        if (free_idx < 0) free_idx = (int)oldest_idx;
        cand.used = 1u;
        if (cand.created_ms == 0ULL) cand.created_ms = now_ms;
        store_work_row(b, is_small, (uint32_t)free_idx, &cand);
        if (stats && nz >= 1) {
            stats->dec_sum_row_cols += (uint64_t)nz;
            stats->dec_row_col_samples++;
            if ((uint64_t)nz > stats->dec_max_active_cols) stats->dec_max_active_cols = (uint64_t)nz;
        }

        for (uint32_t i = 0; i < b->max_rows; ++i) {
            if ((int)i == free_idx) continue;
            uint8_t *raw_q = row_at(b->rows, b->row_stride, i);
            if (!(*row_used_p(raw_q, is_small))) continue;
            uint32_t qfss = *row_fss_p(raw_q, is_small);
            if (cand.fss < qfss || (cand.fss - qfss) >= SWFEC_MAX_EQ_SPAN) continue;
            uint8_t *qcoeff = row_coeff_p(raw_q, is_small);
            uint8_t q_c = qcoeff[cand.fss - qfss];
            if (q_c == 0u) continue;
            work_row_t q;
            load_work_row(&q, b, is_small, i);
            uint32_t old_qfss = q.fss;
            if (wrow_fma(&q, &cand, q_c) != 0) continue;
            if (cand.created_ms > 0ULL && (q.created_ms == 0ULL || cand.created_ms < q.created_ms)) {
                q.created_ms = cand.created_ms;
            }
            int q_nz = wrow_normalize_and_count(&q);
            if (q_nz == 0) {
                bucket_clear_row(b, is_small, i);
            } else if (q_nz == 1) {
                bucket_clear_row(b, is_small, i);
                uint32_t solved_esi = 0u;
                if (try_deliver_wrow(b, is_small, stats, &q, now_ms, deliver_cb, ctx, &solved_esi) && k_count < KQ_CAP) {
                    known_q[k_tail] = solved_esi;
                    k_tail = (k_tail + 1u) % KQ_CAP;
                    k_count++;
                }
            } else if (q.fss != old_qfss) {
                bucket_clear_row(b, is_small, i);
                if (r_count < RQ_CAP) {
                    row_q[r_tail] = q;
                    r_tail = (r_tail + 1u) % RQ_CAP;
                    r_count++;
                }
            } else {
                store_work_row(b, is_small, i, &q);
                if (stats && q_nz >= 1) {
                    stats->dec_sum_row_cols += (uint64_t)q_nz;
                    stats->dec_row_col_samples++;
                    if ((uint64_t)q_nz > stats->dec_max_active_cols) stats->dec_max_active_cols = (uint64_t)q_nz;
                }
            }
        }
    }
}

static void reset_single_bucket(swfec_dec_bucket_t *b, int is_small, void *hist, void *rows, uint32_t esi) {
    b->started = 1u;
    b->win_base_esi = esi;
    b->max_seen_esi = esi;
    b->active_rows = 0u;
    b->contig_next_esi = esi;
    b->deliv_started = 0u;
    b->deliv_max_esi = 0u;
    b->resync_streak = 0u;
    b->last_rx_ms = 0ULL;
    memset(b->deliv_bits, 0, sizeof(b->deliv_bits));
    b->raw_started = 0u;
    b->raw_max_esi = b->raw_checked_esi = 0u;
    memset(b->raw_bits, 0, sizeof(b->raw_bits));
    b->reo_until_ms = 0ULL;
    memset(b->rep_seen_used, 0, sizeof(b->rep_seen_used));
    b->rep_seen_idx = 0u;
    b->last_src_rx_ms = 0ULL;
    b->last_src_esi = 0u;
    b->last_src_esi_ok = 0u;
    memset(b->iat_ring_ms, 0, sizeof(b->iat_ring_ms));
    b->iat_ring_idx = 0u;
    b->iat_ring_cnt = 0u;
    b->steady_cnt = 0u;
    b->peak_iat_ratio_q8 = 0u;
    b->peak_iat_ts_ms = 0ULL;
    if (is_small) {
        memset(hist, 0, sizeof(swfec_small_slot_t) * SWFEC_RING_SLOTS);
        memset(rows, 0, sizeof(swfec_small_row_t) * SWFEC_MAX_ROWS_SMALL);
    } else {
        memset(hist, 0, sizeof(swfec_large_slot_t) * SWFEC_RING_SLOTS);
        memset(rows, 0, sizeof(swfec_large_row_t) * SWFEC_MAX_ROWS_LARGE);
    }
}

static int dec_sid_is_retired(const swfec_decoder_t *dec, uint32_t sid) {
    return swfec_sid_ring_contains(&dec->retired_ring, sid);
}

static void dec_record_retired_sid(swfec_decoder_t *dec, uint32_t sid) {
    swfec_sid_ring_record(&dec->retired_ring, sid);
}

static void dec_small_track_iat(swfec_dec_bucket_t *b, uint32_t esi, uint64_t now_ms, uint64_t prev_any_src_rx_ms) {
    int contig = (b->last_src_esi_ok && esi == b->last_src_esi + 1u);
    b->last_src_esi = esi;
    b->last_src_esi_ok = 1u;
    if (b->last_src_rx_ms == 0ULL || now_ms < b->last_src_rx_ms) {
        b->last_src_rx_ms = now_ms;
        return;
    }
    uint64_t dt = now_ms - b->last_src_rx_ms;
    b->last_src_rx_ms = now_ms;
    /* Require contiguous Small ESI AND full-link stall (no Large pkt arrived in between)
     * so 321..739B packets routed to large_b never trigger false pre-fade on calm links. */
    if (!contig) {
        return;
    }
    if (dt > 100ULL) {
        b->steady_cnt = 0u;
        return;
    }
    int link_stalled = (prev_any_src_rx_ms > 0ULL && now_ms >= prev_any_src_rx_ms &&
                        (now_ms - prev_any_src_rx_ms) >= 35ULL);
    if (link_stalled && b->steady_cnt >= 8u && dt >= 35ULL && dt <= 120ULL && b->iat_ring_cnt >= 8u) {
        uint16_t tmp[SWFEC_IAT_RING_CAP];
        uint8_t cnt = b->iat_ring_cnt;
        for (uint8_t i = 0; i < cnt; ++i) tmp[i] = b->iat_ring_ms[i];
        for (uint8_t i = 1; i < cnt; ++i) {
            uint16_t key = tmp[i];
            int j = (int)i - 1;
            while (j >= 0 && tmp[j] > key) {
                tmp[j + 1] = tmp[j];
                j--;
            }
            tmp[j + 1] = key;
        }
        uint16_t med = tmp[cnt / 2u];
        if (med >= 5u && med <= 35u) {
            uint32_t ratio_q8 = (uint32_t)((dt * 256ULL) / (uint64_t)med);
            if (ratio_q8 >= 896u) {
                if (ratio_q8 > 65535u) ratio_q8 = 65535u;
                b->peak_iat_ratio_q8 = (uint16_t)ratio_q8;
                b->peak_iat_ts_ms = now_ms;
            }
        }
    }
    if (dt >= 2ULL && dt <= 45ULL) {
        b->iat_ring_ms[b->iat_ring_idx] = (uint16_t)dt;
        b->iat_ring_idx = (uint8_t)((b->iat_ring_idx + 1u) % SWFEC_IAT_RING_CAP);
        if (b->iat_ring_cnt < SWFEC_IAT_RING_CAP) b->iat_ring_cnt++;
        if (b->steady_cnt < 32u) b->steady_cnt++;
    }
}

/* Unified session-epoch guard for all 4 packet types.
 * Returns 1 if packet belongs to (or validly switches) active session, 0 to drop silently, -1 if malformed. */
static int dec_check_session(swfec_decoder_t *dec, const swfec_hdr_info_t *h, uint64_t now_ms, owd_tracker_t *owd_opt) {
    if (h->session_id == 0u) {
        dec->stats.malformed++;
        return -1;
    }
    if (!dec->has_session) {
        if (dec_sid_is_retired(dec, h->session_id)) {
            if (h->type != PKT_OWD_BEACON) dec->stats.rx_dup_dropped++;
            return 0;
        }
        dec->has_session = 1u;
        dec->active_session_id = h->session_id;
        return 1;
    }
    if (h->session_id == dec->active_session_id) {
        return 1;
    }
    /* Different session_id while active: reject retired sids, disallow PKT_REPAIR switches, and require idle_reset. */
    if (dec_sid_is_retired(dec, h->session_id) || h->type == PKT_REPAIR) {
        if (h->type != PKT_OWD_BEACON) dec->stats.rx_dup_dropped++;
        return 0;
    }
    int idle_reset = (dec->last_rx_ms > 0ULL && now_ms >= dec->last_rx_ms &&
                      (now_ms - dec->last_rx_ms) >= SWFEC_SESSION_IDLE_RESET_MS);
    if (!idle_reset) {
        if (h->type != PKT_OWD_BEACON) dec->stats.rx_dup_dropped++;
        return 0;
    }
    dec_record_retired_sid(dec, dec->active_session_id);
    swfec_decoder_reset_stream(dec, owd_opt);
    dec->has_session = 1u;
    dec->active_session_id = h->session_id;
    return 1;
}

int swfec_decode_packet(
    swfec_decoder_t *dec,
    const uint8_t *wire,
    size_t wire_len,
    uint64_t now_ms,
    swfec_deliver_fn deliver_cb,
    void *ctx,
    owd_tracker_t *owd_opt,
    uint64_t rx_us,
    int *accepted_out,
    swfec_hdr_info_t *hdr_out
) {
    if (accepted_out) *accepted_out = 0;
    if (!dec || !wire) return -1;

    swfec_hdr_info_t h;
    if (swfec_auth_and_parse(dec->k_mask, dec->k_mac, wire, wire_len, &h) != 0) {
        dec->stats.auth_errors++;
        return -1;
    }
    if (hdr_out) *hdr_out = h;
    int sres = dec_check_session(dec, &h, now_ms, owd_opt);
    if (sres <= 0) return sres;
    const uint8_t *body = wire + SWFEC_HDR_SIZE;

    /* 1. OWD Beacon: monotonic check runs strictly after unified session-epoch guard/reset. */
    if (h.type == PKT_OWD_BEACON) {
        if (dec->beacon_started && dec->beacon_session_id == h.session_id) {
            if (h.u32_a <= dec->beacon_max_seq) return 0;
            dec->beacon_max_seq = h.u32_a;
        } else {
            dec->beacon_started = 1u;
            dec->beacon_session_id = h.session_id;
            dec->beacon_max_seq = h.u32_a;
        }
        dec->last_peer_mode = h.mode;
        dec->last_peer_w = clamp_w(h.u8_b);
        dec->peer_echo_owd_delta_us = get_be32(body + 8);
        dec->peer_rx_loss_events = get_be32(body + 12);
        if (h.body_len == SWFEC_BEACON_V3_SIZE) {
            dec->peer_has_ext = 1u;
            dec->peer_has_v3 = 1u;
            dec->peer_s_base = get_be32(body + 16);
            dec->peer_s_gap = get_be16(body + 20);
            dec->peer_s_raw = get_be16(body + 22);
            dec->peer_l_base = get_be32(body + 24);
            dec->peer_l_gap = get_be16(body + 28);
            dec->peer_l_raw = get_be16(body + 30);
            dec->peer_s_sack_base = get_be32(body + 32);
            dec->peer_s_sack_mask = get_be64(body + 36);
            dec->peer_l_sack_base = get_be32(body + 44);
            dec->peer_l_sack_mask = get_be64(body + 48);
            dec->peer_small_iat_ratio_q8 = get_be16(body + 56);
            dec->peer_v3_flags = get_be16(body + 58);
        } else if (h.body_len == SWFEC_BEACON_EXT_SIZE) {
            dec->peer_has_ext = 1u;
            dec->peer_has_v3 = 0u;
            dec->peer_s_base = get_be32(body + 16);
            dec->peer_s_gap = get_be16(body + 20);
            dec->peer_s_raw = get_be16(body + 22);
            dec->peer_l_base = get_be32(body + 24);
            dec->peer_l_gap = get_be16(body + 28);
            dec->peer_l_raw = get_be16(body + 30);
            dec->peer_s_sack_base = dec->peer_l_sack_base = 0u;
            dec->peer_s_sack_mask = dec->peer_l_sack_mask = 0ULL;
            dec->peer_small_iat_ratio_q8 = 0u;
            dec->peer_v3_flags = 0u;
        } else {
            dec->peer_has_ext = 0u;
            dec->peer_has_v3 = 0u;
            dec->peer_s_sack_base = dec->peer_l_sack_base = 0u;
            dec->peer_s_sack_mask = dec->peer_l_sack_mask = 0ULL;
            dec->peer_small_iat_ratio_q8 = 0u;
            dec->peer_v3_flags = 0u;
        }
        if (owd_opt) {
            owd_tracker_add(owd_opt, get_be64(body), rx_us);
        }
        dec->last_rx_ms = now_ms;
        if (accepted_out) *accepted_out = 1;
        return 0;
    }

    if (h.type == PKT_PASSTHROUGH) {
        if (bitmap_is_set(dec->pt_started, dec->pt_max_seq, dec->pt_bits, h.u32_a)) {
            dec->stats.rx_dup_dropped++;
            return 0;
        }
        bitmap_mark(&dec->pt_started, &dec->pt_max_seq, dec->pt_bits, h.u32_a);
        dec->last_rx_ms = now_ms;
        if (accepted_out) *accepted_out = 1;
        dec->stats.delivered++;
        if (deliver_cb) deliver_cb(body, h.body_len, ctx);
        return 0;
    }

    int is_small = (h.bucket_id == SWFEC_BUCKET_SMALL);
    swfec_dec_bucket_t *b = is_small ? &dec->small_b : &dec->large_b;
    uint32_t max_pay = is_small ? SWFEC_SMALL_MAX_PAYLOAD : SWFEC_MAX_CODED_PAYLOAD;

    if (h.type == PKT_SOURCE) {
        if (h.body_len > max_pay) {
            dec->stats.malformed++;
            return -1;
        }
        uint32_t esi = h.u32_a;
        /* O(1) in-order fast-path: no active RREF rows and sequential continuity with no holes. */
        if (!dec->fastpath_disabled && b->started && b->active_rows == 0u && b->deliv_started &&
            b->max_seen_esi < UINT32_MAX && b->contig_next_esi == b->max_seen_esi + 1u &&
            b->deliv_max_esi == b->max_seen_esi && esi == b->max_seen_esi + 1u) {
            b->resync_streak = 0u;
            dec->last_peer_mode = h.mode;
            dec->last_peer_w = clamp_w(h.u8_b);
            dec->stats.rx_src++;
            if (b->last_rx_ms > 0ULL && now_ms > b->last_rx_ms && (now_ms - b->last_rx_ms) > dec->expiry_ms) {
                b->win_base_esi = esi;
            }
            b->max_seen_esi = esi;
            if ((b->max_seen_esi - b->win_base_esi) > SWFEC_HARD_RETIRE_SPAN) {
                b->win_base_esi = b->max_seen_esi - SWFEC_HARD_RETIRE_SPAN;
            }
            if (h.u8_c == 0u) {
                if (!b->raw_started) b->raw_checked_esi = esi;
                bitmap_mark(&b->raw_started, &b->raw_max_esi, b->raw_bits, esi);
                uint32_t rg = (now_ms < b->reo_until_ms) ? 3u : 1u;
                if ((uint64_t)b->raw_max_esi + 1ULL >= (uint64_t)rg) {
                    uint32_t lim = (uint32_t)(((uint64_t)b->raw_max_esi + 1ULL) - (uint64_t)rg);
                    if (b->raw_checked_esi < b->win_base_esi) b->raw_checked_esi = b->win_base_esi;
                    if (lim > b->raw_checked_esi && (lim - b->raw_checked_esi) > 64u) {
                        uint32_t skip = (lim - b->raw_checked_esi) - 64u;
                        b->raw_loss_cnt += skip;
                        b->raw_checked_esi += skip;
                    }
                    while (b->raw_checked_esi < lim) {
                        if (!bitmap_is_set(b->raw_started, b->raw_max_esi, b->raw_bits, b->raw_checked_esi)) {
                            b->raw_loss_cnt++;
                        }
                        b->raw_checked_esi++;
                    }
                }
            }
            {
                uint64_t prev_any = dec->last_any_src_rx_ms;
                dec->last_any_src_rx_ms = now_ms;
                if (is_small) dec_small_track_iat(b, esi, now_ms, prev_any);
            }
            b->last_rx_ms = now_ms;
            dec->last_rx_ms = now_ms;
            if (accepted_out) *accepted_out = 1;
            store_source_payload(b->hist, b->ring_slots, b->slot_stride, is_small,
                                 esi, body, (uint16_t)h.body_len, now_ms);
            b->deliv_bits[3] = (b->deliv_bits[3] << 1u) | (b->deliv_bits[2] >> 63u);
            b->deliv_bits[2] = (b->deliv_bits[2] << 1u) | (b->deliv_bits[1] >> 63u);
            b->deliv_bits[1] = (b->deliv_bits[1] << 1u) | (b->deliv_bits[0] >> 63u);
            b->deliv_bits[0] = (b->deliv_bits[0] << 1u) | 1ULL;
            b->deliv_max_esi = esi;
            if (esi < UINT32_MAX) b->contig_next_esi = esi + 1u;
            dec->stats.delivered++;
            dec->fastpath_inorder_hits++;
            if (deliver_cb) deliver_cb(body, h.body_len, ctx);
            return 0;
        }
        /* Authenticated same-session >4096 ESI resync (idle >=1.5s OR 3 consecutive MAC-valid packets). */
        if (b->started && esi > b->max_seen_esi && (esi - b->max_seen_esi) > SWFEC_MAX_ESI_JUMP) {
            int idle_ok = (dec->last_rx_ms > 0ULL && now_ms >= dec->last_rx_ms &&
                           (now_ms - dec->last_rx_ms) >= SWFEC_SESSION_IDLE_RESET_MS);
            b->resync_streak++;
            if (idle_ok || b->resync_streak >= SWFEC_RESYNC_STREAK_REQ) {
                reset_single_bucket(b, is_small, b->hist, b->rows, esi);
                dec->stats.resync_count++;
            } else {
                dec->stats.malformed++;
                return -1;
            }
        } else {
            b->resync_streak = 0u;
        }
        dec->last_peer_mode = h.mode;
        dec->last_peer_w = clamp_w(h.u8_b);
        dec->stats.rx_src++;
        if (b->started && b->last_rx_ms > 0ULL && now_ms > b->last_rx_ms && (now_ms - b->last_rx_ms) > dec->expiry_ms) {
            tick_bucket(b, is_small, &dec->stats, dec->expiry_ms, now_ms);
        }
        if (!b->started) {
            uint32_t init_w = clamp_w(h.u8_b);
            b->started = 1u;
            b->win_base_esi = (esi < init_w) ? 0u : esi;
            b->contig_next_esi = b->win_base_esi;
            b->max_seen_esi = esi;
        } else if (esi > b->max_seen_esi) {
            b->max_seen_esi = esi;
            if ((b->max_seen_esi - b->win_base_esi) > SWFEC_HARD_RETIRE_SPAN) {
                retire_missing_up_to(b, &dec->stats, b->max_seen_esi - SWFEC_HARD_RETIRE_SPAN);
            }
        }
        if (bitmap_is_set(b->deliv_started, b->deliv_max_esi, b->deliv_bits, esi)) {
            dec->stats.rx_dup_dropped++;
            return 0;
        }
        if (h.u8_c == 0u && b->raw_started && esi < b->raw_max_esi) {
            b->reo_until_ms = now_ms + 2000ULL;
        }
        if (h.u8_c == 0u) {
            if (!b->raw_started) b->raw_checked_esi = esi;
            bitmap_mark(&b->raw_started, &b->raw_max_esi, b->raw_bits, esi);
            uint32_t rg = (now_ms < b->reo_until_ms) ? 3u : 1u;
            if ((uint64_t)b->raw_max_esi + 1ULL >= (uint64_t)rg) {
                uint32_t lim = (uint32_t)(((uint64_t)b->raw_max_esi + 1ULL) - (uint64_t)rg);
                if (b->raw_checked_esi < b->win_base_esi) b->raw_checked_esi = b->win_base_esi;
                if (lim > b->raw_checked_esi && (lim - b->raw_checked_esi) > 64u) {
                    uint32_t skip = (lim - b->raw_checked_esi) - 64u;
                    b->raw_loss_cnt += skip;
                    b->raw_checked_esi += skip;
                }
                while (b->raw_checked_esi < lim) {
                    if (!bitmap_is_set(b->raw_started, b->raw_max_esi, b->raw_bits, b->raw_checked_esi)) {
                        b->raw_loss_cnt++;
                    }
                    b->raw_checked_esi++;
                }
            }
        }
        {
            uint64_t prev_any = dec->last_any_src_rx_ms;
            dec->last_any_src_rx_ms = now_ms;
            if (is_small) dec_small_track_iat(b, esi, now_ms, prev_any);
        }
        b->last_rx_ms = now_ms;
        dec->last_rx_ms = now_ms;
        if (accepted_out) *accepted_out = 1;

        store_source_payload(b->hist, b->ring_slots, b->slot_stride, is_small,
                             esi, body, (uint16_t)h.body_len, now_ms);
        bitmap_mark(&b->deliv_started, &b->deliv_max_esi, b->deliv_bits, esi);
        bucket_advance_contig(b);
        dec->stats.delivered++;
        if (deliver_cb) deliver_cb(body, h.body_len, ctx);
        if (dec->fastpath_disabled) {
            solve_rref_bucket(b, is_small, &dec->stats, NULL, 1, esi, now_ms, deliver_cb, ctx);
            tick_bucket(b, is_small, &dec->stats, dec->expiry_ms, now_ms);
        } else if (b->active_rows > 0u) {
            if (bucket_any_row_has_esi(b, is_small, esi)) {
                solve_rref_bucket(b, is_small, &dec->stats, NULL, 1, esi, now_ms, deliver_cb, ctx);
            }
            if (b->active_rows > 0u) {
                tick_bucket(b, is_small, &dec->stats, dec->expiry_ms, now_ms);
            }
        }
        return 0;
    }

    if (h.type == PKT_REPAIR) {
        uint32_t fss = h.u32_a;
        uint32_t win_len = h.u8_b;
        uint8_t repair_id = h.u8_c;
        uint32_t end_esi = fss + (win_len - 1u);
        if (b->started && end_esi < b->win_base_esi) {
            return 0;
        }
        for (uint32_t ri = 0; ri < SWFEC_REPAIR_DEDUP_SLOTS; ++ri) {
            if (b->rep_seen_used[ri] &&
                b->rep_seen_fss[ri] == fss &&
                b->rep_seen_wlen[ri] == (uint8_t)win_len &&
                b->rep_seen_rid[ri] == repair_id) {
                dec->stats.rx_dup_dropped++;
                return 0;
            }
        }
        if (b->started && end_esi > b->max_seen_esi && (end_esi - b->max_seen_esi) > SWFEC_MAX_ESI_JUMP) {
            int idle_ok = (dec->last_rx_ms > 0ULL && now_ms >= dec->last_rx_ms &&
                           (now_ms - dec->last_rx_ms) >= SWFEC_SESSION_IDLE_RESET_MS);
            b->resync_streak++;
            if (idle_ok || b->resync_streak >= SWFEC_RESYNC_STREAK_REQ) {
                reset_single_bucket(b, is_small, b->hist, b->rows, fss);
                b->max_seen_esi = end_esi;
                dec->stats.resync_count++;
            } else {
                dec->stats.malformed++;
                return -1;
            }
        } else {
            b->resync_streak = 0u;
        }
        dec->stats.rx_rep++;
        dec->stats.dec_sum_rep_span += (uint64_t)win_len;
        dec->stats.dec_rep_span_samples++;
        if ((uint64_t)win_len > dec->stats.dec_max_rep_span) {
            dec->stats.dec_max_rep_span = (uint64_t)win_len;
        }
        if (b->started && b->last_rx_ms > 0ULL && now_ms > b->last_rx_ms && (now_ms - b->last_rx_ms) > dec->expiry_ms) {
            tick_bucket(b, is_small, &dec->stats, dec->expiry_ms, now_ms);
        }
        if (!b->started) {
            b->started = 1u;
            b->win_base_esi = fss;
            b->contig_next_esi = fss;
            b->max_seen_esi = end_esi;
        } else if (end_esi > b->max_seen_esi) {
            b->max_seen_esi = end_esi;
            if ((b->max_seen_esi - b->win_base_esi) > SWFEC_HARD_RETIRE_SPAN) {
                retire_missing_up_to(b, &dec->stats, b->max_seen_esi - SWFEC_HARD_RETIRE_SPAN);
            }
        }
        if (end_esi < b->win_base_esi) {
            return 0;
        }
        const uint8_t *kptrs[SWFEC_MAX_W];
        uint16_t klens[SWFEC_MAX_W];
        uint32_t missing_cnt = 0u;
        uint32_t missing_esi = 0u;
        int unusable = 0;
        for (uint32_t k = 0; k < win_len; ++k) {
            uint32_t esi = fss + k;
            uint16_t klen = 0u;
            const uint8_t *kdata = find_coded_sym(b->hist, b->ring_slots, b->slot_stride, is_small, esi, &klen);
            if (kdata) {
                kptrs[k] = kdata;
                klens[k] = klen;
            } else {
                kptrs[k] = NULL;
                klens[k] = 0u;
                if (esi < b->win_base_esi || bitmap_is_set(b->deliv_started, b->deliv_max_esi, b->deliv_bits, esi)) {
                    unusable = 1;
                } else {
                    missing_cnt++;
                    missing_esi = esi;
                }
            }
        }
        if (missing_cnt == 0u) {
            return 0;
        }
        b->rep_seen_used[b->rep_seen_idx] = 1u;
        b->rep_seen_fss[b->rep_seen_idx] = fss;
        b->rep_seen_wlen[b->rep_seen_idx] = (uint8_t)win_len;
        b->rep_seen_rid[b->rep_seen_idx] = repair_id;
        b->rep_seen_idx = (uint16_t)((b->rep_seen_idx + 1u) % SWFEC_REPAIR_DEDUP_SLOTS);
        b->last_rx_ms = now_ms;
        dec->last_rx_ms = now_ms;
        if (accepted_out) *accepted_out = 1;

        if (!dec->fastpath_disabled) {
            if (unusable) {
                if (b->active_rows > 0u) {
                    tick_bucket(b, is_small, &dec->stats, dec->expiry_ms, now_ms);
                }
                return 0;
            }
            if (missing_cnt == 1u) {
                uint8_t acc[SWFEC_LARGE_SLOT_BUF];
                uint16_t acc_len = (uint16_t)h.body_len;
                memcpy(acc, body, acc_len);
                for (uint32_t k = 0; k < win_len; ++k) {
                    uint32_t esi = fss + k;
                    if (esi == missing_esi || !kptrs[k]) continue;
                    uint16_t kl = klens[k];
                    if (kl > b->max_sym_len) kl = b->max_sym_len;
                    if (kl > acc_len) {
                        memset(acc + acc_len, 0, (size_t)(kl - acc_len));
                        acc_len = kl;
                    }
                    gf256_vec_fma(acc, kptrs[k], swfec_cauchy_coeff(repair_id, esi), kl);
                }
                int recovered = 0;
                if (acc_len < SWFEC_CODED_PREFIX || acc_len > b->max_sym_len) {
                    dec->stats.malformed++;
                } else {
                    uint8_t inv = gf256_inv(swfec_cauchy_coeff(repair_id, missing_esi));
                    if (inv != 1u) gf256_vec_scale(acc, inv, acc_len);
                    uint16_t orig_len = get_be16(acc);
                    if (orig_len > max_pay || (uint32_t)SWFEC_CODED_PREFIX + orig_len > acc_len) {
                        dec->stats.malformed++;
                    } else {
                        store_coded_sym(b->hist, b->ring_slots, b->slot_stride, is_small,
                                        missing_esi, acc, (uint16_t)(SWFEC_CODED_PREFIX + orig_len), now_ms);
                        bitmap_mark(&b->deliv_started, &b->deliv_max_esi, b->deliv_bits, missing_esi);
                        bucket_advance_contig(b);
                        dec->stats.delivered++;
                        dec->stats.recovered++;
                        dec->fastpath_1hole_hits++;
                        recovered = 1;
                        if (deliver_cb) deliver_cb(acc + SWFEC_CODED_PREFIX, orig_len, ctx);
                    }
                }
                if (b->active_rows > 0u) {
                    if (recovered && bucket_any_row_has_esi(b, is_small, missing_esi)) {
                        solve_rref_bucket(b, is_small, &dec->stats, NULL, 1, missing_esi, now_ms, deliver_cb, ctx);
                    }
                    if (b->active_rows > 0u) {
                        tick_bucket(b, is_small, &dec->stats, dec->expiry_ms, now_ms);
                    }
                }
                return 0;
            }
        }

        work_row_t cand;
        memset(&cand, 0, sizeof(cand));
        cand.used = 1u;
        cand.fss = fss;
        cand.sym_len = (uint16_t)h.body_len;
        cand.created_ms = now_ms;
        memcpy(cand.data, body, h.body_len);
        for (uint32_t k = 0; k < win_len; ++k) {
            cand.coeff[k] = swfec_cauchy_coeff(repair_id, fss + k);
        }
        solve_rref_bucket(b, is_small, &dec->stats, &cand, 0, 0u, now_ms, deliver_cb, ctx);
        tick_bucket(b, is_small, &dec->stats, dec->expiry_ms, now_ms);
        return 0;
    }

    dec->stats.malformed++;
    return -1;
}

/* Clock-drift-safe 90s rolling-window minimum OWD tracker (9 x 10s buckets). */
double owd_tracker_add(owd_tracker_t *owd, uint64_t tx_remote_us, uint64_t rx_local_us) {
    if (!owd) return 0.0;
    uint64_t off_u = rx_local_us - tx_remote_us;
    uint64_t epoch_s = rx_local_us / 1000000ULL;
    uint64_t b_id = epoch_s / SWFEC_OWD_BUCKET_SEC;
    uint32_t slot = (uint32_t)(b_id % SWFEC_OWD_BUCKETS);

    if (!owd->bucket_has[slot] || owd->bucket_epoch_s[slot] != b_id) {
        owd->bucket_has[slot] = 1u;
        owd->bucket_epoch_s[slot] = b_id;
        owd->bucket_min_off[slot] = off_u;
    } else {
        /* Signed modular comparison: update if off_u < current bucket min. */
        int64_t cmp = (int64_t)(off_u - owd->bucket_min_off[slot]);
        if (cmp < 0) owd->bucket_min_off[slot] = off_u;
    }

    uint64_t best_off = off_u;
    int have_best = 0;
    for (uint32_t i = 0; i < SWFEC_OWD_BUCKETS; ++i) {
        if (!owd->bucket_has[i]) continue;
        if (b_id >= owd->bucket_epoch_s[i] && (b_id - owd->bucket_epoch_s[i]) >= SWFEC_OWD_BUCKETS) {
            owd->bucket_has[i] = 0u;
            continue;
        }
        if (!have_best || (int64_t)(owd->bucket_min_off[i] - best_off) < 0) {
            best_off = owd->bucket_min_off[i];
            have_best = 1;
        }
    }

    int64_t diff_s = (int64_t)(off_u - best_off);
    if (diff_s < 0) diff_s = 0;
    double delta_ms = (double)diff_s / 1000.0;
    owd->latest_delta_ms = delta_ms;
    owd->has_sample = 1u;
    owd->samples_ms[owd->write_idx] = delta_ms;
    owd->write_idx = (owd->write_idx + 1u) % SWFEC_OWD_CAP;
    if (owd->count < SWFEC_OWD_CAP) owd->count++;
    return delta_ms;
}

double owd_tracker_latest_ms(const owd_tracker_t *owd) {
    if (!owd || !owd->has_sample) return 0.0;
    return owd->latest_delta_ms;
}

static int cmp_double(const void *a, const void *b) {
    double da = *(const double *)a;
    double db = *(const double *)b;
    return (da > db) - (da < db);
}

void owd_tracker_percentiles(const owd_tracker_t *owd, double *p50_ms, double *p95_ms) {
    if (!owd || owd->count == 0u) {
        if (p50_ms) *p50_ms = 0.0;
        if (p95_ms) *p95_ms = 0.0;
        return;
    }
    double tmp[SWFEC_OWD_CAP];
    memcpy(tmp, owd->samples_ms, owd->count * sizeof(double));
    qsort(tmp, owd->count, sizeof(double), cmp_double);
    uint32_t i50 = (uint32_t)((owd->count - 1u) * 50u / 100u);
    uint32_t i95 = (uint32_t)((owd->count - 1u) * 95u / 100u);
    if (p50_ms) *p50_ms = tmp[i50];
    if (p95_ms) *p95_ms = tmp[i95];
}
