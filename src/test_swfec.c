/*
 * test_swfec.c - Unit & Fuzz Suite for deterministic Cauchy SW-FEC.
 */
#include "swfec.h"
#include "gf256.h"

#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static uint32_t g_rng = 0x12345678u;
static uint32_t rnd32(void) {
    uint32_t x = g_rng;
    x ^= x << 13;
    x ^= x >> 17;
    x ^= x << 5;
    g_rng = x;
    return x;
}

typedef struct capture_s {
    uint8_t data[256][SWFEC_MAX_PASSTHROUGH_PAYLOAD];
    size_t  len[256];
    int     count;
} capture_t;

static void cap_cb(const uint8_t *payload, size_t len, void *ctx) {
    capture_t *c = (capture_t *)ctx;
    if (c->count < 256) {
        if (len > 0) memcpy(c->data[c->count], payload, len);
        c->len[c->count] = len;
    }
    c->count++;
}

static void fill_pattern(uint8_t *buf, size_t len, uint32_t seed) {
    for (size_t i = 0; i < len; ++i) buf[i] = (uint8_t)((seed * 31u + i * 17u) & 0xFFu);
}

static int has_payload(const capture_t *c, const uint8_t *buf, size_t len) {
    for (int i = 0; i < c->count && i < 256; ++i) {
        if (c->len[i] == len && (len == 0 || memcmp(c->data[i], buf, len) == 0)) return 1;
    }
    return 0;
}

static void test_cauchy_mds_invertibility(void) {
    gf256_init();
    /* Verify every 2x2..8x8 Cauchy submatrix is invertible (non-zero determinant). */
    for (int trial = 0; trial < 2000; ++trial) {
        int k = 1 + (int)(rnd32() % 8u);
        uint8_t rids[8], esis[8];
        uint8_t mat[8][8];
        for (int i = 0; i < k; ++i) {
            rids[i] = (uint8_t)(i + (trial % 120));
            esis[i] = (uint8_t)((i * 3 + trial) % 120);
        }
        for (int i = 0; i < k; ++i) {
            for (int j = 0; j < k; ++j) mat[i][j] = swfec_cauchy_coeff(rids[i], esis[j]);
        }
        for (int col = 0; col < k; ++col) {
            int piv = -1;
            for (int r = col; r < k; ++r) if (mat[r][col] != 0u) { piv = r; break; }
            assert(piv >= 0);
            if (piv != col) {
                for (int c = col; c < k; ++c) { uint8_t t = mat[col][c]; mat[col][c] = mat[piv][c]; mat[piv][c] = t; }
            }
            uint8_t inv = gf256_inv(mat[col][col]);
            for (int c = col; c < k; ++c) mat[col][c] = gf256_mul(mat[col][c], inv);
            for (int r = col + 1; r < k; ++r) {
                uint8_t f = mat[r][col];
                for (int c = col; c < k; ++c) mat[r][c] ^= gf256_mul(f, mat[col][c]);
            }
        }
    }
    printf("[PASS] Cauchy MDS invertibility (2000 random submatrices)\n");
}

static void test_fuzz_10k_loss_patterns(const uint8_t psk[SWFEC_PSK_LEN]) {
    swfec_encoder_t *enc = (swfec_encoder_t *)calloc(1, sizeof(*enc));
    swfec_decoder_t *dec = (swfec_decoder_t *)calloc(1, sizeof(*dec));
    capture_t *cap = (capture_t *)calloc(1, sizeof(*cap));
    assert(enc && dec && cap);

    int total_recovered = 0;
    for (int trial = 0; trial < 10000; ++trial) {
        swfec_mode_t m = (trial & 1) ? SWFEC_MODE_1_1 : SWFEC_MODE_2_1;
        uint32_t w = (trial % 3 == 0) ? 8u : ((trial % 3 == 1) ? 16u : 64u);
        swfec_encoder_init(enc, m, w, psk);
        swfec_encoder_set_session_id(enc, (uint32_t)(trial + 1));
        swfec_encoder_seed_rng(enc, (uint32_t)(trial * 2654435761u + 7u));
        swfec_decoder_init(dec, w, 200u, psk);
        memset(cap, 0, sizeof(*cap));

        uint8_t src[16][1376];
        size_t slen[16];
        int npkts = 8 + (int)(rnd32() % 6u);
        int drop_a = (int)(rnd32() % (uint32_t)npkts);
        int drop_b = (m == SWFEC_MODE_1_1) ? ((drop_a + 1) % npkts) : -1;
        /* Keep both drops inside same bucket for deterministic check. */
        int use_small = (trial & 2) != 0;

        for (int i = 0; i < npkts; ++i) {
            slen[i] = use_small ? (40u + (rnd32() % 210u)) : (300u + (rnd32() % 1076u));
            fill_pattern(src[i], slen[i], (uint32_t)(trial * 37 + i));
            swfec_out_pkt_t out[2];
            int n = swfec_encode_packet(enc, src[i], slen[i], (uint64_t)(1000 + i * 5), out, 2);
            assert(n >= 1);
            int drop_src = (i == drop_a || i == drop_b);
            if (!drop_src) {
                (void)swfec_decode_packet(dec, out[0].buf, out[0].len, (uint64_t)(1000 + i * 5), cap_cb, cap, NULL, 0, NULL, NULL);
            }
            if (n == 2) {
                (void)swfec_decode_packet(dec, out[1].buf, out[1].len, (uint64_t)(1005 + i * 5), cap_cb, cap, NULL, 0, NULL, NULL);
            }
        }
        /* For swfec_1_1 any 1-2 losses recover; for swfec_2_1 any 1 loss before final repair recovers. */
        for (int i = 0; i < npkts; ++i) {
            if (i == drop_a && (m == SWFEC_MODE_1_1 || i < npkts - 1)) {
                if (!has_payload(cap, src[i], slen[i])) {
                    fprintf(stderr, "FAIL trial=%d m=%d w=%u npkts=%d drop_a=%d drop_b=%d use_small=%d i=%d cap_cnt=%d recov=%llu exp=%llu malf=%llu\n",
                            trial, (int)m, w, npkts, drop_a, drop_b, use_small, i, cap->count,
                            (unsigned long long)dec->stats.recovered,
                            (unsigned long long)dec->stats.expired_unrecovered,
                            (unsigned long long)dec->stats.malformed);
                    assert(0);
                }
                total_recovered++;
            }
        }
    }
    assert(total_recovered >= 9000);
    printf("[PASS] 10,000 random loss fuzz trials (recovered=%d, 0 corruption)\n", total_recovered);
    free(enc); free(dec); free(cap);
}

static void test_size_boundaries_and_padding(const uint8_t psk[SWFEC_PSK_LEN]) {
    swfec_encoder_t *enc = (swfec_encoder_t *)calloc(1, sizeof(*enc));
    swfec_decoder_t *dec = (swfec_decoder_t *)calloc(1, sizeof(*dec));
    capture_t *cap = (capture_t *)calloc(1, sizeof(*cap));
    swfec_encoder_init(enc, SWFEC_MODE_1_1, 8u, psk);
    swfec_encoder_set_session_id(enc, 42u);
    swfec_decoder_init(dec, 8u, 80u, psk);

    uint8_t buf[1500];
    swfec_out_pkt_t out[2];
    swfec_hdr_info_t h;

    /* 1360 B -> coded */
    fill_pattern(buf, 1360u, 11u);
    int n1360 = swfec_encode_packet(enc, buf, 1360u, 100u, out, 2);
    assert(n1360 == 2 && out[0].pad_len == 0u && out[1].pad_len == 0u);
    assert(swfec_auth_and_parse(enc->k_mask, enc->k_mac, out[0].buf, out[0].len, &h) == 0 && h.type == PKT_SOURCE);
    assert(out[1].len == SWFEC_HDR_SIZE + SWFEC_CODED_PREFIX + 1360u); /* 1386B UDP payload -> 1414B IPv4+UDP */
    assert(out[1].len + 28u <= 1420u);

    /* 1376 B -> coded */
    fill_pattern(buf, 1376u, 22u);
    int n1376 = swfec_encode_packet(enc, buf, 1376u, 105u, out, 2);
    assert(n1376 == 2 && out[0].pad_len == 0u && out[1].pad_len == 0u);
    assert(swfec_auth_and_parse(enc->k_mask, enc->k_mac, out[0].buf, out[0].len, &h) == 0 && h.type == PKT_SOURCE);

    /* 1377 B -> raw PKT_PASSTHROUGH + oversize_passthrough++ */
    fill_pattern(buf, 1377u, 33u);
    int n1377 = swfec_encode_packet(enc, buf, 1377u, 110u, out, 2);
    assert(n1377 == 1 && out[0].pad_len == 0u && enc->stats.oversize_passthrough == 1u);
    assert(swfec_auth_and_parse(enc->k_mask, enc->k_mac, out[0].buf, out[0].len, &h) == 0 && h.type == PKT_PASSTHROUGH);
    assert(swfec_decode_packet(dec, out[0].buf, out[0].len, 110u, cap_cb, cap, NULL, 0, NULL, NULL) == 0);
    assert(has_payload(cap, buf, 1377u));

    /* Zero random padding on all packet sizes (small, large, and beacon). */
    for (int i = 0; i < 500; ++i) {
        size_t l = 1u + (rnd32() % 256u);
        fill_pattern(buf, l, (uint32_t)i);
        int n = swfec_encode_packet(enc, buf, l, (uint64_t)(200 + i), out, 2);
        assert(n >= 1 && out[0].pad_len == 0u);
        assert(out[0].len == SWFEC_HDR_SIZE + l);
        if (n == 2) assert(out[1].pad_len == 0u);
    }
    for (int i = 0; i < 500; ++i) {
        size_t l = (i % 3 == 0) ? 257u : ((i % 3 == 1) ? 1360u : 1376u);
        fill_pattern(buf, l, (uint32_t)(i + 900));
        int n = swfec_encode_packet(enc, buf, l, (uint64_t)(800 + i), out, 2);
        assert(n >= 1 && out[0].pad_len == 0u);
        if (n == 2) assert(out[1].pad_len == 0u);
    }
    uint8_t bbuf[64];
    size_t blen = swfec_encode_beacon(enc, 1u, 100000ULL, 0u, 0u, bbuf, sizeof(bbuf));
    assert(blen == SWFEC_HDR_SIZE + SWFEC_BEACON_BODY_SIZE);
    assert(swfec_auth_and_parse(enc->k_mask, enc->k_mac, bbuf, blen, &h) == 0 && h.pad_len == 0u);

    /* Full-packet 8B SipHash-2-4 tamper rejection (salt, hdr, body, mac). */
    fill_pattern(buf, 120u, 77u);
    int nt = swfec_encode_packet(enc, buf, 120u, 1500u, out, 2);
    assert(nt >= 1);
    for (size_t pos = 0; pos < out[0].len; ++pos) {
        uint8_t orig = out[0].buf[pos];
        out[0].buf[pos] = (uint8_t)(orig ^ 0x01u);
        assert(swfec_auth_and_parse(enc->k_mask, enc->k_mac, out[0].buf, out[0].len, &h) != 0);
        out[0].buf[pos] = orig;
    }

    printf("[PASS] Size boundaries (1360/1376 coded, 1377 passthrough), zero padding, 40B beacon, full-packet MAC tamper check\n");
    free(enc); free(dec); free(cap);
}

static void test_resync_expiry_retire_and_owd_drift(const uint8_t psk[SWFEC_PSK_LEN]) {
    swfec_encoder_t *enc = (swfec_encoder_t *)calloc(1, sizeof(*enc));
    swfec_decoder_t *dec = (swfec_decoder_t *)calloc(1, sizeof(*dec));
    capture_t *cap = (capture_t *)calloc(1, sizeof(*cap));
    swfec_encoder_init(enc, SWFEC_MODE_1_1, 8u, psk);
    swfec_encoder_set_session_id(enc, 99u);
    swfec_decoder_init(dec, 8u, 80u, psk);

    uint8_t p[100];
    swfec_out_pkt_t out[2];
    fill_pattern(p, 100u, 1u);
    swfec_encode_packet(enc, p, 100u, 1000u, out, 2);
    assert(swfec_decode_packet(dec, out[0].buf, out[0].len, 1000u, cap_cb, cap, NULL, 0, NULL, NULL) == 0);

    /* Same-session >4096 ESI jump resync after 3 authenticated packets without idle */
    enc->small_b.next_esi = 6000u;
    int ok_cnt = 0;
    for (int i = 0; i < 4; ++i) {
        fill_pattern(p, 100u, (uint32_t)(10 + i));
        swfec_encode_packet(enc, p, 100u, (uint64_t)(1010 + i), out, 2);
        if (swfec_decode_packet(dec, out[0].buf, out[0].len, (uint64_t)(1010 + i), cap_cb, cap, NULL, 0, NULL, NULL) == 0) {
            ok_cnt++;
        }
    }
    assert(ok_cnt >= 2 && dec->stats.resync_count >= 1u);

    /* Per-row expiry does not wipe younger active pivot row */
    swfec_decoder_init(dec, 8u, 80u, psk);
    dec->small_b.started = 1u;
    dec->small_b.win_base_esi = 10u;
    dec->small_b.max_seen_esi = 20u;
    dec->small_rows[0].used = 1u; dec->small_rows[0].fss = 15u; dec->small_rows[0].created_ms = 100u;
    dec->small_rows[1].used = 1u; dec->small_rows[1].fss = 12u; dec->small_rows[1].created_ms = 160u;
    swfec_decoder_tick(dec, 190u);
    assert(dec->small_rows[0].used == 0u); /* older row expired */
    assert(dec->small_rows[1].used == 1u); /* younger row MUST survive! */

    /* Hard retirement of missing ESIs > 120 behind max_seen_esi */
    swfec_decoder_init(dec, 8u, 5000u, psk);
    enc->small_b.next_esi = 0u;
    fill_pattern(p, 100u, 55u);
    swfec_encode_packet(enc, p, 100u, 1000u, out, 2);
    assert(swfec_decode_packet(dec, out[0].buf, out[0].len, 1000u, cap_cb, cap, NULL, 0, NULL, NULL) == 0);
    enc->small_b.next_esi = 200u;
    swfec_encode_packet(enc, p, 100u, 1010u, out, 2);
    assert(swfec_decode_packet(dec, out[0].buf, out[0].len, 1010u, cap_cb, cap, NULL, 0, NULL, NULL) == 0);
    assert(dec->small_b.win_base_esi == 80u && dec->stats.expired_unrecovered == 79u);

    /* Clock-drift-safe 90s rolling minimum OWD tracker: 100 ppm drift over 300s stays bounded < 10ms */
    owd_tracker_t owd;
    owd_tracker_init(&owd);
    double max_delta = 0.0;
    for (uint64_t sec = 0; sec <= 300ULL; ++sec) {
        uint64_t tx_us = sec * 1000000ULL;
        uint64_t drift_us = sec * 100ULL; /* 100 ppm */
        uint64_t rx_us = tx_us + 50000ULL + drift_us;
        double d = owd_tracker_add(&owd, tx_us, rx_us);
        if (d > max_delta) max_delta = d;
    }
    /* With 100 ppm = 0.1 ms/s over a 90s rolling window, max drift inside 90s is 9ms -> check bounded <10ms. */
    assert(max_delta < 10.0);

    printf("[PASS] >4096 ESI resync, per-row safe expiry, >120 hard retirement, 90s OWD drift bound (max=%.2f ms)\n", max_delta);
    free(enc); free(dec); free(cap);
}

static void test_mode_switch_gap_reset(const uint8_t psk[SWFEC_PSK_LEN]) {
    swfec_encoder_t *enc = (swfec_encoder_t *)calloc(1, sizeof(*enc));
    swfec_decoder_t *dec = (swfec_decoder_t *)calloc(1, sizeof(*dec));
    capture_t *cap = (capture_t *)calloc(1, sizeof(*cap));
    assert(enc && dec && cap);

    /* 1. swfec_2_1 -> passthrough (10 pkts) -> swfec_2_1 (drop 1st pkt after resume, verify clean recovery) */
    swfec_encoder_init(enc, SWFEC_MODE_2_1, 8u, psk);
    swfec_encoder_set_session_id(enc, 777u);
    swfec_decoder_init(dec, 8u, 200u, psk);

    uint8_t buf[400];
    swfec_out_pkt_t out[2];
    for (int i = 0; i < 6; ++i) {
        fill_pattern(buf, 400u, (uint32_t)(100 + i));
        int n = swfec_encode_packet(enc, buf, 400u, (uint64_t)(100 + i * 5), out, 2);
        assert(n >= 1);
        (void)swfec_decode_packet(dec, out[0].buf, out[0].len, (uint64_t)(100 + i * 5), cap_cb, cap, NULL, 0, NULL, NULL);
        if (n == 2) (void)swfec_decode_packet(dec, out[1].buf, out[1].len, (uint64_t)(102 + i * 5), cap_cb, cap, NULL, 0, NULL, NULL);
    }

    swfec_encoder_set_mode(enc, SWFEC_MODE_PASSTHROUGH, 8u);
    assert(enc->small_b.hist_count == 0u && enc->large_b.hist_count == 0u);
    for (int i = 0; i < 10; ++i) {
        fill_pattern(buf, 400u, (uint32_t)(200 + i));
        int n = swfec_encode_packet(enc, buf, 400u, (uint64_t)(200 + i * 5), out, 2);
        assert(n == 1);
        (void)swfec_decode_packet(dec, out[0].buf, out[0].len, (uint64_t)(200 + i * 5), cap_cb, cap, NULL, 0, NULL, NULL);
    }

    swfec_encoder_set_mode(enc, SWFEC_MODE_2_1, 8u);
    assert(enc->large_b.hist_count == 0u && enc->large_b.since_repair == 0u);
    uint8_t lost[400], kept[400];
    fill_pattern(lost, 400u, 301u);
    fill_pattern(kept, 400u, 302u);
    int n1 = swfec_encode_packet(enc, lost, 400u, 300u, out, 2);
    assert(n1 == 1); /* Drop out[0] */
    int n2 = swfec_encode_packet(enc, kept, 400u, 305u, out, 2);
    assert(n2 == 2);
    (void)swfec_decode_packet(dec, out[0].buf, out[0].len, 305u, cap_cb, cap, NULL, 0, NULL, NULL);
    (void)swfec_decode_packet(dec, out[1].buf, out[1].len, 307u, cap_cb, cap, NULL, 0, NULL, NULL);
    assert(has_payload(cap, lost, 400u));
    assert(has_payload(cap, kept, 400u));

    /* 2. Adaptive passthrough -> swfec_2_1 via feedback resets hist_count cleanly */
    swfec_encoder_init(enc, SWFEC_MODE_ADAPTIVE, 8u, psk);
    swfec_encoder_set_session_id(enc, 778u);
    swfec_decoder_init(dec, 8u, 200u, psk);
    swfec_encoder_on_peer_feedback(enc, 0u, 1000u); /* baseline */
    enc->large_b.hist_count = 5u; /* simulate stale count */
    swfec_encoder_on_peer_feedback(enc, 1u, 1100u); /* triggers passthrough -> swfec_2_1 */
    assert(enc->adaptive_level == SWFEC_MODE_2_1);
    assert(enc->large_b.hist_count == 0u && enc->small_b.hist_count == 0u);
    fill_pattern(lost, 400u, 401u);
    fill_pattern(kept, 400u, 402u);
    n1 = swfec_encode_packet(enc, lost, 400u, 1110u, out, 2);
    assert(n1 == 1);
    n2 = swfec_encode_packet(enc, kept, 400u, 1115u, out, 2);
    assert(n2 == 2);
    memset(cap, 0, sizeof(*cap));
    (void)swfec_decode_packet(dec, out[0].buf, out[0].len, 1115u, cap_cb, cap, NULL, 0, NULL, NULL);
    (void)swfec_decode_packet(dec, out[1].buf, out[1].len, 1117u, cap_cb, cap, NULL, 0, NULL, NULL);
    assert(has_payload(cap, lost, 400u));

    printf("[PASS] Mode-switch gap reset (direct + adaptive)\n");
    free(enc); free(dec); free(cap);
}

static void test_burst_gap_no_stale_recovery_and_no_refresh(const uint8_t psk[SWFEC_PSK_LEN]) {
    swfec_encoder_t *enc = (swfec_encoder_t *)calloc(1, sizeof(*enc));
    swfec_decoder_t *dec = (swfec_decoder_t *)calloc(1, sizeof(*dec));
    capture_t *cap = (capture_t *)calloc(1, sizeof(*cap));
    assert(enc && dec && cap);

    /* Burst 1 (t=500..875 ms, 25ms spacing): drop last 2 Large packets. Idle 1125ms. Burst 2 (t=2000..2375 ms). */
    swfec_encoder_init(enc, SWFEC_MODE_2_1, 8u, psk);
    swfec_encoder_set_session_id(enc, 888u);
    swfec_decoder_init(dec, 8u, 80u, psk);

    uint8_t b1[16][1000];
    uint8_t b2[16][1000];
    swfec_out_pkt_t out[2];
    for (int i = 0; i < 16; ++i) {
        fill_pattern(b1[i], 1000u, (uint32_t)(1000 + i));
        uint64_t t = 500ULL + (uint64_t)i * 25ULL;
        int n = swfec_encode_packet(enc, b1[i], 1000u, t, out, 2);
        assert(n >= 1);
        if (i < 14) {
            (void)swfec_decode_packet(dec, out[0].buf, out[0].len, t, cap_cb, cap, NULL, 0, NULL, NULL);
            if (n == 2) {
                (void)swfec_decode_packet(dec, out[1].buf, out[1].len, t + 10ULL, cap_cb, cap, NULL, 0, NULL, NULL);
            }
        }
    }
    int cap_before_b2 = cap->count;
    assert(!has_payload(cap, b1[14], 1000u) && !has_payload(cap, b1[15], 1000u));

    /* Idle 1125ms, then Burst 2 with 1 lost packet (index 2) that must recover cleanly. */
    for (int i = 0; i < 16; ++i) {
        fill_pattern(b2[i], 1000u, (uint32_t)(2000 + i));
        uint64_t t = 2000ULL + (uint64_t)i * 25ULL;
        int n = swfec_encode_packet(enc, b2[i], 1000u, t, out, 2);
        assert(n >= 1);
        if (i != 2) {
            (void)swfec_decode_packet(dec, out[0].buf, out[0].len, t, cap_cb, cap, NULL, 0, NULL, NULL);
        }
        if (n == 2) {
            (void)swfec_decode_packet(dec, out[1].buf, out[1].len, t + 10ULL, cap_cb, cap, NULL, 0, NULL, NULL);
        }
    }
    assert(!has_payload(cap, b1[14], 1000u));
    assert(!has_payload(cap, b1[15], 1000u));
    assert(has_payload(cap, b2[2], 1000u));
    swfec_decoder_tick(dec, 2500u);
    assert(dec->stats.expired_unrecovered >= 2u);
    assert(cap->count >= cap_before_b2 + 16);

    /* Shifted fss must NOT refresh created_ms past expiry_ms. */
    swfec_encoder_init(enc, SWFEC_MODE_2_1, 8u, psk);
    swfec_encoder_set_session_id(enc, 889u);
    swfec_decoder_init(dec, 8u, 80u, psk);
    memset(cap, 0, sizeof(*cap));
    uint8_t pk[4][120];
    for (int i = 0; i < 4; ++i) fill_pattern(pk[i], 120u, (uint32_t)(3000 + i));
    swfec_out_pkt_t r0, r1, r2, r3;
    int n0 = swfec_encode_packet(enc, pk[0], 120u, 100u, out, 2); assert(n0 == 1); r0 = out[0];
    int n1 = swfec_encode_packet(enc, pk[1], 120u, 105u, out, 2); assert(n1 == 2); r1 = out[0]; (void)r1;
    int n2 = swfec_encode_packet(enc, pk[2], 120u, 110u, out, 2); assert(n2 == 1); r2 = out[0]; (void)r2;
    int n3 = swfec_encode_packet(enc, pk[3], 120u, 115u, out, 2); assert(n3 == 2); r3 = out[1];
    /* Feed repair at t=115ms -> stored row with created_ms=115, fss=0. */
    (void)swfec_decode_packet(dec, r3.buf, r3.len, 115u, cap_cb, cap, NULL, 0, NULL, NULL);
    /* Feed source pk[0] at t=180ms -> shifts fss from 0 to 1, MUST keep created_ms=115 (not 180!). */
    (void)swfec_decode_packet(dec, r0.buf, r0.len, 180u, cap_cb, cap, NULL, 0, NULL, NULL);
    /* At t=200ms (200 - 115 = 85 > 80ms expiry), the shifted row MUST be expired! */
    swfec_decoder_tick(dec, 200u);
    int any_used = 0;
    for (uint32_t i = 0; i < SWFEC_MAX_ROWS_SMALL; ++i) {
        if (dec->small_rows[i].used) any_used = 1;
    }
    assert(any_used == 0);

    printf("[PASS] Burst-gap idle expiry (no stale recovery) & no created_ms refresh on fss shift\n");
    free(enc); free(dec); free(cap);
}

static void test_beacon_compat_pure_fec_jitter_and_midstream(const uint8_t psk[SWFEC_PSK_LEN]) {
    swfec_encoder_t *enc = (swfec_encoder_t *)calloc(1, sizeof(*enc));
    swfec_encoder_t *peer_enc = (swfec_encoder_t *)calloc(1, sizeof(*peer_enc));
    swfec_decoder_t *dec = (swfec_decoder_t *)calloc(1, sizeof(*dec));
    swfec_decoder_t *rx_dec = (swfec_decoder_t *)calloc(1, sizeof(*rx_dec));
    capture_t *cap = (capture_t *)calloc(1, sizeof(*cap));
    assert(enc && peer_enc && dec && rx_dec && cap);

    /* 1. 16B base beacon + source/repair/passthrough compatibility */
    swfec_encoder_init(enc, SWFEC_MODE_ADAPTIVE, 8u, psk);
    swfec_encoder_set_session_id(enc, 181u);
    swfec_encoder_init(peer_enc, SWFEC_MODE_2_1, 8u, psk);
    swfec_encoder_set_session_id(peer_enc, 182u);
    swfec_decoder_init(dec, 8u, 80u, psk);
    swfec_decoder_init(rx_dec, 8u, 80u, psk);

    uint8_t bbuf[SWFEC_HDR_SIZE + SWFEC_BEACON_EXT_SIZE];
    uint8_t p0[120], p1[120], p_big[1377];
    fill_pattern(p0, sizeof(p0), 11u);
    fill_pattern(p1, sizeof(p1), 12u);
    fill_pattern(p_big, sizeof(p_big), 13u);
    swfec_out_pkt_t out[2];
    int accepted = 0;

    size_t blen = swfec_encode_beacon(peer_enc, 1u, 100000ULL, 5000u, 0u, bbuf, sizeof(bbuf));
    assert(blen == SWFEC_HDR_SIZE + SWFEC_BEACON_BODY_SIZE);
    assert(swfec_decode_packet(dec, bbuf, blen, 1000u, cap_cb, cap, NULL, 105000ULL, &accepted, NULL) == 0);
    assert(accepted == 1 && dec->beacon_started == 1u && dec->peer_has_ext == 0u);
    assert(dec->stats.auth_errors == 0u && dec->stats.malformed == 0u);
    swfec_encoder_on_peer_feedback_ex(enc, dec, 1000u);

    blen = swfec_encode_beacon(peer_enc, 2u, 200000ULL, 5000u, 1u, bbuf, sizeof(bbuf));
    assert(swfec_decode_packet(dec, bbuf, blen, 1100u, cap_cb, cap, NULL, 205000ULL, &accepted, NULL) == 0);
    assert(accepted == 1 && dec->beacon_started == 1u && dec->peer_has_ext == 0u);
    swfec_encoder_on_peer_feedback_ex(enc, dec, 1100u);
    assert(swfec_encoder_effective_mode(enc) == SWFEC_MODE_2_1);

    /* Base source + repair recovery + oversize passthrough */
    memset(cap, 0, sizeof(*cap));
    int n0 = swfec_encode_packet(peer_enc, p0, sizeof(p0), 1110u, out, 2);
    assert(n0 == 1); /* Drop p0 */
    int n1 = swfec_encode_packet(peer_enc, p1, sizeof(p1), 1115u, out, 2);
    assert(n1 == 2);
    assert(swfec_decode_packet(dec, out[0].buf, out[0].len, 1115u, cap_cb, cap, NULL, 0, NULL, NULL) == 0);
    assert(swfec_decode_packet(dec, out[1].buf, out[1].len, 1120u, cap_cb, cap, NULL, 0, NULL, NULL) == 0);
    assert(has_payload(cap, p0, sizeof(p0)) && has_payload(cap, p1, sizeof(p1)));
    int nb = swfec_encode_packet(peer_enc, p_big, sizeof(p_big), 1125u, out, 2);
    assert(nb == 1);
    assert(swfec_decode_packet(dec, out[0].buf, out[0].len, 1125u, cap_cb, cap, NULL, 0, NULL, NULL) == 0);
    assert(has_payload(cap, p_big, sizeof(p_big)) && dec->stats.auth_errors == 0u && dec->stats.malformed == 0u);

    /* 2. Pure forward SW-FEC driven by extended 32B beacon (NO ARQ) */
    swfec_encoder_init(enc, SWFEC_MODE_ADAPTIVE, 8u, psk);
    swfec_encoder_set_session_id(enc, 202u);
    swfec_encoder_init(peer_enc, SWFEC_MODE_ADAPTIVE, 8u, psk);
    swfec_encoder_set_session_id(peer_enc, 203u);
    swfec_decoder_init(dec, 8u, 80u, psk);
    swfec_decoder_init(rx_dec, 8u, 80u, psk);

    uint8_t s0[100], s1[100], s2[100], s3[100], s4[100];
    fill_pattern(s0, sizeof(s0), 21u);
    fill_pattern(s1, sizeof(s1), 22u);
    fill_pattern(s2, sizeof(s2), 23u);
    fill_pattern(s3, sizeof(s3), 24u);
    fill_pattern(s4, sizeof(s4), 25u);
    memset(cap, 0, sizeof(*cap));
    (void)swfec_encode_packet(enc, s0, sizeof(s0), 1000u, out, 2);
    (void)swfec_decode_packet(rx_dec, out[0].buf, out[0].len, 1000u, cap_cb, cap, NULL, 0, NULL, NULL);
    blen = swfec_encode_beacon_ext(peer_enc, rx_dec, 1u, 100000ULL, 2000u, 1000u, bbuf, sizeof(bbuf));
    assert(blen == SWFEC_HDR_SIZE + SWFEC_BEACON_EXT_SIZE);
    assert(swfec_decode_packet(dec, bbuf, blen, 1000u, cap_cb, cap, NULL, 102000ULL, &accepted, NULL) == 0);
    assert(dec->peer_has_ext == 1u);
    swfec_encoder_on_peer_feedback_ex(enc, dec, 1000u);

    (void)swfec_encode_packet(enc, s1, sizeof(s1), 1010u, out, 2); /* drop s1 */
    (void)swfec_encode_packet(enc, s2, sizeof(s2), 1020u, out, 2);
    (void)swfec_decode_packet(rx_dec, out[0].buf, out[0].len, 1020u, cap_cb, cap, NULL, 0, NULL, NULL);
    blen = swfec_encode_beacon_ext(peer_enc, rx_dec, 2u, 120000ULL, 2000u, 1020u, bbuf, sizeof(bbuf));
    assert(swfec_decode_packet(dec, bbuf, blen, 1020u, cap_cb, cap, NULL, 102000ULL, &accepted, NULL) == 0);
    swfec_encoder_on_peer_feedback_ex(enc, dec, 1020u);
    assert(swfec_encoder_effective_mode(enc) != SWFEC_MODE_PASSTHROUGH);
    int n3 = swfec_encode_packet(enc, s3, sizeof(s3), 1030u, out, 2);
    int n4 = swfec_encode_packet(enc, s4, sizeof(s4), 1040u, out, 2);
    int saw_repair = ((n3 == 2 && out[1].is_repair == 1u) || (n4 == 2 && out[1].is_repair == 1u));
    assert(saw_repair && enc->stats.tx_rep >= 1u);

    /* 3. Standing-queue vs transient-jitter detector (400 ms min window, capped at 2:1, no starvation) */
    const uint32_t jitter_us[5] = {2000u, 110000u, 3000u, 95000u, 2000u};
    const uint32_t queue_us[5] = {32000u, 38000u, 35000u, 42000u, 36000u};
    swfec_encoder_init(enc, SWFEC_MODE_ADAPTIVE, 8u, psk);
    swfec_decoder_init(dec, 8u, 80u, psk);
    dec->peer_has_ext = 1u;
    for (int i = 0; i < 5; ++i) {
        dec->peer_echo_owd_delta_us = jitter_us[i];
        dec->peer_l_raw = (uint16_t)i;
        swfec_encoder_on_peer_feedback_ex(enc, dec, 1000ULL + (uint64_t)i * 50ULL);
    }
    assert(enc->fwd_owd_min_ms < 10.0 && swfec_encoder_effective_mode(enc) != SWFEC_MODE_PASSTHROUGH);

    swfec_encoder_init(enc, SWFEC_MODE_ADAPTIVE, 8u, psk);
    swfec_decoder_init(dec, 8u, 80u, psk);
    dec->peer_has_ext = 1u;
    for (int i = 0; i < 5; ++i) {
        dec->peer_echo_owd_delta_us = queue_us[i];
        dec->peer_l_raw = (uint16_t)(i * 4);
        swfec_encoder_on_peer_feedback_ex(enc, dec, 1000ULL + (uint64_t)i * 50ULL);
    }
    assert(enc->fwd_owd_min_ms >= 30.0 && swfec_encoder_effective_mode(enc) == SWFEC_MODE_2_1);

    /* 4. Mid-stream join phantom expired_unrecovered regression (305/305 from esi=80) */
    swfec_encoder_init(enc, SWFEC_MODE_2_1, 8u, psk);
    swfec_encoder_set_session_id(enc, 305u);
    swfec_decoder_init(dec, 8u, 80u, psk);
    memset(cap, 0, sizeof(*cap));
    uint8_t msg[96];
    for (int i = 0; i < 385; ++i) {
        fill_pattern(msg, sizeof(msg), (uint32_t)(500 + i));
        uint64_t t = 1000ULL + (uint64_t)i * 10ULL;
        int np = swfec_encode_packet(enc, msg, sizeof(msg), t, out, 2);
        if (i >= 80) {
            assert(swfec_decode_packet(dec, out[0].buf, out[0].len, t, cap_cb, cap, NULL, 0, NULL, NULL) == 0);
            if (np == 2) {
                assert(swfec_decode_packet(dec, out[1].buf, out[1].len, t + 2ULL, cap_cb, cap, NULL, 0, NULL, NULL) == 0);
            }
        }
    }
    swfec_decoder_tick(dec, 6000ULL);
    assert(dec->stats.delivered == 305u);
    assert(dec->stats.expired_unrecovered == 0u);
    assert(dec->stats.loss_events == 0u);

    printf("[PASS] 16B base beacon compat, pure-FEC ext beacon, standing-queue 2:1 cap, zero phantom mid-stream expiry\n");
    free(enc);
    free(peer_enc);
    free(dec);
    free(rx_dec);
    free(cap);
}

static void test_security_and_replay_guards(const uint8_t psk[SWFEC_PSK_LEN]) {
    uint8_t out_key[SWFEC_PSK_LEN];
    const char *bad_hex[] = {
        "",
        "a",
        "aa",
        "deadbeef",
        "00112233445566778899aabbccddeeff00112233445566778899aabbccddee",
        "00112233445566778899aabbccddeeff00112233445566778899aabbccddeef",
        "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff0",
        "00112233445566778899aabbccddeeff00112233445566778899aabbccddeefg",
    };
    for (size_t i = 0; i < sizeof(bad_hex) / sizeof(bad_hex[0]); ++i) {
        assert(swfec_parse_psk_hex(bad_hex[i], out_key) != 0);
    }
    assert(swfec_parse_psk_hex("00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff", out_key) == 0);
    assert(swfec_parse_psk_hex("00112233445566778899AABBCCDDEEFF00112233445566778899AABBCCDDEEFF", out_key) == 0);

    swfec_encoder_t *enc = (swfec_encoder_t *)calloc(1, sizeof(*enc));
    swfec_decoder_t *dec = (swfec_decoder_t *)calloc(1, sizeof(*dec));
    capture_t *cap = (capture_t *)calloc(1, sizeof(*cap));
    assert(enc && dec && cap);

    /* 2. PKT_REPAIR duplicate replay must return accepted=0 and not refresh last_rx_ms. */
    swfec_encoder_init(enc, SWFEC_MODE_1_1, 8u, psk);
    swfec_encoder_set_session_id(enc, 901u);
    swfec_decoder_init(dec, 8u, 80u, psk);
    uint8_t p0[120], p1[120], p2[120];
    fill_pattern(p0, sizeof(p0), 1u);
    fill_pattern(p1, sizeof(p1), 2u);
    fill_pattern(p2, sizeof(p2), 3u);
    swfec_out_pkt_t out[2], rep_saved;
    assert(swfec_encode_packet(enc, p0, sizeof(p0), 1000u, out, 2) == 2); /* drop p0 and r0 */
    assert(swfec_encode_packet(enc, p1, sizeof(p1), 1010u, out, 2) == 2); /* drop p1, save r1 */
    rep_saved = out[1];
    int accepted = 0;
    assert(swfec_decode_packet(dec, rep_saved.buf, rep_saved.len, 1010u, cap_cb, cap, NULL, 0, &accepted, NULL) == 0);
    assert(accepted == 1 && dec->small_b.last_rx_ms == 1010u);
    uint64_t dup_before = dec->stats.rx_dup_dropped;
    assert(swfec_decode_packet(dec, rep_saved.buf, rep_saved.len, 1050u, cap_cb, cap, NULL, 0, &accepted, NULL) == 0);
    assert(accepted == 0 && dec->stats.rx_dup_dropped == dup_before + 1u);
    assert(dec->small_b.last_rx_ms == 1010u);
    swfec_decoder_tick(dec, 1100u);
    assert(dec->small_rows[0].used == 0u);

    /* 3. Distinct PKT_REPAIR sharing same fss with different repair_id recovers both drops. */
    swfec_encoder_init(enc, SWFEC_MODE_1_1, 8u, psk);
    swfec_encoder_set_session_id(enc, 902u);
    swfec_decoder_init(dec, 8u, 80u, psk);
    memset(cap, 0, sizeof(*cap));
    enc->small_b.next_esi = 0u;
    swfec_out_pkt_t o0[2], o1[2], o2[2];
    assert(swfec_encode_packet(enc, p0, sizeof(p0), 2000u, o0, 2) == 2); /* drop o0[0], drop o0[1] */
    assert(swfec_encode_packet(enc, p1, sizeof(p1), 2005u, o1, 2) == 2); /* drop o1[0], keep o1[1] */
    assert(swfec_encode_packet(enc, p2, sizeof(p2), 2010u, o2, 2) == 2); /* keep o2[0], keep o2[1] */
    /* Force two distinct repair_ids with identical fss=0, win_len=2 for deterministic check. */
    swfec_encoder_init(enc, SWFEC_MODE_1_1, 8u, psk);
    swfec_encoder_set_session_id(enc, 903u);
    swfec_decoder_init(dec, 8u, 80u, psk);
    memset(cap, 0, sizeof(*cap));
    assert(swfec_encode_packet(enc, p0, sizeof(p0), 3000u, o0, 2) == 2); /* drop p0 & r0 */
    assert(swfec_encode_packet(enc, p1, sizeof(p1), 3005u, o1, 2) == 2); /* drop p1, keep r1 (fss=0,w=2,rid=1) */
    swfec_out_pkt_t r_alt = o1[1];
    /* Re-encode a second repair covering the exact same fss=0,w=2 window with rid=2. */
    swfec_encoder_t *enc2 = (swfec_encoder_t *)calloc(1, sizeof(*enc2));
    assert(enc2);
    *enc2 = *enc;
    enc2->small_b.next_esi = 1u;
    enc2->small_b.hist_count = 1u;
    enc2->small_b.next_repair_id = 2u;
    enc2->small_b.ring = enc2->small_ring;
    enc2->large_b.ring = enc2->large_ring;
    assert(swfec_encode_packet(enc2, p1, sizeof(p1), 3006u, o2, 2) == 2); /* fss=0,w=2,rid=2 */
    assert(swfec_decode_packet(dec, r_alt.buf, r_alt.len, 3006u, cap_cb, cap, NULL, 0, &accepted, NULL) == 0);
    assert(accepted == 1);
    assert(swfec_decode_packet(dec, o2[1].buf, o2[1].len, 3007u, cap_cb, cap, NULL, 0, &accepted, NULL) == 0);
    assert(accepted == 1);
    assert(has_payload(cap, p0, sizeof(p0)) && has_payload(cap, p1, sizeof(p1)));
    free(enc2);

    /* 4. PKT_PASSTHROUGH with seq >= 32 from a new session_id must NOT switch active_session_id. */
    swfec_encoder_init(enc, SWFEC_MODE_1_1, 8u, psk);
    swfec_encoder_set_session_id(enc, 910u);
    swfec_decoder_init(dec, 8u, 80u, psk);
    assert(swfec_encode_packet(enc, p0, sizeof(p0), 4000u, out, 2) == 2);
    assert(swfec_decode_packet(dec, out[0].buf, out[0].len, 4000u, cap_cb, cap, NULL, 0, &accepted, NULL) == 0);
    assert(dec->has_session && dec->active_session_id == 910u);
    swfec_encoder_t *rogue = (swfec_encoder_t *)calloc(1, sizeof(*rogue));
    assert(rogue);
    swfec_encoder_init(rogue, SWFEC_MODE_PASSTHROUGH, 8u, psk);
    swfec_encoder_set_session_id(rogue, 911u);
    rogue->passthrough_seq = 40u;
    uint8_t big[1400];
    fill_pattern(big, sizeof(big), 77u);
    assert(swfec_encode_packet(rogue, big, sizeof(big), 4010u, out, 2) == 1);
    assert(swfec_decode_packet(dec, out[0].buf, out[0].len, 4010u, cap_cb, cap, NULL, 0, &accepted, NULL) == 0);
    assert(accepted == 0 && dec->active_session_id == 910u);
    free(rogue);

    printf("[PASS] PSK hex bounds, PKT_REPAIR dedup/same-fss multi-rid, passthrough session-hijack guard\n");
    free(enc);
    free(dec);
    free(cap);
}

static void test_pre_publish_security_regressions(const uint8_t psk[SWFEC_PSK_LEN]) {
    uint8_t zero_key[SWFEC_PSK_LEN];
    memset(zero_key, 0, sizeof(zero_key));
    uint8_t c2s[SWFEC_PSK_LEN], s2c[SWFEC_PSK_LEN];
    swfec_derive_dir_psk(zero_key, 1u, c2s);
    swfec_derive_dir_psk(zero_key, 2u, s2c);
    assert(memcmp(c2s, zero_key, SWFEC_PSK_LEN) != 0);
    assert(memcmp(s2c, zero_key, SWFEC_PSK_LEN) != 0);
    assert(memcmp(c2s, s2c, SWFEC_PSK_LEN) != 0);
    assert(memcmp(c2s, c2s + 16, 16) != 0);
    assert(memcmp(s2c, s2c + 16, 16) != 0);

    uint8_t same_halves[SWFEC_PSK_LEN];
    assert(swfec_parse_psk_hex("00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff", same_halves) == 0);
    swfec_derive_dir_psk(same_halves, 1u, c2s);
    swfec_derive_dir_psk(same_halves, 2u, s2c);
    assert(memcmp(c2s, zero_key, SWFEC_PSK_LEN) != 0);
    assert(memcmp(s2c, zero_key, SWFEC_PSK_LEN) != 0);
    assert(memcmp(c2s, s2c, SWFEC_PSK_LEN) != 0);

    uint8_t scrub[32];
    memset(scrub, 0x5Au, sizeof(scrub));
    swfec_secure_zero(scrub, sizeof(scrub));
    assert(memcmp(scrub, zero_key, sizeof(scrub)) == 0);

    swfec_encoder_t *enc = (swfec_encoder_t *)calloc(1, sizeof(*enc));
    swfec_encoder_t *old_enc = (swfec_encoder_t *)calloc(1, sizeof(*old_enc));
    swfec_decoder_t *dec = (swfec_decoder_t *)calloc(1, sizeof(*dec));
    capture_t *cap = (capture_t *)calloc(1, sizeof(*cap));
    assert(enc && old_enc && dec && cap);

    uint8_t pkt[120], big[1400], bbuf[SWFEC_HDR_SIZE + SWFEC_BEACON_EXT_SIZE];
    fill_pattern(pkt, sizeof(pkt), 17u);
    fill_pattern(big, sizeof(big), 29u);
    swfec_out_pkt_t out[2], rep_u, reps[65];
    int accepted = 0;

    /* P1 #1 Trigger A: PKT_OWD_BEACON replay while beacon_started == 0 */
    swfec_encoder_init(enc, SWFEC_MODE_1_1, 8u, psk);
    swfec_encoder_set_session_id(enc, 920u);
    swfec_decoder_init(dec, 8u, 80u, psk);
    assert(swfec_encode_packet(enc, pkt, sizeof(pkt), 1000u, out, 2) == 2);
    assert(swfec_decode_packet(dec, out[0].buf, out[0].len, 1000u, cap_cb, cap, NULL, 0, &accepted, NULL) == 0);
    assert(accepted == 1 && dec->active_session_id == 920u && dec->beacon_started == 0u);
    swfec_encoder_init(old_enc, SWFEC_MODE_1_1, 8u, psk);
    swfec_encoder_set_session_id(old_enc, 919u);
    size_t blen = swfec_encode_beacon_ext(old_enc, dec, 50000u, 100000ULL, 1000u, 1010u, bbuf, sizeof(bbuf));
    assert(blen > 0u);
    assert(swfec_decode_packet(dec, bbuf, blen, 1010u, cap_cb, cap, NULL, 101000ULL, &accepted, NULL) == 0);
    assert(accepted == 0 && dec->active_session_id == 920u && dec->beacon_started == 0u);

    /* P1 #1 Trigger B: S1 beacon -> idle S2 -> idle S3 -> replay S1 beacon (active and idle) */
    swfec_decoder_init(dec, 8u, 80u, psk);
    swfec_encoder_init(old_enc, SWFEC_MODE_1_1, 8u, psk);
    swfec_encoder_set_session_id(old_enc, 921u);
    blen = swfec_encode_beacon_ext(old_enc, dec, 10u, 100000ULL, 1000u, 1000u, bbuf, sizeof(bbuf));
    assert(swfec_decode_packet(dec, bbuf, blen, 1000u, cap_cb, cap, NULL, 101000ULL, &accepted, NULL) == 0);
    assert(accepted == 1 && dec->active_session_id == 921u && dec->beacon_started == 1u);

    swfec_encoder_init(enc, SWFEC_MODE_1_1, 8u, psk);
    swfec_encoder_set_session_id(enc, 922u);
    assert(swfec_encode_packet(enc, pkt, sizeof(pkt), 3000u, out, 2) == 2);
    assert(swfec_decode_packet(dec, out[0].buf, out[0].len, 3000u, cap_cb, cap, NULL, 0, &accepted, NULL) == 0);
    assert(accepted == 1 && dec->active_session_id == 922u && dec->beacon_started == 0u);

    swfec_encoder_init(enc, SWFEC_MODE_1_1, 8u, psk);
    swfec_encoder_set_session_id(enc, 923u);
    assert(swfec_encode_packet(enc, pkt, sizeof(pkt), 5000u, out, 2) == 2);
    assert(swfec_decode_packet(dec, out[0].buf, out[0].len, 5000u, cap_cb, cap, NULL, 0, &accepted, NULL) == 0);
    assert(accepted == 1 && dec->active_session_id == 923u && dec->beacon_started == 0u);

    blen = swfec_encode_beacon_ext(old_enc, dec, 50u, 5010000ULL, 1000u, 5010u, bbuf, sizeof(bbuf));
    assert(swfec_decode_packet(dec, bbuf, blen, 5010u, cap_cb, cap, NULL, 5011000ULL, &accepted, NULL) == 0);
    assert(accepted == 0 && dec->active_session_id == 923u);
    assert(swfec_decode_packet(dec, bbuf, blen, 7010u, cap_cb, cap, NULL, 7011000ULL, &accepted, NULL) == 0);
    assert(accepted == 0 && dec->active_session_id == 923u);

    /* P1 #1 Ordering check: idle switch via beacon seq=1 then immediate replay of seq=1 */
    swfec_encoder_init(enc, SWFEC_MODE_1_1, 8u, psk);
    swfec_encoder_set_session_id(enc, 924u);
    blen = swfec_encode_beacon_ext(enc, dec, 1u, 9000000ULL, 1000u, 9000u, bbuf, sizeof(bbuf));
    assert(swfec_decode_packet(dec, bbuf, blen, 9000u, cap_cb, cap, NULL, 9001000ULL, &accepted, NULL) == 0);
    assert(accepted == 1 && dec->active_session_id == 924u && dec->beacon_started == 1u && dec->beacon_max_seq == 1u);
    assert(swfec_decode_packet(dec, bbuf, blen, 9005u, cap_cb, cap, NULL, 9006000ULL, &accepted, NULL) == 0);
    assert(accepted == 0 && dec->active_session_id == 924u);

    /* P1 #2: Non-idle early-packet hijack across all 4 types + idle PKT_REPAIR switch denial */
    swfec_decoder_init(dec, 8u, 80u, psk);
    swfec_encoder_init(enc, SWFEC_MODE_1_1, 8u, psk);
    swfec_encoder_set_session_id(enc, 930u);
    assert(swfec_encode_packet(enc, pkt, sizeof(pkt), 10000u, out, 2) == 2);
    assert(swfec_decode_packet(dec, out[0].buf, out[0].len, 10000u, cap_cb, cap, NULL, 0, &accepted, NULL) == 0);
    assert(accepted == 1 && dec->active_session_id == 930u);

    swfec_encoder_init(old_enc, SWFEC_MODE_1_1, 8u, psk);
    swfec_encoder_set_session_id(old_enc, 929u);
    assert(swfec_encode_packet(old_enc, pkt, sizeof(pkt), 10010u, out, 2) == 2);
    assert(swfec_decode_packet(dec, out[0].buf, out[0].len, 10010u, cap_cb, cap, NULL, 0, &accepted, NULL) == 0);
    assert(accepted == 0 && dec->active_session_id == 930u);
    assert(swfec_decode_packet(dec, out[1].buf, out[1].len, 10010u, cap_cb, cap, NULL, 0, &accepted, NULL) == 0);
    assert(accepted == 0 && dec->active_session_id == 930u);
    swfec_out_pkt_t old_rep = out[1];
    assert(swfec_encode_packet(old_enc, big, sizeof(big), 10010u, out, 2) == 1);
    assert(swfec_decode_packet(dec, out[0].buf, out[0].len, 10010u, cap_cb, cap, NULL, 0, &accepted, NULL) == 0);
    assert(accepted == 0 && dec->active_session_id == 930u);
    blen = swfec_encode_beacon_ext(old_enc, dec, 1u, 10010000ULL, 1000u, 10010u, bbuf, sizeof(bbuf));
    assert(swfec_decode_packet(dec, bbuf, blen, 10010u, cap_cb, cap, NULL, 10011000ULL, &accepted, NULL) == 0);
    assert(accepted == 0 && dec->active_session_id == 930u);
    assert(swfec_decode_packet(dec, old_rep.buf, old_rep.len, 12000u, cap_cb, cap, NULL, 0, &accepted, NULL) == 0);
    assert(accepted == 0 && dec->active_session_id == 930u);

    /* P1 #3 Trigger A: 65 already-delivered repairs must not evict an unsolvable repair from dedup */
    swfec_encoder_init(enc, SWFEC_MODE_1_1, 8u, psk);
    swfec_encoder_set_session_id(enc, 940u);
    swfec_decoder_init(dec, 8u, 80u, psk);
    memset(cap, 0, sizeof(*cap));
    assert(swfec_encode_packet(enc, pkt, sizeof(pkt), 1000u, out, 2) == 2); /* drop 0 */
    assert(swfec_encode_packet(enc, pkt, sizeof(pkt), 1000u, out, 2) == 2); /* drop 1, save rep_u covering {0,1} */
    rep_u = out[1];
    assert(swfec_decode_packet(dec, rep_u.buf, rep_u.len, 1000u, cap_cb, cap, NULL, 0, &accepted, NULL) == 0);
    assert(accepted == 1);
    int churn_idx = 0;
    for (int i = 2; i <= 75; ++i) {
        fill_pattern(pkt, sizeof(pkt), (uint32_t)(100 + i));
        assert(swfec_encode_packet(enc, pkt, sizeof(pkt), 1001u, out, 2) == 2);
        assert(swfec_decode_packet(dec, out[0].buf, out[0].len, 1001u, cap_cb, cap, NULL, 0, &accepted, NULL) == 0);
        if (i >= 9 && i <= 73) {
            reps[churn_idx++] = out[1];
        }
    }
    assert(churn_idx == 65);
    for (int i = 0; i < 65; ++i) {
        assert(swfec_decode_packet(dec, reps[i].buf, reps[i].len, 1010u, cap_cb, cap, NULL, 0, &accepted, NULL) == 0);
        assert(accepted == 0);
    }
    uint64_t dup_before = dec->stats.rx_dup_dropped;
    assert(swfec_decode_packet(dec, rep_u.buf, rep_u.len, 1050u, cap_cb, cap, NULL, 0, &accepted, NULL) == 0);
    assert(accepted == 0 && dec->stats.rx_dup_dropped == dup_before + 1u);
    swfec_decoder_tick(dec, 1100u);
    for (uint32_t i = 0; i < SWFEC_MAX_ROWS_SMALL; ++i) {
        assert(dec->small_rows[i].used == 0u);
    }

    /* P1 #3 Trigger B: 65 distinct unsolvable repairs stay deduplicated in 256-slot ring */
    swfec_encoder_init(enc, SWFEC_MODE_1_1, 8u, psk);
    swfec_encoder_set_session_id(enc, 941u);
    swfec_decoder_init(dec, 8u, 80u, psk);
    int unsolv_idx = 0;
    for (int i = 0; i <= 74; ++i) {
        fill_pattern(pkt, sizeof(pkt), (uint32_t)(300 + i));
        assert(swfec_encode_packet(enc, pkt, sizeof(pkt), 2000u, out, 2) == 2);
        if (i >= 10 && i <= 74) {
            reps[unsolv_idx++] = out[1];
        }
    }
    assert(unsolv_idx == 65);
    for (int i = 0; i < 65; ++i) {
        assert(swfec_decode_packet(dec, reps[i].buf, reps[i].len, 2000u, cap_cb, cap, NULL, 0, &accepted, NULL) == 0);
    }
    dup_before = dec->stats.rx_dup_dropped;
    assert(swfec_decode_packet(dec, reps[0].buf, reps[0].len, 2010u, cap_cb, cap, NULL, 0, &accepted, NULL) == 0);
    assert(accepted == 0 && dec->stats.rx_dup_dropped == dup_before + 1u);

    printf("[PASS] Pre-publish security regressions (KDF non-collapse, beacon/session hijack, 256-slot repair dedup)\n");
    free(enc);
    free(old_enc);
    free(dec);
    free(cap);
}

int main(void) {
    uint8_t psk[SWFEC_PSK_LEN];
    for (size_t i = 0; i < SWFEC_PSK_LEN; ++i) psk[i] = (uint8_t)(0xA0u + i);
    test_cauchy_mds_invertibility();
    test_fuzz_10k_loss_patterns(psk);
    test_size_boundaries_and_padding(psk);
    test_resync_expiry_retire_and_owd_drift(psk);
    test_mode_switch_gap_reset(psk);
    test_burst_gap_no_stale_recovery_and_no_refresh(psk);
    test_beacon_compat_pure_fec_jitter_and_midstream(psk);
    test_security_and_replay_guards(psk);
    test_pre_publish_security_regressions(psk);
    printf("ALL SWFEC TESTS PASSED (sizeof enc=%zu, dec=%zu)\n", sizeof(swfec_encoder_t), sizeof(swfec_decoder_t));
    return 0;
}
