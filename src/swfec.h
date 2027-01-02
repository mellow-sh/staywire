/*
 * swfec.h - Deterministic Cauchy / Tetrys-2009 systematic sliding-window FEC (SW-FEC),
 * bimodal Small/Large buckets, full-packet 8B SipHash-2-4 envelope, and drift-safe OWD tracker.
 * End-to-end coding only (zero intermediate recoding). Zero malloc in packet hot paths.
 */
#ifndef SWFEC_H
#define SWFEC_H

#include <stddef.h>
#include <stdint.h>

#define SWFEC_PROTO_VER              3u
#define SWFEC_SALT_SIZE              4u
#define SWFEC_PLAIN_HDR_SIZE         12u
#define SWFEC_MAC_SIZE               8u
#define SWFEC_HDR_SIZE               (SWFEC_SALT_SIZE + SWFEC_PLAIN_HDR_SIZE + SWFEC_MAC_SIZE) /* 24B */
#define SWFEC_CODED_PREFIX           2u /* 2B BE orig_len on repair symbols (no CRC16) */

#define SWFEC_SMALL_MAX_PAYLOAD      320u
#define SWFEC_SMALL_CODED_MAX        (SWFEC_CODED_PREFIX + SWFEC_SMALL_MAX_PAYLOAD) /* 322B */
#define SWFEC_SMALL_SLOT_BUF         324u /* aligned 324B buffer for Small/Tier-0 bucket */

#define SWFEC_MAX_CODED_PAYLOAD      1376u /* 1360B WG (MTU 1328) and 1376B are 100% FEC-protected */
#define SWFEC_LARGE_CODED_MAX        (SWFEC_CODED_PREFIX + SWFEC_MAX_CODED_PAYLOAD) /* 1378B */
#define SWFEC_LARGE_SLOT_BUF         1380u

#define SWFEC_MAX_PASSTHROUGH_PAYLOAD 1500u
#define SWFEC_MAX_PAD                0u
#define SWFEC_MAX_WIRE               1600u

#define SWFEC_MAX_W                  64u
#define SWFEC_ENC_RING_SLOTS         64u
#define SWFEC_ENC_MAX_AGE_MS         150ULL
#define SWFEC_RING_SLOTS             256u
#define SWFEC_HARD_RETIRE_SPAN       120u /* strictly < 128 so y_j = esi & 0x7F stay distinct */
#define SWFEC_MAX_EQ_SPAN            128u
#define SWFEC_MAX_ROWS_SMALL         48u
#define SWFEC_MAX_ROWS_LARGE         32u
#define SWFEC_REPAIR_DEDUP_SLOTS     256u
#define SWFEC_RETIRED_SIDS_CAP       32u
#define SWFEC_MAX_ESI_JUMP           4096u
#define SWFEC_SESSION_IDLE_RESET_MS  1500ULL
#define SWFEC_RESYNC_STREAK_REQ      3u
#define SWFEC_PSK_LEN                32u

#define SWFEC_BEACON_BODY_SIZE       16u /* tx_us(8) + echo_owd_delta_us(4) + rx_loss_events(4) */
#define SWFEC_BEACON_EXT_SIZE        32u /* + s_base(4)+s_gap(2)+s_raw(2)+l_base(4)+l_gap(2)+l_raw(2) */
#define SWFEC_BEACON_V3_SIZE         60u /* + s_sack(4+8) + l_sack(4+8) + iat_q8(2) + v3_flags(2) */
#define SWFEC_OWD_BUCKETS            9u
#define SWFEC_OWD_BUCKET_SEC         10ULL /* 9 * 10s = 90s rolling minimum window */
#define SWFEC_OWD_CAP                256u
#define SWFEC_OWD_WIN_CAP            24u
#define SWFEC_IAT_RING_CAP           16u

#define SWFEC_V3_FLAG_S_SACK_VALID   (1u << 0)
#define SWFEC_V3_FLAG_L_SACK_VALID   (1u << 1)
#define SWFEC_V3_FLAG_SMALL_STEADY   (1u << 2)
#define SWFEC_V3_FLAG_REO_ACTIVE     (1u << 3)
#define SWFEC_V3_FLAG_SMALL_ACTIVE   (1u << 4)

#define SWFEC_BUCKET_SMALL           0u
#define SWFEC_BUCKET_LARGE           1u

typedef enum swfec_pkt_type_e {
    PKT_SOURCE      = 1,
    PKT_REPAIR      = 2,
    PKT_OWD_BEACON  = 3,
    PKT_PASSTHROUGH = 4
} swfec_pkt_type_t;

typedef enum swfec_mode_e {
    SWFEC_MODE_PASSTHROUGH = 0,
    SWFEC_MODE_2_1         = 1,
    SWFEC_MODE_1_1         = 2,
    SWFEC_MODE_ADAPTIVE    = 3
} swfec_mode_t;

typedef struct swfec_sid_ring_s {
    uint32_t *buf;
    uint32_t  cap;
    uint32_t  idx;
} swfec_sid_ring_t;

typedef struct swfec_stats_s {
    uint64_t tx_src;
    uint64_t tx_rep;
    uint64_t tx_small_src;
    uint64_t tx_small_rep;
    uint64_t tx_large_src;
    uint64_t tx_large_rep;
    uint64_t rx_src;
    uint64_t rx_rep;
    uint64_t rx_dup_dropped;
    uint64_t delivered;
    uint64_t recovered;
    uint64_t expired_unrecovered;
    uint64_t loss_events;
    uint64_t oversize_passthrough;
    uint64_t auth_errors;
    uint64_t malformed;
    uint64_t resync_count;
    uint64_t send_errors;
    uint64_t enc_sack_excluded;
    uint64_t dec_max_rep_span;
    uint64_t dec_sum_rep_span;
    uint64_t dec_rep_span_samples;
    uint64_t dec_max_active_cols;
    uint64_t dec_sum_row_cols;
    uint64_t dec_row_col_samples;
    uint64_t prefade_triggers;
} swfec_stats_t;

/* Compact slot layouts: Small uses 324B (never 1400B); Large uses 1380B. */
typedef struct swfec_small_slot_s {
    uint8_t  valid;
    uint32_t esi;
    uint16_t sym_len;
    uint64_t ts_ms;
    uint8_t  data[SWFEC_SMALL_SLOT_BUF];
} swfec_small_slot_t;

typedef struct swfec_large_slot_s {
    uint8_t  valid;
    uint32_t esi;
    uint16_t sym_len;
    uint64_t ts_ms;
    uint8_t  data[SWFEC_LARGE_SLOT_BUF];
} swfec_large_slot_t;

typedef struct swfec_small_row_s {
    uint8_t  used;
    uint32_t fss;
    uint8_t  coeff[SWFEC_MAX_EQ_SPAN];
    uint16_t sym_len;
    uint64_t created_ms;
    uint8_t  data[SWFEC_SMALL_SLOT_BUF];
} swfec_small_row_t;

typedef struct swfec_large_row_s {
    uint8_t  used;
    uint32_t fss;
    uint8_t  coeff[SWFEC_MAX_EQ_SPAN];
    uint16_t sym_len;
    uint64_t created_ms;
    uint8_t  data[SWFEC_LARGE_SLOT_BUF];
} swfec_large_row_t;

typedef struct swfec_enc_bucket_s {
    uint32_t next_esi;
    uint8_t  next_repair_id;
    uint32_t since_repair;
    uint32_t hist_count;
    uint32_t ring_slots;
    uint32_t slot_stride;
    uint16_t max_sym_len;
    void    *ring;
    uint8_t  level, loss_streak;
    uint16_t last_raw_loss;
    uint64_t last_loss_ms;
    uint64_t last_tx_ms;
    uint64_t prefade_until_ms;
    uint8_t  peer_sack_valid;
    uint32_t peer_sack_base;
    uint64_t peer_sack_mask;
    uint64_t peer_sack_rx_ms;
} swfec_enc_bucket_t;

typedef struct swfec_encoder_s {
    swfec_mode_t mode;
    swfec_mode_t adaptive_level; /* effective mode when mode == SWFEC_MODE_ADAPTIVE */
    uint32_t     window_w;
    uint32_t     session_id;
    uint32_t     passthrough_seq;
    uint64_t     enc_max_age_ms;
    uint8_t      k_mask[16];
    uint8_t      k_mac[16];
    uint32_t     rng_state;
    uint64_t     last_peer_loss_events;
    uint64_t     last_loss_seen_ms;
    uint8_t      has_peer_loss_base;
    uint8_t      has_peer_sid;
    uint32_t     last_peer_sid;
    double       fwd_owd_ema_ms;
    double       fwd_owd_min_ms;
    uint8_t      has_peer_ext_base;
    uint8_t      owd_win_idx;
    uint8_t      owd_win_cnt;
    uint64_t     owd_win_ts[SWFEC_OWD_WIN_CAP];
    double       owd_win_ms[SWFEC_OWD_WIN_CAP];
    double       owd_hist_ms[4];
    uint8_t      owd_hist_cnt;
    double       owd_jdelta_ms[8];
    uint8_t      owd_jdelta_idx;
    uint8_t      owd_jdelta_cnt;
    uint64_t     last_prefade_ms;
    swfec_enc_bucket_t small_b;
    swfec_enc_bucket_t large_b;
    swfec_small_slot_t small_ring[SWFEC_ENC_RING_SLOTS];
    swfec_large_slot_t large_ring[SWFEC_ENC_RING_SLOTS];
    swfec_stats_t      stats;
} swfec_encoder_t;

typedef struct swfec_dec_bucket_s {
    uint8_t  started;
    uint32_t win_base_esi;
    uint32_t max_seen_esi;
    uint8_t  deliv_started;
    uint32_t deliv_max_esi;
    uint64_t deliv_bits[4]; /* 256-bit delivered bitmap */
    uint32_t resync_streak;
    uint64_t last_rx_ms;
    uint32_t ring_slots;
    uint32_t max_rows;
    uint32_t active_rows;
    uint32_t contig_next_esi;
    uint32_t slot_stride;
    uint32_t row_stride;
    uint16_t max_sym_len;
    void    *hist;
    void    *rows;
    uint8_t  raw_started;
    uint32_t raw_max_esi, raw_checked_esi, raw_loss_cnt;
    uint64_t raw_bits[4], reo_until_ms;
    uint8_t  rep_seen_used[SWFEC_REPAIR_DEDUP_SLOTS];
    uint32_t rep_seen_fss[SWFEC_REPAIR_DEDUP_SLOTS];
    uint8_t  rep_seen_wlen[SWFEC_REPAIR_DEDUP_SLOTS];
    uint8_t  rep_seen_rid[SWFEC_REPAIR_DEDUP_SLOTS];
    uint16_t rep_seen_idx;
    uint64_t last_src_rx_ms;
    uint32_t last_src_esi;
    uint8_t  last_src_esi_ok;
    uint16_t iat_ring_ms[SWFEC_IAT_RING_CAP];
    uint8_t  iat_ring_idx;
    uint8_t  iat_ring_cnt;
    uint8_t  steady_cnt;
    uint16_t peak_iat_ratio_q8;
    uint64_t peak_iat_ts_ms;
} swfec_dec_bucket_t;

/* Clock-drift-safe rolling-window minimum OWD tracker (90s window). */
typedef struct owd_tracker_s {
    uint64_t bucket_min_off[SWFEC_OWD_BUCKETS];
    uint64_t bucket_epoch_s[SWFEC_OWD_BUCKETS];
    uint8_t  bucket_has[SWFEC_OWD_BUCKETS];
    uint8_t  has_sample;
    double   latest_delta_ms;
    double   samples_ms[SWFEC_OWD_CAP];
    uint32_t count;
    uint32_t write_idx;
} owd_tracker_t;

typedef struct swfec_decoder_s {
    uint32_t     window_w;
    uint64_t     expiry_ms;
    uint8_t      k_mask[16];
    uint8_t      k_mac[16];
    uint8_t      has_session;
    uint32_t     active_session_id;
    uint32_t     retired_sids[SWFEC_RETIRED_SIDS_CAP];
    swfec_sid_ring_t retired_ring;
    uint64_t     last_rx_ms;
    uint64_t     last_any_src_rx_ms;
    uint8_t      beacon_started;
    uint32_t     beacon_session_id;
    uint32_t     beacon_max_seq;
    uint8_t      pt_started;
    uint32_t     pt_max_seq;
    uint64_t     pt_bits[4];
    swfec_mode_t last_peer_mode;
    uint32_t     last_peer_w;
    uint32_t     peer_echo_owd_delta_us;
    uint32_t     peer_rx_loss_events;
    uint8_t      peer_has_ext;
    uint8_t      peer_has_v3;
    uint32_t     peer_s_base, peer_l_base;
    uint16_t     peer_s_gap, peer_s_raw, peer_l_gap, peer_l_raw;
    uint32_t     peer_s_sack_base, peer_l_sack_base;
    uint64_t     peer_s_sack_mask, peer_l_sack_mask;
    uint16_t     peer_small_iat_ratio_q8;
    uint16_t     peer_v3_flags;
    swfec_dec_bucket_t small_b;
    swfec_dec_bucket_t large_b;
    swfec_small_slot_t small_hist[SWFEC_RING_SLOTS];
    swfec_large_slot_t large_hist[SWFEC_RING_SLOTS];
    swfec_small_row_t  small_rows[SWFEC_MAX_ROWS_SMALL];
    swfec_large_row_t  large_rows[SWFEC_MAX_ROWS_LARGE];
    swfec_stats_t      stats;
    uint8_t            fastpath_disabled;
    uint64_t           fastpath_inorder_hits;
    uint64_t           fastpath_1hole_hits;
} swfec_decoder_t;

typedef struct swfec_out_pkt_s {
    uint8_t buf[SWFEC_MAX_WIRE];
    size_t  len;
    uint8_t is_repair; /* 1 ONLY for PKT_REPAIR (enters staggered repair delay queue) */
    uint8_t bucket_id;
    uint8_t pad_len;
} swfec_out_pkt_t;

typedef struct swfec_hdr_info_s {
    swfec_pkt_type_t type;
    uint8_t          bucket_id;
    swfec_mode_t     mode;
    uint8_t          pad_len;
    uint32_t         session_id;
    uint32_t         u32_a;
    uint8_t          u8_b;
    uint8_t          u8_c;
    size_t           body_len;
} swfec_hdr_info_t;

typedef void (*swfec_deliver_fn)(const uint8_t *payload, size_t len, void *ctx);

void swfec_sid_ring_init(swfec_sid_ring_t *r, uint32_t *buf, uint32_t cap);
int swfec_sid_ring_contains(const swfec_sid_ring_t *r, uint32_t sid);
void swfec_sid_ring_record(swfec_sid_ring_t *r, uint32_t sid);

void swfec_encoder_init(swfec_encoder_t *enc, swfec_mode_t mode, uint32_t window_w, const uint8_t psk[SWFEC_PSK_LEN]);
void swfec_encoder_set_session_id(swfec_encoder_t *enc, uint32_t session_id);
void swfec_encoder_set_mode(swfec_encoder_t *enc, swfec_mode_t mode, uint32_t window_w);
void swfec_encoder_set_max_age_ms(swfec_encoder_t *enc, uint64_t max_age_ms);
void swfec_encoder_seed_rng(swfec_encoder_t *enc, uint32_t seed);
swfec_mode_t swfec_encoder_effective_mode(const swfec_encoder_t *enc);
void swfec_encoder_on_peer_feedback(swfec_encoder_t *enc, uint32_t peer_loss_events, uint64_t now_ms);
void swfec_encoder_reset_peer_state(swfec_encoder_t *enc);

void swfec_decoder_init(swfec_decoder_t *dec, uint32_t window_w, uint64_t expiry_ms, const uint8_t psk[SWFEC_PSK_LEN]);
void swfec_decoder_reset_stream(swfec_decoder_t *dec, owd_tracker_t *owd_opt);
void owd_tracker_init(owd_tracker_t *owd);

/* Returns 0..2 packets written to out[0..max_out-1], or -1 on invalid input. */
int swfec_encode_packet(
    swfec_encoder_t *enc,
    const uint8_t *payload,
    size_t len,
    uint64_t now_ms,
    swfec_out_pkt_t *out,
    int max_out
);

/* Encode authenticated 10 Hz OWD beacon (zero padding). */
size_t swfec_encode_beacon(
    swfec_encoder_t *enc,
    uint32_t seq,
    uint64_t tx_us,
    uint32_t echo_owd_delta_us,
    uint32_t rx_loss_events,
    uint8_t *out,
    size_t out_cap
);
uint16_t swfec_dec_gap_mask(const swfec_dec_bucket_t *b, uint64_t now_ms, uint32_t *base_out);
void swfec_dec_sack_snapshot(const swfec_dec_bucket_t *b, uint32_t *base_out, uint64_t *mask_out, uint8_t *valid_out);
void swfec_encoder_on_peer_feedback_ex(swfec_encoder_t *enc, const swfec_decoder_t *dec, uint64_t now_ms);
size_t swfec_encode_beacon_ext(
    swfec_encoder_t *enc,
    const swfec_decoder_t *dec,
    uint32_t seq,
    uint64_t tx_us,
    uint32_t echo_owd_delta_us,
    uint64_t now_ms,
    uint8_t *out,
    size_t out_cap
);
size_t swfec_encode_beacon_v3(
    swfec_encoder_t *enc,
    const swfec_decoder_t *dec,
    uint32_t seq,
    uint64_t tx_us,
    uint32_t echo_owd_delta_us,
    uint64_t now_ms,
    uint8_t *out,
    size_t out_cap
);

/* Decrypt/authenticate header + full-packet 8B SipHash-2-4 MAC without mutating decoder state. */
int swfec_auth_and_parse(
    const uint8_t k_mask[16],
    const uint8_t k_mac[16],
    const uint8_t *wire,
    size_t wire_len,
    swfec_hdr_info_t *info_out
);

/* Process one incoming wire packet; invokes deliver_cb immediately on source/recovered/passthrough. */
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
);

/* Per-row expiry without wiping younger pivot rows + hard retirement at >120 behind max_seen_esi. */
void swfec_decoder_tick(swfec_decoder_t *dec, uint64_t now_ms);

/* Clock-drift-safe 90s rolling-minimum OWD tracker. */
double owd_tracker_add(owd_tracker_t *owd, uint64_t tx_remote_us, uint64_t rx_local_us);
double owd_tracker_latest_ms(const owd_tracker_t *owd);
void owd_tracker_percentiles(const owd_tracker_t *owd, double *p50_ms, double *p95_ms);

int swfec_parse_mode(const char *name, swfec_mode_t *mode_out);
const char *swfec_mode_name(swfec_mode_t mode);
int swfec_parse_psk_hex(const char *hex_str, uint8_t out[SWFEC_PSK_LEN]);
void swfec_secure_zero(void *p, size_t n);
void swfec_derive_dir_psk(const uint8_t master_psk[SWFEC_PSK_LEN], uint8_t dir_tag, uint8_t out[SWFEC_PSK_LEN]);

#endif /* SWFEC_H */
