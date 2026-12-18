#ifndef NPU_AUDIT_ABI_H
#define NPU_AUDIT_ABI_H

#ifdef NPU_AUX_H
typedef unsigned long long uint64_t;
typedef unsigned char uint8_t;
typedef unsigned short uint16_t;
#else
#include <stdint.h>
#endif

#define NPU_AUDIT_MAGIC			0x4e505541U /* "NPUA" */
#define NPU_AUDIT_CLASSIFY_ONLY 1U
#define NPU_AUDIT_ABI_VERSION		4U

#define NPU_AUDIT_SHM_PHYS		0x84520000U
#define NPU_AUDIT_SHM_UNCACHED		0x44520000U

#define NPU_AUDIT_RX16_Q0_DESC_PHYS	0x84620000U
#define NPU_AUDIT_RX16_Q0_BUF_PHYS	0x84628000U
#define NPU_AUDIT_RX16_Q0_NDESC		256U

#define NPU_AUDIT_RX16_Q1_DESC_PHYS	0x846a8000U
#define NPU_AUDIT_RX16_Q1_BUF_PHYS	0x846b0000U
#define NPU_AUDIT_RX16_Q1_NDESC		128U

#define NPU_AUDIT_RX_BUF_SIZE		2048U

/* SHM layout offsets (within 1 MiB at 0x84520000 / 0x44520000) */
#define NPU_AUDIT_OFF_HDR		0x00000U
#define NPU_AUDIT_OFF_SRAM_LOCK		0x00040U /* matches kernel 0x520040 */
#define NPU_AUDIT_OFF_STATS		0x00050U
#define NPU_AUDIT_OFF_RINGS		0x00100U
#define NPU_AUDIT_OFF_CLIENTS		0x00200U
#define NPU_AUDIT_OFF_ALERTS		0x01000U
#define NPU_AUDIT_OFF_L7_EVENTS		0x04000U
#define NPU_AUDIT_OFF_FOE_PKT_CNT	0x18000U /* 32768 bytes (Core 5) */
#define NPU_AUDIT_OFF_FOE_SIG		0x20000U /* 32768 * 2 bytes (Core 5) */
#define NPU_AUDIT_OFF_SEEN_SIG		0x30000U /* 32768 * 2 bytes (Core 4) */
#define NPU_AUDIT_OFF_CLIENT_SETS	0x40000U /* Core 4 per-client port/ip sets */
#define NPU_AUDIT_OFF_CORE6_HDR		0x4f000U
#define NPU_AUDIT_OFF_RULES		0x50000U
#define NPU_AUDIT_OFF_RULE_HITS		0x54000U
#define NPU_AUDIT_OFF_RISK		0x58000U
#define NPU_AUDIT_OFF_CLIENT_V6		0x58400U
#define NPU_AUDIT_ALERT_V6		0x80000000U
#define NPU_AUDIT_OFF_SQM_V6		0x59000U
#define NPU_SQM_V6_CAP			512U
#define NPU_AUDIT_OFF_OAF_DB		0x60000U
#define NPU_AUDIT_OFF_EVENT_CLASS	0xC0000U
#define NPU_AUDIT_OFF_OAF_TELEM		0xC2000U
#define NPU_AUDIT_OFF_OAF_APP_COUNTS	0xC3000U
#define NPU_AUDIT_OFF_SQM_CFG		0xC6000U /* matches kernel 0x5e6000 */
#define NPU_AUDIT_OFF_FOE_LOCK		0xC6100U
#define NPU_AUDIT_OFF_SQM_STATS		0xC7000U
#define NPU_AUDIT_OFF_PREBIND_RING	0xC8000U /* matches kernel 0x5e8000 */
#define NPU_AUDIT_OFF_UDP_ACTIVITY	0xCFC00U
#define NPU_AUDIT_OFF_HTTP_TARGETS	0xD0000U
#define NPU_AUDIT_OFF_SQM_FLOW_POL	0xE1000U
/* Optional IFC3 observer. ARM owns words 0..15, 20 and 22, Core 4 the rest. */
#define NPU_AUDIT_OFF_IFC 0xFD000U
#define NPU_IFC_GROUPS 2U
#define NPU_IFC_STRIDE 128U
#define NPU_IFC_V3 0x49464333U
#define NPU_IFC_UDP 0x49464332U /* previous UDP sample format */
#define NPU_IFC_TCP 0x49464354U /* wired IPv4 TCP payload lower bound */
struct npu_ifc_observer {
	uint32_t seq, magic, epoch, ms, bytes_lo, bytes_hi, packets_lo, packets_hi;
	uint32_t direction, slot, sip, dip, ports, gen_lo, gen_hi, policy_gen;
	uint32_t ready, ack, kbps, decision;
	uint32_t drain_seq, small_seq, sample_direction;
};
/* Core 4 publishes completed eligibility scans in alternating banks. */
#define NPU_AUDIT_OFF_POL_READY 0xFD100U
#define NPU_SQM_POL_READY 0x504f4c31U /* POL1 */
#define NPU_AUDIT_OFF_IFC_MAP 0xFE000U
#define NPU_IFC_MAP_MAGIC 0x49464d31U
#define NPU_IFC_MAP_TCP (1U << 2)
struct npu_ifc_map {
	uint32_t magic, seq, gen, pressure;
	uint32_t slots[2][512];
};
#define NPU_AUDIT_OFF_SQM_FOE_MARK	0xF5000U

#define NPU_AUDIT_MAX_CLIENTS		64U
#define NPU_AUDIT_ALERT_CAP		128U
#define NPU_AUDIT_L7_CAP		512U
#define NPU_AUDIT_FOE_MAX		32768U
#define NPU_AUDIT_FOE_SRAM_MAX		16384U
#define NPU_AUDIT_MAX_RULES		64U
#define NPU_AUDIT_RULE_HIT_CAP		128U

#define NPU_AUDIT_CLIENT_SET_CAP	32U

/* L7 event types */
#define NPU_AUDIT_L7_NONE		0U
#define NPU_AUDIT_L7_TLS_SNI		1U
#define NPU_AUDIT_L7_HTTP_HOST		2U
#define NPU_AUDIT_L7_DNS_QUERY		3U
#define NPU_AUDIT_L7_QUIC_INIT		4U
#define NPU_AUDIT_L7_SAMPLE		5U
#define NPU_AUDIT_L7_QUIC_SNI		6U

#define NPU_AUDIT_L7_FLAG_SNI_DECRYPTED	0x00000001U
#define NPU_AUDIT_L7_FLAG_PLEN_SHIFT	8U
#define NPU_AUDIT_L7_FLAG_PLEN_MASK	0x1f00U

/* Anomaly alert types */
#define NPU_AUDIT_ALERT_PORT_SCAN	1U
#define NPU_AUDIT_ALERT_HIGH_FANOUT	2U
#define NPU_AUDIT_ALERT_FLOW_FLOOD	3U

/* Core runtime states */
#define NPU_AUDIT_STATE_OFF		0U
#define NPU_AUDIT_STATE_INIT		1U
#define NPU_AUDIT_STATE_RUNNING		2U
#define NPU_AUDIT_STATE_STOPPED		3U
#define NPU_AUDIT_STATE_ERROR		4U

/* Default thresholds */
#define NPU_AUDIT_DEF_MAX_SAMPLE_PKTS	8U
#define NPU_AUDIT_MAX_SAMPLE_PKTS	63U
#define NPU_AUDIT_DEF_PORT_SCAN_THRESH	20U
#define NPU_AUDIT_DEF_FANOUT_THRESH	30U
#define NPU_AUDIT_DEF_FLOW_FLOOD_THRESH	128U
#define NPU_AUDIT_DEF_WINDOW_MS		5000U
#define NPU_AUDIT_DEF_COOLDOWN_MS	10000U

/* Offset 0x00000 (64 bytes) */
struct npu_audit_hdr {
	uint32_t magic;
	uint32_t version;
	uint32_t ctrl_flags;
	uint32_t max_sample_pkts;
	uint32_t port_scan_thresh;
	uint32_t fanout_thresh;
	uint32_t flow_flood_thresh;
	uint32_t window_ms;
	uint32_t core4_state;
	uint32_t core5_state;
	uint32_t core4_heartbeat;
	uint32_t core5_heartbeat;
	uint32_t core4_scans;
	uint32_t core5_polls;
	uint32_t core4_error;
	uint32_t core5_error;
};

/* Offset 0x00040 (16 bytes) - shared Peterson lock with kernel airoha_ppe.c */
struct npu_audit_sram_lock {
	uint32_t arm_want;
	uint32_t npu_want;
	uint32_t turn;
	uint32_t npu_active;
};

/* Offset 0x00050 (176 bytes) */
struct npu_audit_stats {
	uint32_t rx16_pkts;
	uint32_t rx16_crsn_dpi;
	uint32_t rx16_other;
	uint32_t rx16_drops;
	uint32_t dpi_clears_ok;
	uint32_t dpi_clears_sram;
	uint32_t dpi_clears_dram;
	uint32_t dpi_clear_busy;
	uint32_t l7_tls;
	uint32_t l7_http;
	uint32_t l7_dns;
	uint32_t l7_quic;
	uint32_t l7_other;
	uint32_t rx16_q0_dma;
	uint32_t rx16_q0_cpu;
	uint32_t rx16_q1_dma;
	uint32_t rx16_q1_cpu;
	uint32_t foe_bound_total;
	uint32_t foe_v4_bound;
	uint32_t foe_v6_bound;
	uint32_t foe_dpi_marked;
	uint32_t active_clients;
	uint32_t alerts_total;
	uint32_t foe_tb_base;
	uint32_t gdm_rx_pkts[4];
	uint32_t gdm_tx_pkts[4];
	uint32_t gdm_rx_bytes[4];
	uint32_t gdm_tx_bytes[4];
	uint32_t uptime_ms;
	uint32_t reserved[3];
};

/* Offset 0x00100 (64 bytes) */
struct npu_audit_ring_meta {
	uint32_t l7_write_idx;
	uint32_t l7_read_idx;
	uint32_t l7_capacity;
	uint32_t l7_overflow;
	uint32_t alert_write_idx;
	uint32_t alert_read_idx;
	uint32_t alert_capacity;
	uint32_t alert_overflow;
	uint32_t client_count;
	uint32_t client_capacity;
	uint32_t client_generation;
	uint32_t rule_hit_write_idx;
	uint32_t rule_hit_read_idx;
	uint32_t rule_hit_capacity;
	uint32_t rule_hit_overflow;
	uint32_t reserved0;
};

/* Offset 0x00200 (64 * 48 = 3072 bytes) */
struct npu_audit_client {
	uint32_t ip_hbo; /* IPv4 host byte order (matches PPE orig_tuple.src_ip) */
	uint32_t active_flows;
	uint32_t new_flows_win;
	uint32_t uniq_dports;
	uint32_t uniq_dips;
	uint32_t last_seen_ms;
	uint32_t window_start_ms;
	uint32_t alert_mask;
	uint32_t cooldown_ms[3];
	uint32_t ip_ver;
};

/* Offset 0x01000 (128 * 64 = 8192 bytes) */
struct npu_audit_alert {
	uint32_t seq;
	uint32_t ts_ms;
	uint32_t alert_type;
	uint32_t proto;
	uint32_t client_ip;
	uint32_t metric_val;
	uint32_t threshold;
	uint32_t sample_dst_ip;
	uint32_t sample_dst_port;
	uint32_t active_flows;
	uint32_t reserved[6];
};

/* Offset 0x04000 (512 * 160 = 81920 bytes) */
struct npu_audit_l7_event {
	uint32_t seq;
	uint32_t ts_ms;
	uint16_t qdma_id;
	uint16_t foe_hash;
	uint8_t crsn;
	uint8_t sport;
	uint8_t proto_l4;
	uint8_t l7_type;
	uint16_t pkt_len;
	uint8_t ip_ver;
	uint8_t dpi_cleared;
	uint32_t flags;
	uint32_t src_ip[4];
	uint32_t dst_ip[4];
	uint16_t src_port;
	uint16_t dst_port;
	uint16_t aux_u16;
	uint16_t host_len;
	char host[80];
	uint8_t payload_head[16];
};

/* Core 4 per-client fixed-size unique sets in uncached SHM at 0x40000 */
struct npu_audit_client_set {
	uint16_t dports[NPU_AUDIT_CLIENT_SET_CAP];
	uint32_t dips[NPU_AUDIT_CLIENT_SET_CAP];
	uint32_t destinations_v6[NPU_AUDIT_CLIENT_SET_CAP][4];
	uint32_t sample_v6[4];
	uint32_t active_acc;
	uint32_t sample_dip;
	uint32_t sample_dport;
	uint32_t reserved;
};

/* Dedicated Core 6 state/control block at 0x4f000 (64 bytes). */
struct npu_audit_core6_hdr {
	uint32_t core6_state;
	uint32_t core6_heartbeat;
	uint32_t core6_loops;
	uint32_t core6_error;
	uint32_t rules_gen;
	uint32_t rules_active;
	uint32_t l7_cursor;
	uint32_t alert_cursor;
	uint32_t last_decay_ms;
	uint32_t rule_hits_total;
	uint32_t reserved[6];
};

#define NPU_AUDIT_RULE_DOMAIN_SUFFIX 1U
#define NPU_AUDIT_RULE_DOMAIN_EXACT  2U
#define NPU_AUDIT_RULE_DST_IP        3U
#define NPU_AUDIT_RULE_DST_PORT      4U
#define NPU_AUDIT_RULE_SEV_LOW       1U
#define NPU_AUDIT_RULE_SEV_MED       2U
#define NPU_AUDIT_RULE_SEV_HIGH      3U

/* Rule records are fixed at 120 bytes so the table is cache/index friendly. */
struct npu_audit_rule {
	uint32_t enabled;
	uint32_t type;
	uint32_t severity;
	uint32_t port;
	uint32_t ip;
	uint32_t mask;
	uint32_t match_count;
	uint32_t reserved;
	char domain[88];
};

/* Rule hit records are fixed at 112 bytes. */
struct npu_audit_rule_hit {
	uint32_t seq;
	uint32_t ts_ms;
	uint32_t rule_idx;
	uint32_t severity;
	uint32_t client_ip;
	uint32_t event_seq;
	uint32_t dst_ip;
	uint32_t dst_port;
	char host[80];
};

/* Byte scores, saturating 16-bit counters and 32-bit decay timestamps (832 bytes). */
struct npu_audit_risk {
	uint8_t score[NPU_AUDIT_MAX_CLIENTS];
	uint16_t port_scan[NPU_AUDIT_MAX_CLIENTS];
	uint16_t high_fanout[NPU_AUDIT_MAX_CLIENTS];
	uint16_t flow_flood[NPU_AUDIT_MAX_CLIENTS];
	uint16_t watch_hits[NPU_AUDIT_MAX_CLIENTS];
	uint32_t last_ms[NPU_AUDIT_MAX_CLIENTS];
};

#define NPU_AUDIT_OAF_DB_MAX		0x60000U
#define NPU_OAF_DB_MAGIC		0x4446414fU
#define NPU_OAF_DB_VERSION		1U
#define NPU_OAF_SOURCE_DB		1U
#define NPU_OAF_SOURCE_CFG		2U
#define NPU_OAF_MAX_CATS		32U
#define NPU_OAF_MAX_APPS		1024U
#define NPU_OAF_MAX_RULES		4096U
#define NPU_OAF_TOP_CAP			64U
#define NPU_OAF_EDGE_CAP		128U
#define NPU_OAF_UNCLASSIFIED		0xffffU
#define NPU_OAF_DOMAIN_SUFFIX		1U
#define NPU_OAF_DOMAIN_WILDCARD		2U
#define NPU_OAF_PORT_SIG		3U
#define NPU_OAF_HTTP_URL		4U
#define NPU_OAF_HTTP_URL_SUFFIX		5U
#define NPU_OAF_HTTP_URL_WILDCARD	6U
#define NPU_AUDIT_HTTP_TARGET_MAX	128U

struct npu_oaf_db_hdr {
	uint32_t magic, version, flags, crc32;
	uint32_t total_bytes, gen, cat_count, app_count, rule_count;
	uint32_t cats_off, apps_off, rules_off, strings_off, strings_size;
	uint32_t source_flags, reserved;
};

struct npu_oaf_cat {
	uint16_t cat_id;
	uint8_t sqm_class, reserved0;
	uint32_t name_off;
	char name[32];
};

struct npu_oaf_app {
	uint32_t app_id;
	uint16_t cat_idx;
	uint8_t sqm_class, flags;
	char name[40];
};

struct npu_oaf_rule {
	uint16_t app_idx;
	uint8_t proto, match_kind;
	uint16_t sport_min, sport_max, dport_min, dport_max;
	uint32_t str_off;
	uint16_t str_len;
	uint8_t sig_count, url_len;
	uint8_t sig_off[4], sig_val[4];
};

struct npu_audit_event_class {
	uint32_t event_seq;
	uint16_t app_idx, cat_idx;
};

struct npu_audit_http_target {
	uint32_t len;
	char text[NPU_AUDIT_HTTP_TARGET_MAX];
};

struct npu_oaf_app_count {
	uint32_t hits, bytes_lo, bytes_hi;
};

struct npu_oaf_top_app {
	uint16_t app_idx, cat_idx;
	uint32_t hits, bytes_lo, bytes_hi;
};

struct npu_oaf_edge {
	uint32_t client_ip;
	uint16_t app_idx, cat_idx;
	uint32_t hits, bytes_lo;
};

struct npu_audit_oaf_telem {
	uint32_t classified_events, unclassified_events, active_oaf_gen, edge_count;
	uint32_t cat_hits[NPU_OAF_MAX_CATS];
	uint32_t cat_bytes_lo[NPU_OAF_MAX_CATS], cat_bytes_hi[NPU_OAF_MAX_CATS];
	struct npu_oaf_top_app top_apps[NPU_OAF_TOP_CAP];
	struct npu_oaf_edge sankey_edges[NPU_OAF_EDGE_CAP];
	uint32_t seq;
};

/* ---------- ABI v4: Pure NPU Hardware SQM ---------- */
#define NPU_SQM_CLASS_BT		0U
#define NPU_SQM_CLASS_BULK		1U
#define NPU_SQM_CLASS_Q4		2U
#define NPU_SQM_CLASS_Q3		3U
#define NPU_SQM_CLASS_Q2		4U
#define NPU_SQM_CLASS_Q1		5U
#define NPU_SQM_CLASS_Q0		6U
#define NPU_SQM_CLASS_GAME		7U
#define NPU_SQM_CLASS_COUNT		8U
#define NPU_SQM_CLASS_INHERIT		0xffU

#define NPU_SQM_FLOW_POL_CAP		2048U
#define NPU_AUDIT_PREBIND_CAP		20U
#define NPU_AUDIT_PREBIND_DATA_MAX	1528U
#define NPU_UDP_ACTIVITY_MAGIC		0x55445031U
#define NPU_UDP_ACTIVITY_CAP		32U
#define NPU_AUDIT_FOE_PREBIND		0xffffU
#define NPU_SQM_METER_DL_BULK		64U
#define NPU_SQM_METER_DL_BT		65U
#define NPU_SQM_METER_UL_BULK		66U
#define NPU_SQM_METER_UL_BT		67U
#define NPU_SQM_METER_DL_CEIL		68U
#define NPU_SQM_METER_UL_CEIL		69U
#define NPU_SQM_METER_DL_POLICY_Q3	70U
#define NPU_SQM_METER_WED_CH8		71U
#define NPU_SQM_METER_NONE		0x7fU

#define NPU_SQM_FLAG_DSCP_MARK		0x00000001U
#define NPU_SQM_FLAG_RTT_PROBE		0x00000002U

#define NPU_SQM_MODE_IDLE		0U
#define NPU_SQM_MODE_GAME		1U
#define NPU_SQM_MODE_CONGESTION		2U
#define NPU_SQM_MODE_RTT		3U

#define NPU_SQM_REASON_NONE		0U
#define NPU_SQM_REASON_INIT		1U
#define NPU_SQM_REASON_IDLE_RECOVER	2U
#define NPU_SQM_REASON_GAME_ACTIVE	3U
#define NPU_SQM_REASON_HIGH_LOAD	4U
#define NPU_SQM_REASON_RTT_SPIKE	5U
#define NPU_SQM_REASON_DISABLED		6U

#define NPU_SQM_POL_VALID		0x01U
#define NPU_SQM_POL_AUTO_DEMOTED	0x02U

/* Offset 0xC6100 (32 bytes) - 3-core Lamport bakery lock for FOE word[10] */
struct npu_audit_bakery_lock {
	uint32_t choosing[4];
	uint32_t ticket[4];
};

struct npu_sqm_v6_policy {
	uint32_t src[4], dst[4];
	uint16_t sport, dport;
	uint8_t proto, cls;
	uint16_t valid;
	uint32_t ts_ms, seq;
};

/* Offset 0xC6000 (128 bytes) - starts with Peterson meter_lock at 0x5e6000 */
struct npu_sqm_cfg {
	struct npu_audit_sram_lock meter_lock;
	uint32_t gen;
	uint32_t enabled;
	uint32_t ul_kbps;
	uint32_t dl_kbps;
	uint32_t bulk_pct_idle;
	uint32_t bulk_pct_game;
	uint32_t bt_pct_idle;
	uint32_t bt_pct_game;
	uint32_t bucket_kib;
	uint32_t auto_demote_en;
	uint32_t auto_demote_sec;
	uint32_t game_hold_ms;
	uint32_t wan_pse_port;
	uint32_t wan_gdm_idx;
	uint32_t flags;
	uint32_t rtt_ms;
	uint32_t rtt_base_ms;
	uint32_t rtt_thresh_ms;
	uint32_t rtt_ts_ms;
	uint32_t wan_chan_override; /* 0=none, 1..32 => remap WAN FOE channel to (val-1) */
	uint32_t wan_chan_orig;     /* original WAN FOE channel to restore on stop */
	uint32_t wan_bank;
	uint32_t wan_chan;
	uint32_t lan_qdma0_chan;    /* 0=absent, 1..32=shaped channel plus one */
	uint32_t wed_ch8_kbps;
	uint32_t reserved[3];
};

/* Offset 0xC7000 (256 bytes) */
struct npu_sqm_stats {
	uint32_t active;
	uint32_t active_gen;
	uint32_t game_active;
	uint32_t game_flows;
	uint32_t game_last_ms;
	uint32_t mode_state;
	uint32_t last_adjust_reason;
	uint32_t last_adjust_ms;
	uint32_t adjust_count;
	uint32_t qdma0_bulk_kbps;
	uint32_t qdma0_bt_kbps;
	uint32_t qdma1_bulk_kbps;
	uint32_t qdma1_bt_kbps;
	uint32_t ul_bulk_kbps;
	uint32_t ul_bt_kbps;
	uint32_t wan_rx_kbps;
	uint32_t wan_tx_kbps;
	uint32_t lmgr_free_q0;
	uint32_t lmgr_free_q1;
	uint32_t pse_p7_oq;
	uint32_t class_flows[NPU_SQM_CLASS_COUNT];
	uint32_t class_rewrites[NPU_SQM_CLASS_COUNT];
	uint32_t foe_rewrite_ok;
	uint32_t foe_rewrite_fail;
	uint32_t foe_rev_sync;
	uint32_t foe_restored;
	uint32_t auto_demoted;
	uint32_t meter_prog_ok;
	uint32_t meter_prog_fail;
	uint32_t wed_qid_skipped;
	uint32_t meter_pending;
	uint32_t dl_bucket_kib;
	uint32_t ul_bucket_kib;
	uint32_t wifi_download_gen;
	uint32_t reserved[16];
};

/* Offset 0xE1000 (2048 * 40 = 81920 bytes) */
struct npu_sqm_flow_pol {
	uint32_t ip_lo;
	uint32_t ip_hi;
	uint16_t port_lo;
	uint16_t port_hi;
	uint8_t proto;
	uint8_t ip_ver;
	uint8_t sqm_class;
	uint8_t flags;
	uint32_t ts_ms;
	uint32_t seq;
	uint16_t app_idx;
	uint16_t cat_idx;
	uint32_t foe_hash_fwd;
	uint32_t foe_hash_rev;
	/* ARM writes only the committed seq it observed on conntrack deletion. */
	uint32_t retired_seq;
};

/* Offset 0xC8000 (64 bytes) - ARM64 -> NPU Core 5 pre-bind first-packet ring */
struct npu_audit_prebind_hdr {
	uint32_t write_idx;
	uint32_t read_idx;
	uint32_t capacity;
	uint32_t dropped;
	uint32_t fed_pkts;
	uint32_t consumed_pkts;
	uint32_t reserved[10];
};

/* Offset 0xC8040 (20 * 1536 = 30720 bytes) */
struct npu_audit_prebind_slot {
	uint32_t seq;
	uint16_t pkt_len;
	uint8_t sport;
	uint8_t flags;
	uint8_t data[NPU_AUDIT_PREBIND_DATA_MAX];
};

struct npu_udp_activity {
	uint32_t src, dst, ports, gen, tick;
};

struct npu_udp_ring {
	uint32_t magic, gen, head, tail, tick;
	struct npu_udp_activity rows[NPU_UDP_ACTIVITY_CAP];
};

static inline int npu_oaf_layout_valid(const struct npu_oaf_db_hdr *db)
{
	return db->magic == NPU_OAF_DB_MAGIC && db->version == NPU_OAF_DB_VERSION &&
	       db->total_bytes >= sizeof(*db) && db->total_bytes <= NPU_AUDIT_OAF_DB_MAX &&
	       db->cat_count <= NPU_OAF_MAX_CATS && db->app_count <= NPU_OAF_MAX_APPS &&
	       db->rule_count <= NPU_OAF_MAX_RULES && db->cats_off == sizeof(*db) &&
	       db->apps_off == db->cats_off + db->cat_count * sizeof(struct npu_oaf_cat) &&
	       db->rules_off == db->apps_off + db->app_count * sizeof(struct npu_oaf_app) &&
	       db->strings_off == db->rules_off + db->rule_count * sizeof(struct npu_oaf_rule) &&
	       db->strings_off <= db->total_bytes && db->strings_size == db->total_bytes - db->strings_off;
}

#ifdef __STDC_VERSION__
_Static_assert(NPU_AUDIT_OFF_IFC_MAP + sizeof(struct npu_ifc_map) <= 0x100000U, "ifc map outside shm");
_Static_assert(sizeof(struct npu_ifc_map) == 4112 && NPU_AUDIT_FOE_SRAM_MAX == 512 * 32, "ifc bitmap ABI");
_Static_assert(__builtin_offsetof(struct npu_ifc_observer, drain_seq) == 80, "ifc prefix");
_Static_assert(__builtin_offsetof(struct npu_ifc_observer, small_seq) == 84, "ifc small");
_Static_assert(__builtin_offsetof(struct npu_ifc_observer, sample_direction) == 88, "ifc direction");
_Static_assert(sizeof(struct npu_ifc_observer) == 92, "ifc layout");
_Static_assert(sizeof(struct npu_ifc_observer) <= NPU_IFC_STRIDE, "ifc stride");
_Static_assert(NPU_AUDIT_OFF_IFC + NPU_IFC_GROUPS * NPU_IFC_STRIDE <= NPU_AUDIT_OFF_POL_READY, "ifc overlap with policy marker");
_Static_assert(NPU_AUDIT_OFF_POL_READY + 4U <= NPU_AUDIT_OFF_IFC_MAP, "policy marker overlap with map");
_Static_assert(sizeof(struct npu_audit_hdr) == 64, "hdr size");
_Static_assert(sizeof(struct npu_audit_sram_lock) == 16, "lock size");
_Static_assert(sizeof(struct npu_audit_stats) == 176, "stats size");
_Static_assert(sizeof(struct npu_audit_ring_meta) == 64, "ring meta size");
_Static_assert(sizeof(struct npu_audit_client) == 48, "client size");
_Static_assert(sizeof(struct npu_audit_alert) == 64, "alert size");
_Static_assert(sizeof(struct npu_audit_l7_event) == 160, "l7 event size");
_Static_assert(__builtin_offsetof(struct npu_audit_l7_event, host) == 64, "l7 host offset");
_Static_assert(__builtin_offsetof(struct npu_audit_l7_event, payload_head) == 144, "l7 payload offset");
_Static_assert(sizeof(struct npu_audit_client_set) == 736, "client set size");
_Static_assert(sizeof(struct npu_audit_core6_hdr) == 64, "core6 hdr size");
_Static_assert(sizeof(struct npu_audit_rule) == 120, "rule size");
_Static_assert(sizeof(struct npu_audit_rule_hit) == 112, "rule hit size");
_Static_assert(sizeof(struct npu_audit_risk) == 832, "risk size");
_Static_assert(sizeof(struct npu_oaf_db_hdr) == 64, "oaf header size");
_Static_assert(sizeof(struct npu_oaf_cat) == 40, "oaf category size");
_Static_assert(sizeof(struct npu_oaf_app) == 48, "oaf app size");
_Static_assert(sizeof(struct npu_oaf_rule) == 28, "oaf rule size");
_Static_assert(sizeof(struct npu_audit_event_class) == 8, "event class size");
_Static_assert(sizeof(struct npu_audit_http_target) == 132, "http target size");
_Static_assert(sizeof(struct npu_oaf_app_count) == 12, "oaf app count size");
_Static_assert(sizeof(struct npu_oaf_top_app) == 16, "oaf top app size");
_Static_assert(sizeof(struct npu_oaf_edge) == 16, "oaf edge size");
_Static_assert(sizeof(struct npu_audit_oaf_telem) == 3476, "oaf telemetry size");

_Static_assert(NPU_AUDIT_OFF_HDR + sizeof(struct npu_audit_hdr) <= NPU_AUDIT_OFF_SRAM_LOCK, "hdr overlap");
_Static_assert(NPU_AUDIT_OFF_SRAM_LOCK + sizeof(struct npu_audit_sram_lock) <= NPU_AUDIT_OFF_STATS, "lock overlap");
_Static_assert(NPU_AUDIT_OFF_STATS + sizeof(struct npu_audit_stats) <= NPU_AUDIT_OFF_RINGS, "stats overlap");
_Static_assert(NPU_AUDIT_OFF_RINGS + sizeof(struct npu_audit_ring_meta) <= NPU_AUDIT_OFF_CLIENTS, "rings overlap");
_Static_assert(NPU_AUDIT_OFF_CLIENTS + NPU_AUDIT_MAX_CLIENTS * sizeof(struct npu_audit_client) <= NPU_AUDIT_OFF_ALERTS, "clients overlap");
_Static_assert(NPU_AUDIT_OFF_ALERTS + NPU_AUDIT_ALERT_CAP * sizeof(struct npu_audit_alert) <= NPU_AUDIT_OFF_L7_EVENTS, "alerts overlap");
_Static_assert(NPU_AUDIT_OFF_L7_EVENTS + NPU_AUDIT_L7_CAP * sizeof(struct npu_audit_l7_event) <= NPU_AUDIT_OFF_FOE_PKT_CNT, "l7 overlap");
_Static_assert(NPU_AUDIT_OFF_FOE_PKT_CNT + NPU_AUDIT_FOE_MAX <= NPU_AUDIT_OFF_FOE_SIG, "foe count overlap");
_Static_assert(NPU_AUDIT_OFF_FOE_SIG + NPU_AUDIT_FOE_MAX * sizeof(uint16_t) <= NPU_AUDIT_OFF_SEEN_SIG, "foe sig overlap");
_Static_assert(NPU_AUDIT_OFF_SEEN_SIG + NPU_AUDIT_FOE_MAX * sizeof(uint16_t) <= NPU_AUDIT_OFF_CLIENT_SETS, "seen sig overlap");
_Static_assert(NPU_AUDIT_OFF_CLIENT_SETS + NPU_AUDIT_MAX_CLIENTS * sizeof(struct npu_audit_client_set) <= NPU_AUDIT_OFF_CORE6_HDR, "sets overlap");
_Static_assert(NPU_AUDIT_OFF_CORE6_HDR + sizeof(struct npu_audit_core6_hdr) <= NPU_AUDIT_OFF_RULES, "core6 hdr overlap");
_Static_assert(NPU_AUDIT_OFF_RULES + NPU_AUDIT_MAX_RULES * sizeof(struct npu_audit_rule) <= NPU_AUDIT_OFF_RULE_HITS, "rules overlap");
_Static_assert(NPU_AUDIT_OFF_RULE_HITS + NPU_AUDIT_RULE_HIT_CAP * sizeof(struct npu_audit_rule_hit) <= NPU_AUDIT_OFF_RISK, "rule hits overlap");
_Static_assert(NPU_AUDIT_OFF_RISK + sizeof(struct npu_audit_risk) <= NPU_AUDIT_OFF_CLIENT_V6, "risk overlap");
_Static_assert(NPU_AUDIT_OFF_CLIENT_V6 + NPU_AUDIT_MAX_CLIENTS * 16U <= NPU_AUDIT_OFF_SQM_V6, "client v6 overlap");
_Static_assert(NPU_AUDIT_OFF_SQM_V6 + NPU_SQM_V6_CAP * sizeof(struct npu_sqm_v6_policy) <= NPU_AUDIT_OFF_OAF_DB, "v6 policy overlap");
_Static_assert(NPU_AUDIT_OFF_OAF_DB + NPU_AUDIT_OAF_DB_MAX <= NPU_AUDIT_OFF_EVENT_CLASS, "oaf db overlap");
_Static_assert(NPU_AUDIT_OFF_EVENT_CLASS + NPU_AUDIT_L7_CAP * sizeof(struct npu_audit_event_class) <= NPU_AUDIT_OFF_OAF_TELEM, "event class overlap");
_Static_assert(NPU_AUDIT_OFF_OAF_TELEM + sizeof(struct npu_audit_oaf_telem) <= NPU_AUDIT_OFF_OAF_APP_COUNTS, "oaf telemetry overlap");
_Static_assert(NPU_AUDIT_OFF_OAF_APP_COUNTS + NPU_OAF_MAX_APPS * sizeof(struct npu_oaf_app_count) <= NPU_AUDIT_OFF_SQM_CFG, "oaf app counts overlap");
_Static_assert(sizeof(struct npu_sqm_cfg) == 128, "sqm cfg size");
_Static_assert(sizeof(struct npu_audit_bakery_lock) == 32, "bakery lock size");
_Static_assert(sizeof(struct npu_sqm_stats) == 256, "sqm stats size");
_Static_assert(__builtin_offsetof(struct npu_sqm_stats, wifi_download_gen) == 188, "wifi download generation");
_Static_assert(sizeof(struct npu_sqm_flow_pol) == 40, "sqm flow pol size");
_Static_assert(sizeof(struct npu_audit_prebind_hdr) == 64, "prebind hdr size");
_Static_assert(sizeof(struct npu_audit_prebind_slot) == 1536, "prebind slot size");
_Static_assert(NPU_AUDIT_OFF_SQM_CFG + sizeof(struct npu_sqm_cfg) <= NPU_AUDIT_OFF_FOE_LOCK, "sqm cfg overlap");
_Static_assert(NPU_AUDIT_OFF_FOE_LOCK + sizeof(struct npu_audit_bakery_lock) <= NPU_AUDIT_OFF_SQM_STATS, "foe lock overlap");
_Static_assert(NPU_AUDIT_OFF_SQM_STATS + sizeof(struct npu_sqm_stats) <= NPU_AUDIT_OFF_PREBIND_RING, "sqm stats overlap");
_Static_assert(NPU_AUDIT_OFF_PREBIND_RING + sizeof(struct npu_audit_prebind_hdr) + NPU_AUDIT_PREBIND_CAP * sizeof(struct npu_audit_prebind_slot) <= NPU_AUDIT_OFF_UDP_ACTIVITY, "prebind ring overlap");
_Static_assert(sizeof(struct npu_udp_ring) == 660, "UDP activity layout");
_Static_assert(NPU_AUDIT_OFF_UDP_ACTIVITY + sizeof(struct npu_udp_ring) <= NPU_AUDIT_OFF_HTTP_TARGETS, "UDP activity overlap");
_Static_assert(NPU_AUDIT_OFF_HTTP_TARGETS + NPU_AUDIT_L7_CAP * sizeof(struct npu_audit_http_target) <= NPU_AUDIT_OFF_SQM_FLOW_POL, "http targets overlap");
_Static_assert(NPU_AUDIT_OFF_SQM_FLOW_POL + NPU_SQM_FLOW_POL_CAP * sizeof(struct npu_sqm_flow_pol) <= NPU_AUDIT_OFF_SQM_FOE_MARK, "sqm flow pol overlap");
_Static_assert(NPU_AUDIT_OFF_SQM_FOE_MARK + NPU_AUDIT_FOE_MAX <= NPU_AUDIT_OFF_IFC, "ifc overlap");
#endif

#endif /* NPU_AUDIT_ABI_H */
