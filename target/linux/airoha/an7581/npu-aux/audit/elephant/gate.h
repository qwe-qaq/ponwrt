/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef AN7581_IFC_GATE_H
#define AN7581_IFC_GATE_H
#include "elephant.h"

static inline uint32_t sqm_wifi_download_gen(const struct npu_sqm_cfg *cfg, uint32_t mode,
		uint32_t tx_kbps, uint32_t free0, uint32_t free1)
{
	if (!cfg->enabled || !cfg->auto_demote_en || cfg->wan_pse_port != 1U || cfg->wan_bank ||
	    cfg->bulk_pct_idle < 98U || !cfg->dl_kbps || !cfg->ul_kbps ||
	    (mode != NPU_SQM_MODE_IDLE && mode != NPU_SQM_MODE_CONGESTION) ||
	    tx_kbps >= cfg->ul_kbps - cfg->ul_kbps / 4U ||
	    (free0 && free0 < 512U) || (free1 && free1 < 512U))
		return 0U;
	return cfg->gen;
}

static inline int sqm_wifi_download(uint32_t ib1, uint32_t pse, uint32_t chan,
		uint32_t cls, int policy)
{
	uint32_t type = (ib1 >> 25) & 63U;

	return !policy && pse == 3U && chan == 9U && cls == NPU_SQM_CLASS_BULK &&
	       (type == 16U || type == 21U);
}

static inline int ifc_plain_binding(uint32_t ib1, uint32_t ib2, uint32_t data)
{
	return !(ib1 & 0x004f0000U) && !(ib2 >> 24) && !(data & 128U);
}

/* Both legs must pass the policy scan. The kernel verifies each live
 * binding and its peer in SRAM before assigning a counter. */
static inline int ifc_candidate(uint32_t ib1, uint32_t ib2, uint32_t data,
		uint32_t wan, int policy, uint8_t baseline)
{
	uint32_t pse = (ib2 >> 5) & 15U;
	return !policy && baseline == NPU_SQM_CLASS_INHERIT && wan == 1U &&
	       (pse == 1U || pse == 9U) && ((ib1 >> 25) & 31U) == 16U &&
	       ifc_plain_binding(ib1, ib2, data);
}

/* A duplicated slot must never inherit a different counter's decision. */
static inline int ifc_owner(volatile const struct npu_ifc_observer *a,
		volatile const struct npu_ifc_observer *b, uint32_t slot)
{
	int first = a->slot == slot && (a->direction || (a->small_seq && a->small_seq == a->seq));
	int second = b->slot == slot && (b->direction || (b->small_seq && b->small_seq == b->seq));
	return first && second ? -2 : first ? 0 : second ? 1 : -1;
}

/* Check both the scan snapshot and the SRAM row held under the PPE lock. */
static inline int ifc_key_valid(volatile const struct npu_ifc_observer *b,
		uint32_t idx, uint32_t ib1, uint32_t sip, uint32_t dip,
		uint32_t ports, uint32_t data, uint32_t ib2, uint32_t wan)
{
	uint32_t dir = b->direction, magic = b->magic;
	uint32_t pse = (ib2 >> 5) & 15U;
	return idx < NPU_AUDIT_FOE_SRAM_MAX && b->slot == idx &&
	       (b->gen_lo || b->gen_hi) && (dir == 1U || dir == 2U) &&
	       (magic == NPU_IFC_UDP || magic == NPU_IFC_TCP) &&
	       ((ib1 >> 25) & 63U) == (magic == NPU_IFC_TCP ? 16U : 48U) &&
	       ifc_plain_binding(ib1, ib2, data) && wan && pse != 3U && (pse == wan) == (dir == 1U) &&
	       b->sip == sip && b->dip == dip && b->ports == ports;
}

static inline int ifc_sample_current(volatile const struct npu_ifc_observer *box,
		uint32_t seen, uint32_t epoch, uint32_t qid)
{
	uint32_t published = box->seq;
	if (!seen || (seen & 1U) || box->ack != seen || !epoch || box->epoch != epoch)
		return 0;
	if (published == seen)
		return 1;
	uint32_t next = seen == 0xfffffffeU ? 2U : seen + 2U;
	return qid == NPU_SQM_CLASS_BULK && (published == next - 1U || published == next);
}

static inline int ifc_pressure_ready(volatile const struct npu_sqm_cfg *cfg,
		volatile const struct npu_sqm_stats *stats)
{
	return cfg->enabled && stats->active && cfg->gen == stats->active_gen && !stats->meter_pending;
}

#define IFC_BULK_KBPS 10000U

struct ifc_small_lease {
	uint32_t epoch, gen_lo, gen_hi, policy_gen, slot, sip, dip, ports;
};

static inline int ifc_small_owner(const struct ifc_small_lease *lease,
		volatile const struct npu_ifc_observer *box)
{
	return lease->epoch && lease->epoch == box->epoch && box->magic == NPU_IFC_TCP &&
	       (box->sample_direction == 1U || box->sample_direction == 2U) &&
	       (!box->direction || box->direction == box->sample_direction) && (lease->gen_lo || lease->gen_hi) &&
	       lease->gen_lo == box->gen_lo && lease->gen_hi == box->gen_hi &&
	       lease->policy_gen && lease->policy_gen == box->policy_gen &&
	       lease->slot < NPU_AUDIT_FOE_SRAM_MAX && lease->slot == box->slot &&
	       lease->sip == box->sip && lease->dip == box->dip && lease->ports == box->ports;
}

static inline int ifc_small_sample(uint32_t decision, uint32_t kbps,
		uint64_t bytes, uint64_t packets)
{
	return decision == NORMAL && kbps < IFC_BULK_KBPS && packets >= 64U &&
	       packets <= 5000000U && bytes >= packets * 78U && bytes <= packets * 100U;
}

static inline int ifc_small_config(volatile const struct npu_sqm_cfg *cfg,
		volatile const struct npu_sqm_stats *stats, uint32_t generation)
{
	return generation && cfg->gen == generation && ifc_pressure_ready(cfg, stats) &&
	       cfg->wan_pse_port == 1U && !cfg->wan_bank && cfg->ul_kbps &&
	       cfg->wan_chan < 32U && cfg->lan_qdma0_chan != cfg->wan_chan + 1U &&
	       (!cfg->wan_chan_override || cfg->wan_chan_override == cfg->wan_chan + 1U);
}

static inline int ifc_drain_allowed(volatile const struct npu_ifc_observer *box,
		const struct ifc_small_lease *lease, uint32_t seq,
		volatile const struct npu_sqm_cfg *cfg, volatile const struct npu_sqm_stats *stats,
		uint32_t data, uint32_t pse, int policy)
{
	uint32_t queue = (data >> 8) & 7U;
	uint32_t channel = (data >> 11) & 31U;
	uint32_t direction = box->direction;
	return !policy && seq && !(seq & 1U) && box->seq == seq && box->ack == seq &&
	       box->decision == NORMAL && box->kbps < IFC_BULK_KBPS &&
	       box->small_seq == seq && ifc_small_owner(lease, box) &&
	       ifc_small_config(cfg, stats, lease->policy_gen) &&
	       (queue == NPU_SQM_CLASS_Q3 || queue == NPU_SQM_CLASS_Q2) &&
	       ((data >> 16) & 255U) == NPU_SQM_METER_NONE &&
	       ((direction == 1U && pse == 1U && channel == cfg->wan_chan) ||
		(direction == 2U && pse == 9U && cfg->dl_kbps && channel + 1U == cfg->lan_qdma0_chan)) &&
	       box->direction == direction && box->sample_direction == direction &&
	       box->drain_seq == seq && box->seq == seq;
}

static inline int ifc_game_demand(uint32_t bytes, uint32_t packets, uint32_t elapsed_ms,
		int previous)
{
	uint32_t threshold = previous ? IFC_BULK_KBPS / 2U : IFC_BULK_KBPS;
	uint32_t min_headers = 14U + 20U + 8U;
	return elapsed_ms && elapsed_ms < 300U &&
	       bytes >= (uint64_t)packets * min_headers + threshold * elapsed_ms / 8U;
}

static inline int ifc_direction_pressure(uint32_t direction, volatile const struct npu_sqm_cfg *cfg,
		volatile const struct npu_sqm_stats *stats, uint32_t retained, uint32_t game_mask)
{
	uint32_t cap = direction == 1U ? cfg->ul_kbps : cfg->dl_kbps;
	uint32_t rate = direction == 1U ? stats->wan_tx_kbps : stats->wan_rx_kbps;
	return (direction == 1U || direction == 2U) && ifc_pressure_ready(cfg, stats) && cap &&
	       (rate >= cap - cap / 4U || (retained & direction) ||
		(stats->game_active && (game_mask & direction)));
}

static inline int ifc_pressure(uint32_t direction, volatile const struct npu_sqm_cfg *cfg,
		volatile const struct npu_sqm_stats *stats, uint32_t retained)
{
	return ifc_direction_pressure(direction, cfg, stats, retained, 3U);
}

struct ifc_load_history {
	uint32_t latest, previous;
};

static inline uint32_t ifc_sample_load(struct ifc_load_history *history,
		volatile const struct npu_sqm_cfg *cfg, volatile const struct npu_sqm_stats *stats,
		uint32_t elapsed_ms)
{
	if (!ifc_pressure_ready(cfg, stats) || stats->game_active || elapsed_ms >= 300U) {
		history->latest = history->previous = 0;
		return 0;
	}
	uint32_t retained = history->latest | history->previous;
	history->previous = history->latest;
	history->latest = ifc_pressure(1, cfg, stats, 0) | (ifc_pressure(2, cfg, stats, 0) << 1);
	return retained;
}

/* CT wired GDM1/GDM4 use QDMA0. Only replace the loss policer when
 * the final FOE channel (including WAN remap) has its own shaper. */
static inline int sqm_tcp_shaped(volatile const struct npu_sqm_cfg *cfg,
		int automatic, uint32_t ib1, uint32_t cls, uint32_t pse, uint32_t chan)
{
	if (!automatic || cls != NPU_SQM_CLASS_BULK || ((ib1 >> 25) & 63U) != 16U ||
	    !cfg->enabled || cfg->wan_pse_port != 1U || cfg->wan_bank != 0U)
		return 0;
	if (pse == 1U)
		return cfg->ul_kbps && cfg->wan_chan == chan;
	return pse == 9U && cfg->dl_kbps && cfg->lan_qdma0_chan == chan + 1U &&
	       cfg->wan_chan != chan;
}

/* WAN ingress can slow before the wired egress drains. Only retain an
 * existing Q1/127 TCP lease. LAN traffic alone must never trigger Q1. */
static inline uint32_t ifc_tcp_retained(volatile const struct npu_sqm_cfg *cfg,
		uint32_t ib1, uint32_t pse, uint32_t chan, uint32_t qid, uint32_t meter,
		uint32_t lan_tx_kbps, uint32_t recent)
{
	if (meter != NPU_SQM_METER_NONE || !sqm_tcp_shaped(cfg, 1, ib1, qid, pse, chan))
		return 0;
	if (pse == 9U && lan_tx_kbps >= cfg->dl_kbps - cfg->dl_kbps / 4U)
		return 2U;
	return recent & (pse == 1U ? 1U : 2U);
}
#endif
