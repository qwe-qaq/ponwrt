#include <assert.h>
#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include "../../audit/npu_audit_abi.h"

typedef uint8_t u8;
typedef uint16_t u16;
typedef uint32_t u32;
typedef uint64_t u64;
typedef int64_t ktime_t;

#define __iomem
#define AIROHA_MAX_NUM_QDMA 2
#define AIROHA_NUM_QOS_QUEUES 8
#define AIROHA_GDM4_IDX 4
#define FE_PSE_PORT_GDM3 3
#define FE_PSE_PORT_GDM4 9
#define AIROHA_FOE_QID 0x700U
#define AIROHA_FOE_CHANNEL 0xf800U
#define AIROHA_FOE_SHAPER_ID 0xff0000U
#define AIROHA_FOE_IB2_PSE_PORT 0x1e0U
#define AIROHA_PPE_SLOT_OWNER_NF 1
#include "handoff_modes.h"
#define NETREG_REGISTERED 1
#define FIELD_GET(mask, value) (((value) & (mask)) >> __builtin_ctz(mask))
#define field_get(mask, value) FIELD_GET(mask, value)
#define field_prep(mask, value) (((u32)(value) << __builtin_ctz(mask)) & (mask))
#define BIT(index) (1U << (index))
#define ARRAY_SIZE(array) (sizeof(array) / sizeof((array)[0]))
#define REG_CNTR_VAL(slot) (slot)
#define REG_CNTR_CFG(slot) (32 + (slot))
#define CNTR_EN_MASK BIT(31)
#define CNTR_ALL_DSCP_RING_EN_MASK BIT(28)
#define CNTR_CHAN_MASK 0xf8U
#define CNTR_SRC_MASK 0x0f000000U
#define FIELD_PREP(mask, value) field_prep(mask, value)
#define REG_LMGR_INIT_CFG 0x1000
#define REG_LMGR_FREE_DSCP 0x10f0
#define GENMASK(high, low) ((~0U << (low)) & (~0U >> (31 - (high))))
#define HW_FWD_DESC_NUM_MASK GENMASK(16, 0)
#define DECLARE_BITMAP(name, bits) u32 name[(bits) / 32]
#define mutex_lock(lock) spin_lock_bh(lock)
#define mutex_unlock(lock) spin_unlock_bh(lock)
#define seq_printf(stream, ...) printf(__VA_ARGS__)
#define netdev_from_priv(dev) (dev)
#define lower_32_bits(value) ((u32)(value))
#define upper_32_bits(value) ((u32)((value) >> 32))
#define max(left, right) ((left) > (right) ? (left) : (right))
#define clamp_t(type, value, low, high) ((value) > (high) ? (high) : max(value, low))
#define ktime_get() now_us
#define ktime_to_ms(time) ((time) / 1000)
#define ktime_ms_delta(end, start) ktime_to_ms((end) - (start))
#define readl(ptr) (*(ptr))
#define writel(value, ptr) (*(ptr) = (value))
#define wmb() ((void)0)
#define lockdep_assert_held(lock) assert(*(lock))
#define spin_lock_bh(lock) do { assert(!*(lock)); *(lock) = true; } while (0)
#define spin_unlock_bh(lock) do { assert(*(lock)); *(lock) = false; } while (0)
#define rcu_read_lock() spin_lock_bh(&rcu)
#define rcu_dereference(ptr) (assert(rcu), (ptr))
#define rcu_read_unlock() spin_unlock_bh(&rcu)
#define dev_warn_ratelimited(...) (warnings++)

struct delayed_work { int pending; };
struct seq_file { void *private; };
struct airoha_foe_ipv4_tuple { u32 src_ip, dest_ip, ports; };
struct airoha_foe_entry { struct { u32 data, ib2; } ipv4; };
struct airoha_ppe_slot { u32 owner; u64 generation; };
struct airoha_qdma { bool regs; u32 modes[4], counters[64]; };
struct airoha_gdm_dev { u32 reg_state; struct airoha_qdma *qdma; };
struct airoha_gdm_port { u32 id; struct airoha_gdm_dev *devs[2]; };
struct airoha_eth {
	struct airoha_qdma qdma[2];
	struct airoha_gdm_port *ports[4];
};
struct airoha_ppe {
	struct airoha_eth *eth;
	struct airoha_ifc *ifc;
	struct airoha_ppe_slot slots[2];
	u32 audit_dpi_epoch, sqm_chan_mask[2], sqm_chan_rate[2][32];
	u8 sqm_chan_mode[2][32], sqm_cntr_chan[2];
	bool sqm_cntr_armed[2];
};

static bool flow_offload_mutex = true, ppe_lock, rcu;
static struct airoha_eth eth;
static struct airoha_ppe ppe;
static struct airoha_foe_entry entry;
static struct airoha_foe_entry peer_entry;
static u16 weights[8];
static u32 return_fault, return_writes, return_slot;
static bool returning;
static struct airoha_gdm_port port;
static struct airoha_gdm_dev device;
static u32 bank, channel, reads, writes, warnings, fail_write, fail_read, q1_tick, runs;
static bool change_policy, busy, no_ack;
static u32 *change_after_arm;
static u32 decision, rewrite_tick, revoke_tick, drop_tick, ticks, free_count;
static ktime_t now_us;
static u32 *box;
static u32 *ifc_box(struct airoha_ifc *group);
static void usleep_range(int low, int high);

static struct airoha_foe_entry *airoha_ppe_foe_get_entry_locked(struct airoha_ppe *owner, u32 slot)
{
	assert(ppe_lock && owner == &ppe && slot < 2);
	return returning && slot == return_slot ? &peer_entry : &entry;
}

static int airoha_qdma_get_tx_queue_weight_raw(struct airoha_qdma *qdma, int ch,
					      int queue, u16 *value)
{
	assert(qdma == device.qdma && !ppe_lock && ch == channel);
	*value = weights[queue];
	return 0;
}

static int airoha_qdma_write_tx_queue_weight_raw(struct airoha_qdma *qdma, int ch,
						int queue, u16 value)
{
	assert(qdma == device.qdma && !ppe_lock && ch == channel && queue == 3);
	return_writes++;
	if (value && (return_fault == 8 || (return_fault == 7 && return_writes == 2)))
		return -EIO;
	weights[queue] = value;
	return !value && return_fault == 6 ? -EIO : 0;
}

#define airoha_qdma_set_tx_queue_weight_raw airoha_qdma_write_tx_queue_weight_raw

static u32 mode_mask(void)
{
	return 7U << (4 * (channel % 8));
}

static void airoha_qdma_rmw(struct airoha_qdma *qdma, u32 slot, u32 mask, u32 value)
{
	u32 *word = &qdma->modes[channel / 8];

	assert(!ppe_lock && !rcu && qdma == device.qdma);
	assert(slot == 0x1040 + 4 * (channel / 8) && mask == mode_mask());
	assert(!(value & ~mask));
	if (++writes == 1 && !returning) {
		assert(FIELD_GET(mask, value) == 6 && !box[8]);
		assert(box[17] == box[0] && box[19] == 2);
		if (change_after_arm)
			(*change_after_arm)++;
	}
	if (writes != fail_write && fail_write != UINT32_MAX)
		*word = (*word & ~mask) | value;
}

static u32 airoha_qdma_rr(struct airoha_qdma *qdma, u32 slot)
{
	assert(!ppe_lock && qdma == device.qdma);
	if (slot == 0x1040 + 4 * (channel / 8)) {
		u32 word = qdma->modes[channel / 8];

		return ++reads == fail_read ? word ^ mode_mask() : word;
	}
	if (slot == REG_LMGR_INIT_CFG)
		return 0x51802000;
	if (slot == REG_LMGR_FREE_DSCP)
		return 0x80000000 | free_count;
	assert(slot == 17 || slot == 19 || slot == 25 || slot == 27 ||
	       slot == 8 || slot == 9 || slot == 40 || slot == 41);
	return qdma->counters[slot];
}

static void airoha_npu_sqm_cntr_set(struct airoha_qdma *qdma, u32 slot, u32 cfg)
{
	assert(slot == 8 || slot == 9);
	assert(!cfg || cfg == (slot == 8 ? 0x91000001 : 0x95000003));
	qdma->counters[slot] = 0;
	qdma->counters[REG_CNTR_CFG(slot)] = cfg;
}

#include "handoff_functions.h"

static struct airoha_ifc groups[IFC_CAPACITY], *group;
static u32 shm[(IFC_BOX - 0x5e6010) / sizeof(u32) + 64];

static void set_pressure(u32 tx, u32 rx, bool game, bool pending)
{
	struct npu_sqm_stats stats = {
		.active = 1, .active_gen = 7, .game_active = game,
		.wan_tx_kbps = tx, .wan_rx_kbps = rx, .meter_pending = pending,
	};

	memcpy(shm + (0x5e7000 - 0x5e6010) / sizeof(u32), &stats, sizeof(stats));
}

static u32 *ifc_box(struct airoha_ifc *head)
{
	assert(head == groups || head == groups + 1);
	return shm + (IFC_BOX - 0x5e6010 + head->index * IFC_STRIDE) / sizeof(u32);
}

static void usleep_range(int low, int high)
{
	assert(!ppe_lock && !rcu && flow_offload_mutex);
	now_us += (low + high) / 2;
	if (returning) {
		u32 *other = ifc_box(groups + !group->index);

		assert(other[8] == group->direction + 1 && other[20] == other[0] && other[21] == other[0]);
		if (low == 300) {
			assert(weights[3] == 16 && box[8] == group->direction + 1);
			if (return_fault != 1)
				peer_entry.ipv4.data = 0x7f0400 | (channel << 11);
			return;
		}
		assert(!weights[3] && !box[8] && low == 900);
		if (return_fault == 18) {
			if (!ticks++) {
				now_us += 4000;
				entry.ipv4.data = 0x7f0300 | (channel << 11);
			}
			return;
		}
		if (++ticks == 4)
			entry.ipv4.data = 0x7f0300 | (channel << 11);
		if (ticks < (return_fault == 19 ? 239 : return_fault == 16 ? 85 : 57) ||
		    return_fault == 2 || return_fault == 20)
			device.qdma->counters[group->direction ? 8 : 17]++;
		if (return_fault == 3)
			device.qdma->counters[group->direction ? 9 : 27]++;
		if (return_fault == 4)
			shm[0]++;
		if (return_fault == 5)
			ppe.slots[return_slot].generation++;
		return;
	}
	if (low == 100) {
		assert(!box[8] && !writes && group->permit == box + 8);
		if (!no_ack) {
			box[19] = decision;
			box[17] = box[0];
			if (change_policy)
				shm[0]++;
		}
		return;
	}
	if (FIELD_GET(AIROHA_FOE_QID, entry.ipv4.data) == 3)
		assert(low == 200 && high == 300);
	else
		assert(low == 900 && high == 1100);
	assert(box[8] == group->direction + 1);
	assert(FIELD_GET(mode_mask(), device.qdma->modes[channel / 8]) == TC_SCH_WRR3);
	assert(reads == 2 && writes == 1);
	if (++ticks == rewrite_tick)
		entry.ipv4.data = (channel << 11) | (1U << 8);
	if (busy || ticks <= rewrite_tick + 2)
		device.qdma->counters[19]++;
	if (ticks == q1_tick)
		device.qdma->counters[17]++;
	if (ticks == drop_tick)
		device.qdma->counters[25]++;
	if (ticks == revoke_tick) {
		spin_lock_bh(&ppe_lock);
		ifc_revoke_slot(&ppe, group->pair[group->direction].slot);
		spin_unlock_bh(&ppe_lock);
	}
}

static void select_channel(u32 number, enum tx_sched_mode mode)
{
	channel = number;
	ppe.sqm_chan_mask[bank] = BIT(channel);
	ppe.sqm_chan_rate[bank][channel] = 20000;
	ppe.sqm_cntr_chan[bank] = channel;
	entry.ipv4.data = (channel << 11) | (3U << 8);
	device.qdma->modes[channel / 8] &= ~mode_mask();
	device.qdma->modes[channel / 8] |= field_prep(mode_mask(), mode);
}

static void setup(u32 direction, u32 index)
{
	memset(groups, 0, sizeof(groups));
	memset(shm, 0, sizeof(shm));
	eth = (struct airoha_eth){};
	ppe = (struct airoha_ppe){ .eth = &eth, .ifc = groups };
	group = &groups[index];
	group->index = index;
	group->ppe = &ppe;
	group->direction = direction;
	group->automatic = group->bounded = group->tcp = group->migrated = true;
	group->policy_gen = shm[0] = 7;
	shm[1] = 1;
	shm[2] = shm[3] = 20000;
	set_pressure(15000, 15000, false, false);
	for (int slot = 0; slot < 2; slot++) {
		group->pair[slot].slot = slot;
		group->pair[slot].qid = 3;
		ppe.slots[slot].owner = AIROHA_PPE_SLOT_OWNER_NF;
		ppe.slots[slot].generation = group->pair[slot].generation = (1ULL << 32) + 9;
	}
	box = ifc_box(groups) + index * IFC_STRIDE / sizeof(u32);
	bank = index;
	device = (struct airoha_gdm_dev){ NETREG_REGISTERED, &eth.qdma[bank] };
	device.qdma->regs = true;
	for (u32 word = 0; word < 4; word++)
		device.qdma->modes[word] = 0x89abcdefU ^ word;
	port = (struct airoha_gdm_port){ direction ? 4 : 1, { NULL, &device } };
	eth.ports[2] = &port;
	select_channel(direction ? 0 : 2, TC_SCH_WRR6);
	ppe.sqm_cntr_armed[bank] = true;
	entry.ipv4.ib2 = (direction ? 9 : 1) << 5;
	decision = rewrite_tick = 2;
	free_count = 8192 - 10;
	now_us = ticks = revoke_tick = drop_tick = reads = writes = warnings = fail_write = 0;
	q1_tick = fail_read = 0;
	change_policy = busy = no_ack = false;
	change_after_arm = NULL;
}

static void run(void)
{
	bool defer = ifc_needs_tcp_handoff(group);
	u32 saved[4];
	u32 sample[4] = { 1, 2, 3, 4 };

	runs++;
	memcpy(saved, device.qdma->modes, sizeof(saved));
	box[8] = 99;
	spin_lock_bh(&ppe_lock);
	ifc_publish(group, box, 12, sample, defer);
	spin_unlock_bh(&ppe_lock);
	assert(group->permit == box + 8 && box[0] == group->seq && box[2] == 12);
	assert(box[9] == group->direction && box[13] == 9 && box[14] == 1 && box[15] == 7);
	assert(!memcmp(box + 4, sample, sizeof(sample)));
	if (defer) {
		assert(!box[8]);
		ifc_finish_tcp_handoff(group, box);
	}
	assert(!ppe_lock && !rcu);
	assert(!memcmp(saved, device.qdma->modes, sizeof(saved)));
	assert(!writes || reads == writes + 1);
	assert(!group->handoff_ok || (group->pair[group->direction].qid == 1 &&
				     groups->handoff_ms == ktime_to_ms(now_us) &&
				     group->handoff_ms == groups->handoff_ms));
}

static void test_return(u32 direction)
{
	for (u32 index = 0; index < 2; index++) {
		for (return_fault = 0; return_fault <= 20; return_fault++) {
			if (return_fault == 17 && !direction)
				continue;
			setup(direction, 0);
			ppe.sqm_cntr_chan[0] = 2;
			returning = true;
			return_slot = (!index) ^ direction;
			return_writes = 0;
			free_count = 8192 - 90;
			weights[3] = 16;
			weights[4] = 24;
			group->active = true;
			group->count = 2;
			group->samples = 7;
			group->seq = 16;
			groups[1] = *group;
			groups[1].index = 1;
			groups[1].pair[0].slot = 1;
			groups[1].pair[1].slot = 0;
			group = groups + index;
			group->pair[direction].qid = 1;
			entry.ipv4.data = 0x7f0100 | (channel << 11);
			peer_entry = entry;
			peer_entry.ipv4.data = 0x7f0300 | (channel << 11);
			box = ifc_box(group);
			u32 *other = ifc_box(groups + !index);
			group->permit = box + 8;
			groups[!index].permit = other + 8;
			box[0] = box[17] = other[0] = other[17] = other[21] = 16;
			box[8] = box[22] = other[22] = direction + 1;
			other[19] = 1;
			box[19] = 2;
			switch (return_fault) {
			case 9: other[21] = 14; break;
			case 10: other[22] = 2 - direction; break;
			case 11: free_count = 8192; break;
			case 12: now_us = 1000000; break;
			case 13: weights[4] = 0; break;
			case 14: ppe.sqm_cntr_armed[0] = false; break;
			case 15: groups[!index].permit = NULL; break;
			case 17: device.qdma->counters[40] = 123; break;
			case 19: free_count = 8192 - 376; break;
			case 20: free_count = 8192 - 800; break;
			}
			ifc_drain_duplex(groups);
			assert(device.qdma->counters[40] == (return_fault == 17 ? 123 : 0));
			assert(!device.qdma->counters[41]);
			assert(groups->drain_high == (return_fault >= 19));
			assert(groups->drain_busy == (return_fault == 11 || return_fault == 14 || return_fault == 17));
			if (return_fault >= 19)
				assert(groups->drain_peak == 8192 - free_count);
			assert(!ppe_lock && !rcu && !other[8] && !other[20]);
			assert(weights[3] == (return_fault == 8 ? 0 : 16));
			assert(groups->isolated == (return_fault == 8));
			assert(warnings == (return_fault == 8));
			assert((direction ? groups->down_drain_ok : groups->drain_ok) ==
			       (!return_fault || return_fault == 7 || return_fault == 16 || return_fault == 18 || return_fault == 19));
			assert(groups->drain_extended == (return_fault == 2 || return_fault == 16 || return_fault == 20));
			if (return_fault == 1 || (return_fault >= 9 && return_fault <= 15) || return_fault == 17)
				assert(!return_writes && !ticks && box[8]);
			else if (return_fault == 6)
				assert(return_writes == 2 && box[8] && group->handoff_fail);
			else {
				assert(!box[8] && !group->permit);
				assert(return_writes == (return_fault == 7 || return_fault == 8 ? 3 : 2));
				assert(group->handoff_timeout == (return_fault == 2 || return_fault == 20));
				assert(group->handoff_abort == (return_fault == 3 || return_fault == 4));
				if (!return_fault)
					assert(ticks == 59);
				if (return_fault == 18)
					assert(ticks == 4 && groups->drain_ms == 8);
				if (return_fault == 19)
					assert(ticks == 241 && groups->drain_ms == 241);
				if (return_fault == 20)
					assert(ticks == 280);
			}
			runs++;
			returning = false;
		}
	}
}

static void status_rows(void)
{
	struct ifc_pool pool = { .mask = 3, .eligible = 2, .measured_mask = 3, .persistent = true };
	struct seq_file file = { .private = groups };

	setup(1, 0);
	run();
	group->active = true;
	group->count = group->samples = group->epoch = 1;
	box[18] = 18000;
	flow_offload_mutex = false;
	assert(!ifc_status_show(&file, NULL));
	group->pool = &pool;
	group->count = 2;
	groups[1] = *group;
	groups[1].index = 1;
	groups[1].direction = 0;
	groups[1].tcp = groups[1].bounded = false;
	groups[1].handoff_ok = 0;
	groups[1].handoff_abort = 2;
	box = ifc_box(groups + 1);
	groups[1].permit = box + 8;
	box[17] = groups[1].seq;
	box[18] = 2048;
	box[19] = 1;
	assert(!ifc_status_show(&file, NULL));
	assert(!flow_offload_mutex && !ppe_lock);
}

int main(void)
{
	enum tx_sched_mode mode;

	assert(TC_SCH_SP == 1 && TC_SCH_WRR6 == 3 && TC_SCH_WRR3 == 6 && TC_SCH_WRR2 == 7);
	setup(1, 0);
	decision = 1;
	run();
	assert(!box[8] && !reads && !writes);
	setup(1, 0);
	no_ack = true;
	run();
	assert(!box[8] && !reads && !writes && now_us == 15000);

	for (int index = 0; index < 2; index++) {
		for (int direction = 0; direction < 2; direction++) {
			setup(direction, index);
			set_pressure(direction ? 20000 : 2820, direction ? 2820 : 20000, false, false);
			rewrite_tick = 0;
			run();
			assert(!box[8] && !writes && !ticks && !group->handoff_timeout);
			setup(direction, index);
			set_pressure(14999, 14999, false, false);
			run();
			assert(!box[8] && !writes && !ticks && !group->handoff_timeout);
			setup(direction, index);
			set_pressure(20000, 20000, true, true);
			run();
			assert(!box[8] && !writes && !ticks);
			setup(direction, index);
			shm[direction ? 3 : 2] = 300000;
			run();
			assert(!box[8] && !writes && !ticks);
			setup(direction, index);
			set_pressure(0, 0, true, false);
			run();
			assert(group->handoff_ok == 1 && !group->handoff_timeout);
		}
	}

	for (int index = 0; index < 2; index++) {
		setup(1, index);
		run();
		assert(box[8] == 2 && reads == 3 && writes == 2 && group->handoff_ok == 1);
		assert(ticks == 6 && !group->handoff_abort && !group->handoff_fail);
	}
	for (u32 number = 0; number < 32; number++) {
		for (mode = TC_SCH_WRR8; mode <= TC_SCH_WRR2; mode++) {
			setup(number & 1, (number >> 1) & 1);
			select_channel(number, mode);
			run();
			if (mode == TC_SCH_SP || mode >= TC_SCH_WRR3)
				assert(reads == 1 && !writes && !box[8] && !ticks);
			else
				assert(writes == 2 && group->handoff_ok == 1 && ticks == 6);
		}
	}
	setup(1, 0);
	busy = true;
	device.qdma->counters[17] = 99;
	q1_tick = 4;
	run();
	assert(ticks == 4 && writes == 2 && group->handoff_ok == 1);
	setup(1, 0);
	busy = true;
	q1_tick = 1;
	run();
	assert(ticks == 12);
	setup(1, 0);
	busy = true;
	run();
	assert(ticks == 2 + 10 && writes == 2 && group->handoff_ok == 1);
	setup(1, 0);
	busy = true;
	device.qdma->counters[19] = UINT32_MAX - 5;
	run();
	assert(ticks == 2 + 10 && device.qdma->counters[19] == 6);
	setup(1, 0);
	busy = true;
	free_count = 8192;
	run();
	assert(ticks == 2 + 1);
	setup(1, 0);
	busy = true;
	free_count = 8192 - 300;
	run();
	assert(ticks == 2 + 160);
	setup(0, 0);
	ppe.sqm_cntr_chan[0] = 0;
	run();
	assert(box[8] == 1 && ticks == 2 + 31 && group->handoff_ok == 1 && writes == 2);
	setup(0, 0);
	ppe.sqm_cntr_armed[0] = false;
	free_count = 8192 - 300;
	run();
	assert(ticks == 2 + 80);
	setup(0, 0);
	ppe.sqm_cntr_armed[0] = false;
	free_count = 0x20001;
	assert(!airoha_npu_sqm_qdma_backlog(&ppe, bank));
	run();
	assert(ticks == 2 + 25);
	setup(1, 0);
	busy = true;
	drop_tick = 12;
	run();
	assert(ticks == 12 && group->handoff_abort == 1);

	for (int phase = 1; phase <= 2; phase++) {
		setup(1, 0);
		drop_tick = phase == 1 ? 1 : 4;
		run();
		assert(ticks == drop_tick && group->handoff_abort == 1 && writes == 2);
		assert(group->handoff_ok == phase - 1 && !group->handoff_timeout);
		assert(phase == 2 || !box[8]);
		setup(1, 0);
		revoke_tick = phase == 1 ? 1 : 4;
		run();
		assert(ticks == revoke_tick && !group->permit && !box[8] && writes == 2);
		assert(group->handoff_ok == phase - 1 && !group->handoff_timeout);
	}
	setup(1, 0);
	rewrite_tick = 0;
	run();
	assert(ticks == 100 && !box[8] && group->handoff_timeout == 1 && writes == 2);
	setup(1, 0);
	group->pair[1].qid = 1;
	run();
	assert(box[8] == 2 && !reads && !writes && !now_us);

	for (int reason = 0; reason < 3; reason++) {
		setup(1, 0);
		if (reason == 0)
			ppe.sqm_chan_mask[0] = 0;
		if (reason == 1)
			entry.ipv4.ib2 = 3 << 5;
		if (reason == 2)
			device.reg_state = 0;
		run();
		assert(box[8] == 2 && !reads && !writes);
	}
	setup(1, 0);
	change_policy = true;
	run();
	assert(!box[8] && !writes && !ticks);
	setup(1, 0);
	change_after_arm = shm;
	run();
	assert(!box[8] && writes == 2 && !ticks);
	for (int fault = 1; fault <= 2; fault++) {
		setup(1, 0);
		fail_write = fault;
		run();
		assert(group->handoff_fail == 1 && writes == fault + 1 && !warnings);
		assert(fault == 2 || (!box[8] && !ticks));
		setup(0, 1);
		select_channel(31, TC_SCH_WRR4);
		fail_read = fault + 1;
		run();
		assert(group->handoff_fail == 1 && writes == fault + 1 && !warnings);
		assert(fault == 2 || (!box[8] && !ticks));
	}
	setup(1, 0);
	assert(airoha_npu_sqm_chan_mode_get(&ppe, 2, 0, &mode) == -EINVAL);
	assert(airoha_npu_sqm_chan_mode_get(&ppe, 0, 0, NULL) == -EINVAL);
	assert(airoha_npu_sqm_chan_mode_get(&ppe, 0, 32, &mode) == -EINVAL);
	assert(airoha_npu_sqm_chan_mode_set(&ppe, 0, 32, 1) == -EINVAL);
	assert(airoha_npu_sqm_chan_mode_set(&ppe, 2, 0, 1) == -EINVAL);
	assert(airoha_npu_sqm_chan_mode_set(&ppe, 0, 0, 8) == -EINVAL);
	assert(airoha_npu_sqm_chan_mode_get(&ppe, 1, 0, &mode) == -ENODEV);
	assert(airoha_npu_sqm_chan_mode_set(&ppe, 1, 0, 1) == -ENODEV);
	assert(!airoha_npu_sqm_qdma_backlog(&ppe, 1));
	assert(!airoha_npu_sqm_qdma_backlog(&ppe, 2));
	test_return(0);
	test_return(1);
	status_rows();
	printf("TCP handoff passed %u runs including 32 channels x 8 modes\n", runs);
	return 0;
}
