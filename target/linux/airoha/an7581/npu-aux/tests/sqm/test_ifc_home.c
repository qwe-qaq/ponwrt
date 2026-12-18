#include <assert.h>
#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

typedef uint32_t u32;
typedef uint64_t u64;
#define __iomem
#define DECLARE_BITMAP(name, bits) u64 name[(bits) / 64]
struct delayed_work { unsigned int pending; };
struct airoha_foe_ipv4_tuple { u32 src_ip, dest_ip, ports; };
#include "ifc_types.h"

#define FIELD_GET(mask, value) (((value) & (mask)) >> __builtin_ctz(mask))
#define AIROHA_FOE_IB1_BIND_STATE (3U << 28)
#define AIROHA_FOE_IB1_BIND_PACKET_TYPE (7U << 25)
#define AIROHA_FOE_IB1_BIND_UDP (1U << 30)
#define AIROHA_FOE_IB1_BIND_PPPOE (1U << 22)
#define AIROHA_FOE_IB1_BIND_VLAN_LAYER (15U << 16)
#define AIROHA_FOE_IB2_PSE_PORT (15U << 5)
#define AIROHA_FOE_IB2_DSCP (255U << 24)
#define AIROHA_FOE_DPI (1U << 7)
#define AIROHA_FOE_QID (7U << 8)
#define AIROHA_FOE_SHAPER_ID (255U << 16)
#define REG_FE_CSR_IFC_CFG 0x200
#define REG_PPE_TB_HASH_CFG(bank) 0xe50
#define REG_PPE_HASH_SEED(bank) 0xe44
#define REG_PPE_TB_CFG(bank) 0xe1c
#define PPE_HASH_SEED 0x12345678
#define PPE_SRAM_TB_NUM_ENTRY_MASK (7U << 24)
#define PPE_SRAM_NUM_ENTRIES 8192
#define airoha_is_7581(eth) true
#define CFG 0x00ffbb1eU
#define LIVE_DATA ((127U << 16) | (3U << 8) | 5U)
enum { AIROHA_FOE_STATE_INVALID, AIROHA_FOE_STATE_UNBIND, AIROHA_FOE_STATE_BIND };
enum { AIROHA_PPE_SLOT_OWNER_NONE, AIROHA_PPE_SLOT_OWNER_NF };
enum { PPE_PKT_TYPE_IPV4_HNAPT, FLOW_TYPE_L4 };
enum { HOME = 4, UP = HOME ^ 0x334, DOWN = 3, HOME2 = 8, UP2 = HOME2 ^ 0x330,
       DOWN2 = 7, LIMIT = UP2 + 8 };
enum dual_case { SINGLE, SUCCESS, COMMIT_FAIL, RETIRE_FAIL, OWNER_CHANGED,
		 GENERATION_CHANGED, HW_REUSED, SLOT_REUSED, TARGET_BUSY };

struct airoha_foe_entry {
	u32 ib1;
	struct {
		struct airoha_foe_ipv4_tuple orig_tuple, new_tuple;
		u32 ib2, data;
	} ipv4;
};
struct airoha_flow_table_entry {
	struct airoha_flow_table_entry *next;
	struct airoha_foe_entry data;
	u32 type, hash, dpi_epoch;
	u64 slot_gen;
};
struct airoha_ppe_slot {
	u32 owner;
	u64 generation;
	void *intra;
};
struct airoha_eth { u32 cfg; };
struct airoha_ppe {
	struct airoha_eth *eth;
	u32 audit_dpi_epoch;
	struct airoha_ppe_slot slots[LIMIT];
	struct airoha_foe_entry entries[LIMIT];
	struct airoha_flow_table_entry *foe_flow[LIMIT];
};

static struct airoha_eth hw;
static struct airoha_ppe device;
static struct airoha_ifc groups[2];
static struct airoha_flow_table_entry candidate;
static struct airoha_flow_table_entry second;
static enum dual_case scenario;
static struct airoha_ppe_slot retired_slot;
static struct airoha_foe_entry retired_entry;
static u32 policy, writes, cfg_writes, verifies, revoked, timeout_slot;
static bool locked, cfg_fault, stale, entering, miss_once;
static u32 wrong_reg;
static u32 up_reads;
static u32 return_slot, spare_reads;
static bool reuse_spare;
static u32 miss_slot, skip_reads, miss_reads;

#define spin_lock_bh(lock) do { assert(!locked); locked = true; } while (0)
#define spin_unlock_bh(lock) do { assert(locked); locked = false; } while (0)
#define lockdep_assert_held(lock) assert(locked)
#define hlist_for_each_entry(item, head, member) \
	for ((item) = *(head); (item); (item) = (item)->next)
#define airoha_ppe_get_total_sram_num_entries(ppe) LIMIT
#define airoha_ppe_foe_get_entry_hash(ppe, entry) ((entry)->ipv4.orig_tuple.src_ip == 11 ? HOME2 : HOME)
#define airoha_ppe_l4_data(entry) (&(entry)->ipv4.data)
#define airoha_intra_evict(ppe, slot) assert(scenario && !entering ? \
	(slot) == HOME || (slot) == HOME2 || (slot) == UP : scenario ? (slot) == UP || (slot) == UP2 || \
	((slot) == HOME && scenario == RETIRE_FAIL) : (slot) == (entering ? UP : return_slot))
#define ifc_revoke_slot(ppe, slot) do { assert((slot) == (scenario && !entering ? \
	(revoked ? HOME : UP) : scenario && revoked ? \
	(scenario == RETIRE_FAIL ? UP : HOME2) : entering ? return_slot : UP)); revoked++; } while (0)
#define ifc_box(head) (&policy)
#define ifc_policy_gen(box) (*(box))

static u32 airoha_fe_rr(struct airoha_eth *eth, u32 reg)
{
	if (reg == wrong_reg)
		return 0;
	if (reg == REG_PPE_TB_HASH_CFG(0))
		return 0x30001101;
	if (reg == REG_PPE_HASH_SEED(0))
		return PPE_HASH_SEED;
	if (reg == REG_PPE_TB_CFG(0))
		return 3U << 24;
	assert(locked && reg == REG_FE_CSR_IFC_CFG);
	return eth->cfg;
}

static void airoha_fe_wr(struct airoha_eth *eth, u32 reg, u32 value)
{
	assert(locked && reg == REG_FE_CSR_IFC_CFG);
	assert(value == (CFG | entering) || (cfg_writes && value == (CFG | !entering)));
	cfg_writes++;
	if (!cfg_fault)
		eth->cfg = value;
}

static struct airoha_foe_entry *airoha_ppe_foe_get_entry_locked(struct airoha_ppe *ppe, u32 slot)
{
	assert(locked && slot < LIMIT);
	if (reuse_spare && slot == HOME + 1 && ++spare_reads == 2)
		ppe->entries[slot].ib1 = AIROHA_FOE_STATE_BIND << 28;
	if (slot == miss_slot && miss_reads) {
		if (!skip_reads) {
			miss_reads--;
			return NULL;
		}
		skip_reads--;
	}
	if (slot == HOME && miss_once) {
		miss_once = false;
		return NULL;
	}
	if (slot == UP && ++up_reads == 2 && stale)
		ppe->entries[slot].ib1 &= ~AIROHA_FOE_IB1_BIND_STATE;
	return &ppe->entries[slot];
}

static bool airoha_ppe_foe_compare_entry(struct airoha_flow_table_entry *flow,
					struct airoha_foe_entry *entry)
{
	return !memcmp(&flow->data.ipv4.orig_tuple, &entry->ipv4.orig_tuple,
		       sizeof(entry->ipv4.orig_tuple));
}

static int dual_write(struct airoha_foe_entry *entry, u32 slot, bool sampled)
{
	bool bind = FIELD_GET(AIROHA_FOE_IB1_BIND_STATE, entry->ib1) == AIROHA_FOE_STATE_BIND;
	bool other = slot == HOME2 || slot == UP2;

	assert(entry->ipv4.orig_tuple.src_ip == (other ? 11 : 1));
	assert(entry->ipv4.data == (LIVE_DATA ^ (other ? 1U : 0U)));
	writes++;
	if (!entering) {
		assert(scenario == RETIRE_FAIL);
		if (writes <= 2) {
			assert(bind && sampled && !cfg_writes && hw.cfg == (CFG | 1));
			assert(slot == (writes == 1 ? HOME : HOME2));
		} else if (writes <= 4) {
			assert(!bind && !sampled && cfg_writes == 1 && hw.cfg == CFG);
			assert(slot == (writes == 3 ? UP : UP2));
			if (slot == UP2)
				return -ETIMEDOUT;
		} else {
			assert(cfg_writes == 2 && hw.cfg == (CFG | 1));
			assert((writes == 5 && slot == HOME && !bind && !sampled) ||
			       (writes == 6 && slot == UP && bind && sampled) ||
			       (writes == 7 && slot == HOME2 && !bind && sampled));
		}
		device.entries[slot] = *entry;
		return 0;
	}
	if (bind && slot != HOME) {
		assert(sampled && !cfg_writes && hw.cfg == CFG);
		assert((writes == 1 && slot == UP) || (writes == 2 && slot == UP2));
		entry->ib1 |= other ? 19 : 17;
		if (slot == UP) {
			device.entries[HOME2].ipv4.data ^= 1U;
			if (scenario == TARGET_BUSY)
				device.entries[UP2].ib1 = 1U << 28;
		}
	} else if (!bind && (slot == HOME || slot == HOME2)) {
		assert(!sampled && cfg_writes == 1 && hw.cfg == (CFG | 1));
		assert(device.slots[UP].owner == AIROHA_PPE_SLOT_OWNER_NF);
		if (scenario != TARGET_BUSY)
			assert(device.slots[UP2].owner == AIROHA_PPE_SLOT_OWNER_NF);
		if (slot == HOME2 && scenario != SUCCESS) {
			assert(revoked == 1 && candidate.hash == UP);
			assert(device.slots[HOME].owner == AIROHA_PPE_SLOT_OWNER_NONE);
			assert(device.slots[HOME].generation == groups->pair[groups->direction].generation + 1);
			if (scenario == OWNER_CHANGED || scenario == SLOT_REUSED)
				device.slots[HOME].owner = AIROHA_PPE_SLOT_OWNER_NF;
			if (scenario == GENERATION_CHANGED || scenario == SLOT_REUSED)
				device.slots[HOME].generation++;
			if (scenario == HW_REUSED || scenario == SLOT_REUSED) {
				device.entries[HOME].ib1 = (scenario == HW_REUSED ? 1U : 2U) << 28;
				device.entries[HOME].ipv4.orig_tuple.src_ip = 99;
			}
			retired_slot = device.slots[HOME];
			retired_entry = device.entries[HOME];
			return -ETIMEDOUT;
		}
	} else {
		assert(hw.cfg == CFG);
		if (bind)
			assert(slot == HOME && sampled && scenario == RETIRE_FAIL);
		else
			assert((slot == UP || slot == UP2) && sampled == (scenario == COMMIT_FAIL || other));
	}
	device.entries[slot] = *entry;
	return scenario == COMMIT_FAIL && slot == UP2 && bind ? -ETIMEDOUT : 0;
}

static int airoha_ppe_foe_write_entry(struct airoha_ppe *ppe, struct airoha_foe_entry *entry,
				      u32 slot, bool wlan, bool sampled)
{
	assert(locked && !wlan);
	if (scenario)
		return dual_write(entry, slot, sampled);
	if (entering) {
		if (slot == UP && !(entry->ib1 & AIROHA_FOE_IB1_BIND_STATE)) {
			assert(writes && hw.cfg == CFG);
			ppe->entries[slot] = *entry;
			writes++;
			return 0;
		}
		if (!writes) {
			assert(slot == UP && sampled && !cfg_writes && hw.cfg == CFG);
			assert(entry->ipv4.data == LIVE_DATA);
			entry->ib1 |= 17;
		} else {
			assert(slot == return_slot && !sampled && cfg_writes && hw.cfg == (CFG | 1));
			assert(!(entry->ib1 & AIROHA_FOE_IB1_BIND_STATE));
		}
		writes++;
		ppe->entries[slot] = *entry;
		return slot == timeout_slot ? -ETIMEDOUT : 0;
	}
	if (slot == return_slot && !writes) {
		assert(!cfg_writes && hw.cfg == (CFG | 1) && sampled && !revoked);
		assert(device.slots[UP].owner == AIROHA_PPE_SLOT_OWNER_NF);
		assert(entry->ipv4.data == device.entries[UP].ipv4.data);
		entry->ib1 |= 17;
	} else if (slot == UP) {
		assert(writes == 1 && cfg_writes == 1 && hw.cfg == CFG && !sampled);
		assert(device.slots[return_slot].owner == AIROHA_PPE_SLOT_OWNER_NF);
		assert(!(entry->ib1 & AIROHA_FOE_IB1_BIND_STATE));
	} else {
		assert(slot == return_slot && sampled && hw.cfg == (CFG | 1));
		assert(!(entry->ib1 & AIROHA_FOE_IB1_BIND_STATE));
		ppe->entries[slot] = *entry;
		writes++;
		return 0;
	}
	writes++;
	ppe->entries[slot] = *entry;
	return slot == timeout_slot ? -ETIMEDOUT : 0;
}

static void airoha_ppe_verify_migration(struct airoha_ppe *ppe, struct airoha_flow_table_entry *flow)
{
	assert(locked && cfg_writes == 1 && ppe->eth->cfg == (CFG | entering));
	if (scenario) {
		assert(flow == (verifies ? &second : &candidate));
		assert(flow->hash == (verifies ? UP2 : UP));
		assert(writes == (scenario == TARGET_BUSY ? 2 : 4));
	} else {
		assert(flow == &candidate && flow->hash == (entering ? UP : return_slot) && writes == 2);
	}
	verifies++;
}

#include "ifc_home.h"

static void reset(void)
{
	scenario = SINGLE;
	return_slot = HOME;
	spare_reads = 0;
	reuse_spare = false;
	up_reads = writes = cfg_writes = verifies = revoked = timeout_slot = 0;
	miss_slot = skip_reads = miss_reads = 0;
	cfg_fault = stale = entering = miss_once = false;
	wrong_reg = 0;
	policy = 9;
	hw.cfg = CFG | 1;
	device = (struct airoha_ppe) {
		.eth = &hw, .audit_dpi_epoch = 42,
		.slots = {
			[HOME] = { AIROHA_PPE_SLOT_OWNER_NONE, 11 },
			[UP] = { AIROHA_PPE_SLOT_OWNER_NF, 20 },
			[DOWN] = { AIROHA_PPE_SLOT_OWNER_NF, 30 },
		},
		.foe_flow[HOME] = &candidate,
	};
	groups[0] = (struct airoha_ifc) {
		.ppe = &device, .count = 2, .cfg = CFG, .policy_gen = policy, .dpi_epoch = 42,
		.automatic = true, .tcp = true, .migrated = true, .drained = true,
		.home_slot = HOME, .home_gen = 10,
		.pair = {
			{ .slot = UP, .generation = 20, .orig = { 1, 2, 3 }, .nat = { 4, 2, 5 } },
			{ .slot = DOWN, .generation = 30 },
		},
	};
	groups[1] = groups[0];
	groups[1].direction = 1;
	device.entries[HOME].ipv4.orig_tuple = groups[0].pair[0].orig;
	device.entries[HOME].ipv4.new_tuple = groups[0].pair[0].nat;
	device.entries[UP] = device.entries[HOME];
	device.entries[UP].ib1 = AIROHA_FOE_STATE_BIND << 28;
	device.entries[UP].ipv4.ib2 = 1U << 5;
	device.entries[UP].ipv4.data = LIVE_DATA;
	candidate = (struct airoha_flow_table_entry) {
		.type = FLOW_TYPE_L4, .hash = UP, .slot_gen = 20, .dpi_epoch = 42,
		.data = device.entries[UP],
	};
	candidate.data.ipv4.data = 0;
}

static void restore(int expected)
{
	assert(ifc_switch_hash(groups, false) == expected);
	assert(!locked && cfg_writes == (timeout_slot == UP ? 3 : cfg_fault && !timeout_slot ? 2 : 1));
	assert(hw.cfg == (CFG | cfg_fault));
	assert(groups[0].home_ok == (groups->direction ? 0 : verifies));
	assert(groups[0].down_home_ok == (groups->direction ? verifies : 0));
}

static void skipped(bool eligible)
{
	struct airoha_ppe before = device;
	struct airoha_flow_table_entry original = candidate;

	spin_lock_bh(&ppe_lock);
	assert(ifc_home_flow(groups, false, false, HOME, NULL) == (eligible ? &candidate : NULL));
	spin_unlock_bh(&ppe_lock);
	restore(0);
	assert(!writes && !revoked && !verifies);
	assert(!memcmp(&before, &device, sizeof(device)));
	assert(!memcmp(&original, &candidate, sizeof(candidate)));
}

static void conflicts(void)
{
	u32 slots[] = { HOME, UP, DOWN };
	for (unsigned int index = 0; index < 3; index++) {
		u32 slot = slots[index];
		reset();
		device.slots[slot].generation++;
		skipped(false);
		reset();
		device.slots[slot].owner = slot == HOME ? AIROHA_PPE_SLOT_OWNER_NF :
							 AIROHA_PPE_SLOT_OWNER_NONE;
		skipped(false);
	}
	reset();
	candidate.slot_gen++;
	skipped(false);
	reset();
	device.entries[HOME].ipv4.new_tuple.ports++;
	skipped(false);
	reset();
	device.entries[UP].ipv4.new_tuple.src_ip++;
	skipped(false);
	reset();
	device.entries[UP].ipv4.ib2 |= 1U << 24;
	skipped(false);
	reset();
	candidate.data.ipv4.new_tuple.ports++;
	skipped(false);
	reset();
	groups[0].drained = false;
	skipped(true);
	reset();
	policy++;
	skipped(true);
	reset();
	hw.cfg ^= 2;
	skipped(true);
}

static void committed(int expected)
{
	restore(expected);
	assert(writes == 2 && revoked == 1 && verifies == (expected == 0));
	assert(device.slots[UP].owner == AIROHA_PPE_SLOT_OWNER_NONE);
	assert(device.slots[UP].generation == 21);
	assert(device.slots[HOME].owner == AIROHA_PPE_SLOT_OWNER_NF);
	assert(device.slots[HOME].generation == 12);
	assert(candidate.hash == HOME && candidate.slot_gen == 12);
	assert(candidate.data.ib1 == device.entries[HOME].ib1);
	assert(device.entries[HOME].ipv4.data == LIVE_DATA);
}

static void downlink_return(void)
{
	for (u32 queue = 0; queue < 8; queue++) {
		reset();
		groups->direction = 1;
		groups->samples = 12;
		groups->bounded = true;
		groups->drained = false;
		groups->resume_gen = 123;
		groups->pair[1] = groups->pair[0];
		groups->pair[1].qid = queue;
		groups->pair[0] = (struct ifc_binding){ .slot = DOWN, .generation = 30 };
		device.entries[UP].ipv4.ib2 = 9U << 5;
		device.entries[UP].ipv4.data = (LIVE_DATA & ~AIROHA_FOE_QID) | (queue << 8);
		if (queue == 1 || queue == 3) {
			restore(0);
			assert(verifies == 1 && candidate.hash == HOME && groups->resume_gen == 123);
			assert(FIELD_GET(AIROHA_FOE_QID, device.entries[HOME].ipv4.data) == queue);
		} else {
			skipped(false);
		}
	}
}

static void resume_test(void)
{
	for (int scenario = 0; scenario < 9; scenario++) {
		reset();
		committed(0);
		entering = true;
		writes = cfg_writes = verifies = revoked = 0;
		groups->pair[0].slot = HOME;
		groups->pair[0].generation = candidate.slot_gen;
		groups->migrated = groups->drained = false;
		groups->home_slot = DOWN;
		switch (scenario) {
		case 1: device.slots[UP].generation++; break;
		case 2: groups->resume_gen++; break;
		case 3: groups->resume_policy++; break;
		case 4: groups->resume_epoch++; break;
		case 5: groups->pair[0].orig.ports++; break;
		case 6: device.slots[UP].owner = AIROHA_PPE_SLOT_OWNER_NF; break;
		case 7: timeout_slot = UP; break;
		case 8: timeout_slot = HOME; break;
		}
		assert(ifc_switch_hash(groups, true) == (timeout_slot ? -ETIMEDOUT : 0));
		assert(!locked && hw.cfg == (CFG | !timeout_slot));
		assert(groups->resume_ok == (scenario == 0));
		assert(writes == (scenario == 0 || scenario == 7 ? 2 : scenario == 8 ? 3 : 0));
		assert(candidate.hash == (scenario == 0 ? UP : HOME));
		if (timeout_slot)
			assert(device.slots[UP].owner == AIROHA_PPE_SLOT_OWNER_NONE);
	}
}

static void entry_reads(void)
{
	for (unsigned int test = 0; test < 16; test++) {
		bool persistent = test & 1;
		bool first = test & 2;

		reset();
		committed(0);
		entering = true;
		writes = cfg_writes = verifies = revoked = 0;
		groups->pair[0].slot = HOME;
		groups->pair[0].generation = candidate.slot_gen;
		groups->bounded = true;
		groups->migrated = groups->drained = false;
		if (first)
			groups->resume_gen = 0;
		miss_slot = test & 4 ? HOME : UP;
		skip_reads = !!(test & 8);
		miss_reads = persistent ? 3 : 1;
		assert(!ifc_switch_hash(groups, true));
		assert(!locked && cfg_writes == 1 && hw.cfg == (CFG | 1));
		assert(groups->slot_retry == 1 && miss_reads == persistent);
		assert(groups->slot_miss == persistent && groups->enter_skip == persistent);
		assert(groups->stage_skip == (persistent && (test & 8)));
		assert(!groups->slot_busy);
		assert(groups->first_ok == (!persistent && first));
		assert(groups->resume_ok == (!persistent && !first));
		assert(writes == (persistent ? 0 : 2));
		assert(candidate.hash == (persistent ? HOME : UP));
	}
}

static void return_reads(void)
{
	for (unsigned int test = 0; test < 8; test++) {
		bool persistent = test & 1;
		bool staging = test & 2;

		reset();
		miss_slot = test & 4 ? HOME : UP;
		skip_reads = staging;
		miss_reads = persistent ? 5 : 1;
		restore(0);
		assert(groups->slot_retry == (persistent && !staging ? 2 : 1));
		assert(groups->slot_miss == (persistent ? groups->slot_retry : 0));
		assert(groups->home_skip == persistent && !groups->home_retry);
		assert(groups->stage_skip == (persistent && staging));
		assert(writes == (persistent ? 0 : 2));
		assert(candidate.hash == (persistent ? UP : HOME));
	}
}

static void spare_home_test(void)
{
	for (int test = 0; test < 12; test++) {
		reset();
		return_slot = HOME + 1;
		groups->bounded = true;
		device.entries[HOME].ib1 = AIROHA_FOE_STATE_UNBIND << 28;
		device.entries[HOME].ipv4.orig_tuple.ports++;
		switch (test) {
		case 1: device.entries[HOME].ipv4.orig_tuple = groups->pair[0].orig; break;
		case 2: device.entries[HOME].ib1 = AIROHA_FOE_STATE_BIND << 28; break;
		case 3: device.slots[HOME].generation++; break;
		case 4: device.slots[HOME].owner = AIROHA_PPE_SLOT_OWNER_NF; break;
		case 5: device.slots[return_slot].owner = AIROHA_PPE_SLOT_OWNER_NF; break;
		case 6: device.entries[return_slot].ib1 = AIROHA_FOE_STATE_UNBIND << 28; break;
		case 7: wrong_reg = REG_PPE_HASH_SEED(0); break;
		case 8: groups->index = 1; break;
		case 9: reuse_spare = true; break;
		case 10: timeout_slot = return_slot; break;
		case 11: timeout_slot = UP; break;
		}
		struct airoha_foe_entry occupied = device.entries[HOME];
		struct airoha_ppe_slot owner = device.slots[HOME];

		restore(timeout_slot ? -ETIMEDOUT : 0);
		assert(groups->home_spare == (test == 0));
		assert(groups->stage_skip == reuse_spare);
		if (!test) {
			assert(candidate.hash == return_slot && groups->resume_slot == return_slot);
			assert(groups->resume_gen == candidate.slot_gen);
			groups->pair[0].slot = return_slot;
			groups->pair[0].generation = candidate.slot_gen;
			groups->migrated = groups->drained = false;
			entering = true;
			writes = cfg_writes = verifies = revoked = 0;
			assert(!ifc_switch_hash(groups, true));
			assert(candidate.hash == UP && groups->resume_ok == 1);
		} else {
			assert(candidate.hash == UP && !verifies);
			if (timeout_slot) {
				assert(device.slots[return_slot].owner == AIROHA_PPE_SLOT_OWNER_NONE);
				assert(!(device.entries[return_slot].ib1 & AIROHA_FOE_IB1_BIND_STATE));
			} else {
				assert(!writes);
			}
		}
		assert(!memcmp(&occupied, &device.entries[HOME], sizeof(occupied)));
		assert(!memcmp(&owner, &device.slots[HOME], sizeof(owner)));
	}
}

static void first_test(void)
{
	for (int scenario = 0; scenario < 13; scenario++) {
		reset();
		committed(0);
		entering = true;
		writes = cfg_writes = verifies = revoked = 0;
		groups->pair[0].slot = HOME;
		groups->pair[0].generation = candidate.slot_gen;
		groups->bounded = true;
		groups->migrated = groups->drained = false;
		groups->resume_gen = 0;
		device.entries[UP] = (struct airoha_foe_entry){};
		switch (scenario) {
		case 1: wrong_reg = REG_PPE_HASH_SEED(0); break;
		case 2: wrong_reg = REG_PPE_TB_HASH_CFG(0); break;
		case 3: wrong_reg = REG_PPE_TB_CFG(0); break;
		case 4: device.slots[UP].owner = AIROHA_PPE_SLOT_OWNER_NF; break;
		case 5: device.entries[UP].ib1 = 1U << 28; break;
		case 6: groups->pair[0].slot++; break;
		case 7: groups->pair[0].slot = PPE_SRAM_NUM_ENTRIES; break;
		case 8: groups[1] = groups[0]; break;
		case 9: device.entries[HOME].ipv4.data |= AIROHA_FOE_DPI; break;
		case 10: timeout_slot = UP; break;
		case 11: timeout_slot = HOME; break;
		case 12: cfg_fault = true; break;
		}
		assert(ifc_switch_hash(groups, true) == (timeout_slot ? -ETIMEDOUT : cfg_fault ? -EIO : 0));
		assert(!locked && hw.cfg == (CFG | !(timeout_slot || cfg_fault)));
		assert(groups->first_ok == (scenario == 0));
		assert(groups->slot_busy == (scenario == 4 || scenario == 5));
		assert(!groups->slot_retry);
		assert(!groups->resume_ok);
		assert(writes == (scenario == 11 ? 3 : scenario == 0 || scenario >= 10 ? 2 : 0));
		assert(candidate.hash == (scenario == 0 ? UP : HOME));
		if (timeout_slot || cfg_fault)
			assert(device.slots[UP].owner == AIROHA_PPE_SLOT_OWNER_NONE);
	}
	reset();
	groups->bounded = true;
	spin_lock_bh(&ppe_lock);
	for (u32 index = 0; index < 2; index++) {
		groups->index = index;
		for (u32 slot = 0; slot < PPE_SRAM_NUM_ENTRIES; slot += 4) {
			u32 target;

			groups->pair[0].slot = slot;
			assert(ifc_first_target(groups, &target));
			assert(target < PPE_SRAM_NUM_ENTRIES && target != slot && !(target & 3));
			assert((target ^ slot) == (index ? 0x330 : 0x334));
		}
	}
	spin_unlock_bh(&ppe_lock);
}

static void dual_test(enum dual_case fault, bool down)
{
	bool success = fault == SUCCESS || fault == TARGET_BUSY;
	bool isolated = fault >= OWNER_CHANGED && fault <= SLOT_REUSED;

	reset();
	committed(0);
	entering = true;
	scenario = fault;
	writes = cfg_writes = verifies = revoked = 0;
	groups->bounded = true;
	groups->migrated = groups->drained = false;
	groups->resume_gen = 0;
	groups->pair[0].slot = HOME;
	groups->pair[0].generation = candidate.slot_gen;
	device.entries[UP] = (struct airoha_foe_entry){};
	groups[1] = groups[0];
	groups[1].index = 1;
	groups[1].pair[0].slot = HOME2;
	groups[1].pair[0].generation = 40;
	groups[1].pair[0].orig.src_ip = 11;
	groups[1].pair[0].nat.ports = 15;
	groups[1].pair[1].slot = DOWN2;
	device.slots[DOWN2] = device.slots[DOWN];
	device.slots[HOME2] = (struct airoha_ppe_slot){ AIROHA_PPE_SLOT_OWNER_NF, 40 };
	device.entries[HOME2] = device.entries[HOME];
	device.entries[HOME2].ipv4.orig_tuple = groups[1].pair[0].orig;
	device.entries[HOME2].ipv4.new_tuple = groups[1].pair[0].nat;
	second = candidate;
	second.hash = HOME2;
	second.slot_gen = 40;
	second.data = device.entries[HOME2];
	second.data.ipv4.data = 0;
	device.foe_flow[HOME2] = &second;
	if (down) {
		for (unsigned int index = 0; index < 2; index++) {
			struct ifc_binding source = groups[index].pair[0];

			groups[index].direction = 1;
			groups[index].pair[0] = groups[index].pair[1];
			groups[index].pair[1] = source;
			device.entries[source.slot].ipv4.ib2 = 9U << 5;
			groups[index].resume_gen = 123;
		}
		candidate.data.ipv4.ib2 = second.data.ipv4.ib2 = 9U << 5;
	}

	assert(ifc_switch_hash(groups, true) == (success ? 0 : -ETIMEDOUT));
	assert(!locked && hw.cfg == (CFG | success) && groups->isolated == isolated);
	assert(cfg_writes == (success ? 1 : fault == COMMIT_FAIL ? 0 : 2));
	assert(verifies == (fault == SUCCESS ? 2 : fault == TARGET_BUSY ? 1 : 0));
	assert(groups->first_ok == (down ? 0 : verifies) && !groups->resume_ok);
	assert(groups->down_first_ok == (down ? verifies : 0));
	if (down && success)
		assert(groups->resume_gen == 123 && groups[1].resume_gen == 123);
	assert(candidate.hash == (success || isolated ? UP : HOME));
	assert(second.hash == (fault == SUCCESS ? UP2 : HOME2));
	for (unsigned int index = 0; index < 2; index++) {
		struct airoha_flow_table_entry *flow = index ? &second : &candidate;
		u32 slot = flow->hash;
		u32 spare = slot == HOME ? UP : slot == HOME2 ? UP2 : index ? HOME2 : HOME;

		assert(device.slots[slot].owner == AIROHA_PPE_SLOT_OWNER_NF);
		assert(device.slots[slot].generation == flow->slot_gen);
		assert(device.entries[slot].ib1 == flow->data.ib1);
		assert(FIELD_GET(AIROHA_FOE_IB1_BIND_STATE, flow->data.ib1) == AIROHA_FOE_STATE_BIND);
		assert(device.entries[slot].ipv4.data == (LIVE_DATA ^ index));
		assert(airoha_ppe_foe_compare_entry(flow, &device.entries[slot]));
		if (isolated && !index) {
			assert(!memcmp(&device.entries[HOME], &retired_entry, sizeof(retired_entry)));
			assert(device.slots[HOME].owner == retired_slot.owner);
			assert(device.slots[HOME].generation == retired_slot.generation);
		} else {
			assert(device.slots[spare].owner == AIROHA_PPE_SLOT_OWNER_NONE);
			assert(FIELD_GET(AIROHA_FOE_IB1_BIND_STATE, device.entries[spare].ib1) ==
			       (fault == TARGET_BUSY && index ? 1 : AIROHA_FOE_STATE_INVALID));
		}
	}
	assert(candidate.slot_gen == (fault == RETIRE_FAIL ? 14 : fault == COMMIT_FAIL ? 12 : 22));
	assert(second.slot_gen == (fault == SUCCESS ? 1 : 40));
}

static void downlink_retire_failure(void)
{
	dual_test(SUCCESS, true);
	entering = false;
	scenario = RETIRE_FAIL;
	writes = cfg_writes = verifies = revoked = 0;
	for (unsigned int index = 0; index < 2; index++) {
		struct airoha_ifc *group = groups + index;
		struct ifc_binding *binding = &group->pair[1];

		group->home_slot = binding->slot;
		group->home_gen = binding->generation;
		group->migrated = true;
		group->samples = 1;
		binding->slot = index ? UP2 : UP;
		binding->generation = device.slots[binding->slot].generation;
	}
	assert(ifc_switch_hash(groups, false) == -ETIMEDOUT);
	assert(!locked && hw.cfg == CFG && cfg_writes == 3 && writes == 7);
	assert(!groups->isolated && !groups->down_home_ok && !verifies && revoked == 2);
	for (unsigned int index = 0; index < 2; index++) {
		struct airoha_flow_table_entry *flow = index ? &second : &candidate;
		u32 source = index ? UP2 : UP;
		u32 target = index ? HOME2 : HOME;

		assert(flow->hash == source && flow->slot_gen == device.slots[source].generation);
		assert(device.slots[source].owner == AIROHA_PPE_SLOT_OWNER_NF);
		assert(device.entries[source].ib1 == flow->data.ib1);
		assert(device.entries[source].ipv4.data == (LIVE_DATA ^ index));
		assert(device.slots[target].owner == AIROHA_PPE_SLOT_OWNER_NONE);
		assert(!(device.entries[target].ib1 & AIROHA_FOE_IB1_BIND_STATE));
	}
}

int main(int argc, char **argv)
{
	if (argc == 2 && !strcmp(argv[1], "--dual")) {
		for (enum dual_case fault = SUCCESS; fault <= TARGET_BUSY; fault++) {
			dual_test(fault, false);
			dual_test(fault, true);
		}
		downlink_retire_failure();
		puts("IFC dual-flow tests passed");
		return 0;
	}
	assert(argc == 1);
	entry_reads();
	return_reads();
	spare_home_test();
	first_test();
	downlink_return();
	resume_test();
	reset();
	committed(0);
	conflicts();
	reset();
	miss_once = true;
	committed(0);
	assert(groups->slot_retry == 1 && !groups->home_skip);
	reset();
	stale = true;
	restore(0);
	assert(up_reads == 2 && !writes && !revoked && !verifies && groups->home_skip == 1);
	assert(candidate.hash == UP && candidate.slot_gen == 20);
	reset();
	timeout_slot = UP;
	restore(-ETIMEDOUT);
	assert(writes == 3 && !revoked && !verifies);
	assert(candidate.hash == UP && candidate.slot_gen == 20);
	assert(device.slots[UP].generation == 20 && device.slots[HOME].generation == 13);
	assert(device.slots[HOME].owner == AIROHA_PPE_SLOT_OWNER_NONE);
	reset();
	timeout_slot = HOME;
	restore(-ETIMEDOUT);
	assert(writes == 2 && !revoked && candidate.hash == UP);
	assert(device.slots[HOME].owner == AIROHA_PPE_SLOT_OWNER_NONE);
	reset();
	cfg_fault = true;
	restore(-EIO);
	assert(writes == 2 && !revoked && candidate.hash == UP);
	assert(device.slots[HOME].owner == AIROHA_PPE_SLOT_OWNER_NONE);
	reset();
	timeout_slot = HOME;
	cfg_fault = true;
	restore(-EIO);
	assert(writes == 2 && !revoked && candidate.hash == UP);
	puts("IFC home tests passed");
	return 0;
}
