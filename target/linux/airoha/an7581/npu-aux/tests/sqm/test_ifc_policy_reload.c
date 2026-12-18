#include "bank.h"

struct airoha_foe_entry {
	u32 ib1;
	struct {
		u32 data, ib2;
		struct airoha_foe_ipv4_tuple orig_tuple, new_tuple;
	} ipv4;
};
static struct airoha_foe_entry entries[5];
static u32 *cfg = memory + 0x5e6010 / 4;
static u32 *stats = memory + 0x5e7000 / 4;
static u32 *map = memory + 0x61e000 / 4;
static bool io_error, handed;
#define lockdep_assert_held(lock) ((void)0)
#define airoha_ppe_slot slot
#define AIROHA_PPE_SLOT_OWNER_NF 1
#define AIROHA_FOE_IB1_BIND_TIMESTAMP 0xffffU
#define AIROHA_FOE_IB1_BIND_UDP BIT(30)
#define AIROHA_FOE_IB1_BIND_PPPOE BIT(22)
#define AIROHA_FOE_IB1_BIND_VLAN_LAYER (7U << 16)
#define AIROHA_FOE_IB1_BIND_STATE (3U << 28)
#define AIROHA_FOE_IB1_BIND_PACKET_TYPE (7U << 25)
#define AIROHA_FOE_STATE_BIND 2
#define PPE_PKT_TYPE_IPV4_HNAPT 0
#define AIROHA_FOE_DPI BIT(7)
#define AIROHA_FOE_IB2_DSCP (255U << 24)
#define AIROHA_FOE_IB2_PSE_PORT (15U << 5)
#define AIROHA_FOE_QID (7U << 8)
#define FE_PSE_PORT_GDM3 3
#define FIELD_GET(mask, value) (((value) & (mask)) >> __builtin_ctz(mask))
#define airoha_ppe_get_total_sram_num_entries(ppe) ARRAY_SIZE(entries)
#define airoha_ppe_get_entry_idle_time(ppe, ib1) 0
#define airoha_ppe_foe_get_entry_locked(ppe, slot) (io_error ? NULL : entries + (slot))
#define min_t(type, left, right) min(left, right)
#define memcpy_fromio memcpy
#define for_each_set_bit(pos, bits, count) \
	for ((pos) = 0; (pos) < (count); (pos)++) if (*(bits) & BIT(pos))

static void ifc_finish_tcp_handoff(struct airoha_ifc *group, u32 *box)
{
	assert(!group->direction && !box[8] && box[9] == 4);
	assert(group->pair[0].slot == 4 && group->pair[1].slot == 3);
	box[8] = 1;
	box[17] = group->seq;
	box[19] = 2;
	handed = true;
}
static void ifc_drain_duplex(struct airoha_ifc *head) { assert(head == groups && head->active); }
#include "scheduler.h"
#include "reset.h"

static void prepare(void)
{
	reset();
	io_error = handed = false;
	pool.mask = 0;
	cfg[9] = 0;
	cfg[1] = cfg[12] = stats[0] = 1;
	map[0] = 0x49464d31;
	map[1] = 2;
	map[2] = stats[1] = gen;
	map[3] = BIT(2) | 1;
	map[4] = BIT(0);
	for (int index = 0; index < 5; index++)
		ppe.slots[index] = (struct slot){ 1, 1 };
	entries[0] = (struct airoha_foe_entry){ .ib1 = 0x21000001, .ipv4 = {
		.ib2 = 1 << 5, .data = 3 << 8,
		.orig_tuple = { 1, 2, .ports = 0x12345678 }, .new_tuple = { 3, 2, .ports = 0x43215678 } } };
	entries[1] = (struct airoha_foe_entry){ .ib1 = 0x21000001, .ipv4 = {
		.ib2 = FE_PSE_PORT_GDM3 << 5, .data = 0x444800,
		.orig_tuple = { 2, 3, .ports = 0x56784321 }, .new_tuple = { 2, 1, .ports = 0x56781234 } } };
	entries[2] = entries[0];
	entries[3] = entries[1];
	entries[2].ipv4.orig_tuple.src_ip = entries[3].ipv4.new_tuple.dest_ip = 4;
	entries[2].ipv4.new_tuple.src_ip = entries[3].ipv4.orig_tuple.dest_ip = 5;
	entries[3].ipv4.ib2 = 9 << 5;
	entries[3].ipv4.data = 3 << 8;
	assert(!ifc_auto_set(groups, 1));
}

static void tick(void)
{
	map[1] += 2;
	jiffies += 510;
	ifc_schedule(groups);
}

static void active(void)
{
	prepare();
	map[4] |= BIT(1) | BIT(2) | BIT(3);
	tick();
	assert(pool.eligible == 1 && pool.waiting == 1);
	entries[0].ib1++;
	entries[2].ib1++;
	tick();
	tick();
	assert(groups->active && groups->tcp && !groups->direction);
	assert(groups->count == 1 && pool.eligible == 1 && !pool.waiting);
	assert(groups->pair[0].slot == 2 && groups->pair[1].slot == 3);
	assert(rows[0].tcam[0][6][0] == entries[2].ipv4.orig_tuple.ports);
	entries[4] = entries[2];
	map[4] = BIT(0) | BIT(1) | BIT(3) | BIT(4);
	tick();
	assert(groups->migrated && !groups->samples);
	entries[4].ib1++;
	tick();
	assert(handed && groups->samples && pool.measured_mask == 1);
	entries[4].ipv4.data = 1 << 8;
	tick();
	assert(groups->pair[0].qid == 1 && groups->pair[1].qid == 3);
}

static void intermittent_pressure(u32 direction)
{
	prepare();
	map[3] = BIT(2) | BIT(direction);
	tick();
	assert(groups->direction == direction);
	map[3] = BIT(2) | 3;
	tick();
	unsigned long deadline = pool.slice;
	for (int step = 1; step <= 30; step++) {
		map[3] = BIT(2) | (step % 4 ? 3 : BIT(direction));
		tick();
		if (time_before(jiffies, deadline))
			assert(groups->direction == direction);
	}
	assert(groups->direction != direction);
	map[3] = BIT(2) | BIT(groups->direction);
	jiffies += 45 * HZ;
	tick();
	map[3] = BIT(2) | 3;
	tick();
	assert(groups->direction == direction && pool.slice == jiffies + 15 * HZ);
	tick();
	assert(groups->direction == direction);
	map[3] = BIT(2);
	tick();
	assert(!pool.shared);
}

int main(void)
{
	u64 state;

	intermittent_pressure(0);
	intermittent_pressure(1);
	prepare();
	tick();
	assert(!pool.eligible && !groups->active);
	map[4] |= BIT(1);
	tick();
	assert(!pool.eligible && !groups->active);
	map[3] = BIT(2) | 2;
	tick();
	assert(groups->direction && !pool.eligible && !groups->active);
	active();
	assert(!ifc_auto_set(groups, 0));
	verify_stop(false);
	assert(!pool.persistent && !pool.mask && !groups->arming);
	active();
	ppe.audit_dpi_epoch++;
	tick();
	verify_stop(false);
	assert(pool.persistent && pool.mask == 3 && groups->dpi_epoch == ppe.audit_dpi_epoch);
	assert(!groups->rejected && !pool.retry_ms && !pool.previous);
	map[2] = stats[1] = ++gen;
	tick();
	assert(pool.gen == gen && pool.persistent && groups->arming);
	active();
	gen++;
	ppe.audit_dpi_epoch++;
	tick();
	verify_stop(false);
	assert(pool.retry_ms == 500 && groups->work.pending == 500);
	map[2] = gen;
	tick();
	assert(pool.reloads == 2 && pool.gen != gen);
	stats[1] = gen;
	tick();
	assert(pool.gen == gen && !pool.retry_ms && !pool.reloads && pool.mask == 3);
	assert(!ifc_auto_get(groups, &state) && state == 1);
	for (int failure = 0; failure < 7; failure++) {
		active();
		switch (failure) {
		case 0: gen++; cfg[1] = 0; break;
		case 1: gen++; cfg[9] = 1; break;
		case 2: io_error = true; break;
		case 3: groups->stopping = true; break;
		case 4: gen++; fail_disable = true; break;
		case 5:
			gen++;
			for (int round = 1; round <= 10; round++) {
				tick();
				verify_stop(false);
				assert(pool.persistent && groups->arming && pool.reloads == round);
				assert(pool.retry_ms == 500 && groups->work.pending == 500);
			}
			break;
		case 6: pool.persistent = false; gen++; break;
		}
		tick();
		verify_stop(failure == 4);
		assert(!pool.persistent && !pool.mask && !groups->arming && !pool.retry_ms);
	}
	puts("PASS WED exclusion, wired lease, epoch/gen rearm, 10 x 500 ms retries and fault exits");
}
