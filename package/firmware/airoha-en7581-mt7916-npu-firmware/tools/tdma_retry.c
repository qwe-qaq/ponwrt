#include <stdint.h>

#define RX_SLOTS 3000u
#define SLOT_BYTES 2048u
#define FRAME_OFFSET 74u
#define HISTORY_SIZE 56u
#define STA_MAX 150u
#define GENERATIONS ((volatile const uint16_t *)0x4403f540)
#define SUBFRAMES 6u
#define RETRY_LIMIT 100000u
#define RETRY_BIT 0x0800u
#define POWER_MGMT_BIT 0x1000u

struct reception {
	uint32_t pn_low;
	uint32_t pn_high_seq_tid;
	uint32_t stamp;
	uint16_t generation;
	uint8_t station;
	uint8_t prior;
	uint32_t signature[SUBFRAMES];
};

_Static_assert(sizeof(struct reception) * HISTORY_SIZE <= 0x900, "history exceeds reservation");
_Static_assert((STA_MAX + 1) * 2 <= 0x1c0, "generation table exceeds reservation");

struct decision {
	uint32_t *slot;
	uint32_t signature;
	int duplicate;
};

static inline struct decision inspect_rx(struct reception *history,
					volatile const uint32_t *rx, unsigned length, unsigned ring,
					uint32_t *previous, uint32_t *volatile *continuation)
{
	struct decision pass = { 0 };
	uint32_t control, seq, low, high, station, stamp, format, index;
	uint16_t generation;
	struct reception *entry, *pair;

	if (length < 42 || length > SLOT_BYTES - FRAME_OFFSET ||
	    (rx[0] & 0xf800ffff) != (0x10000000 | (length + FRAME_OFFSET)) ||
	    (rx[1] & 0x9ffff800) != (0x80047800 | (ring << 28)) ||
	    (rx[2] & 0xbfa0e000) != 0x6000 ||
	    (rx[3] & 0x64030000) != 0x10000)
		return pass;

	control = rx[6] & 0xffff;
	seq = rx[8] & 0xfffff;
	station = rx[1] & 1023;
	low = rx[10];
	high = (rx[11] & 0xffff) << 16;
	stamp = rx[14];
	format = rx[4] & 3;
	if ((control & ~(RETRY_BIT | POWER_MGMT_BIT)) != 0xc188 || (seq & 15) || !station ||
	    ((rx[2] ^ seq) & 0xf0000) || !(low | high) ||
	    !!format != !!(rx[3] & (1u << 22)))
		return pass;

	if (station > STA_MAX)
		return pass;
	generation = GENERATIONS[station];
	if (!generation || (generation & 1))
		return pass;

	high |= (seq & 0xfff0) | (seq >> 16);
	pair = &history[2 * (((seq >> 4) ^ station ^ (seq >> 16) ^ ring) % (HISTORY_SIZE / 2))];
	for (entry = pair; entry < pair + 2; entry++)
		if (entry->pn_low == low && entry->pn_high_seq_tid == high &&
		    entry->station == station && entry->generation == generation)
			break;
	if (entry == pair + 2) {
		if (format == 1 || format == 2)
			return pass;
		entry = pair;
		if (pair[0].station && (!pair[1].station ||
		    stamp - pair[1].stamp > stamp - pair[0].stamp))
			entry++;
		entry->station = station;
		entry->generation = generation;
		entry->pn_low = low;
		entry->pn_high_seq_tid = high;
		entry->stamp = stamp;
	}

	if (format == 0 || format == 3) {
		uint32_t delta = stamp - entry->stamp;

		if (!(control & RETRY_BIT) || !delta || delta >= RETRY_LIMIT) {
			for (index = 0; index < SUBFRAMES; index++)
				entry->signature[index] = 0;
			entry->prior = 0;
		} else {
			entry->prior = 1;
		}
		entry->stamp = stamp;
		pass.slot = entry->signature;
	} else {
		if (entry->stamp != stamp ||
		    (uintptr_t)previous - (uintptr_t)entry->signature >= sizeof(entry->signature))
			return pass;
		pass.slot = previous;
	}
	if (format >= 2)
		*continuation = pass.slot + 1;
	{
		uint32_t eth = rx[21] >> 16;
		uint8_t protocol = rx[24] >> 8;
		int is_v4 = (eth == 8u && (rx[22] & 255u) == 0x45u &&
			     !(rx[23] & 0xff3f0000u) &&
			     (protocol == 1 || protocol == 17 || protocol == 6));
		int is_v6 = (eth == 0xdd86u && (rx[22] & 0xf0u) == 0x60u &&
			     length >= 54u);

		if (!is_v4 && !is_v6)
			return (struct decision){ 0 };
		/* Hash length and aligned L3/L4 header words to distinguish
		 * subframes within an aggregate. Reserve zero for unpublished
		 * slots and encode single/first/middle/last in low two bits.
		 */
		pass.signature = length;
		for (index = is_v6 ? 22u : 23u; index <= 28u; index++)
			pass.signature = (pass.signature ^ rx[index]) * 16777619u;
	}
	if (!(pass.signature & ~3u))
		pass.signature |= 4u;
	pass.signature = (pass.signature & ~3u) | format;
	pass.duplicate = entry->prior && (control & RETRY_BIT) &&
			 pass.signature && *pass.slot == pass.signature &&
			 GENERATIONS[station] == generation;
	return pass;
}

#ifndef TDMA_OBSERVER
extern int tdma_enqueue(unsigned id, unsigned length, unsigned addr, unsigned ring);

struct counters {
	uint32_t mode;
	uint32_t remaining;
	uint32_t inspected;
	uint32_t eligible;
	uint32_t matches;
	uint32_t drops;
	uint32_t failures;
	uint32_t probes;
	uint32_t last_ring;
	uint32_t last_offset;
	uint32_t last_zone;
	uint32_t last_length;
	uint32_t last_groups;
	uint32_t *continuation;
};

_Static_assert(sizeof(struct counters) <= 0x3c, "counters overlap TRY1 tag");

int retry_enqueue(unsigned id, unsigned length, unsigned addr, unsigned ring)
{
	volatile struct counters *stats = (volatile struct counters *)0x4403f500;
	struct reception *history = (struct reception *)0x4403f700;
	unsigned base = 0x94000000u + id * SLOT_BYTES;
	volatile const uint32_t *rx = (volatile const uint32_t *)(base - 0x40000000u);
	unsigned mode = stats->mode;
	struct decision result = { 0 };
	uint32_t *previous = stats->continuation;
	int status;

	/* Lock 10 serializes all attempts. Only a recognized first or middle
	 * may authorize the following subframe to consume a positional slot.
	 */
	stats->continuation = 0;
	if ((mode != 1 && mode != 2) || !stats->remaining || id >= RX_SLOTS)
		return tdma_enqueue(id, length, addr, ring);
	if (stats->remaining != 0xffffffffu)
		stats->remaining--;
	stats->inspected++;
	if (length == 293) {
		stats->probes++;
		stats->last_ring = ring;
		stats->last_offset = addr & 2047;
		stats->last_zone = addr >> 24;
		stats->last_length = rx[0] & 65535;
		stats->last_groups = rx[1] & 0xf800;
	}
	if (ring > 1 || (addr != base + FRAME_OFFSET &&
		     addr != base - 0x40000000u + FRAME_OFFSET))
		goto enqueue;
	result = inspect_rx(history, rx, length, ring, previous, &stats->continuation);
	if (result.slot) {
		stats->eligible++;
		if (result.duplicate) {
			stats->matches++;
			if (mode == 2) {
				stats->drops++;
				return -1;
			}
		}
	}
enqueue:
	status = tdma_enqueue(id, length, addr, ring);
	if (status)
		stats->failures++;
	else if (result.slot)
		*result.slot = result.signature;
	return status;
}
#endif
