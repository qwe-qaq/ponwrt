#ifndef AN7581_ELEPHANT_LEASE_H
#define AN7581_ELEPHANT_LEASE_H
#include "../../audit/elephant/elephant.h"

struct flow_key {
	uint32_t src[4], dst[4];
	uint16_t sport, dport;
	uint8_t family, protocol, direction;
};

struct candidate {
	struct flow_key key;
	uint64_t bind_gen;
	uint32_t slot;
	uint8_t stable, audit_done, protected_flow, active;
};

struct lease {
	struct flow_key key;
	struct elephant meter;
	uint64_t bind_gen;
	uint32_t slot, started, epoch;
	uint8_t retiring, valid;
};

static inline int same_key(const struct flow_key *left, const struct flow_key *right)
{
	if (left->sport != right->sport || left->dport != right->dport ||
	    left->family != right->family || left->protocol != right->protocol ||
	    left->direction != right->direction)
		return 0;
	for (unsigned word = 0; word < 4; word++)
		if (left->src[word] != right->src[word] || left->dst[word] != right->dst[word])
			return 0;
	return 1;
}

static inline int measurable(const struct candidate *flow)
{
	return flow->active && flow->stable && flow->audit_done && !flow->protected_flow &&
	       flow->bind_gen && flow->key.direction < 2 && flow->key.family == 4 &&
	       (flow->key.protocol == 17 || flow->key.protocol == 6);
}

static inline int eligible_direction(const struct candidate *flow, unsigned pressure_mask)
{
	return measurable(flow) && (pressure_mask & (1U << flow->key.direction));
}

struct coverage {
	unsigned eligible, waiting, staging, measured, quarantined;
};

/* Input consists of unique, verified NAT directions. Count a direction as
 * measured only after a complete interval on the current binding. */
static inline int lease_coverage(const struct lease *groups, unsigned capacity,
		const struct candidate *flows, unsigned count, unsigned pressure_mask,
		uint32_t now, struct coverage *out)
{
	if (!capacity || capacity > 32)
		return 0;
	out->eligible = out->waiting = out->staging = out->measured = out->quarantined = 0;
	for (unsigned i = 0; i < capacity; i++)
		if (groups[i].epoch && groups[i].retiring)
			out->quarantined++;
	for (unsigned i = 0; i < count; i++) {
		const struct candidate *flow = &flows[i];
		if (!eligible_direction(flow, pressure_mask))
			continue;
		out->eligible++;
		unsigned j;
		for (j = 0; j < capacity; j++) {
			const struct lease *g = &groups[j];
			if (!g->epoch || g->retiring || !same_key(&g->key, &flow->key))
				continue;
			if (g->bind_gen && (g->bind_gen != flow->bind_gen || g->slot != flow->slot))
				continue;
			if (g->bind_gen && g->valid && now - g->meter.ms <= 1250U)
				out->measured++;
			else
				out->staging++;
			break;
		}
		if (j == capacity)
			out->waiting++;
	}
	return 1;
}

static inline int reserve_group(struct lease *groups, unsigned capacity,
				const struct candidate *flows, unsigned count,
				unsigned *cursor, uint32_t now, uint32_t epoch,
				unsigned pressure_mask)
{
	unsigned free_group = 0;

	if (!capacity || capacity > 32 || !count || !epoch || !pressure_mask)
		return -1;
	while (free_group < capacity && groups[free_group].epoch)
		free_group++;
	if (free_group == capacity)
		return -1;
	for (unsigned scanned = 0; scanned < count; scanned++) {
		if (*cursor >= count)
			*cursor = 0;
		const struct candidate *flow = &flows[(*cursor)++];
		if (!eligible_direction(flow, pressure_mask))
			continue;
		unsigned group;
		for (group = 0; group < capacity; group++)
			if (groups[group].epoch && same_key(&groups[group].key, &flow->key))
				break;
		if (group != capacity)
			continue;
		struct lease *chosen = &groups[free_group];
		for (unsigned word = 0; word < 4; word++) {
			chosen->key.src[word] = flow->key.src[word];
			chosen->key.dst[word] = flow->key.dst[word];
		}
		chosen->key.sport = flow->key.sport;
		chosen->key.dport = flow->key.dport;
		chosen->key.family = flow->key.family;
		chosen->key.protocol = flow->key.protocol;
		chosen->key.direction = flow->key.direction;
		chosen->started = now;
		chosen->epoch = epoch;
		chosen->bind_gen = chosen->meter.generation = chosen->retiring = 0;
		chosen->valid = chosen->meter.bulk = chosen->meter.kbps = 0;
		return (int)free_group;
	}
	return -1;
}

/* Keep at least one probe slot available for rotation under contention.
 * Recompute after withdrawals. A quarantined slot contributes no capacity.
 * Rank by immutable hardware index so the chosen set is deterministic. */
static inline int rotate_for_waiter(const struct lease *groups, unsigned capacity,
		unsigned index, unsigned retain_limit, int waiting)
{
	unsigned usable = 0, rank = 0;

	if (!waiting)
		return 0;
	if (capacity > 32 || index >= capacity || !groups[index].meter.bulk)
		return 1;
	for (unsigned i = 0; i < capacity; i++) {
		if (groups[i].epoch && groups[i].retiring)
			continue;
		usable++;
		if (i < index && groups[i].epoch && groups[i].meter.bulk)
			rank++;
	}
	return rank >= retain_limit || rank + 1 >= usable;
}

static inline enum decision lease_sample(struct lease *group, const struct candidate *flow,
		uint32_t now, uint32_t epoch, uint64_t bytes, uint64_t packets,
		uint32_t threshold, uint32_t overhead, unsigned pressure_mask, int verified,
		int waiting)
{
	if (!group->epoch || group->retiring)
		return UNKNOWN;
	if (!verified || epoch != group->epoch || !threshold || overhead > 256 ||
	    (now - group->started >= 5000 && (waiting || !group->bind_gen)) ||
	    !same_key(&group->key, &flow->key) ||
	    !eligible_direction(flow, pressure_mask) ||
	    (group->bind_gen && (group->slot != flow->slot || group->bind_gen != flow->bind_gen))) {
		group->retiring = 1;
		group->valid = 0;
		group->meter.bulk = group->meter.generation = group->meter.kbps = 0;
		return UNKNOWN;
	}
	group->slot = flow->slot;
	group->bind_gen = flow->bind_gen;
	if (now - group->started >= 5000)
		group->started = now;
	enum decision decision = flow->key.protocol == 6 ?
		elephant_tcp4(&group->meter, epoch, now, bytes, packets, threshold) :
		elephant_sample(&group->meter, epoch, now, bytes, packets, threshold, overhead, 1);
	group->valid = decision != UNKNOWN;
	return decision;
}

static inline void release_group(struct lease *group, int restored)
{
	if (group->retiring && restored) {
		group->epoch = 0;
		group->retiring = group->valid = 0;
	}
}
#endif
