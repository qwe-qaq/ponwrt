// SPDX-License-Identifier: GPL-2.0-only
#include "../../experiments/ifc/lease.h"
#include <assert.h>
#include <stdio.h>

static void test_leases(void)
{
	struct candidate flows[8] = {0};
	struct lease groups[2] = {0};
	unsigned cursor = 0;
	uint32_t now = UINT32_MAX - 750;
	for (unsigned index = 0; index < 8; index++) {
		flows[index].key.family = 4;
		flows[index].key.protocol = 17;
		flows[index].key.sport = 1000 + index;
		flows[index].stable = flows[index].audit_done = flows[index].active = 1;
		flows[index].bind_gen = (1ULL << 53) + 1;
		flows[index].slot = index;
	}
	flows[0].protected_flow = 1;
	flows[1].audit_done = 0;
	flows[2].key.direction = 1;
	flows[3].stable = 0;
	flows[5] = flows[4];
	assert(reserve_group(groups, 2, flows, 8, &cursor, now, 1, 0) < 0);
	assert(reserve_group(groups, 2, flows, 8, &cursor, now, 1, 1) == 0);
	assert(groups[0].key.sport == 1004);
	assert(reserve_group(groups, 2, flows, 8, &cursor, now, 2, 1) == 1);
	assert(groups[1].key.sport == 1006);
	assert(reserve_group(groups, 2, flows, 8, &cursor, now, 3, 1) < 0);
	flows[4].slot = 42;
	for (unsigned window = 0; window <= 3; window++) {
		enum decision result = lease_sample(groups, flows+4, now + window*500, 1,
			window*1266000, window*1000, 10000, 66, 1, 1, 1);
		assert(result == (window == 0 ? UNKNOWN : window == 3 ? BULK : NORMAL));
	}
	for (unsigned reason = 0; reason < 8; reason++) {
		struct lease copy = groups[0];
		struct candidate changed = flows[4];
		if (reason == 0) changed.bind_gen++;
		if (reason == 1) changed.slot++;
		if (reason == 2) changed.key.dst[0]++;
		if (reason == 3) changed.audit_done = 0;
		if (reason == 4) changed.protected_flow = 1;
		assert(lease_sample(&copy, &changed, now+2000, reason == 5 ? 2 : 1,
			5064000, 4000, 10000, 66, reason == 6 ? 0 : 1, reason != 7, 1) == UNKNOWN);
		assert(copy.retiring && !copy.meter.bulk && !copy.meter.kbps);
	}
	assert(lease_sample(groups, flows+4, now+5000, 1, 0, 0, 10000, 66, 1, 1, 1) == UNKNOWN);
	release_group(groups, 0);
	assert(reserve_group(groups, 2, flows, 8, &cursor, now+5000, 3, 1) < 0);
	release_group(groups, 1);
	assert(reserve_group(groups, 2, flows, 8, &cursor, now+5000, 3, 1) == 0);
	assert(groups[0].key.sport == 1007);
	puts("PASS lease rotation, full table, DPI, generation, pressure and rollback");
}

static void test_budget(void)
{
	struct lease groups[4] = {0};
	for (unsigned i = 0; i < 4; i++) {
		groups[i].epoch = i + 1;
		groups[i].meter.bulk = 1;
		assert(rotate_for_waiter(groups, 4, i, 2, 1) == (i >= 2));
	}
	groups[0].retiring = groups[1].retiring = 1;
	assert(!rotate_for_waiter(groups, 4, 2, 2, 1));
	assert(rotate_for_waiter(groups, 4, 3, 2, 1));
	groups[3].retiring = 1;
	assert(rotate_for_waiter(groups, 4, 2, 2, 1));
	assert(!rotate_for_waiter(groups, 4, 2, 2, 0));
	puts("PASS retain budget and quarantined capacity");
}

static void replay(int waiting)
{
	struct elephant flow[2] = {0};
	struct candidate candidates[2] = {0};
	struct lease leases[2] = {0};
	unsigned cursor = 0, epoch = 0, measured = 0;
	for (unsigned index = 0; index < 2; index++) {
		candidates[index].key.family = 4;
		candidates[index].key.protocol = 17;
		candidates[index].key.sport = 47601 + index;
		candidates[index].bind_gen = 1;
		candidates[index].slot = index;
		candidates[index].active = candidates[index].stable = candidates[index].audit_done = 1;
	}
	unsigned long long a, b, c, d;
	unsigned n = 0, high = 0, idle = 0;
	double t;

	while (scanf("%lf %llu %llu %llu %llu", &t, &a, &b, &c, &d) == 5) {
		if (n++ % 5)
			continue;
		uint32_t ms = (uint32_t)(t * 1000 + 0.5);
		for (unsigned index = 0; index < 2; index++) {
			struct lease *group = leases + index;
			if (!group->epoch)
				assert(reserve_group(leases, 2, candidates, 2, &cursor, ms, ++epoch, 1) == (int)index);
			assert(same_key(&group->key, &candidates[index].key));
			enum decision result = lease_sample(group, candidates+index, ms, group->epoch,
				index ? c : a, index ? d : b, 10000, 66, 1, 1,
				rotate_for_waiter(leases, 2, index, waiting == 2, waiting));
			if (result == BULK) {
				assert(index == 0);
				measured++;
			}
			if (group->retiring)
				release_group(group, 1);
		}
		enum decision fast = elephant_sample(flow, 1, ms, a, b, 10000, 66, 1);
		enum decision slow = elephant_sample(flow+1, 2, ms, c, d, 10000, 66, 1);
		assert(slow != BULK);
		if (fast == BULK)
			high++;
		if (high && fast == NORMAL && !flow->kbps)
			idle++;
	}
	assert(n >= 350 && high >= 55 && idle);
	if (waiting == 2)
		assert(epoch >= 7 && measured == high);
	else if (waiting)
		assert(epoch >= 12 && measured > 0 && measured < high);
	else
		assert(epoch == 2 && measured == high);
	printf("PASS rotation: %u allocations, %u bulk windows\n", epoch, measured);
	printf("PASS replay: %u samples, %u bulk windows, %u released idle windows\n",
	       n, high, idle);
}

static void test_tcp4(void)
{
	struct elephant meter = {0};
	uint32_t ms = 0, count = 0, bytes = 0;
#define TCP_WINDOW(n) elephant_tcp4(&meter, 1, ms += 500, bytes += (n), count += 1000, 10000)
	assert(elephant_tcp4(&meter, 1, 0, 0, 0, 10000) == UNKNOWN);
	for (int i = 0; i < 4; i++) {
		assert(TCP_WINDOW(84000) == NORMAL && meter.kbps == 0);
		assert(TCP_WINDOW(90000) == NORMAL && meter.kbps == 0);
	}
	for (int i = 0; i < 4; i++)
		assert(TCP_WINDOW(782999) == NORMAL && meter.kbps == 9999);
	assert(TCP_WINDOW(783000) == NORMAL && meter.kbps == 10000);
	assert(TCP_WINDOW(783000) == NORMAL);
	assert(TCP_WINDOW(783000) == BULK);
	assert(TCP_WINDOW(470500) == BULK && meter.kbps == 5000);
	assert(TCP_WINDOW(84000) == NORMAL && !meter.kbps);
	assert(TCP_WINDOW(77999) == UNKNOWN && !meter.bulk);
#undef TCP_WINDOW
	puts("PASS IPv4 TCP padded ACKs, uncertain thresholds and lower bound");
}

int main(int argc, char **argv)
{
	struct elephant s = {0};
	(void)argv;
	if (argc > 1) {
		replay(argc > 3 ? 2 : argc > 2);
		return 0;
	}
	test_tcp4();
	test_leases();
	test_budget();
	uint32_t t = UINT32_MAX - 750;
	uint64_t b = 0, p = 0;
#define READ() elephant_sample(&s, 1, t, b, p, 10000, 66, 1)
	assert(READ() == UNKNOWN);
	for (int i = 0; i < 3; i++) {
		t += 500;
		b += 1266000;
		p += 1000;
		assert(READ() == (i == 2 ? BULK : NORMAL));
		assert(s.kbps == 19200);
	}
	t += 500;
	assert(READ() == BULK);
	t += 500;
	assert(READ() == NORMAL);
	for (int i = 0; i < 120; i++) {
		t += 500;
		b += 166;
		p++;
		assert(READ() == NORMAL);
	}
	t += 1500;
	assert(READ() == UNKNOWN);
	assert(elephant_sample(&s, 2, t+500, b, p, 10000, 66, 1) == UNKNOWN);
	assert(elephant_sample(&s, 2, t+1000, 0, 0, 10000, 66, 1) == UNKNOWN);
	assert(elephant_sample(&s, 2, t+1500, 1, 1, 10000, 66, 1) == UNKNOWN);
	assert(elephant_sample(&s, 2, t+2000, b, p, 10000, 66, 0) == UNKNOWN);
	assert(!s.generation && !s.bulk);
	puts("PASS hysteresis, long low-rate flow, clock wrap, invalidation and reuse");
}
