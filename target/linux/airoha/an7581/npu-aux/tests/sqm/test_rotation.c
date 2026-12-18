// SPDX-License-Identifier: GPL-2.0-only
#include "../../experiments/ifc/lease.h"
#include <assert.h>
#include <stdio.h>

#define N 12
#define CAP 4

static unsigned rotate(unsigned isolated, unsigned retain)
{
	struct candidate flows[N] = {0};
	struct lease groups[CAP] = {0};
	unsigned age[N] = {0}, seen[N] = {0};
	unsigned cursor = 0, max_wait = 0, allocations = 0;
	uint32_t epoch = 1;
	struct coverage c;

	for (unsigned i = 0; i < N; i++) {
		flows[i].key.family = 4;
		flows[i].key.protocol = i & 1 ? 6 : 17;
		flows[i].key.direction = (i >> 1) & 1;
		flows[i].key.sport = 1000 + i;
		flows[i].bind_gen = (1ULL << 53) + i;
		flows[i].slot = i;
		flows[i].active = flows[i].stable = flows[i].audit_done = 1;
	}
	for (unsigned i = 0; i < isolated; i++) {
		groups[i].epoch = epoch++;
		groups[i].retiring = 1;
		release_group(&groups[i], 0);
	}
	for (unsigned step = 0; step < 400; step++) {
		uint32_t now = UINT32_MAX - 1000U + 500U * step;
		unsigned rotate_mask = 0, covered = 0;
		assert(lease_coverage(groups, CAP, flows, N, 3, now, &c));
		assert(c.eligible == N && c.quarantined == isolated && c.waiting);
		for (unsigned j = isolated; j < CAP; j++)
			if (rotate_for_waiter(groups, CAP, j, retain, c.waiting))
				rotate_mask |= 1U << j;
		for (unsigned j = isolated; j < CAP; j++) {
			struct lease *g = groups + j;
			if (!g->epoch) continue;
			unsigned i = g->key.sport - 1000;
			assert(i < N);
			int fast = i < 4;
			uint64_t bytes = (uint64_t)step * (fast ? 1266000 : 100000);
			enum decision result = lease_sample(g, flows+i, now, g->epoch, bytes,
				step * 1000, 10000, 66, 3, 1, !!(rotate_mask & (1U << j)));
			if (g->retiring) {
				release_group(g, 1);
				continue;
			}
			if (result == BULK) assert(fast);
			if (result != UNKNOWN) {
				assert(!(covered & (1U << i)));
				covered |= 1U << i;
				seen[i]++;
				age[i] = 0;
			}
		}
		while (reserve_group(groups, CAP, flows, N, &cursor, now, epoch, 3) >= 0) {
			epoch++;
			allocations++;
		}
		assert(lease_coverage(groups, CAP, flows, N, 3, now, &c));
		assert(c.measured == (unsigned)__builtin_popcount(covered));
		assert(c.waiting == N - CAP + isolated && c.staging + c.measured == CAP - isolated);
		for (unsigned i = 0; i < N; i++) {
			if (!(covered & (1U << i))) age[i] += 500;
			if (age[i] > max_wait) max_wait = age[i];
		}
	}
	for (unsigned i = 0; i < N; i++) assert(seen[i]);
	assert(max_wait <= 61000);
	printf("PASS mixed TCP/UDP: usable=%u candidates=%u retain=%u allocations=%u max_unmeasured_ms=%u\n",
	       CAP-isolated, N, retain, allocations, max_wait);
	return max_wait;
}

static void coverage_edges(void)
{
	struct candidate f = { .key = { .family = 4, .protocol = 6 }, .slot = 23,
		.bind_gen = 7, .active = 1, .stable = 1, .audit_done = 1 };
	struct lease g = {0};
	struct coverage c;
	unsigned cursor = 0;
#define REPORT(t) assert(lease_coverage(&g, 1, &f, 1, 1, t, &c))
	assert(!lease_coverage(&g, 33, &f, 1, 1, 0, &c));
	assert(reserve_group(&g, 1, &f, 1, &cursor, 0, 1, 1) == 0);
	REPORT(0);
	assert(c.staging == 1 && !c.measured);
	assert(lease_sample(&g, &f, 0, 1, 0, 0, 10000, 66, 1, 1, 0) == UNKNOWN);
	REPORT(0);
	assert(c.staging == 1 && !c.measured);
	assert(lease_sample(&g, &f, 500, 1, 84000, 1000, 10000, 66, 1, 1, 0) == NORMAL);
	REPORT(500);
	assert(c.measured == 1 && g.meter.kbps == 0);
	REPORT(1751);
	assert(!c.measured && c.staging == 1);
	f.bind_gen++;
	REPORT(600);
	assert(c.waiting == 1 && !c.measured);
	assert(lease_sample(&g, &f, 1000, 1, 168000, 2000, 10000, 66, 1, 1, 0) == UNKNOWN);
	release_group(&g, 0);
	REPORT(1000);
	assert(c.waiting == 1 && c.quarantined == 1);
	assert(reserve_group(&g, 1, &f, 1, &cursor, 1000, 2, 1) < 0);
	release_group(&g, 1);
	REPORT(1000);
	assert(c.waiting == 1 && !c.quarantined && !g.retiring);
	f.protected_flow = 1;
	REPORT(1000);
	assert(!c.eligible && !c.waiting);
#undef REPORT
	puts("PASS coverage: baseline, TCP padded ACKs, staleness, reuse, isolation and release");
}

int main(void)
{
	coverage_edges();
	for (unsigned i = 0; i < CAP; i++) {
		unsigned fixed = rotate(i, 2);
		unsigned scaled = rotate(i, (CAP-i)/2);
		assert(scaled <= fixed);
		if (i == 1) assert(scaled <= 26000);
	}
	return 0;
}
