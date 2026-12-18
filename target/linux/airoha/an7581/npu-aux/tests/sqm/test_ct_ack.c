/* SPDX-License-Identifier: GPL-2.0-only */
#include <assert.h>
#include <stdbool.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>

typedef uint32_t u32;
typedef int32_t s32;
typedef uint16_t u16;
typedef uint8_t u8;
#define max(a, b) ((a) > (b) ? (a) : (b))
#define min(a, b) ((a) < (b) ? (a) : (b))
#include "../../experiments/ack/ct_ack_logic.h"

static void rate_steps(void)
{
	struct ct_station station = {};
	struct ct_rate *rate = &station.rate[0];
	u32 start = UINT32_MAX - 32, now;
	unsigned int i;

	ct_sample(rate, start, 0);
	ct_sample(rate, start + 63, 229 * 125 * 63);
	assert(!rate->estimate);
	ct_sample(rate, start + 64, 229 * 125);
	assert(rate->estimate == 28625 && ct_air(&station, 0, start + 64, 128) == 112 * 1024);
	/* Single 64 ms dip does not collapse windowed peak. */
	ct_sample(rate, start + 128, 3000 * 64);
	assert(rate->estimate == 28625);
	/* Sustained lower air rate (~72 Mbps = 9000 B/ms) tightens within CT_BW_WIN buckets. */
	now = start + 128;
	for (i = 0; i < CT_BW_WIN; i++) {
		now += 64;
		ct_sample(rate, now, 9000 * 64);
	}
	assert(rate->estimate == 9000 && ct_air(&station, 0, now, 128) == 67500);
	/* Higher rate recovers immediately. */
	now += 64;
	ct_sample(rate, now, 14000 * 64);
	assert(rate->estimate == 14000 && ct_air(&station, 0, now, 128) == 105000);
	/* Very low sustained rate hits 12 KiB single-dir floor. */
	for (i = 0; i < CT_BW_WIN; i++) {
		now += 64;
		ct_sample(rate, now, 1000 * 64);
	}
	assert(rate->estimate == 1000 && ct_air(&station, 0, now, 128) == 12288);
	/* Idle pause (150..299 ms) preserves history without poisoning bucket. */
	now += 200;
	ct_sample(rate, now, 50000);
	assert(rate->estimate == 1000 && !rate->bytes);
	/* Full drain (>=300 ms) clears estimate. */
	now += 300;
	ct_sample(rate, now, 1000000);
	assert(!rate->estimate);
}

static void mixed_budget(void)
{
	struct ct_station station = { .rate = { { .estimate = 18000, .valid = true },
		{ .estimate = 10625, .valid = true, .count = CT_BW_WIN } } };

	assert(ct_air(&station, 0, 100, 128) == 112 * 1024);
	station.rate[0].estimate = 10000;
	station.rate[1].estimate = 4250;
	assert(ct_air(&station, 0, 100, 128) == 78375);
	assert(ct_air(&station, 1, 100, 128) == 39187);
	assert(ct_air(&station, 1, 100, 32) == 32768);
	/* Cold-start mixed downlink starts at 16 KiB so high-PHY clears 9.6 Mbps. */
	station.rate[0].estimate = 9000;
	station.rate[1].estimate = 0;
	assert(ct_air(&station, 1, 100, 48) == 16384);
	/* Wrap the ring with an upload-only peak, then deliver a slower bucket. */
	station.rate[0] = (struct ct_rate){ .valid = true, .idx = CT_BW_WIN - 1,
		.count = CT_BW_WIN };
	ct_sample(&station.rate[0], 64, 8000 * 64);
	assert(!station.rate[0].idx);
	station.rate[1].estimate = 1000;
	assert(ct_air(&station, 1, 100, 48) == CT_MIXED_MIN);
	station.rate[1].estimate = 1450;
	assert(ct_air(&station, 1, 100, 48) == 23625);
	ct_sample(&station.rate[0], 128, 3000 * 64);
	assert(station.rate[0].estimate == 8000);
	assert(ct_air(&station, 1, 128, 48) == CT_MIXED_MIN);
	station.rate[1].estimate = 2100;
	assert(ct_air(&station, 1, 128, 48) == 27775);
	station.rate[0].last = 0;
	/* Steady mixed traffic at 25.8 Mbps AP TX. */
	station.rate[0].estimate = 3000;
	station.rate[1].estimate = 1450;
	assert(ct_air(&station, 1, 100, 48) == 11776);
	assert(ct_air(&station, 0, 100, 96) == 22250);
	/* Very low mixed hits 12 KiB up / 11.5 KiB down floors. */
	station.rate[0].estimate = 1000;
	station.rate[1].estimate = 1000;
	assert(ct_air(&station, 0, 100, 128) == 12288);
	assert(ct_air(&station, 1, 100, 128) == 11776);
	station.rate[0].estimate = 10000;
	assert(ct_air(&station, 0, 150, 128) == 75000);
}

static void handshake(void)
{
	struct ct_syn sample = {};
	u32 start = UINT32_MAX - 15;

	ct_handshake(&sample, 1, start, false, UINT32_MAX);
	ct_handshake(&sample, 2, start + 100, true, 0);
	ct_handshake(&sample, 1, start + 200, true, 2);
	assert(!sample.done);
	ct_handshake(&sample, 1, start + 999, true, 0);
	assert(sample.done && !sample.rtt);
	ct_handshake(&sample, 2, start, false, 2);
	ct_handshake(&sample, 2, start + 30000, true, 3);
	ct_handshake(&sample, 2, start + 60000, true, 3);
	assert(sample.rtt == 30);
	ct_handshake(&sample, 3, start, false, 4);
	ct_handshake(&sample, 3, start + 150001, true, 5);
	assert(!sample.done);
	ct_handshake(&sample, 3, start + 1000, false, 4);
	ct_handshake(&sample, 3, start + 2000, true, 5);
	assert(sample.retry && !sample.done);
}

static void pipeline(void)
{
	struct ct_station station = {};
	struct ct_session flow = { .station = &station };

	flow.leg[0].rate.estimate = 10000;
	assert(ct_credit(&flow, 0, 98304, 1, 1000) == 98304);
	flow.rtt = 30;
	assert(ct_credit(&flow, 0, 98304, 1, 1000) == 398304);
	/* Startup ramp gives 2x headroom before settling to 1x BDP. */
	flow.leg[0].rate.estimate = 2000;
	assert(ct_credit(&flow, 0, 98304, 1, 100) == 98304 + 10000 * 30);
	assert(ct_credit(&flow, 0, 98304, 1, 400) == 98304 + 2000 * 30);
	flow.leg[0].rate.estimate = 10000;
	flow.rtt = 60;
	assert(ct_credit(&flow, 0, 98304, 1, 1000) == 698304);
	assert(ct_credit(&flow, 0, 98304, 4, 1000) == 24576 + CT_WAN_CAP / 4);
	flow.rtt = 150;
	assert(ct_credit(&flow, 0, 98304, 1, 1000) == 98304 + CT_WAN_CAP);
	/* Per-flow floor keeps at least 2 MSS even with 8 streams at low air budget. */
	flow.rtt = 0;
	assert(ct_credit(&flow, 0, 16384, 8, 1000) == 3072);
}

static void mixed_ramp(void)
{
	struct ct_station station = {};
	struct ct_rate *up = &station.rate[CT_UP];
	struct ct_rate *down = &station.rate[CT_DOWN];

	*up = (struct ct_rate){ .valid = true, .estimate = 12000, .last = 299,
		.idx = 0, .hist = { [CT_BW_WIN - 1] = 8000 } };
	*down = (struct ct_rate){ .valid = true, .estimate = 4000, .count = 1 };
	assert(ct_air(&station, CT_DOWN, 299, 48) == 18750);
	down->count = 2;
	assert(ct_air(&station, CT_DOWN, 299, 48) == 30000);
	down->count = CT_BW_WIN;
	assert(ct_air(&station, CT_DOWN, 299, 48) == 44000);
	assert(ct_air(&station, CT_DOWN, 300, 48) == 16384);
	station.band5 = true;
	down->count = 1;
	assert(ct_air(&station, CT_DOWN, 300, 192) == 44000);
}

static void band_budget(void)
{
	struct ct_station station = {};

	station.rate[CT_DOWN].estimate = 37500;
	assert(ct_air(&station, CT_DOWN, 100, 48) == 48 * 1024);
	assert(ct_air(&station, CT_DOWN, 100, 192) == 112 * 1024);
	station.band5 = true;
	assert(ct_air(&station, CT_DOWN, 100, 128) == 128 * 1024);
	assert(ct_air(&station, CT_DOWN, 100, 144) == 144 * 1024);
	assert(ct_air(&station, CT_DOWN, 100, 192) == 192 * 1024);
	station.rate[CT_DOWN].estimate = 20000;
	assert(ct_air(&station, CT_DOWN, 100, 192) == 150000);
	station.rate[CT_DOWN].estimate = 1000;
	assert(ct_air(&station, CT_DOWN, 100, 192) == 12288);
	station.rate[CT_UP].estimate = 30000;
	assert(ct_air(&station, CT_UP, 100, 192) == 112 * 1024);
	station.rate[CT_UP].valid = true;
	assert(ct_air(&station, CT_DOWN, 100, 192) == CT_MIXED_MIN);
}

static void first_download(void)
{
	struct ct_station station = {};
	struct ct_session flow = { .station = &station, .changed = 100 };

	ct_progress(&flow.leg[CT_DOWN], 135, CT_BULK, CT_BULK);
	assert(ct_next(&flow, 148) == CT_UP);
	station.band5 = true;
	assert(ct_next(&flow, 147) == CT_UP);
	assert(ct_next(&flow, 148) == CT_DOWN);
	flow.turns = 1;
	assert(ct_next(&flow, 148) == CT_UP);
	flow.turns = 0;
	flow.leg[CT_UP].sustained = true;
	assert(ct_next(&flow, 148) == CT_DUPLEX);
	assert(ct_next(&flow, 200) == CT_UP);
}

static void edges(void)
{
	struct ct_leg leg = { .shift = 6, .ack = UINT32_MAX - 4095 };
	u32 edge;

	assert(ct_window(&leg, leg.ack, 131072, 65535, false) == 2048);
	leg.ack += 1000;
	assert(ct_window(&leg, leg.ack, 16384, 65535, false) == 2033);
	leg.ack += 131072;
	assert(ct_window(&leg, leg.ack, 16384, 65535, false) == 256);
	edge = leg.edge;
	assert(ct_window(&leg, leg.ack - 20, 16384, 7, false) == 7 && edge == leg.edge);
	assert(ct_window(&leg, leg.ack, 1000000, 0, false) == 0);
	assert(ct_window(&leg, leg.ack, 1000000, 12, false) == 12);
}

static void idle_reclaim(void)
{
	struct ct_station station = {};
	struct ct_session entry = { .station = &station, .rtt = 60 };

	ct_advance(&entry, 0, 0, 0);
	ct_advance(&entry, 0, 64, 640000);
	assert(ct_credit(&entry, 0, 98304, 1, 1000) == 698304);
	ct_advance(&entry, 0, 364, 640000);
	assert(ct_credit(&entry, 0, 98304, 1, 1000) == 98304);
	ct_advance(&entry, 0, 400, 660000);
	assert(!entry.leg[0].rate.estimate);
}

static void duplicate_ack(void)
{
	struct ct_station station = {};
	struct ct_session entry = { .station = &station };

	ct_advance(&entry, 0, 0, UINT32_MAX - 999);
	ct_advance(&entry, 0, 64, 64000);
	ct_advance(&entry, 0, 65, 64000);
	ct_advance(&entry, 0, 66, 63000);
	assert(entry.leg[0].rate.last == 64 && station.rate[0].estimate == 65000 / 64);
	assert(entry.leg[0].bytes == CT_BULK && entry.leg[0].sustained);
}

static void overlap(void)
{
	struct ct_leg leg = {};
	u32 base = UINT32_MAX - 4095;

	ct_progress(&leg, 0, base + 16384, 16384);
	ct_progress(&leg, 1, base + 16384, 16384);
	ct_progress(&leg, 2, base + 18000, 3000);
	ct_progress(&leg, 3, base + CT_BULK - 1, CT_BULK - 18001);
	assert(leg.bytes == CT_BULK - 1 && !leg.sustained);
	ct_progress(&leg, 4, base + CT_BULK, 1);
	assert(ct_recent(&leg, 4));
	ct_progress(&leg, 155, base + CT_BULK + 13, 13);
	assert(leg.bytes == 13 && !ct_recent(&leg, 155));
}

static void restart_window(void)
{
	struct ct_leg leg = { .shift = 6 };
	u32 share = CT_MIXED_MIN / 2;

	assert(ct_window(&leg, 0, share, 65535, true) * 64 == 8192);
	leg.ack = 8192;
	assert(ct_window(&leg, leg.ack, share, 65535, true) * 64 >= 4 * 1460);
	leg.credited = false;
	assert(ct_window(&leg, leg.ack, 12288, 65535, false) * 64 == 49152);
	leg.credited = false;
	leg.sustained = true;
	assert(ct_window(&leg, leg.ack, 12288, 65535, false) * 64 == 12288);
	leg.credited = false;
	assert(ct_window(&leg, leg.ack, 12288, 15, false) == 15);
}

static void duplex(void)
{
	struct ct_station station = {};
	struct ct_session entry = { .station = &station };
	u32 tick;

	ct_advance(&entry, 0, 0, 0);
	ct_advance(&entry, 0, 60, CT_BULK);
	ct_progress(&entry.leg[1], 60, CT_BULK, CT_BULK);
	assert(ct_next(&entry, 60) == CT_DUPLEX);
	ct_turn(&entry, CT_DUPLEX, 60);
	for (tick = 2; tick <= 20; tick++) {
		ct_progress(&entry.leg[0], tick * 60, tick * CT_BULK, CT_BULK);
		ct_progress(&entry.leg[1], tick * 60, tick * CT_BULK, CT_BULK);
		assert(ct_next(&entry, tick * 60) == CT_DUPLEX);
	}
	ct_progress(&entry.leg[1], 1499, 21 * CT_BULK, CT_BULK);
	assert(ct_next(&entry, 1499) == CT_DUPLEX);
	assert(ct_next(&entry, 1500) == CT_DOWN);
	ct_turn(&entry, CT_DOWN, 1500);
	ct_progress(&entry.leg[0], 1799, 21 * CT_BULK, CT_BULK);
	assert(ct_next(&entry, 1799) == CT_DOWN);
	assert(ct_next(&entry, 1800) == CT_UP);
}

static void repeated_turns(void)
{
	struct ct_session flow = {};
	u32 t = UINT32_MAX - 6000;

	/* The first round trip still gets both hardware directions. */
	ct_progress(&flow.leg[CT_DOWN], t, CT_BULK, CT_BULK);
	assert(ct_next(&flow, t) == CT_DOWN);
	ct_turn(&flow, CT_DOWN, t);
	ct_progress(&flow.leg[CT_UP], t + 4000, CT_BULK, CT_BULK);
	assert(ct_next(&flow, t + 4000) == CT_UP);
	ct_turn(&flow, CT_UP, t + 4000);
	assert(flow.turns == 2);
	/* A gap between data bursts may skip the simultaneous-bulk state. */
	t += 8000;
	ct_progress(&flow.leg[CT_DOWN], t, 2 * CT_BULK, CT_BULK);
	assert(ct_next(&flow, t) == CT_DUPLEX);
	ct_turn(&flow, CT_DUPLEX, t);
	assert(flow.turns == 2 && flow.hardware == CT_UP);
	ct_progress(&flow.leg[CT_DOWN], t + 3999, 3 * CT_BULK, CT_BULK);
	ct_progress(&flow.leg[CT_UP], t + 4000, 2 * CT_BULK, CT_BULK);
	assert(ct_next(&flow, t + 4000) == CT_DUPLEX);
	/* A zero-length packet, retransmission and small write do not renew bulk. */
	t += 3999;
	ct_progress(&flow.leg[CT_DOWN], t + 3000, 3 * CT_BULK + 1, 0);
	ct_progress(&flow.leg[CT_DOWN], t + 4000, 3 * CT_BULK, CT_BULK);
	ct_progress(&flow.leg[CT_DOWN], t + 5000, 3 * CT_BULK + 32, 32);
	assert(flow.leg[CT_DOWN].bulk == t);
	ct_progress(&flow.leg[CT_UP], t + CT_REPEAT - 1, 3 * CT_BULK, CT_BULK);
	assert(ct_next(&flow, t + CT_REPEAT - 1) == CT_DUPLEX);
	assert(ct_next(&flow, t + CT_REPEAT) == CT_UP);
	ct_turn(&flow, CT_UP, t + CT_REPEAT);
	assert(!flow.turns);
}

static void turn_resets_idle(void)
{
	struct ct_session flow = {};
	struct ct_leg *idle = &flow.leg[CT_UP];

	ct_progress(idle, 0, 10 * CT_BULK, CT_BULK);
	ct_turn(&flow, CT_DOWN, 10);
	assert(!idle->bytes && !idle->have_end);
	/* The next upload starts below the old end: it must count again. */
	ct_progress(idle, 20, 1000, 1000);
	assert(idle->bytes == 1000 && idle->end == 1000);
}

static void sparse_turns(void)
{
	struct ct_session flow = {};
	u32 t = UINT32_MAX - 1;

	ct_turn(&flow, CT_DOWN, t);
	ct_turn(&flow, CT_DUPLEX, t + 1000);
	ct_turn(&flow, CT_DOWN, t + 1500);
	assert(flow.turns == 1 && flow.last_turn == t);
	ct_turn(&flow, CT_UP, t + CT_REPEAT);
	assert(flow.turns == 1);
	ct_turn(&flow, CT_DOWN, t + 2 * CT_REPEAT - 1);
	assert(flow.turns == 2);
	t = flow.last_turn + CT_REPEAT;
	ct_progress(&flow.leg[CT_UP], t, CT_BULK, CT_BULK);
	ct_progress(&flow.leg[CT_DOWN], t - 500, CT_BULK, CT_BULK);
	assert(ct_next(&flow, t) == CT_UP);
}

static void upload_probe(void)
{
	struct ct_station station = {};
	struct ct_session flow = { .station = &station, .mode = CT_DUPLEX, .turns = 2 };
	u32 t = UINT32_MAX - 100;

	station.rate[CT_DOWN] = (struct ct_rate){ .valid = true, .last = t };
	assert(ct_credit(&flow, CT_UP, 16384, 4, t + 149) == 4096);
	assert(ct_credit(&flow, CT_UP, 16384, 4, t + 150) == 8192);
	assert(ct_credit(&flow, CT_UP, 16384, 8, t + 449) == 4096);
	assert(ct_credit(&flow, CT_UP, 16384, 4, t + 450) == 4096);
	assert(ct_credit(&flow, CT_UP, 65536, 4, t + 200) == 16384);
	assert(ct_credit(&flow, CT_DOWN, 16384, 4, t + 200) == 4096);
	flow.mode = CT_UP;
	assert(ct_credit(&flow, CT_UP, 16384, 4, t + 200) == 4096);
	flow.mode = CT_DUPLEX;
	flow.turns = 1;
	assert(ct_credit(&flow, CT_UP, 16384, 4, t + 200) == 4096);
}

static u16 checksum(u32 sum)
{
	while (sum >> 16)
		sum = (sum & 65535) + (sum >> 16);
	return (u16)~sum;
}

static void piggyback(void)
{
	struct ct_session entry = { .mode = CT_DUPLEX };
	u16 packet[] = { 0x0a0a, 0x0a14, 0x0a0a, 0x1402, 6, 24, 12345, 5600, 0, 25,
			 0, 10, 0x5018, 65535, 0, 0, 0x1234, 0xabcd };
	unsigned int dir, index;

	for (dir = 0; dir < 2; dir++) {
		u32 sum = 0, verify = 0;
		u16 old = packet[13], replacement;

		for (index = 0; index < 18; index++)
			sum += packet[index];
		packet[14] = checksum(sum);
		entry.leg[dir].shift = 6;
		replacement = ct_window(&entry.leg[dir], 0, 49152 >> dir, old, dir == CT_DOWN);
		assert(replacement < old);
		packet[14] = checksum((u16)~packet[14] + (u16)~old + replacement);
		packet[13] = replacement;
		for (index = 0; index < 18; index++)
			verify += packet[index];
		assert(!checksum(verify) && packet[16] == 0x1234 && packet[17] == 0xabcd);
		packet[14] = 0;
	}
}

static void slots(void)
{
	struct ct_station stations[2] = {};
	struct ct_session pool[CT_ACK_MAX] = {};
	unsigned int index;

	for (index = 0; index < CT_ACK_MAX; index++) {
		struct ct_session *entry = ct_slot(pool, &stations[index % 2], 5600 + index % 2,
						 4000 + index / 2, 1000 + index, index, 0);
		assert(entry == &pool[index]);
		ct_advance(entry, 0, 10, 123);
	}
	assert(ct_active_count(pool, pool, 0, 12) == CT_ACK_MAX / 2);
	assert(ct_active_count(pool, pool, 0, 160) == 1);
	assert(!ct_slot(pool, stations, 5600, 5000, 5000, 75, 50));
	ct_turn(pool, CT_DOWN, 50);
	assert(ct_slot(pool, stations, 5600, 4000, 1000, 0, 51)->mode == CT_DOWN);
	assert(ct_slot(pool, stations, 5600, 4000, 1000, 99, 52) == pool);
	assert(pool->mode == CT_UP && !pool->leg[0].started && pool->id == 99);
	pool[15] = (struct ct_session){};
	assert(ct_slot(pool, stations, 5600, 5000, 5000, 75, 60) == &pool[15]);
}

static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
static struct ct_session shared;
static unsigned int changes;

static void *parallel_turn(void *arg)
{
	unsigned int dir = *(unsigned int *)arg, round;

	for (round = 1; round < 1000; round++) {
		unsigned int next;

		pthread_mutex_lock(&lock);
		ct_progress(&shared.leg[dir], 100, round * CT_BULK, CT_BULK);
		next = ct_next(&shared, 100);
		if (next != shared.mode) {
			ct_turn(&shared, next, 100);
			changes++;
		}
		pthread_mutex_unlock(&lock);
	}
	return NULL;
}

static void concurrent(void)
{
	pthread_t threads[2];
	unsigned int dirs[] = { CT_UP, CT_DOWN };

	assert(!pthread_create(&threads[0], NULL, parallel_turn, &dirs[0]));
	assert(!pthread_create(&threads[1], NULL, parallel_turn, &dirs[1]));
	assert(!pthread_join(threads[0], NULL));
	assert(!pthread_join(threads[1], NULL));
	assert(changes == 1 && shared.mode == CT_DUPLEX);
}

int main(void)
{
	void (*tests[])(void) = { rate_steps, mixed_budget, mixed_ramp, band_budget, handshake, pipeline, edges, duplicate_ack,
				 first_download, idle_reclaim, overlap, restart_window, duplex, repeated_turns,
				 turn_resets_idle, sparse_turns, upload_probe, piggyback, slots, concurrent };
	unsigned int index;

	for (index = 0; index < sizeof(tests) / sizeof(tests[0]); index++)
		tests[index]();
	printf("PASS %u CT ACK tests\n", index);
	return 0;
}
