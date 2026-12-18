// SPDX-License-Identifier: GPL-2.0-only
/* Replay calibrated, consecutive TCP intervals through the Core 4 classifier. */
#include "../../audit/elephant/elephant.h"
#include <inttypes.h>
#include <stdio.h>

int main(void)
{
	struct elephant s = {0}, tcp = {0};
	uint32_t dt, expected, overhead, ms = 0;
	uint64_t db, dp, bytes = 0, packets = 0;
	unsigned n = 0, first = 0, exit_window = 0, high = 0, low = 0;

	if (scanf("%" SCNu32, &overhead) != 1 || overhead < 78 || overhead > 158)
		return 1;
	if (elephant_sample(&s, 1, ms, 0, 0, 10000, overhead, 1) != UNKNOWN ||
	    elephant_tcp4(&tcp, 1, ms, 0, 0, 10000) != UNKNOWN)
		return 1;
	for (;;) {
		int fields = scanf("%" SCNu32 " %" SCNu64 " %" SCNu64 " %" SCNu32,
				   &dt, &db, &dp, &expected);
		if (fields == EOF)
			break;
		if (fields != 4 || dt < 500 || dt > 1250)
			return 1;
		n++;
		ms += dt;
		bytes += db;
		packets += dp;
		enum decision d = elephant_sample(&s, 1, ms, bytes, packets, 10000, overhead, 1);
		if (d == UNKNOWN || s.kbps != expected)
			return 1;
		uint64_t payload = db > dp * 158 ? db - dp * 158 : 0;
		d = elephant_tcp4(&tcp, 1, ms, bytes, packets, 10000);
		if (d == UNKNOWN || tcp.kbps != payload * 8 / dt || tcp.kbps > expected)
			return 1;
		high = tcp.kbps >= 10000 ? high + 1 : 0;
		low = tcp.kbps <= 5000 ? low + 1 : 0;
		if (high == 3 && !first)
			first = n;
		if (first && low == 2 && !exit_window)
			exit_window = n;
		if ((d == BULK) != (first && !exit_window))
			return 1;
	}
	if (!first || !exit_window || ferror(stdin))
		return 1;
	printf("PASS TCP lower bound, calibrated overhead=%u windows=%u enter=%u exit=%u\n", overhead, n, first, exit_window);
	return 0;
}
