/* SPDX-License-Identifier: GPL-2.0-only */
/* One state per exclusive directional IFC lease. The caller must change
 * generation on tuple, binding, calibration or policy changes. */
#ifndef AN7581_ELEPHANT_H
#define AN7581_ELEPHANT_H
#ifndef NPU_AUX_H
#include <stdint.h>
#endif

struct elephant {
	uint64_t bytes, packets;
	uint32_t generation, ms, kbps;
	uint8_t high, low, bulk;
};

enum decision { UNKNOWN, NORMAL, BULK };

static inline enum decision
elephant_sample_range(struct elephant *s, uint32_t generation, uint32_t ms,
		uint64_t bytes, uint64_t packets, uint32_t threshold_kbps,
		uint32_t minimum, uint32_t overhead, int eligible)
{
	uint32_t dt = ms - s->ms;
	uint64_t db = bytes - s->bytes, dp = packets - s->packets;

	/* Fail open on loss of ownership, sampling gaps or discontinuities.
	 * A 2.5 Gb/s path cannot consume 512 MiB in a 1.25 second window. */
	if (!eligible || !generation || !threshold_kbps || minimum > overhead || overhead > 256 ||
	    generation != s->generation || dt > 1250 ||
	    bytes < s->bytes || packets < s->packets ||
	    db > 512U * 1024 * 1024 || dp > 5000000 ||
	    db < dp * minimum || (!dp && db)) {
		s->generation = eligible && threshold_kbps && minimum <= overhead && overhead <= 256 ?
				generation : 0;
		s->ms = ms;
		s->bytes = bytes;
		s->packets = packets;
		s->kbps = 0;
		s->high = s->low = s->bulk = 0;
		return UNKNOWN;
	}
	if (dt < 500)
		return UNKNOWN;
	s->bytes = bytes;
	s->packets = packets;
	s->ms = ms;
	/* Divide 32-bit operands only, including on RV32IMC. */
	uint64_t cost = dp * overhead;
	uint32_t octets = db > cost ? (uint32_t)(db - cost) : 0;
	s->kbps = (octets / dt) * 8 + ((octets % dt) * 8) / dt;
	if (s->kbps >= threshold_kbps) {
		s->low = 0;
		if (s->high < 3)
			s->high++;
		if (s->high == 3)
			s->bulk = 1;
	} else {
		s->high = 0;
		if (s->kbps <= threshold_kbps / 2) {
			if (s->low < 2)
				s->low++;
			if (s->low == 2)
				s->bulk = 0;
		} else {
			s->low = 0;
		}
	}
	return s->bulk ? BULK : NORMAL;
}

static inline enum decision
elephant_sample(struct elephant *s, uint32_t generation, uint32_t ms,
		uint64_t bytes, uint64_t packets, uint32_t threshold_kbps,
		uint32_t overhead, int eligible)
{
	return elephant_sample_range(s, generation, ms, bytes, packets, threshold_kbps,
				     overhead, overhead, eligible);
}

/* Wired IPv4 TCP only. IFC includes 38 bytes beyond IP plus IP and TCP
 * headers of 20..60 bytes each. The lower payload bound never promotes
 * ACK padding or variable options to payload. Apply both thresholds to
 * that bound so uncertain traffic releases the queue early. */
static inline enum decision
elephant_tcp4(struct elephant *s, uint32_t epoch, uint32_t ms,
	       uint64_t bytes, uint64_t packets, uint32_t threshold_kbps)
{
	return elephant_sample_range(s, epoch, ms, bytes, packets, threshold_kbps,
				     78, 158, epoch != 0);
}
#endif
