/* SPDX-License-Identifier: GPL-2.0-only */
#define CT_ACK_MAX 64
#define CT_BW_WIN 6U
#define CT_BULK 32768U
#define CT_IDLE 150U
#define CT_DRAIN 300U
#define CT_REPEAT 8000U
#define CT_MIXED_MIN (2U * 5888U)
#define CT_WAN_CAP (1024U * 1024)
#define CT_UP 0
#define CT_DOWN 1
#define CT_DUPLEX 2

struct ct_rate {
	u32 start, last, bytes, estimate;
	u32 hist[CT_BW_WIN];
	u8 idx, count;
	bool valid;
};

struct ct_leg {
	struct ct_rate rate;
	u32 ack, edge, end, bytes, start, last, bulk;
	u8 shift;
	bool started, credited, have_end, sustained;
};

struct ct_station {
	u32 addr;
	bool band5;
	struct ct_rate rate[2];
};

struct ct_session {
	struct ct_station *station;
	struct ct_leg leg[2];
	u32 id, rtt, changed, last_turn;
	u16 port, peer, local;
	u8 mode, hardware, turns;
};

struct ct_syn {
	u32 id, sent, seq, rtt;
	bool valid, retry, done;
};

static struct ct_session *ct_slot(struct ct_session *pool, struct ct_station *station,
				  u16 port, u16 peer, u16 local, u32 id, u32 now)
{
	struct ct_session *slot = NULL;
	unsigned int index;

	for (index = 0; index < CT_ACK_MAX; index++) {
		struct ct_session *entry = &pool[index];

		if (!entry->station && !slot)
			slot = entry;
		if (!entry->station || entry->port != port || entry->peer != peer)
			continue;
		if (entry->station == station && entry->id == id && entry->local == local)
			return entry;
		slot = entry;
		break;
	}
	if (slot)
		*slot = (struct ct_session){ .station = station, .peer = peer, .port = port,
			.local = local, .id = id, .changed = now };
	return slot;
}

static void ct_handshake(struct ct_syn *sample, u32 id, u32 now_us, bool reply, u32 seq)
{
	u32 elapsed = now_us - sample->sent;

	if (!reply) {
		if (sample->valid && sample->id == id && sample->seq == seq && elapsed < 3000000U)
			sample->retry = true;
		else
			*sample = (struct ct_syn){ .id = id, .sent = now_us, .seq = seq, .valid = true };
	} else if (sample->valid && sample->id == id && sample->seq + 1 == seq &&
		   !sample->retry && !sample->done && elapsed <= 150000U) {
		sample->rtt = elapsed / 1000;
		sample->done = true;
	}
}

static void ct_sample(struct ct_rate *rate, u32 now, u32 delta)
{
	u32 elapsed, measured, peak = 0;
	unsigned int i;

	if (!rate->valid || now - rate->last >= CT_DRAIN) {
		*rate = (struct ct_rate){ .start = now, .last = now, .valid = true };
		return;
	}
	if (now - rate->last >= CT_IDLE) {
		rate->start = now;
		rate->last = now;
		rate->bytes = 0;
		return;
	}
	rate->last = now;
	rate->bytes += min(delta, 4194304U);
	elapsed = now - rate->start;
	if (elapsed < 64)
		return;
	measured = min(rate->bytes / elapsed, 37500U);
	rate->hist[rate->idx] = measured;
	rate->idx = (rate->idx + 1) % CT_BW_WIN;
	if (rate->count < CT_BW_WIN)
		rate->count++;
	for (i = 0; i < rate->count; i++)
		peak = max(peak, rate->hist[i]);
	rate->estimate = peak;
	rate->bytes = 0;
	rate->start = now;
}

static u32 ct_air(const struct ct_station *station, unsigned int dir, u32 now, u32 limit)
{
	const struct ct_rate *self = &station->rate[dir];
	const struct ct_rate *other = &station->rate[!dir];
	u32 own = self->estimate;
	u32 budget;

	if (other->valid && now - other->last < CT_IDLE) {
		if (dir) {
			if (!station->band5 && now - self->last >= CT_DRAIN)
				own = 0;
			if (!own) {
				budget = 16384U;
			} else if (own < 2000U || (!station->band5 && self->count < CT_BW_WIN)) {
				u32 idx = (other->idx + CT_BW_WIN - 1) % CT_BW_WIN;
				u32 other_used = other->hist[idx];

				if (own < 1200U || (!station->band5 && self->count < 2))
					other_used = min(other_used, 3500U);
				budget = max(CT_MIXED_MIN, (own + other_used) * 5 / 2);
			} else {
				u32 total = own + other->estimate;

				if (total >= 6000U)
					budget = max(CT_MIXED_MIN, total * 11 / 4);
				else
					budget = max(CT_MIXED_MIN, total * 5 / 2);
			}
		} else {
			u32 cold = other->estimate >= 2000U ? 8000U : 3000U;
			u32 total = (own ? own : cold) + other->estimate;

			if (total >= 6000U && (!other->estimate || other->estimate >= 2000U))
				budget = max(24576U, total * 11 / 2);
			else
				budget = max(12288U, total * 5);
		}
	} else {
		u32 rate = own ? own : 10000U;

		budget = max(12288U, rate * 15 / 2);
	}
	if (dir == CT_DOWN && station->band5)
		return min(budget, limit * 1024);
	return min(min(budget, 112U * 1024), limit * 1024);
}

static u32 ct_credit(const struct ct_session *session, unsigned int dir, u32 air, u32 active, u32 now)
{
	const struct ct_rate *down = &session->station->rate[CT_DOWN];
	u32 rate = session->leg[dir].rate.estimate;
	u32 share;

	/* Probe for upload capacity once the mixed queue has drained.
	 * Four uploaders can otherwise get stuck at two segments each.
	 */
	if (dir == CT_UP && session->mode == CT_DUPLEX &&
	    session->turns >= 2 && down->valid && now - down->last >= CT_IDLE &&
	    now - down->last < CT_IDLE + CT_DRAIN)
		air = max(air, 32768U);
	share = max(air / active, 3072U);

	if (session->rtt && now - session->changed < min(1000U, session->rtt * 12U))
		rate = max(rate * 2, 10000U / active);
	return share + min(rate * session->rtt, CT_WAN_CAP / active);
}

static u32 ct_window(struct ct_leg *leg, u32 ack, u32 bytes, u32 window, bool is_down)
{
	u32 quantum = 1U << leg->shift, target = max(1U, bytes >> leg->shift);

	if (!leg->credited) {
		u32 cap = is_down ? 8192U : 49152U;
		u32 init_bytes;

		if (!is_down && leg->sustained)
			cap = 0;
		init_bytes = min(window * quantum, max(bytes, cap));
		target = max(target, (init_bytes + quantum - 1) >> leg->shift);
	} else if ((s32)(leg->edge - ack) > 0)
		target = max(target, (leg->edge - ack + quantum - 1) >> leg->shift);
	window = min(window, target);
	if (ack == leg->ack) {
		leg->edge = ack + window * quantum;
		leg->credited = true;
	}
	return window;
}

static void ct_progress(struct ct_leg *leg, u32 now, u32 end, u32 bytes)
{
	if (!bytes)
		return;
	if (leg->have_end) {
		if ((s32)(end - leg->end) <= 0)
			return;
		bytes = min(bytes, end - leg->end);
	}
	leg->have_end = true;
	leg->last = now;
	leg->end = end;
	if (!leg->bytes || now - leg->start >= CT_IDLE) {
		leg->start = now;
		leg->bytes = 0;
	}
	leg->bytes = min(CT_BULK, leg->bytes + bytes);
	if (leg->bytes == CT_BULK) {
		leg->bulk = now;
		leg->sustained = true;
	}
}

static void ct_advance(struct ct_session *session, unsigned int dir, u32 now, u32 ack)
{
	struct ct_leg *leg = &session->leg[dir];
	u32 delta = ack - leg->ack;

	if (leg->started && (s32)delta <= 0) {
		if (now - leg->rate.last >= CT_DRAIN)
			leg->rate.estimate = 0;
		return;
	}
	if (!leg->started)
		delta = 0;
	leg->started = true;
	leg->ack = ack;
	ct_progress(leg, now, ack, delta);
	ct_sample(&leg->rate, now, delta);
	ct_sample(&session->station->rate[dir], now, delta);
}

static bool ct_recent(const struct ct_leg *leg, u32 now)
{
	return leg->sustained && now - leg->bulk < CT_IDLE;
}

static unsigned int ct_next(const struct ct_session *session, u32 now)
{
	unsigned int mode = session->mode;
	bool up = ct_recent(&session->leg[CT_UP], now);
	bool down = ct_recent(&session->leg[CT_DOWN], now);
	unsigned int next = down ? CT_DOWN : CT_UP;
	const struct ct_leg *idle = &session->leg[!next];

	if (up && down)
		return CT_DUPLEX;
	if (down && mode == CT_UP && !session->turns && !session->leg[CT_UP].sustained &&
	    session->station && session->station->band5 && now - session->changed >= 48U)
		return CT_DOWN;
	if (up == down || mode == next || now - session->changed < CT_DRAIN)
		return mode;
	if (mode == CT_DUPLEX && now - idle->last < CT_DRAIN)
		return mode;
	/* A hardware data path advertises the receiver's full window on
	 * piggyback ACKs. Keep both windows controlled while a connection
	 * repeatedly reverses. Small writes do not extend the bulk timer.
	 */
	if (session->turns >= 2 && idle->sustained && now - idle->bulk < CT_REPEAT &&
	    (mode == CT_DUPLEX || now - session->last_turn < CT_REPEAT))
		return CT_DUPLEX;
	return next;
}

static void ct_turn(struct ct_session *session, unsigned int mode, u32 now)
{
	if (session->turns && now - session->last_turn >= CT_REPEAT)
		session->turns = 0;
	if (mode != CT_DUPLEX && mode != session->hardware) {
		if (session->turns < 2)
			session->turns++;
		session->last_turn = now;
	}
	session->mode = mode;
	session->changed = now;
	if (mode != CT_DUPLEX) {
		struct ct_leg *idle = &session->leg[!mode];

		session->hardware = mode;
		idle->credited = false;
		idle->started = false;
		idle->rate = (struct ct_rate){};
		idle->bytes = 0;
		idle->have_end = false;
	}
}

static unsigned int ct_active_count(const struct ct_session *pool, const struct ct_session *self,
				    unsigned int dir, u32 now)
{
	unsigned int index, count = 1;

	for (index = 0; index < CT_ACK_MAX; index++) {
		const struct ct_session *other = &pool[index];
		const struct ct_rate *rate = &other->leg[dir].rate;

		if (other != self && other->station == self->station && other->mode != !dir &&
		    rate->valid && now - rate->last < CT_IDLE)
			count++;
	}
	return count;
}
