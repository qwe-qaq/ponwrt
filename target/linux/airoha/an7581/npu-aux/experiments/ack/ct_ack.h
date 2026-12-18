/* SPDX-License-Identifier: GPL-2.0-only */
#include <net/tcp.h>
#include <net/checksum.h>
#include "ct_ack_logic.h"
#include "ct_direction.h"

#define CT_WAN 0x0a0a1402U
#define CT_NAT 0x0a0a1401U

static unsigned int ct_port, ct_kib, ct_down_kib, ct_span = 1;
static unsigned int ct_seen, ct_updates, ct_peak, ct_active, ct_count, ct_skip;
static unsigned int ct_live, ct_promoted, ct_missed, ct_again, ct_duplex;
static unsigned int ct_down_updates, ct_down_seen, ct_resumed, ct_busy;
static unsigned int ct_up_air, ct_down_air, ct_up_rate, ct_down_rate, ct_rtt, ct_samples;
static unsigned int ct_hosts[16] = { 0x0a0a0a14U }, ct_host_count = 1;
static const struct nft_flow_offload *ct_owner;
static DEFINE_SPINLOCK(ct_ack_lock);
static struct ct_session ct_pool[CT_ACK_MAX];
static struct ct_station ct_stations[ARRAY_SIZE(ct_hosts)];
static struct ct_syn ct_syns[CT_ACK_MAX];
static typeof(&ct_ack_direction) ct_direction;
static struct nf_hook_ops ct_wifi_ops, ct_ack_ops;
module_param_array(ct_hosts, uint, &ct_host_count, 0400);
module_param(ct_span, uint, 0400);
module_param(ct_up_air, uint, 0400);
module_param(ct_down_air, uint, 0400);
module_param(ct_up_rate, uint, 0400);
module_param(ct_down_rate, uint, 0400);
module_param(ct_rtt, uint, 0400);
module_param(ct_samples, uint, 0400);
module_param(ct_duplex, uint, 0400);
module_param(ct_resumed, uint, 0400);
module_param(ct_busy, uint, 0400);
module_param(ct_down_kib, uint, 0600);
module_param(ct_down_updates, uint, 0400);
module_param(ct_down_seen, uint, 0400);
module_param(ct_port, uint, 0600);
module_param(ct_kib, uint, 0600);
module_param(ct_seen, uint, 0400);
module_param(ct_updates, uint, 0400);
module_param(ct_peak, uint, 0400);
module_param(ct_active, uint, 0400);
module_param(ct_count, uint, 0400);
module_param(ct_skip, uint, 0400);
module_param(ct_promoted, uint, 0400);
module_param(ct_missed, uint, 0400);
module_param(ct_again, uint, 0400);

static bool ct_allowed(unsigned int base, unsigned int port)
{
	return base >= 5600 && base < 5680 && ct_span <= 5680 - base && port - base < ct_span;
}

static struct ct_station *ct_host(const struct nf_conntrack_tuple *up, unsigned int base)
{
	unsigned int index;

	if (up->src.l3num != NFPROTO_IPV4 || up->dst.protonum != IPPROTO_TCP ||
	    up->dst.u3.ip != htonl(CT_WAN) || !ct_allowed(base, ntohs(up->dst.u.tcp.port)))
		return NULL;
	for (index = 0; index < ct_host_count; index++)
		if (ntohl(up->src.u3.ip) == ct_hosts[index])
			return &ct_stations[index];
	return NULL;
}

static void ct_ack_syn(struct nf_conn *ct, const struct tcphdr *tcp)
{
	const struct nf_conntrack_tuple *up = &ct->tuplehash[IP_CT_DIR_ORIGINAL].tuple;
	u32 id, now, index, free_index = CT_ACK_MAX;

	if (!net_eq(nf_ct_net(ct), &init_net) || !ct_host(up, READ_ONCE(ct_port)))
		return;
	id = nf_ct_get_id(ct);
	spin_lock_bh(&ct_ack_lock);
	now = ktime_get_ns() / 1000;
	for (index = 0; index < CT_ACK_MAX; index++) {
		struct ct_syn *sample = &ct_syns[index];

		if (!sample->valid || now - sample->sent >= 3000000U)
			free_index = index;
		else if (sample->id == id)
			break;
	}
	if (index == CT_ACK_MAX && !tcp->ack)
		index = free_index;
	if (index < CT_ACK_MAX)
		ct_handshake(&ct_syns[index], id, now, tcp->ack,
			     ntohl(tcp->ack ? tcp->ack_seq : tcp->seq));
	spin_unlock_bh(&ct_ack_lock);
}

static void ct_ack_release(const struct nft_flow_offload *priv)
{
	spin_lock_bh(&ct_ack_lock);
	if (ct_owner == priv) {
		ct_owner = NULL;
		ct_live = 0;
		memset(ct_syns, 0, sizeof(ct_syns));
	}
	spin_unlock_bh(&ct_ack_lock);
}

static struct flow_offload *ct_lookup(struct flow_offload_tuple *key, unsigned int dir)
{
	struct flow_offload_tuple_rhash *hash;
	struct flow_offload *flow;

	hash = flow_offload_lookup(&ct_owner->flowtable->data, key);
	if (!hash || hash->tuple.dir != dir)
		return NULL;
	flow = container_of(hash, struct flow_offload, tuplehash[dir]);
	if (!test_bit(NF_FLOW_HW, &flow->flags) || test_bit(NF_FLOW_CLOSING, &flow->flags) ||
	    test_bit(NF_FLOW_HW_DYING, &flow->flags))
		return NULL;
	return flow;
}

static void ct_collect(u32 now)
{
	struct flow_offload_tuple key = {
		.src_v4.s_addr = htonl(CT_WAN), .dst_v4.s_addr = htonl(CT_NAT),
		.l3proto = AF_INET, .l4proto = IPPROTO_TCP, .iifidx = ct_ack_ops.dev->ifindex,
	};
	unsigned int index;

	for (index = 0; index < CT_ACK_MAX; index++) {
		struct ct_session *entry = &ct_pool[index];
		struct flow_offload *flow;

		if (!entry->station || now - entry->changed < CT_DRAIN)
			continue;
		key.src_port = htons(entry->port);
		key.dst_port = htons(entry->peer);
		flow = ct_lookup(&key, CT_DOWN);
		if (!flow || nf_ct_get_id(flow->ct) != entry->id)
			*entry = (struct ct_session){};
	}
}

static bool ct_ack_enroll(const struct nft_flow_offload *priv, struct flow_offload *flow)
{
	struct nf_conn *ct = flow->ct;
	const struct nf_conntrack_tuple *up = &ct->tuplehash[IP_CT_DIR_ORIGINAL].tuple;
	const struct nf_conntrack_tuple *down = &ct->tuplehash[IP_CT_DIR_REPLY].tuple;
	unsigned int base = READ_ONCE(ct_port), index;
	struct ct_station *station = ct_host(up, base);
	u8 shift = READ_ONCE(ct->proto.tcp.seen[IP_CT_DIR_REPLY].td_scale);
	u8 scale = READ_ONCE(ct->proto.tcp.seen[IP_CT_DIR_ORIGINAL].td_scale);
	struct ct_session *entry;
	u32 id, now;
	bool enrolled = false;

	if (!station || !net_eq(nf_ct_net(ct), &init_net) || !down->dst.u.tcp.port ||
	    down->src.u3.ip != htonl(CT_WAN) || down->src.u.tcp.port != up->dst.u.tcp.port ||
	    down->dst.u3.ip != htonl(CT_NAT) || shift > 8 || !nf_flowtable_hw_offload(&priv->flowtable->data) ||
	    (READ_ONCE(ct_down_kib) && (!ct_direction || scale > 8)))
		return false;
	id = nf_ct_get_id(ct);
	spin_lock_bh(&ct_ack_lock);
	if (base != READ_ONCE(ct_port) || (ct_owner && ct_owner != priv))
		goto out;
	if (ct_live != base) {
		memset(ct_pool, 0, sizeof(ct_pool));
		memset(ct_stations, 0, sizeof(ct_stations));
		ct_owner = priv;
		ct_live = base;
		ct_down_updates = ct_down_seen = ct_duplex = ct_samples = 0;
		ct_up_air = ct_down_air = ct_up_rate = ct_down_rate = ct_rtt = 0;
		ct_seen = ct_updates = ct_peak = ct_count = ct_active = ct_skip = 0;
		ct_promoted = ct_missed = ct_again = ct_resumed = ct_busy = 0;
	}
	now = ktime_get_ns() / 1000000;
	ct_collect(now);
	station->addr = ntohl(up->src.u3.ip);
	entry = ct_slot(ct_pool, station, ntohs(up->dst.u.tcp.port), ntohs(down->dst.u.tcp.port),
			ntohs(up->src.u.tcp.port), id, now);
	if (!entry)
		goto out;
	ct_count = 0;
	for (index = 0; index < CT_ACK_MAX; index++) {
		struct ct_syn *sample = &ct_syns[index];

		ct_count += !!ct_pool[index].station;
		if (sample->valid && sample->id == id) {
			if (sample->done && !sample->retry && (u32)(ktime_get_ns() / 1000) - sample->sent < 3000000U) {
				entry->rtt = sample->rtt;
				ct_rtt = max(ct_rtt, entry->rtt);
				ct_samples++;
			}
			sample->valid = false;
		}
	}
	if (entry->leg[0].started || entry->leg[1].started)
		ct_again++;
	entry->leg[CT_UP].shift = shift;
	entry->leg[CT_DOWN].shift = scale;
	if (entry->mode == CT_DUPLEX)
		__set_bit(CT_SOFTWARE, &flow->flags);
	if (entry->mode == CT_DOWN && READ_ONCE(ct_down_kib))
		__set_bit(CT_REPLY_ONLY, &flow->flags);
	enrolled = entry->mode != CT_DOWN;
out:
	spin_unlock_bh(&ct_ack_lock);
	return enrolled;
}

static void ct_switch(struct ct_session *entry, struct flow_offload *flow, u32 now, bool dual)
{
	struct nf_flowtable *table = &ct_owner->flowtable->data;
	unsigned int next = ct_next(entry, now);

	if (next == entry->mode)
		return;
	if (dual) {
		if (!ct_direction || !ct_direction(table, flow, next == CT_DOWN, next == CT_DUPLEX)) {
			ct_busy++;
			return;
		}
	} else {
		if (test_bit(NF_FLOW_PENDING, &flow->flags))
			return;
		set_bit(NF_FLOW_HW_BIDIRECTIONAL, &flow->flags);
		flow_offload_refresh(table, flow, true);
		next = CT_DOWN;
	}
	if (next == CT_DUPLEX)
		ct_duplex++;
	else if (next != entry->hardware) {
		if (next == CT_DOWN)
			ct_promoted++;
		else
			ct_resumed++;
	}
	ct_turn(entry, next, now);
}

static unsigned int ct_ack_ingress(void *priv, struct sk_buff *skb, const struct nf_hook_state *state)
{
	unsigned int base = READ_ONCE(ct_port), down = READ_ONCE(ct_down_kib);
	unsigned int dir = state->in == ct_ack_ops.dev ? CT_DOWN : CT_UP;
	unsigned int target = !dir, limit = dir == CT_DOWN ? READ_ONCE(ct_kib) : down;
	struct flow_offload_tuple key = {
		.l3proto = AF_INET, .l4proto = IPPROTO_TCP, .iifidx = state->in->ifindex,
	};
	struct iphdr ipbuf, *ip;
	struct tcphdr tcpbuf, *tcp;
	struct flow_offload *flow;
	struct ct_session *entry = NULL;
	unsigned int port, index, hdrlen, payload, active, air, bytes;
	u32 now, ack;
	__be16 replacement;

	if (!base || (!down && dir == CT_UP) || skb->protocol != htons(ETH_P_IP))
		return NF_ACCEPT;
	ip = skb_header_pointer(skb, 0, sizeof(ipbuf), &ipbuf);
	if (!ip || ip->version != 4 || ip->ihl != 5 || ip->protocol != IPPROTO_TCP ||
	    ip_is_fragment(ip) || ntohs(ip->tot_len) > skb->len ||
	    (dir ? ip->saddr != htonl(CT_WAN) || ip->daddr != htonl(CT_NAT) : ip->daddr != htonl(CT_WAN)))
		return NF_ACCEPT;
	tcp = skb_header_pointer(skb, sizeof(ipbuf), sizeof(tcpbuf), &tcpbuf);
	if (!tcp || tcp->doff < 5 || !tcp->ack || tcp->syn || tcp->fin || tcp->rst || tcp->urg)
		return NF_ACCEPT;
	port = ntohs(dir ? tcp->source : tcp->dest);
	hdrlen = sizeof(ipbuf) + tcp->doff * 4;
	if (!ct_allowed(base, port) || ntohs(ip->tot_len) < hdrlen)
		return NF_ACCEPT;
	payload = ntohs(ip->tot_len) - hdrlen;
	key.src_v4.s_addr = ip->saddr;
	key.dst_v4.s_addr = ip->daddr;
	key.src_port = tcp->source;
	key.dst_port = tcp->dest;
	if (skb_ensure_writable(skb, sizeof(ipbuf) + sizeof(tcpbuf)))
		return NF_ACCEPT;
	tcp = (struct tcphdr *)(skb->data + sizeof(ipbuf));
	spin_lock_bh(&ct_ack_lock);
	if (!ct_owner || base != ct_live || base != READ_ONCE(ct_port))
		goto out;
	for (index = 0; index < CT_ACK_MAX; index++) {
		struct ct_session *slot = &ct_pool[index];

		if (!slot->station || slot->port != port)
			continue;
		if (dir ? slot->peer == ntohs(tcp->dest) :
		    slot->local == ntohs(tcp->source) && slot->station->addr == ntohl(key.src_v4.s_addr)) {
			entry = slot;
			break;
		}
	}
	if (!entry) {
		ct_skip++;
		goto out;
	}
	if (entry->mode == dir || (!down && entry->mode == CT_DOWN))
		goto out;
	flow = ct_lookup(&key, dir);
	if (!flow || nf_ct_get_id(flow->ct) != entry->id) {
		ct_missed++;
		goto out;
	}
	now = ktime_get_ns() / 1000000;
	ack = ntohl(tcp->ack_seq);
	ct_advance(entry, target, now, ack);
	ct_progress(&entry->leg[dir], now, ntohl(tcp->seq) + payload, payload);
	ct_switch(entry, flow, now, !!down);
	if (entry->mode == dir)
		goto out;
	if (target == CT_UP)
		ct_seen++;
	else
		ct_down_seen++;
	if (limit < (target ? 16 : 64) || limit > (target ? 256 : 512))
		goto out;
	active = ct_active_count(ct_pool, entry, target, now);
	air = ct_air(entry->station, target, now, limit);
	bytes = ct_credit(entry, target, air, active, now);
	if (target == CT_UP) {
		ct_active = active;
		ct_peak = max(ct_peak, active);
		ct_up_air = air;
		ct_up_rate = entry->station->rate[target].estimate;
	} else {
		ct_down_air = air;
		ct_down_rate = entry->station->rate[target].estimate;
	}
	replacement = htons(ct_window(&entry->leg[target], ack, bytes, ntohs(tcp->window),
				      target == CT_DOWN));
	if (replacement != tcp->window) {
		inet_proto_csum_replace2(&tcp->check, skb, tcp->window, replacement, false);
		tcp->window = replacement;
		if (target == CT_UP)
			ct_updates++;
		else
			ct_down_updates++;
	}
out:
	spin_unlock_bh(&ct_ack_lock);
	return NF_ACCEPT;
}

static struct nf_hook_ops ct_wifi_ops = {
	.hook = ct_ack_ingress,
	.pf = NFPROTO_NETDEV,
	.hooknum = NF_NETDEV_INGRESS,
	.priority = -20,
};

static struct nf_hook_ops ct_ack_ops = {
	.hook = ct_ack_ingress,
	.pf = NFPROTO_NETDEV,
	.hooknum = NF_NETDEV_INGRESS,
	.priority = -20,
};

static int ct_ack_start(void)
{
	int err;

	ct_ack_ops.dev = dev_get_by_name(&init_net, "lan4");
	if (!ct_ack_ops.dev)
		return -ENODEV;
	err = nf_register_net_hook(&init_net, &ct_ack_ops);
	if (err)
		goto put;
	ct_wifi_ops.dev = dev_get_by_name(&init_net, "phy0-ap0");
	err = ct_wifi_ops.dev ? nf_register_net_hook(&init_net, &ct_wifi_ops) : -ENODEV;
	if (!err) {
		ct_direction = symbol_get(ct_ack_direction);
		return 0;
	}
	if (ct_wifi_ops.dev)
		dev_put(ct_wifi_ops.dev);
	nf_unregister_net_hook(&init_net, &ct_ack_ops);
put:
	dev_put(ct_ack_ops.dev);
	return err;
}

static void ct_ack_stop(void)
{
	nf_unregister_net_hook(&init_net, &ct_wifi_ops);
	dev_put(ct_wifi_ops.dev);
	nf_unregister_net_hook(&init_net, &ct_ack_ops);
	dev_put(ct_ack_ops.dev);
	if (ct_direction)
		symbol_put(ct_ack_direction);
}
