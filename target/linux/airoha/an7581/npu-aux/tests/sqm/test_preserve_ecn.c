#include <arpa/inet.h>
#include <assert.h>
#include <errno.h>
#include <linux/ip.h>
#include <linux/ipv6.h>
#include <linux/tcp.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>

typedef uint32_t u32;
typedef uint16_t u16;
typedef uint8_t u8;
struct sk_buff { u8 data[64]; unsigned int len, priority; u16 protocol; };
#define DECLARE_FLEX_ARRAY(type, name) type name[0]
#define PPE_ENTRY_SIZE 80
#include "layout.h"
_Static_assert(AIROHA_RX_REASON_TCP_FLAGS == 0x0c, "AN7581 TCP flags reason");
#define BUCKETS 64
struct airoha_flow_table_entry { u32 hash, type, dpi_epoch, slot_gen; struct airoha_foe_entry data; };
struct airoha_ppe_dev { struct airoha_ppe *priv; };
struct airoha_ppe_slot { u32 generation, owner; };
struct airoha_ppe {
	bool preserve_ecn;
	u32 audit_dpi_epoch;
	struct airoha_ppe_slot slots[BUCKETS];
	struct airoha_flow_table_entry *foe_flow[BUCKETS];
	struct airoha_ppe_dev dev;
	unsigned long ifc_migrate_until;
	u16 foe_check_time[BUCKETS];
};
struct file { struct airoha_ppe *private_data; };
static struct airoha_flow_table_entry flow;
static struct airoha_foe_entry hardware[BUCKETS];
static unsigned int retired, commits;
static unsigned long jiffies = 2000;
#define HZ 1000
#define time_before(now, until) ((long)((now) - (until)) < 0)
#define AIROHA_FOE_DPI (1U << 31)
#define AIROHA_FOE_CHANNEL 0xf800U
#define AIROHA_FOE_QID 0x700U
#define AIROHA_FOE_SHAPER_ID 0xff0000U
#define AIROHA_FOE_STATE_INVALID 0
#define AIROHA_FOE_STATE_UNBIND 1
#define AIROHA_PPE_SLOT_OWNER_NONE 0
#define AIROHA_PPE_SLOT_OWNER_NF 1
#define __user
#define ETH_HLEN 14
#define ETH_P_IP 0x0800
#define FE_PSE_PORT_GDM1 1
#define AIROHA_FOE_IB2_PSE_PORT (15U << 5)
#define INET_DSCP_MASK 252
#define INET_ECN_MASK 3
#define INET_ECN_NOT_ECT 0
#define AIROHA_FOE_IB1_BIND_PACKET_TYPE (7U << 25)
#define AIROHA_FOE_IB1_BIND_UDP (1U << 30)
#define AIROHA_FOE_IB1_BIND_STATE (3U << 28)
#define AIROHA_FOE_IB2_DSCP (255U << 24)
#define AIROHA_FOE_STATE_BIND 2
#define AIROHA_FOE_STATE_FIN 3
#define AIROHA_PPE_SLOT_OWNER_INTRA 2
#define FLOW_TYPE_L4 1
#define FLOW_TYPE_L2_SUBFLOW 2
#define FIELD_GET(mask, value) (((value) & (mask)) >> __builtin_ctz(mask))
#define FIELD_PREP(mask, value) ((u32)(value) << __builtin_ctz(mask))
#define READ_ONCE(value) (value)
#define WRITE_ONCE(dest, value) ((dest) = (value))
#define copy_from_user(dest, src, size) (!memcpy(dest, src, size))
#define spin_lock_bh(lock) ((void)0)
#define spin_unlock_bh(lock) ((void)0)
#define ip_is_fragment(ip) ((ip)->frag_off & htons(0x3fff))
#define ipv6_get_dsfield(ip) ((ntohl(*(u32 *)(void *)(ip)) >> 20) & 255)
#define skb_header_pointer(skb, off, size, buf) ((off) + (size) <= (skb)->len ? memcpy(buf, (skb)->data + (off), size) : NULL)
#define skb_copy_bits(skb, off, buf, size) (!skb_header_pointer(skb, off, size, buf))
#define airoha_ppe_foe_get_entry_locked(ppe, hash) (&hardware[hash])
#define airoha_ppe_get_total_num_entries(ppe) BUCKETS
#define lockdep_assert_held(lock) ((void)0)
#define ifc_revoke_slot(...) ((void)0)
#define airoha_intra_check(...) false
#define airoha_ppe_fin_data_skb(...) true
#define airoha_is_7581(eth) true
#define WARN_ON_ONCE(value) assert(!(value))
#include "keys.h"
#define hlist_for_each_entry(row, head, member) \
	for ((row) = *(head); (row); (row) = NULL)
#define hlist_for_each_entry_safe(row, node, head, member) \
	for ((row) = *(head), (node) = NULL; (row) && !(node); (row) = NULL)
#define airoha_ppe_foe_remove_flow(...) assert(false)
#define airoha_ppe_foe_write_entry(ppe, entry, hash, ...) (hardware[hash] = *(entry), retired++, 0)
#define airoha_ppe_foe_commit_entry(ppe, entry, hash, ...) \
	((entry)->ib1 |= 7, hardware[hash] = *(entry), (ppe)->slots[hash].owner = 1, commits++, 0)
#define airoha_ppe_verify_migration(...) ((void)0)
#define airoha_ppe_foe_set_bridge_addrs(...) ((void)br)
#define rhashtable_lookup_fast(...) NULL
#define airoha_ppe_foe_commit_subflow_entry(...) assert(false)
static void ipv6_addr_be32_to_cpu(u32 *dest, const u32 *src)
{
	for (int word = 0; word < 4; word++)
		dest[word] = ntohl(src[word]);
}
#include "bind.h"

#define netif_receive_skb(packet) return true
#define napi_gro_receive(napi, packet) return false
static bool receive(struct airoha_ppe *ppe, struct sk_buff *skb, u16 hash, u8 reason)
{
	struct { struct airoha_ppe *ppe; } device = { ppe }, *eth = &device;
	struct { struct sk_buff *skb; } queue = { skb }, *q = &queue;
	bool bypass_gro = false;

	ppe->dev.priv = ppe;
#include "rx.h"
}

#define dev_net(device) (&net)
#define rt_tos2priority(tos) ((tos) == 0x10 ? 6 : 0)
static u32 forward_priority(u32 packet, u32 configured, bool update, u8 tos)
{
	struct { struct { bool sysctl_ip_fwd_update_priority; } ipv4; } net = { { update } };
	struct { u32 priority; } entry = { configured }, *flow = &entry;
	struct sk_buff buffer = { .priority = packet }, *skb = &buffer;
	struct iphdr header = { .tos = tos }, *iph = &header;

#include "priority.h"
	return skb->priority;
}

static void miss(struct airoha_ppe *ppe, struct sk_buff *skb, bool v6, u32 qid)
{
	struct airoha_foe_entry target = hardware[0], old = hardware[1];
	struct airoha_flow_table_entry saved = flow;
	struct sk_buff bad = *skb;
	u16 times[BUCKETS];

	memcpy(times, ppe->foe_check_time, sizeof(times));
	hardware[0] = (struct airoha_foe_entry){};
	for (int invalid = 0; invalid < 2; invalid++) {
		u16 hash = invalid ? 0 : 0xffff;

		assert(receive(ppe, skb, hash, 0x0d));
		assert(skb->priority == qid);
		skb->priority = 6;
		assert(receive(ppe, skb, hash, 0x0d) && skb->priority == 6);
		skb->priority = 0;
		flow.hash = 0xffff;
		assert(!receive(ppe, skb, hash, 0x0d));
		flow.hash = 1;
		ppe->slots[1].owner = AIROHA_PPE_SLOT_OWNER_INTRA;
		assert(!receive(ppe, skb, hash, 0x0d));
		ppe->slots[1].owner = AIROHA_PPE_SLOT_OWNER_NF;
		hardware[1].ib1 ^= AIROHA_FOE_IB1_BIND_UDP;
		assert(!receive(ppe, skb, hash, 0x0d));
		hardware[1] = flow.data;
		assert(!receive(ppe, skb, hash, 0x0d));
		hardware[1] = old;
		bad = *skb;
		bad.data[v6 ? 6 : 9] = IPPROTO_ICMP;
		assert(!receive(ppe, &bad, hash, 0x0d));
		bad = *skb;
		bad.data[6] = v6 ? IPPROTO_FRAGMENT : 0x20;
		assert(!receive(ppe, &bad, hash, 0x0d));
		bad = *skb;
		bad.data[bad.len - 1] ^= 1;
		assert(!receive(ppe, &bad, hash, 0x0d));
		assert(!bad.priority && !skb->priority && !commits && !retired);
		assert(!memcmp(&old, &hardware[1], sizeof(old)));
		assert(!memcmp(&saved, &flow, sizeof(saved)));
		assert(!memcmp(times, ppe->foe_check_time, sizeof(times)));
	}
	hardware[0] = target;
}

static void migrate(struct airoha_ppe *ppe, struct sk_buff *skb, bool wlan, u32 qid, bool v6)
{
	u32 live = (53U << 16) | (2U << 11) | (qid << 8);
	struct airoha_flow_table_entry saved = flow;

	commits = retired = skb->priority = 0;
	ppe->slots[1] = (struct airoha_ppe_slot){ 22, AIROHA_PPE_SLOT_OWNER_NF };
	ppe->slots[0].owner = AIROHA_PPE_SLOT_OWNER_NONE;
	ppe->foe_check_time[0] = 123;
	*airoha_ppe_l4_data(&flow.data) = 0x7f0042;
	hardware[0] = hardware[1] = flow.data;
	hardware[1].ib1 ^= 3U << 28;
	*airoha_ppe_l4_data(&hardware[1]) = live | 0x81;
	if (wlan) {
		ppe->dev.priv = ppe;
		assert(airoha_ppe_check_skb_migrate(&ppe->dev, skb, 0, true));
		assert(skb->priority == qid);
		skb->priority = 0;
		assert(airoha_ppe_check_skb_migrate(&ppe->dev, skb, 0, true));
	} else {
		ppe->ifc_migrate_until = jiffies;
		assert(!receive(ppe, skb, 0, 14));
		assert(!receive(ppe, skb, 0xffff, 0x0d));
		ppe->ifc_migrate_until++;
		miss(ppe, skb, v6, qid);
		flow.hash = 0xffff;
		assert(!receive(ppe, skb, 0, 14));
		assert(!commits && !retired && ppe->foe_check_time[0] == 123);
		flow.hash = 1;
		ppe->slots[0].owner = AIROHA_PPE_SLOT_OWNER_INTRA;
		assert(receive(ppe, skb, 0, 14) && skb->priority == qid);
		assert(!commits && !retired && ppe->slots[0].owner == AIROHA_PPE_SLOT_OWNER_INTRA);
		skb->priority = 0;
		ppe->slots[0].owner = AIROHA_PPE_SLOT_OWNER_NONE;
		flow.type = FLOW_TYPE_L2_SUBFLOW;
		assert(!receive(ppe, skb, 0, 14));
		flow.type = FLOW_TYPE_L4;
		ppe->slots[1].generation++;
		assert(!receive(ppe, skb, 0, 14));
		ppe->slots[1].generation--;
		skb->len--;
		assert(!receive(ppe, skb, 0, 14));
		skb->len++;
		assert(!commits && !retired && flow.hash == 1 && !skb->priority);
		assert(receive(ppe, skb, 0, qid == 1 || qid == 3 ? 0x0d : 0x0e));
	}
	assert(retired == 1 && commits == 1 && !flow.hash && (flow.data.ib1 & 7) == 7);
	assert(*airoha_ppe_l4_data(&hardware[0]) == (live | 0x42));
	assert(*airoha_ppe_l4_data(&flow.data) == 0x7f0042);
	assert(skb->priority == qid);
	if (!wlan) {
		skb->priority = 0;
		skb->data[skb->len - 1] ^= 1;
		assert(!receive(ppe, skb, 0, 14));
		assert(!skb->priority);
		skb->data[skb->len - 1] ^= 1;
		assert(receive(ppe, skb, 0, 14));
		assert(skb->priority == qid);
		skb->priority = 6;
		assert(receive(ppe, skb, 0, 14));
		assert(skb->priority == 6 && commits == 1 && retired == 1);
		flow = saved;
		flow.hash = 0xffff;
		hardware[0] = flow.data;
		assert(!receive(ppe, skb, 0, 14));
		assert(ppe->foe_check_time[0] == 123 && commits == 1);
		assert(!receive(ppe, skb, 0, 15));
		assert(ppe->foe_check_time[0] == jiffies && commits == 2);
	}
	flow = saved;
}

static void fin_receive(struct airoha_ppe *ppe, struct sk_buff skb, u16 hash, u8 reason, u32 expected)
{
	struct airoha_flow_table_entry saved = flow;
	struct airoha_foe_entry live = hardware[1];
	struct airoha_ppe before = *ppe;
	struct sk_buff original = skb;

	assert(!receive(ppe, &skb, hash, reason));
	assert(skb.priority == expected && !commits && !retired);
	assert(skb.len == original.len && skb.protocol == original.protocol);
	assert(!memcmp(skb.data, original.data, original.len));
	assert(!memcmp(&saved, &flow, sizeof(flow)));
	assert(!memcmp(&live, &hardware[1], sizeof(live)));
	assert(!memcmp(&before, ppe, sizeof(before)));
}

static void fin_queue(struct airoha_ppe ppe, struct sk_buff skb)
{
	struct airoha_foe_entry saved = hardware[1];
	struct iphdr ip;
	struct tcphdr tcp = { .doff = 5, .fin = 1, .ack = 1 };
	struct airoha_foe_entry *live = &hardware[1];

	ppe.dev.priv = &ppe;
	memcpy(&ip, skb.data, sizeof(ip));
	memcpy(&tcp, skb.data + sizeof(ip), 2 * sizeof(u16));
	skb.protocol = htons(ETH_P_IP);
	skb.len = sizeof(ip) + sizeof(tcp) + 1;
	ip.tot_len = htons(skb.len);
	memcpy(skb.data, &ip, sizeof(ip));
	memcpy(skb.data + sizeof(ip), &tcp, sizeof(tcp));
	live->ipv4.ib2 = FIELD_PREP(AIROHA_FOE_IB2_PSE_PORT, FE_PSE_PORT_GDM1);
	for (u32 state = AIROHA_FOE_STATE_BIND; state <= AIROHA_FOE_STATE_FIN; state++) {
		live->ib1 = FIELD_PREP(AIROHA_FOE_IB1_BIND_STATE, state);
		for (u32 qid = 0; qid < 8; qid++) {
			live->ipv4.data = FIELD_PREP(AIROHA_FOE_QID, qid) | 0x351881;
			fin_receive(&ppe, skb, 1, AIROHA_RX_REASON_TCP_FLAGS, qid);
		}
	}
	skb.priority = 6;
	fin_receive(&ppe, skb, 1, AIROHA_RX_REASON_TCP_FLAGS, 6);
	skb.priority = 0;
	fin_receive(&ppe, skb, 1, 0x10, 0);
	fin_receive(&ppe, skb, 1, 0x11, 0);
	fin_receive(&ppe, skb, BUCKETS, AIROHA_RX_REASON_TCP_FLAGS, 0);
	fin_receive(&ppe, skb, 0xffff, AIROHA_RX_REASON_TCP_FLAGS, 0);
	struct airoha_foe_entry valid = *live;
	struct airoha_flow_table_entry original = flow;
	struct sk_buff wed = { .len = ETH_HLEN + skb.len, .protocol = skb.protocol };
	memcpy(wed.data + ETH_HLEN - sizeof(skb.protocol), &skb.protocol, sizeof(skb.protocol));
	memcpy(wed.data + ETH_HLEN, skb.data, skb.len);
	fin_receive(&ppe, wed, 1, AIROHA_RX_REASON_TCP_FLAGS, 0);
	for (int fault = 0; fault < 27; fault++) {
		struct sk_buff packet = skb;
		struct iphdr header = ip;
		struct tcphdr segment = tcp;
		struct airoha_ppe_slot slot = ppe.slots[1];

		switch (fault) {
		case 0: packet.protocol = htons(0x86dd); break;
		case 1: header.protocol = IPPROTO_UDP; break;
		case 2: header.frag_off = htons(0x2000); break;
		case 3: header.tos |= 0x04; break;
		case 4: header.tos = 0x20; break;
		case 5: header.tot_len = htons(skb.len - 1); break;
		case 6: packet.len--; break;
		case 7: segment.fin = 0; break;
		case 8: segment.ack = 0; break;
		case 9: segment.syn = 1; break;
		case 10: segment.rst = 1; break;
		case 11: segment.doff = 4; break;
		case 12: segment.doff = 6; break;
		case 13: slot.owner = AIROHA_PPE_SLOT_OWNER_NONE; break;
		case 14: slot.owner = AIROHA_PPE_SLOT_OWNER_INTRA; break;
		case 15: slot.generation++; break;
		case 16: flow.hash++; break;
		case 17: flow.type = FLOW_TYPE_L2_SUBFLOW; break;
		case 18: flow.data.ipv4.orig_tuple.src_port++; break;
		case 19: live->ipv4.orig_tuple.dest_ip++; break;
		case 20: live->ib1 |= AIROHA_FOE_IB1_BIND_UDP; break;
		case 21: live->ipv4.ib2 = FIELD_PREP(AIROHA_FOE_IB2_PSE_PORT, 2); break;
		case 22: live->ib1 = 0; break;
		case 23: live->ib1 = FIELD_PREP(AIROHA_FOE_IB1_BIND_STATE, AIROHA_FOE_STATE_UNBIND); break;
		case 24: header.ihl = 4; break;
		case 25: segment.dest++; break;
		case 26: header.version = 6; break;
		}
		memcpy(packet.data, &header, sizeof(header));
		memcpy(packet.data + sizeof(header), &segment, sizeof(segment));
		ppe.slots[1] = slot;
		fin_receive(&ppe, packet, 1, AIROHA_RX_REASON_TCP_FLAGS, 0);
		ppe.slots[1] = (struct airoha_ppe_slot){ 22, AIROHA_PPE_SLOT_OWNER_NF };
		flow = original;
		*live = valid;
	}
	*live = saved;
}

static void check(bool v6, bool wlan, bool udp, bool enabled, u8 ds, int mismatch)
{
	struct airoha_ppe ppe = { .preserve_ecn = enabled, .audit_dpi_epoch = 4 };
	struct sk_buff skb = { .len = wlan ? ETH_HLEN : 0 };
	u16 ports[] = { htons(1234), htons(4040 + (mismatch == 1)) };
	u8 proto = (udp ^ (mismatch == 2)) ? IPPROTO_UDP : IPPROTO_TCP;
	u32 *ib2;

	commits = retired = 0;
	flow = (struct airoha_flow_table_entry){ .type = FLOW_TYPE_L4, .hash = 1, .slot_gen = 22 };
	flow.data.ib1 = (udp ? AIROHA_FOE_IB1_BIND_UDP : 0) | (1U << 28);
	if (v6) {
		struct ipv6hdr header = { .nexthdr = proto };
		u32 first = htonl((6U << 28) | ((u32)ds << 20));

		memcpy(&header, &first, sizeof(first));
		header.saddr.s6_addr32[0] = htonl(0x20010db8);
		flow.data.ipv6.src_ip[0] = 0x20010db8;
		header.daddr.s6_addr32[3] = htonl(5 + (mismatch == 3));
		memcpy(skb.data + skb.len, &header, sizeof(header));
		skb.len += sizeof(header);
		flow.data.ib1 |= PPE_PKT_TYPE_IPV6_ROUTE_5T << 25;
		flow.data.ipv6.dest_ip[3] = 5;
		flow.data.ipv6.src_port = 1234;
		flow.data.ipv6.dest_port = 4040;
		ib2 = &flow.data.ipv6.ib2;
	} else {
		struct iphdr header = { .version = 4, .ihl = 5, .tos = ds, .protocol = proto,
					.saddr = htonl(0xc0000201),
					.daddr = htonl(5 + (mismatch == 3)) };

		memcpy(skb.data + skb.len, &header, sizeof(header));
		skb.len += sizeof(header);
		flow.data.ipv4.orig_tuple.src_ip = 0xc0000201;
		flow.data.ipv4.orig_tuple.dest_ip = 5;
		flow.data.ipv4.orig_tuple.src_port = 1234;
		flow.data.ipv4.orig_tuple.dest_port = 4040;
		ib2 = &flow.data.ipv4.ib2;
	}
	*ib2 = 0x40000042;
	ppe.foe_flow[airoha_ppe_foe_get_entry_hash(&ppe, &flow.data)] = &flow;
	memcpy(skb.data + skb.len, ports, sizeof(ports));
	skb.len += sizeof(ports) - (mismatch == 4);
	struct airoha_flow_table_entry saved = flow;
	if (!mismatch && !enabled && !ds)
		for (u32 qid = 0; qid <= 7; qid = qid * 2 + 1)
			migrate(&ppe, &skb, wlan, qid, v6);
	commits = retired = skb.priority = 0;
	hardware[0] = hardware[1] = flow.data;
	hardware[1].ib1 ^= 3U << 28;
	ppe.slots[1] = (struct airoha_ppe_slot){ 22, AIROHA_PPE_SLOT_OWNER_NF };
	ppe.dev.priv = &ppe;
	if (!v6 && !wlan && !udp && !(ds & INET_DSCP_MASK) && !mismatch)
		fin_queue(ppe, skb);
	if (enabled && (ds & 3) && !mismatch) {
		assert(!airoha_ppe_check_skb_migrate(&ppe.dev, &skb, 0, wlan));
		ppe.ifc_migrate_until = jiffies + 1;
		if (!wlan) {
			assert(!receive(&ppe, &skb, 0xffff, 0x0d));
			assert(!receive(&ppe, &skb, 0, 0x0d));
			assert(!skb.priority && !ppe.foe_check_time[0] && !ppe.foe_check_time[1]);
		}
	}
	airoha_ppe_foe_insert_entry(&ppe, &skb, 0, wlan, false, false);
	if (enabled && (ds & 3) && !mismatch) {
		assert(!commits && !retired && !memcmp(&saved, &flow, sizeof(flow)));
	} else {
		assert(commits == 1 && retired == 1 && !flow.hash);
		assert(FIELD_GET(AIROHA_FOE_IB1_BIND_STATE, flow.data.ib1) == AIROHA_FOE_STATE_BIND);
		assert(*ib2 == (mismatch ? 0x40000042 : ((u32)(ds & 252) << 24) | 0x42));
	}
}

int main(void)
{
	struct airoha_ppe ppe = {};
	struct file file = { &ppe };
	const char *bad[] = { "", "2", "yes", "01", "1x", "0\n\n" };

	assert(!ppe.preserve_ecn && preserve_ecn_write(&file, "1\n", 2, NULL) == 2);
	for (unsigned int index = 0; index < sizeof(bad) / sizeof(*bad); index++)
		assert(preserve_ecn_write(&file, bad[index], strlen(bad[index]), NULL) == -EINVAL);
	assert(ppe.preserve_ecn && preserve_ecn_write(&file, "0", 1, NULL) == 1 && !ppe.preserve_ecn);
	for (int flags = 0; flags < 16; flags++)
		for (int ds = 0; ds < 256; ds++)
			for (int mismatch = 0; mismatch < 5; mismatch++)
				check(flags & 1, flags & 2, flags & 4, flags & 8, ds, mismatch);
	puts("PASS strict debugfs writes and 20480 IPv4/IPv6 TCP/UDP Ethernet/WED bind cases");
	puts("PASS wired TCP data FIN reason 0x0c, BIND/FIN Q0-Q7, ECN 0-3 unchanged with preserve_ecn off/on");
	puts("PASS Q0/Q1/Q3/Q7 migration, RX races, GRO bypass, window and normal rate binding");
	puts("PASS UN_HIT migration and read-only fallback for missing and invalid slots");
	assert(forward_priority(3, 0, true, 0) == 3);
	assert(forward_priority(1, 0, true, 0x10) == 1);
	assert(forward_priority(0, 0, true, 0x10) == 6);
	assert(forward_priority(0, 0, false, 0x10) == 0);
	assert(forward_priority(3, 5, true, 0) == 5);
	puts("PASS IPv4 flow, packet and TOS priority precedence");
}
