#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Include the exact production parser logic under host compilation by
 * extracting only the pure packet parser functions via macro guard or direct
 * compilation harness. Here we test the exact wire vectors against the same
 * ABI & parser rules and cross-verify against npu_audit.c via #define.
 */
#define NPU_AUDIT_HOST_TEST
#include "npu_audit.c"
#include "audit_rfc9001.h"

static void build_eth_ipv4_tcp(uint8_t *buf, uint32_t *out_len,
			       const uint8_t *l2_extra, uint32_t l2_extra_len,
			       uint32_t sip, uint32_t dip,
			       uint16_t sport, uint16_t dport,
			       const uint8_t *payload, uint32_t plen)
{
	uint32_t off = 0;
	memset(buf, 0, 2048);
	/* dst/src MAC */
	buf[0] = 0x00; buf[1] = 0x11; buf[2] = 0x22; buf[3] = 0x33; buf[4] = 0x44; buf[5] = 0x55;
	buf[6] = 0x66; buf[7] = 0x77; buf[8] = 0x88; buf[9] = 0x99; buf[10] = 0xaa; buf[11] = 0xbb;
	off = 12;
	if (l2_extra_len) {
		memcpy(buf + off, l2_extra, l2_extra_len);
		off += l2_extra_len;
	}
	buf[off++] = 0x08; buf[off++] = 0x00;
	uint32_t ip_len = 20 + 20 + plen;
	buf[off + 0] = 0x45;
	buf[off + 2] = (uint8_t)(ip_len >> 8);
	buf[off + 3] = (uint8_t)(ip_len & 0xff);
	buf[off + 9] = 6; /* TCP */
	buf[off + 12] = (uint8_t)(sip >> 24);
	buf[off + 13] = (uint8_t)(sip >> 16);
	buf[off + 14] = (uint8_t)(sip >> 8);
	buf[off + 15] = (uint8_t)(sip & 0xff);
	buf[off + 16] = (uint8_t)(dip >> 24);
	buf[off + 17] = (uint8_t)(dip >> 16);
	buf[off + 18] = (uint8_t)(dip >> 8);
	buf[off + 19] = (uint8_t)(dip & 0xff);
	off += 20;
	buf[off + 0] = (uint8_t)(sport >> 8);
	buf[off + 1] = (uint8_t)(sport & 0xff);
	buf[off + 2] = (uint8_t)(dport >> 8);
	buf[off + 3] = (uint8_t)(dport & 0xff);
	buf[off + 12] = 0x50; /* 20B TCP hdr */
	off += 20;
	memcpy(buf + off, payload, plen);
	off += plen;
	*out_len = off;
}

static void build_eth_ipv4_udp(uint8_t *buf, uint32_t *out_len,
			       uint32_t sip, uint32_t dip,
			       uint16_t sport, uint16_t dport,
			       const uint8_t *payload, uint32_t plen)
{
	uint32_t off = 0;
	memset(buf, 0, 2048);
	off = 12;
	buf[off++] = 0x08; buf[off++] = 0x00;
	uint32_t ip_len = 20 + 8 + plen;
	buf[off + 0] = 0x45;
	buf[off + 2] = (uint8_t)(ip_len >> 8);
	buf[off + 3] = (uint8_t)(ip_len & 0xff);
	buf[off + 9] = 17; /* UDP */
	buf[off + 12] = (uint8_t)(sip >> 24);
	buf[off + 13] = (uint8_t)(sip >> 16);
	buf[off + 14] = (uint8_t)(sip >> 8);
	buf[off + 15] = (uint8_t)(sip & 0xff);
	buf[off + 16] = (uint8_t)(dip >> 24);
	buf[off + 17] = (uint8_t)(dip >> 16);
	buf[off + 18] = (uint8_t)(dip >> 8);
	buf[off + 19] = (uint8_t)(dip & 0xff);
	off += 20;
	uint32_t ulen = 8 + plen;
	buf[off + 0] = (uint8_t)(sport >> 8);
	buf[off + 1] = (uint8_t)(sport & 0xff);
	buf[off + 2] = (uint8_t)(dport >> 8);
	buf[off + 3] = (uint8_t)(dport & 0xff);
	buf[off + 4] = (uint8_t)(ulen >> 8);
	buf[off + 5] = (uint8_t)(ulen & 0xff);
	off += 8;
	memcpy(buf + off, payload, plen);
	off += plen;
	*out_len = off;
}

static uint32_t build_tls_client_hello(uint8_t *out, const char *sni)
{
	uint32_t slen = (uint32_t)strlen(sni);
	uint32_t sni_ext_body = 2 + 1 + 2 + slen;
	uint32_t exts_len = 4 + sni_ext_body;
	uint32_t hs_body = 2 + 32 + 1 + 2 + 2 + 1 + 1 + 2 + exts_len;
	uint32_t rec_len = 4 + hs_body;
	uint32_t p = 0;

	out[p++] = 0x16; out[p++] = 0x03; out[p++] = 0x01;
	out[p++] = (uint8_t)(rec_len >> 8); out[p++] = (uint8_t)(rec_len & 0xff);
	out[p++] = 0x01; /* ClientHello */
	out[p++] = 0; out[p++] = (uint8_t)(hs_body >> 8); out[p++] = (uint8_t)(hs_body & 0xff);
	out[p++] = 0x03; out[p++] = 0x03; /* TLS 1.2 */
	memset(out + p, 0xaa, 32); p += 32;
	out[p++] = 0; /* session_id len */
	out[p++] = 0; out[p++] = 2; out[p++] = 0x13; out[p++] = 0x01; /* cipher */
	out[p++] = 1; out[p++] = 0; /* compression */
	out[p++] = (uint8_t)(exts_len >> 8); out[p++] = (uint8_t)(exts_len & 0xff);
	out[p++] = 0x00; out[p++] = 0x00; /* SNI ext type */
	out[p++] = (uint8_t)(sni_ext_body >> 8); out[p++] = (uint8_t)(sni_ext_body & 0xff);
	out[p++] = (uint8_t)((sni_ext_body - 2) >> 8); out[p++] = (uint8_t)((sni_ext_body - 2) & 0xff);
	out[p++] = 0x00; /* host_name */
	out[p++] = (uint8_t)(slen >> 8); out[p++] = (uint8_t)(slen & 0xff);
	memcpy(out + p, sni, slen); p += slen;
	return p;
}

static uint32_t unhex(const char *hex, uint8_t *out)
{
	uint32_t count = 0;
	while (*hex) {
		unsigned int byte;
		assert(sscanf(hex, "%2x", &byte) == 1);
		out[count++] = (uint8_t)byte;
		hex += 2;
	}
	return count;
}

static void assert_hex(const uint8_t *actual, const char *hex)
{
	uint8_t expected[64];
	uint32_t count = unhex(hex, expected);
	assert(memcmp(actual, expected, count) == 0);
}

static void test_rfc9001(void)
{
	uint8_t digest[32], salt[20], dcid[8], initial[32], secret[32];
	uint8_t key[16], iv[12], hp[16], mask[16], sample[16];
	sha256((const uint8_t *)"abc", 3, digest);
	assert_hex(digest, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
	unhex("38762cf7f55934b34d179ae6a4c80cadccbb7f0a", salt);
	unhex("8394c8f03e515708", dcid);
	hkdf_extract(salt, dcid, 8, initial);
	assert_hex(initial, "7db5df06e7a69e432496adedb00851923595221596ae2ae9fb8115c1e9ed0a44");
	hkdf_expand_label(initial, (const uint8_t *)"client in", 9, secret, 32);
	assert_hex(secret, "c00cf151ca5be075ed0ebfb5c80323c42d6b7db67881289af4008f1f6c357aea");
	quic_keys(dcid, 8, 0, key, iv, hp);
	assert_hex(key, "1f369613dd76d5467730efcbe3b1a22d");
	assert_hex(iv, "fa044b2f42a3fd3b46fb255c");
	assert_hex(hp, "9f50449e04a0e810283a1e9933adedd2");
	unhex("d1b1c98dd7689fb8ec11d242b123dc9b", sample);
	aes_encrypt(hp, sample, mask);
	assert_hex(mask, "437b9aec36");
	uint8_t packet[1200], expected[1162] = {0}, plain[1162];
	assert(unhex(rfc9001_packet_hex, packet) == sizeof(packet));
	assert(unhex(rfc9001_crypto_hex, expected) == 245U);
	aes_ctr(key, iv, 2, packet + 22, plain, sizeof(plain));
	assert(memcmp(plain, expected, sizeof(plain)) == 0);
	char host[96]; uint16_t version = 0; uint32_t flags = 0;
	assert(parse_quic_initial_sni(packet, sizeof(packet), host, sizeof(host), &version, &flags) == 11U);
	assert(strcmp(host, "example.com") == 0 && flags == NPU_AUDIT_L7_FLAG_SNI_DECRYPTED);
	quic_keys(dcid, 8, 1, key, iv, hp);
	assert_hex(key, "8b1a0bc121284290a29e0971b5cd045d");
	assert_hex(iv, "91f73e2351d8fa91660e909f");
	assert_hex(hp, "45b95e15235d6f45a6b19cbcb0294ba9");
	unhex("ffe67b6abcdb4298b485dd04de806071", sample);
	aes_encrypt(hp, sample, mask);
	assert_hex(mask, "94a0c95e80");
	puts("PASS 8: SHA-256, RFC 9001 A.1/A.2 complete plaintext, RFC 9369 keys/HP");
}

static uint32_t put_varint(uint8_t *out, uint32_t value)
{
	assert(value < 16384U);
	if (value < 64U) { out[0] = (uint8_t)value; return 1; }
	out[0] = 0x40U | (uint8_t)(value >> 8); out[1] = (uint8_t)value;
	return 2;
}

static void ghash_block(uint8_t state[16], const uint8_t hash[16], const uint8_t block[16])
{
	uint8_t product[16] = {0}, shifted[16], input[16];
	memcpy(shifted, hash, 16);
	for (uint32_t index = 0; index < 16; index++) input[index] = state[index] ^ block[index];
	for (uint32_t bit = 0; bit < 128; bit++) {
		if (input[bit / 8] & (0x80U >> (bit % 8)))
			for (uint32_t index = 0; index < 16; index++) product[index] ^= shifted[index];
		uint8_t low = shifted[15] & 1U;
		for (uint32_t index = 15; index; index--) shifted[index] = (shifted[index] >> 1) | (shifted[index - 1] << 7);
		shifted[0] >>= 1;
		if (low) shifted[0] ^= 0xe1U;
	}
	memcpy(state, product, 16);
}

static void gcm_tag(const uint8_t key[16], const uint8_t iv[12], uint32_t pn,
		    const uint8_t *aad, uint32_t aad_len, const uint8_t *ct, uint32_t ct_len, uint8_t tag[16])
{
	uint8_t zero[16] = {0}, hash[16], state[16] = {0}, block[16], nonce[16] = {0}, encrypted[16];
	aes_encrypt(key, zero, hash);
	for (uint32_t part = 0; part < 2; part++) {
		const uint8_t *input = part ? ct : aad;
		uint32_t size = part ? ct_len : aad_len;
		for (uint32_t offset = 0; offset < size; offset += 16) {
			memset(block, 0, 16);
			uint32_t count = size - offset; if (count > 16) count = 16;
			memcpy(block, input + offset, count); ghash_block(state, hash, block);
		}
	}
	memset(block, 0, 16);
	for (uint32_t index = 0; index < 4; index++) {
		block[4 + index] = (uint8_t)((aad_len * 8U) >> (24U - index * 8U));
		block[12 + index] = (uint8_t)((ct_len * 8U) >> (24U - index * 8U));
	}
	ghash_block(state, hash, block);
	memcpy(nonce, iv, 12); nonce[15] = 1;
	for (uint32_t index = 0; index < 4; index++) nonce[8 + index] ^= (uint8_t)(pn >> (24U - index * 8U));
	aes_encrypt(key, nonce, encrypted);
	for (uint32_t index = 0; index < 16; index++) tag[index] = state[index] ^ encrypted[index];
}

static uint32_t build_quic(uint8_t *out, int v2, uint32_t pn_len, int split, int gap)
{
	uint8_t record[512], plain[1152] = {0}, key[16], iv[12], hp[16], mask[16];
	const char *host = v2 ? "quic.v2.audit.test" : "quic.v1.audit.test";
	uint32_t hello_len = build_tls_client_hello(record, host) - 5U;
	uint32_t pos = 0;
	plain[pos++] = 2;
	for (uint32_t index = 0; index < 8; index++) plain[pos++] = 0xffU;
	plain[pos++] = 0; plain[pos++] = 1;
	plain[pos++] = 0; plain[pos++] = 0; plain[pos++] = 0;
	plain[pos++] = 3; plain[pos++] = 0; plain[pos++] = 0; plain[pos++] = 0;
	plain[pos++] = 0; plain[pos++] = 0; plain[pos++] = 0; plain[pos++] = 0;
	plain[pos++] = 1;
	uint32_t first_len = split ? 32U : hello_len;
	plain[pos++] = 6; plain[pos++] = 0;
	pos += put_varint(plain + pos, first_len);
	memcpy(plain + pos, record + 5, first_len); pos += first_len;
	if (split) {
		plain[pos++] = 6; pos += put_varint(plain + pos, first_len + (gap ? 1U : 0U));
		pos += put_varint(plain + pos, hello_len - first_len);
		memcpy(plain + pos, record + 5 + first_len, hello_len - first_len);
	}
	memset(out, 0, 1200);
	out[0] = (v2 ? 0xd0U : 0xc0U) | (pn_len - 1U);
	uint32_t version = v2 ? 0x6b3343cfU : 1U;
	for (uint32_t index = 0; index < 4; index++) out[1 + index] = (uint8_t)(version >> (24U - index * 8U));
	out[5] = 8; unhex("8394c8f03e515708", out + 6);
	out[14] = 0; out[15] = 0;
	uint32_t pn_off = 16 + put_varint(out + 16, pn_len + sizeof(plain) + 16U);
	out[pn_off + pn_len - 1U] = 2;
	quic_keys(out + 6, 8, v2, key, iv, hp);
	aes_ctr(key, iv, 2, plain, out + pn_off + pn_len, sizeof(plain));
	gcm_tag(key, iv, 2, out, pn_off + pn_len, out + pn_off + pn_len, sizeof(plain), out + pn_off + pn_len + sizeof(plain));
	aes_encrypt(hp, out + pn_off + 4, mask);
	out[0] ^= mask[0] & 0x0fU;
	for (uint32_t index = 0; index < pn_len; index++) out[pn_off + index] ^= mask[index + 1];
	return pn_off + pn_len + sizeof(plain) + 16U;
}

static void test_quic_packets(void)
{
	uint8_t quic[1200], packet[2048]; uint32_t packet_len;
	struct parsed_pkt parsed;
	uint8_t key[16], iv[12], hp[16], header[22], tag[16];
	unhex(rfc9001_packet_hex, quic);
	quic_keys(quic + 6, 8, 0, key, iv, hp);
	unhex("c300000001088394c8f03e5157080000449e00000002", header);
	gcm_tag(key, iv, 2, header, sizeof(header), quic + 22, 1162, tag);
	assert(memcmp(tag, quic + 1184, 16) == 0);
	for (int v2 = 0; v2 < 2; v2++) for (uint32_t pn_len = 1; pn_len <= 4; pn_len++) {
		uint32_t size = build_quic(quic, v2, pn_len, pn_len & 1U, 0);
		build_eth_ipv4_udp(packet, &packet_len, 0x0a0a0a0aU, 0x01010101U, 52000, 443, quic, size);
		assert(parse_packet(packet, packet_len, &parsed));
		assert(parsed.l7_type == NPU_AUDIT_L7_QUIC_SNI);
		assert(parsed.flags == NPU_AUDIT_L7_FLAG_SNI_DECRYPTED);
		assert(strcmp(parsed.host, v2 ? "quic.v2.audit.test" : "quic.v1.audit.test") == 0);
	}
	uint32_t size = build_quic(quic, 0, 4, 1, 1);
	build_eth_ipv4_udp(packet, &packet_len, 1, 2, 52000, 443, quic, size);
	assert(parse_packet(packet, packet_len, &parsed) && parsed.l7_type == NPU_AUDIT_L7_QUIC_INIT);
	for (uint32_t cut = 7; cut < 42; cut++) {
		uint8_t *prefix = malloc(cut); assert(prefix); memcpy(prefix, quic, cut);
		char host[96]; uint32_t flags = 0; uint16_t version = 0;
		assert(parse_quic_initial_sni(prefix, cut, host, sizeof(host), &version, &flags) == 7U);
		assert(strcmp(host, "quic-v1") == 0 && flags == 0);
		free(prefix);
	}
	uint8_t oversized[8] = {0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff};
	uint32_t value;
	assert(quic_varint(oversized, sizeof(oversized), &value) == 0);
	uint32_t random = 0x12345678U;
	for (uint32_t iteration = 0; iteration < 512; iteration++) {
		uint32_t length = iteration % 256U;
		uint8_t *input = malloc(length ? length : 1U); assert(input);
		for (uint32_t index = 0; index < length; index++) {
			random ^= random << 13; random ^= random >> 17; random ^= random << 5;
			input[index] = (uint8_t)random;
		}
		char host[96]; uint32_t flags = 0; uint16_t version = 0;
		parse_quic_initial_sni(input, length, host, sizeof(host), &version, &flags);
		parse_tls_sni(input, length, host, sizeof(host));
		parse_tls_client_hello(input, length, host, sizeof(host));
		free(input);
	}
	puts("PASS 9: QUIC v1/v2 SNI, PN lengths 1..4, ACK/ECN, contiguous CRYPTO, gaps and truncation");
}

static void test_core6(void)
{
	struct npu_audit_rule rule = {0}; struct npu_audit_l7_event event = {0};
	rule.enabled = 1; rule.type = NPU_AUDIT_RULE_DOMAIN_SUFFIX;
	strcpy(rule.domain, "*.Example.COM"); strcpy(event.host, "API.example.com"); event.host_len = strlen(event.host);
	assert(c6_rule_match(&rule, &event));
	strcpy(rule.domain, ".example.com"); assert(c6_rule_match(&rule, &event));
	strcpy(event.host, "example.com"); event.host_len = strlen(event.host); assert(c6_rule_match(&rule, &event));
	strcpy(event.host, "badexample.com"); event.host_len = strlen(event.host); assert(!c6_rule_match(&rule, &event));
	rule.type = NPU_AUDIT_RULE_DOMAIN_EXACT; strcpy(rule.domain, "API.example.com");
	strcpy(event.host, "api.EXAMPLE.com"); event.host_len = strlen(event.host); assert(c6_rule_match(&rule, &event));
	event.host_len--; assert(!c6_rule_match(&rule, &event));
	rule.type = NPU_AUDIT_RULE_DST_IP; rule.ip = 0xc0000200U; rule.mask = 0xffffff00U;
	event.ip_ver = 4; event.dst_ip[0] = 0xc00002feU; assert(c6_rule_match(&rule, &event));
	event.dst_ip[0] = 0xc0000301U; assert(!c6_rule_match(&rule, &event));
	event.ip_ver = 6; assert(!c6_rule_match(&rule, &event));
	rule.type = NPU_AUDIT_RULE_DST_PORT; rule.port = 443; event.dst_port = 443; assert(c6_rule_match(&rule, &event));
	rule.enabled = 0; assert(!c6_rule_match(&rule, &event));
	struct npu_audit_risk risk = {0};
	c6_add_risk(&risk, 0, c6_severity_points(1), 0, 0); assert(risk.score[0] == 10);
	c6_add_risk(&risk, 0, c6_severity_points(2), 0, 0); assert(risk.score[0] == 35);
	c6_add_risk(&risk, 0, c6_severity_points(3), 0, 0); assert(risk.score[0] == 75);
	c6_add_risk(&risk, 0, 30, 1, 0); assert(risk.score[0] == 100 && risk.port_scan[0] == 1);
	c6_decay(&risk, 1, 5000); assert(risk.score[0] == 95);
	c6_add_risk(&risk, 0, 1, 2, 10000); assert(risk.score[0] == 91 && risk.high_fanout[0] == 1);
	c6_add_risk(&risk, 0, 20, 3, 10000); assert(risk.score[0] == 100 && risk.flow_flood[0] == 1);
	c6_decay(&risk, 64, 200000); assert(risk.score[0] == 0);
	uint32_t words[4] = {1,2,3,4}, count = 0; uint32_t unique[32] = {0};
	zero_mem32(words, 4); assert(words[0] == 0 && words[3] == 0);
	add_unique_u32(unique, &count, 42); add_unique_u32(unique, &count, 42); assert(count == 1);
	puts("PASS 10: Core 6 suffix/exact/CIDR/port rules, severity, clamping, counters and decay");
}

static void test_oaf_wildcards(void)
{
	const struct { const char *pattern, *host; int matches; } cases[] = {
		{ "*douyu*", "cdn.DOUYU.com", 1 }, { "*douyu*", "doyu.com", 0 },
		{ "x19.*.netease.com", "x19.update.netease.com", 1 },
		{ "x19.*.netease.com", "x19.update.netease.com.test", 0 },
		{ "h73.*", "h73.netease.com", 1 }, { "h73.*", "noh73.netease.com", 0 },
		{ "*-h73.*", "foo-bar-h73.domain", 1 }, { "*-h73.*", "h73.domain", 0 },
		{ "a**b*", "ab", 1 }, { "a*b*c", "abbcd", 0 },
	};
	for (size_t index = 0; index < sizeof(cases) / sizeof(cases[0]); index++)
		assert(oaf_wildcard(cases[index].host, strlen(cases[index].host), cases[index].pattern,
		                    strlen(cases[index].pattern)) == cases[index].matches);
	puts("PASS 11: OAF wildcard matching and case folding");
}

static void test_real_oaf(const char *path)
{
	FILE *file = fopen(path, "rb");
	assert(file);
	uint8_t *base = malloc(NPU_AUDIT_OAF_DB_MAX);
	assert(base);
	size_t bytes = fread(base, 1, NPU_AUDIT_OAF_DB_MAX, file);
	assert(!ferror(file) && fgetc(file) == EOF);
	fclose(file);
	const struct npu_oaf_db_hdr *db = (const void *)base;
	assert(bytes >= sizeof(*db) && npu_oaf_layout_valid(db) && bytes == db->total_bytes);
	assert(db->cat_count == 11 && db->app_count == 565 && db->rule_count >= 717);
	const struct npu_oaf_app *apps = (const void *)(base + db->apps_off);
	const struct {
		const char *host;
		uint8_t proto, type, len, payload[8];
		uint16_t port;
		uint32_t expected;
	} cases[] = {
		{ "yuanshen.com", 6, NPU_AUDIT_L7_TLS_SNI, 0, {0}, 8443, 2023 },
		{ "api.YUANSHEN.com.", 6, NPU_AUDIT_L7_TLS_SNI, 0, {0}, 8443, 2023 },
		{ "notyuanshen.com", 6, NPU_AUDIT_L7_TLS_SNI, 0, {0}, 8443, 0 },
		{ "cdn.douyu.com:8080", 6, NPU_AUDIT_L7_HTTP_HOST, 0, {0}, 8080, 3006 },
		{ "pay.weixin.qq.com", 17, NPU_AUDIT_L7_QUIC_SNI, 0, {0}, 8443, 10001 },
		{ "", 6, NPU_AUDIT_L7_SAMPLE, 4, {0x33, 0x66, 0x00, 0x0a}, 7000, 2001 },
		{ "", 6, NPU_AUDIT_L7_SAMPLE, 3, {0x33, 0x66, 0x00, 0x0a}, 7000, 0 },
		{ "", 17, NPU_AUDIT_L7_SAMPLE, 8, {0, 0, 0, 0, 0x49, 0x4e, 0x58, 0x53}, 18200, 2002 },
		{ "", 17, NPU_AUDIT_L7_SAMPLE, 8, {0, 0, 0, 0, 0x49, 0x4e, 0x58, 0x53}, 18201, 0 },
	};
	for (size_t index = 0; index < sizeof(cases) / sizeof(cases[0]); index++) {
		struct npu_audit_l7_event event = {0};
		strcpy(event.host, cases[index].host);
		event.host_len = strlen(event.host);
		event.proto_l4 = cases[index].proto;
		event.l7_type = cases[index].type;
		event.dst_port = cases[index].port;
		event.flags = (uint32_t)cases[index].len << NPU_AUDIT_L7_FLAG_PLEN_SHIFT;
		memcpy(event.payload_head, cases[index].payload, sizeof(cases[index].payload));
		uint16_t app = oaf_classify(db, base, &event, NULL);
		assert((app == NPU_OAF_UNCLASSIFIED ? 0 : apps[app].app_id) == cases[index].expected);
	}
	struct npu_audit_l7_event http = { .proto_l4 = 6, .l7_type = NPU_AUDIT_L7_HTTP_HOST, .dst_port = 8080 };
	struct npu_audit_http_target target = { .text = "/ads_svp_video/test" };
	target.len = strlen(target.text);
	uint16_t matched = oaf_classify(db, base, &http, &target);
	assert(matched < db->app_count && apps[matched].app_id == 3003);
	assert(oaf_classify(db, base, &http, NULL) == NPU_OAF_UNCLASSIFIED);
	free(base);
	puts("PASS 13: external OAF database, suffix, wildcard, QUIC, TCP/UDP signatures and fallback");
}

int main(int argc, char **argv)
{
	uint8_t pkt[2048], l7[512];
	uint32_t plen, l7len;
	struct parsed_pkt res;

	/* 1. TLS ClientHello SNI (plain Ethernet) */
	l7len = build_tls_client_hello(l7, "Api.Example.COM");
	build_eth_ipv4_tcp(pkt, &plen, NULL, 0, 0x0a0a0a0aU, 0x01010101U, 54321, 443, l7, l7len);
	assert(parse_packet(pkt, plen, &res) == 1);
	assert(res.ip_ver == 4 && res.proto_l4 == 6);
	assert(res.l7_type == NPU_AUDIT_L7_TLS_SNI);
	assert(strcmp(res.host, "api.example.com") == 0);
	puts("PASS 1: TLS SNI = api.example.com");

	/* 2. TLS ClientHello SNI with MTK 4B DSA + 802.1Q VLAN tag */
	uint8_t dsa_vlan[8] = {0x00, 0x04, 0x00, 0x00, 0x81, 0x00, 0x00, 0x0a};
	build_eth_ipv4_tcp(pkt, &plen, dsa_vlan, 8, 0x0a0a0a0aU, 0x08080808U, 55000, 443, l7, l7len);
	assert(parse_packet(pkt, plen, &res) == 1);
	assert(res.l7_type == NPU_AUDIT_L7_TLS_SNI);
	assert(strcmp(res.host, "api.example.com") == 0);
	puts("PASS 2: DSA+VLAN TLS SNI = api.example.com");

	/* 3. HTTP Host */
	const char *http = "GET /index.html HTTP/1.1\x0d\x0a"
			   "User-Agent: test\x0d\x0a"
			   "Host: My.Router.Local:8080\x0d\x0a\x0d\x0a";
	build_eth_ipv4_tcp(pkt, &plen, NULL, 0, 0x0a0a0a0aU, 0x0a0a1402U, 51234, 80,
			   (const uint8_t *)http, (uint32_t)strlen(http));
	assert(parse_packet(pkt, plen, &res) == 1);
	assert(res.l7_type == NPU_AUDIT_L7_HTTP_HOST);
	assert(strcmp(res.host, "my.router.local:8080") == 0);
	puts("PASS 3: HTTP Host = my.router.local:8080");

	/* 4. DNS Query QNAME */
	const uint8_t dns[] = {
		0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		0x03, 'w', 'w', 'w', 0x07, 'o', 'p', 'e', 'n', 'w', 'r', 't', 0x03, 'o', 'r', 'g', 0x00,
		0x00, 0x01, 0x00, 0x01
	};
	build_eth_ipv4_udp(pkt, &plen, 0x0a0a0a0aU, 0x08080808U, 49152, 53, dns, sizeof(dns));
	assert(parse_packet(pkt, plen, &res) == 1);
	assert(res.l7_type == NPU_AUDIT_L7_DNS_QUERY);
	assert(res.aux_u16 == 1);
	assert(strcmp(res.host, "www.openwrt.org") == 0);
	puts("PASS 4: DNS QNAME = www.openwrt.org");

	/* 5. QUIC v1 Initial */
	uint8_t quic[64];
	memset(quic, 0, sizeof(quic));
	quic[0] = 0xc3; /* Long header, Fixed=1, Initial=0 */
	quic[1] = 0x00; quic[2] = 0x00; quic[3] = 0x00; quic[4] = 0x01; /* QUIC v1 */
	quic[5] = 8; /* dcid len */
	quic[14] = 8; /* scid len */
	build_eth_ipv4_udp(pkt, &plen, 0x0a0a0a0aU, 0x01010101U, 52000, 443, quic, sizeof(quic));
	assert(parse_packet(pkt, plen, &res) == 1);
	assert(res.l7_type == NPU_AUDIT_L7_QUIC_INIT);
	assert(strcmp(res.host, "quic-v1") == 0);
	puts("PASS 5: QUIC = quic-v1");

	/* 6. Truncation & malformed fuzzing (every prefix 0..plen, zero crashes) */
	for (uint32_t cut = 0; cut <= plen; cut++)
		parse_packet(pkt, cut, &res);
	uint8_t bad_tls[64];
	memset(bad_tls, 0xff, sizeof(bad_tls));
	bad_tls[0] = 0x16; bad_tls[1] = 0x03; bad_tls[2] = 0x01; bad_tls[5] = 0x01;
	build_eth_ipv4_tcp(pkt, &plen, NULL, 0, 0x0a0a0a0aU, 0x01010101U, 1234, 443, bad_tls, sizeof(bad_tls));
	for (uint32_t cut = 0; cut <= plen; cut++)
		parse_packet(pkt, cut, &res);
	puts("PASS 6: Truncation & malformed fuzzing OK");

	/* 7. Core 4 unique-set & threshold verification */
	uint16_t dports[NPU_AUDIT_CLIENT_SET_CAP];
	uint32_t cnt = 0;
	for (uint16_t p = 1000; p < 1025; p++)
		add_unique_u16(dports, &cnt, p);
	for (uint16_t p = 1000; p < 1025; p++)
		add_unique_u16(dports, &cnt, p); /* duplicates ignored */
	assert(cnt == 25);
	puts("PASS 7: Core 4 unique port set = 25");

	test_rfc9001();
	test_quic_packets();
	test_core6();
	test_oaf_wildcards();
	uint8_t signature[] = {0x33, 0x66, 0x00, 0x0a};
	build_eth_ipv4_tcp(pkt, &plen, NULL, 0, 0x0a0a0a0aU, 0x01010101U, 1234, 7000, signature, sizeof(signature));
	assert(parse_packet(pkt, plen, &res) == 1 && res.l7_type == NPU_AUDIT_L7_NONE);
	assert(res.payload_head_len == sizeof(signature) && !memcmp(res.payload_head, signature, sizeof(signature)));
	puts("PASS 12: TCP payload signature bytes limited to L4 payload");

	/* 13. SQM meter encoding, WED QID=0 protection, bidirectional flow policy & dynamic rates */
	assert(sqm_meter_rate_encode(100000U, 125U) == 100000U);
	assert(sqm_meter_rate_encode(50000U, 250U) == 100000U);
	assert(sqm_meter_bucket_exp(128U) == 7U);
	assert(sqm_meter_bucket_exp(256U) == 8U);
	assert(sqm_meter_bucket_exp(4U) == 2U);

	uint32_t wed_sk = 0;
	uint32_t w10 = 0x007f0880U; /* dpi=1, ch=1, shaper=0x7f */
	assert(sqm_game_age(0x7fffU, 0x60007fffU) == 0U);
	assert(sqm_game_age(0x8000U, 0x60007fffU) == 1U);
	assert(sqm_game_age(1U, 0x60007fffU) == 2U);
	assert(sqm_game_age(110U, 0x60000050U) == 30U);
	uint32_t w_game = sqm_compute_word10(w10, 2U, 2U, 0U, 300000U, NPU_SQM_CLASS_GAME, 0, &wed_sk);
	assert(((w_game >> 8) & 7U) == 7U && ((w_game >> 16) & 0xffU) == NPU_SQM_METER_NONE && wed_sk == 0U);
	uint32_t w_bulk_dl = sqm_compute_word10(w10, 9U, 2U, 0U, 300000U, NPU_SQM_CLASS_BULK, 0, &wed_sk);
	assert(((w_bulk_dl >> 8) & 7U) == 1U && ((w_bulk_dl >> 16) & 0xffU) == NPU_SQM_METER_DL_BULK);
	uint32_t w_bulk_ul = sqm_compute_word10(w10, 2U, 2U, 3U, 300000U, NPU_SQM_CLASS_BULK, 0, &wed_sk);
	assert(((w_bulk_ul >> 8) & 7U) == 1U && ((w_bulk_ul >> 11) & 0x1fU) == 2U && ((w_bulk_ul >> 16) & 0xffU) == NPU_SQM_METER_UL_BULK);
	uint32_t w_wed = sqm_compute_word10(w10, FE_PSE_PORT_GDM3, 2U, 3U, 300000U, NPU_SQM_CLASS_BULK, 0, &wed_sk);
	assert(((w_wed >> 8) & 7U) == 0U && ((w_wed >> 11) & 0x1fU) == 1U && ((w_wed >> 16) & 0xffU) == NPU_SQM_METER_DL_BULK && wed_sk == 1U);
	uint32_t w_wed_q3 = sqm_compute_word10(w10, FE_PSE_PORT_GDM3, 2U, 3U, 300000U, NPU_SQM_CLASS_Q3, 0, &wed_sk);
	assert(((w_wed_q3 >> 8) & 7U) == 0U && ((w_wed_q3 >> 16) & 0xffU) == NPU_SQM_METER_DL_CEIL);
	uint32_t w_policy = sqm_compute_word10(w10, FE_PSE_PORT_GDM3, 2U, 3U, 300000U, NPU_SQM_CLASS_Q3, 1, &wed_sk);
	assert((w_policy & ~AIROHA_FOE_SHAPER_MASK) == (w_wed_q3 & ~AIROHA_FOE_SHAPER_MASK));
	assert(((w_policy >> 16) & 0xffU) == NPU_SQM_METER_DL_POLICY_Q3);
	for (unsigned cls = 0; cls < NPU_SQM_CLASS_COUNT; cls++) {
		if (cls != NPU_SQM_CLASS_Q3)
			assert(sqm_compute_word10(w10, 3, 2, 3, 300000, cls, 0, 0) ==
			       sqm_compute_word10(w10, 3, 2, 3, 300000, cls, 1, 0));
		assert(sqm_compute_word10(w10, 9, 2, 3, 300000, cls, 0, 0) ==
		       sqm_compute_word10(w10, 9, 2, 3, 300000, cls, 1, 0));
		assert(sqm_compute_word10(w10, 3, 2, 3, 0, cls, 0, 0) ==
		       sqm_compute_word10(w10, 3, 2, 3, 0, cls, 1, 0));
	}
	uint32_t w_rest = sqm_restore_word10(w_bulk_ul, 2U, 2U, 3U, 0U);
	assert(((w_rest >> 8) & 7U) == 0U && ((w_rest >> 11) & 0x1fU) == 0U && ((w_rest >> 16) & 0xffU) == NPU_SQM_METER_NONE && (w_rest & 0x80U));

	static struct npu_sqm_flow_pol pol_tbl[NPU_SQM_FLOW_POL_CAP];
	memset(pol_tbl, 0, sizeof(pol_tbl));
	uint32_t lo1, hi1, lo2, hi2;
	uint16_t pl1, ph1, pl2, ph2;
	sqm_normalize_key_v4(0x0a0a0a0aU, 54321, 0x01020304U, 443, &lo1, &hi1, &pl1, &ph1);
	sqm_normalize_key_v4(0x01020304U, 443, 0x0a0a0a0aU, 54321, &lo2, &hi2, &pl2, &ph2);
	assert(lo1 == lo2 && hi1 == hi2 && pl1 == pl2 && ph1 == ph2);
	sqm_pol_upsert(pol_tbl, lo1, hi1, pl1, ph1, 6, 4, NPU_SQM_CLASS_GAME, 0, 10, 1, 100, 1000);
	uint8_t out_cls = 0;
	assert(sqm_pol_lookup(pol_tbl, lo2, hi2, pl2, ph2, 6, 4, 2000, &out_cls) == 1 && out_cls == NPU_SQM_CLASS_GAME);
	uint32_t base = sqm_pol_hash(lo1, hi1, pl1, ph1, 6);
	struct npu_sqm_flow_pol *entry = &pol_tbl[base];
	uint32_t first = entry->seq;
	assert(first && !(first & 1U));
	entry->retired_seq = first;
	assert(!sqm_pol_lookup(pol_tbl, lo2, hi2, pl2, ph2, 6, 4, 2001, &out_cls));
	sqm_pol_upsert(pol_tbl, lo1, hi1, pl1, ph1, 6, 4, NPU_SQM_CLASS_Q3, 0, 11, 2, 101, 2010);
	assert(entry->seq != first);
	entry->retired_seq = first; /* Late retirement cannot cancel the replacement. */
	assert(sqm_pol_lookup(pol_tbl, lo2, hi2, pl2, ph2, 6, 4, 2011, &out_cls) && out_cls == NPU_SQM_CLASS_Q3);
	entry->seq = 0xfffffffeU;
	entry->retired_seq = 2;
	sqm_pol_upsert(pol_tbl, lo1, hi1, pl1, ph1, 6, 4, NPU_SQM_CLASS_GAME, 0, 10, 1, 100, 2020);
	assert(entry->seq == 4U && sqm_pol_lookup(pol_tbl, lo2, hi2, pl2, ph2, 6, 4, 2021, &out_cls));
	assert(sqm_port_baseline_class(50000, 53, 17) == NPU_SQM_CLASS_Q0);
	assert(sqm_port_baseline_class(50000, 22, 6) == NPU_SQM_CLASS_Q1);
	assert(sqm_port_baseline_class(50000, 443, 6) == NPU_SQM_CLASS_INHERIT);

	struct npu_sqm_cfg scfg;
	memset(&scfg, 0, sizeof(scfg));
	scfg.dl_kbps = 500000; scfg.ul_kbps = 100000;
	scfg.bulk_pct_idle = 95; scfg.bulk_pct_game = 60;
	scfg.bt_pct_idle = 70; scfg.bt_pct_game = 25;
	scfg.flags = NPU_SQM_FLAG_RTT_PROBE; scfg.rtt_base_ms = 10; scfg.rtt_thresh_ms = 15;
	uint32_t dlb, dlt, ulb, ult, mode, reason, hold = 0;
	sqm_eval_dynamic_rates(&scfg, 0, 100000, 10000, 2000, 2000, 5000, &hold, &dlb, &dlt, &ulb, &ult, &mode, &reason);
	assert(mode == NPU_SQM_MODE_IDLE && dlb == 475000 && dlt == 350000 && ulb == 95000);
	sqm_eval_dynamic_rates(&scfg, 1, 100000, 10000, 2000, 2000, 5000, &hold, &dlb, &dlt, &ulb, &ult, &mode, &reason);
	assert(mode == NPU_SQM_MODE_GAME && dlb == 300000 && dlt == 125000 && ulb == 60000);
	scfg.auto_demote_en = 1;
	scfg.dl_kbps = 300001;
#define LOAD(rx, tx, game) sqm_eval_dynamic_rates(&scfg, game, rx, tx, 2000, 2000, 5000, &hold, \
						   &dlb, &dlt, &ulb, &ult, &mode, &reason)
	LOAD(225000, 0, 0);
	assert(mode == NPU_SQM_MODE_IDLE && !hold);
	LOAD(225001, 0, 0);
	assert(mode == NPU_SQM_MODE_CONGESTION && hold == 2);
	LOAD(216199, 0, 0);
	assert(mode == NPU_SQM_MODE_CONGESTION && hold == 1);
	LOAD(0, 75000, 0);
	assert(hold == 2);
	for (int i = 0; i < 3; i++) {
		LOAD(0, 0, 0);
		assert(mode == (i < 2 ? NPU_SQM_MODE_CONGESTION : NPU_SQM_MODE_IDLE));
	}
	LOAD(0, 90000, 0);
	LOAD(0, 90000, 1);
	assert(mode == NPU_SQM_MODE_GAME && !hold);
	LOAD(0, 90000, 0);
	scfg.auto_demote_en = 0;
	LOAD(0, 0, 0);
	assert(mode == NPU_SQM_MODE_IDLE && !hold);
#undef LOAD
	scfg.dl_kbps = 500000;
	scfg.rtt_ms = 35;
	sqm_eval_dynamic_rates(&scfg, 0, 100000, 10000, 2000, 2000, 5000, &hold, &dlb, &dlt, &ulb, &ult, &mode, &reason);
	assert(mode == NPU_SQM_MODE_RTT && dlb == 300000);
	assert(sqm_ramp_rate(300000, 475000) > 300000 && sqm_ramp_rate(300000, 475000) < 475000);
	assert(sqm_ramp_rate(475000, 300000) == 300000);
	puts("PASS 13: SQM meter encoding, WED QID=0 guard, bidirectional policy & dynamic rates");

	if (argc > 1) test_real_oaf(argv[1]);
	puts("ALL NPU AUDIT SELFTESTS PASSED!");
	return 0;
}
