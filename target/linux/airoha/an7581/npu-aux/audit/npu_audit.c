#ifndef NPU_AUDIT_HOST_TEST
#include "../npu_aux.h"
#endif
#include "npu_audit_abi.h"
#include "elephant/gate.h"

#define NPU_AUX_CMD_STOP	2U
#define FE_BASE			0x1fb50000U
#define QDMA0_BASE		(FE_BASE + 0x4000U)
#define QDMA1_BASE		(FE_BASE + 0x6000U)
#define RX16_RING_OFF		0x0e00U
#define QDMA_DESC_DONE		0x80000000U
#define QDMA_DESC_MORE		0x20000000U
#define FE_FOE_TS_OFF		0x0010U
#define PPE1_BASE		(FE_BASE + 0x0c00U)
#define PPE2_BASE		(FE_BASE + 0x1c00U)
#define PPE_TB_BASE_OFF		0x0220U
#define PPE_RAM_CTRL_OFF	0x031cU
#define PPE_RAM_ENTRY_OFF	0x0320U
#define AIROHA_FOE_DPI_BIT	0x00000080U
#define AIROHA_FOE_QID_MASK	0x00000700U
#define AIROHA_FOE_QID_SHIFT	8U
#define AIROHA_FOE_CHAN_MASK	0x0000f800U
#define AIROHA_FOE_CHAN_SHIFT	11U
#define AIROHA_FOE_SHAPER_MASK	0x00ff0000U
#define AIROHA_FOE_SHAPER_SHIFT	16U
#define FE_PSE_PORT_GDM3	3U
#define QDMA_INGRESS_TRTCM_CFG	0x0070U
#define QDMA_INGRESS_TRTCM_PAR	0x0074U
#define QDMA_INGRESS_TRTCM_LO	0x0078U
#define QDMA_INGRESS_TRTCM_HI	0x007cU
#define QDMA_LMGR_FREE_OFF	0x10f0U
#define FE_PSE_P7_OQ_OFF	0x016cU
#define NPU_CYCLES_PER_MS	800000U
#define NPU_CYCLES_PER_US	800U

/* GDM MIB bases (from airoha_regs.h) */
#define GDM_MIB_BASE_1		0x0500U
#define GDM_MIB_BASE_2		0x1500U
#define GDM_MIB_BASE_3		0x1100U
#define GDM_MIB_BASE_4		0x2500U

struct qdma_rx_desc {
	uint32_t tcp_ts_reply;
	uint32_t ctrl;
	uint32_t addr;
	uint32_t data;
	uint32_t msg0;
	uint32_t msg1;
	uint32_t msg2;
	uint32_t msg3;
};

struct rx16_ring_ctx {
	uint32_t qdma_base;
	uint32_t desc_phys;
	uint32_t buf_phys;
	uint32_t ndesc;
	uint32_t cpu_idx;
	uint32_t tail_idx;
	uint32_t active;
	uint32_t in_sg;
};

struct parsed_pkt {
	uint8_t ip_ver;
	uint8_t proto_l4;
	uint8_t l7_type;
	uint8_t payload_head_len;
	uint32_t src_ip[4];
	uint32_t dst_ip[4];
	uint16_t src_port;
	uint16_t dst_port;
	uint16_t aux_u16;
	uint16_t host_len;
	uint16_t target_off;
	uint16_t target_len;
	uint32_t flags;
	char host[80];
	uint8_t payload_head[16];
};

#ifndef NPU_AUDIT_HOST_TEST
static inline void mem_fence(void)
{
	__asm__ volatile("fence iorw, iorw" ::: "memory");
}

static inline uint32_t rd32(uint32_t addr)
{
	return *(volatile uint32_t *)addr;
}

static inline void wr32(uint32_t addr, uint32_t val)
{
	*(volatile uint32_t *)addr = val;
}

static inline uint32_t rd_mcycle(void)
{
	uint32_t v;

	__asm__ volatile("csrr %0, mcycle" : "=r"(v));
	return v;
}

static inline uint32_t phys_to_uncached(uint32_t phys)
{
	return 0x40000000U | (phys & 0x3fffffffU);
}
#endif

static inline uint16_t rd_be16(const volatile uint8_t *p)
{
	return ((uint16_t)p[0] << 8) | (uint16_t)p[1];
}

static inline uint32_t rd_be32(const volatile uint8_t *p)
{
	return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
	       ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

static inline int is_ascii_host_char(uint8_t c)
{
	if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
	    (c >= '0' && c <= '9') || c == '.' || c == '-' || c == '_' ||
	    c == ':')
		return 1;
	return 0;
}

static inline uint8_t ascii_lower(uint8_t c)
{
	if (c >= 'A' && c <= 'Z')
		return (uint8_t)(c + ('a' - 'A'));
	return c;
}

/* ---------- Text-only SHA-256/HKDF/AES helpers for QUIC Initial ---------- */

static uint32_t rotr32(uint32_t x, uint32_t n)
{
	return (x >> n) | (x << (32U - n));
}

static void sha_constants(volatile uint32_t constants[64])
{
	constants[0]=0x428a2f98U; constants[1]=0x71374491U;
	constants[2]=0xb5c0fbcfU; constants[3]=0xe9b5dba5U;
	constants[4]=0x3956c25bU; constants[5]=0x59f111f1U;
	constants[6]=0x923f82a4U; constants[7]=0xab1c5ed5U;
	constants[8]=0xd807aa98U; constants[9]=0x12835b01U;
	constants[10]=0x243185beU; constants[11]=0x550c7dc3U;
	constants[12]=0x72be5d74U; constants[13]=0x80deb1feU;
	constants[14]=0x9bdc06a7U; constants[15]=0xc19bf174U;
	constants[16]=0xe49b69c1U; constants[17]=0xefbe4786U;
	constants[18]=0x0fc19dc6U; constants[19]=0x240ca1ccU;
	constants[20]=0x2de92c6fU; constants[21]=0x4a7484aaU;
	constants[22]=0x5cb0a9dcU; constants[23]=0x76f988daU;
	constants[24]=0x983e5152U; constants[25]=0xa831c66dU;
	constants[26]=0xb00327c8U; constants[27]=0xbf597fc7U;
	constants[28]=0xc6e00bf3U; constants[29]=0xd5a79147U;
	constants[30]=0x06ca6351U; constants[31]=0x14292967U;
	constants[32]=0x27b70a85U; constants[33]=0x2e1b2138U;
	constants[34]=0x4d2c6dfcU; constants[35]=0x53380d13U;
	constants[36]=0x650a7354U; constants[37]=0x766a0abbU;
	constants[38]=0x81c2c92eU; constants[39]=0x92722c85U;
	constants[40]=0xa2bfe8a1U; constants[41]=0xa81a664bU;
	constants[42]=0xc24b8b70U; constants[43]=0xc76c51a3U;
	constants[44]=0xd192e819U; constants[45]=0xd6990624U;
	constants[46]=0xf40e3585U; constants[47]=0x106aa070U;
	constants[48]=0x19a4c116U; constants[49]=0x1e376c08U;
	constants[50]=0x2748774cU; constants[51]=0x34b0bcb5U;
	constants[52]=0x391c0cb3U; constants[53]=0x4ed8aa4aU;
	constants[54]=0x5b9cca4fU; constants[55]=0x682e6ff3U;
	constants[56]=0x748f82eeU; constants[57]=0x78a5636fU;
	constants[58]=0x84c87814U; constants[59]=0x8cc70208U;
	constants[60]=0x90befffaU; constants[61]=0xa4506cebU;
	constants[62]=0xbef9a3f7U; constants[63]=0xc67178f2U;
}

static void sha256_compress(uint32_t *s, const uint8_t *b)
{
	uint32_t w[16], a, bb, c, d, e, f, g, h;
	volatile uint32_t constants[64];
	sha_constants(constants);
	for (uint32_t i = 0; i < 16; i++)
		w[i] = ((uint32_t)b[i * 4] << 24) | ((uint32_t)b[i * 4 + 1] << 16) |
		       ((uint32_t)b[i * 4 + 2] << 8) | b[i * 4 + 3];
	a = s[0]; bb = s[1]; c = s[2]; d = s[3]; e = s[4]; f = s[5]; g = s[6]; h = s[7];
	for (uint32_t i = 0; i < 64; i++) {
		if (i >= 16U) {
			uint32_t prev15 = w[(i - 15U) & 15U];
			uint32_t prev2 = w[(i - 2U) & 15U];
			uint32_t sigma0 = rotr32(prev15, 7) ^ rotr32(prev15, 18) ^ (prev15 >> 3);
			uint32_t sigma1 = rotr32(prev2, 17) ^ rotr32(prev2, 19) ^ (prev2 >> 10);
			w[i & 15U] += sigma0 + w[(i - 7U) & 15U] + sigma1;
		}
		uint32_t s1 = rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25);
		uint32_t ch = (e & f) ^ (~e & g);
		uint32_t t1 = h + s1 + ch + constants[i] + w[i & 15U];
		uint32_t s0 = rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22);
		uint32_t maj = (a & bb) ^ (a & c) ^ (bb & c);
		uint32_t t2 = s0 + maj;
		h = g; g = f; f = e; e = d + t1; d = c; c = bb; bb = a; a = t1 + t2;
	}
	s[0] += a; s[1] += bb; s[2] += c; s[3] += d;
	s[4] += e; s[5] += f; s[6] += g; s[7] += h;
}

struct sha256_ctx {
	uint32_t state[8];
	uint32_t bytes;
	uint32_t used;
	uint8_t block[64];
};

static void sha256_init(struct sha256_ctx *ctx)
{
	ctx->state[0] = 0x6a09e667U; ctx->state[1] = 0xbb67ae85U;
	ctx->state[2] = 0x3c6ef372U; ctx->state[3] = 0xa54ff53aU;
	ctx->state[4] = 0x510e527fU; ctx->state[5] = 0x9b05688cU;
	ctx->state[6] = 0x1f83d9abU; ctx->state[7] = 0x5be0cd19U;
	ctx->bytes = 0; ctx->used = 0;
}

static void sha256_update(struct sha256_ctx *ctx, const volatile uint8_t *in, uint32_t len)
{
	ctx->bytes += len;
	for (uint32_t index = 0; index < len; index++) {
		ctx->block[ctx->used++] = in[index];
		if (ctx->used == 64U) {
			sha256_compress(ctx->state, ctx->block);
			ctx->used = 0;
		}
	}
}

static void sha256_final(struct sha256_ctx *ctx, uint8_t out[32])
{
	uint32_t bits_lo = ctx->bytes << 3, bits_hi = ctx->bytes >> 29;
	ctx->block[ctx->used++] = 0x80;
	if (ctx->used > 56U) {
		while (ctx->used < 64U) ctx->block[ctx->used++] = 0;
		sha256_compress(ctx->state, ctx->block);
		ctx->used = 0;
	}
	while (ctx->used < 56U) ctx->block[ctx->used++] = 0;
	for (uint32_t index = 0; index < 4; index++) {
		ctx->block[56 + index] = (uint8_t)(bits_hi >> (24U - index * 8U));
		ctx->block[60 + index] = (uint8_t)(bits_lo >> (24U - index * 8U));
	}
	sha256_compress(ctx->state, ctx->block);
	for (uint32_t i = 0; i < 8; i++) {
		out[i * 4] = (uint8_t)(ctx->state[i] >> 24); out[i * 4 + 1] = (uint8_t)(ctx->state[i] >> 16);
		out[i * 4 + 2] = (uint8_t)(ctx->state[i] >> 8); out[i * 4 + 3] = (uint8_t)ctx->state[i];
	}
}

static void sha256(const volatile uint8_t *in, uint32_t len, uint8_t out[32])
{
	struct sha256_ctx ctx;
	sha256_init(&ctx);
	sha256_update(&ctx, in, len);
	sha256_final(&ctx, out);
}

static void hmac_sha256(const volatile uint8_t *key, uint32_t klen, const volatile uint8_t *msg,
				uint32_t mlen, uint8_t out[32])
{
	uint8_t k0[64], pad[64], inner[32];
	struct sha256_ctx ctx;
	for (uint32_t i = 0; i < 64; i++) k0[i] = 0;
	if (klen > 64U) { sha256(key, klen, k0); } else for (uint32_t i = 0; i < klen; i++) k0[i] = key[i];
	for (uint32_t i = 0; i < 64; i++) pad[i] = k0[i] ^ 0x36U;
	sha256_init(&ctx); sha256_update(&ctx, pad, 64); sha256_update(&ctx, msg, mlen); sha256_final(&ctx, inner);
	for (uint32_t i = 0; i < 64; i++) pad[i] = k0[i] ^ 0x5cU;
	sha256_init(&ctx); sha256_update(&ctx, pad, 64); sha256_update(&ctx, inner, 32); sha256_final(&ctx, out);
}

static void hkdf_extract(const volatile uint8_t *salt, const volatile uint8_t *ikm, uint32_t ilen,
				 uint8_t out[32])
{
	hmac_sha256(salt, 20, ikm, ilen, out);
}

static void hkdf_expand_label(const uint8_t *secret, const volatile uint8_t *label,
				      uint32_t llen, uint8_t *out, uint32_t olen)
{
	uint8_t info[64], t[32];
	uint32_t n = 0;
	info[n++] = (uint8_t)(olen >> 8); info[n++] = (uint8_t)olen;
	info[n++] = (uint8_t)(6U + llen);
	info[n++] = 't'; info[n++] = 'l'; info[n++] = 's'; info[n++] = '1'; info[n++] = '3'; info[n++] = ' ';
	for (uint32_t i = 0; i < llen; i++) info[n++] = label[i];
	info[n++] = 0; /* empty context */
	uint8_t one[65];
	for (uint32_t i = 0; i < n; i++) one[i] = info[i];
	one[n] = 1;
	hmac_sha256(secret, 32, one, n + 1U, t);
	for (uint32_t i = 0; i < olen; i++) out[i] = t[i];
}

static uint8_t aes_xtime(uint8_t x) { return (uint8_t)((x << 1) ^ ((x >> 7) * 0x1bU)); }
static uint8_t aes_gfmul(uint8_t a, uint8_t b)
{
	uint8_t r = 0;
	for (uint32_t i = 0; i < 8; i++) { if (b & 1U) r ^= a; a = aes_xtime(a); b >>= 1; }
	return r;
}
static uint8_t aes_sbox(uint8_t x)
{
	uint8_t y = x;
	for (uint32_t index = 0; index < 6; index++) y = aes_gfmul(aes_gfmul(y, y), x);
	y = aes_gfmul(y, y);
	return (uint8_t)(y ^ (uint8_t)((y << 1) | (y >> 7)) ^ (uint8_t)((y << 2) | (y >> 6)) ^
			(y << 3 | y >> 5) ^ (y << 4 | y >> 4) ^ 0x63U);
}
static void aes_expand(const uint8_t key[16], uint8_t rk[176])
{
	for (uint32_t i = 0; i < 16; i++) rk[i] = key[i];
	uint32_t bytes = 16; uint8_t rc = 1;
	while (bytes < 176) {
		uint8_t t0 = rk[bytes - 4], t1 = rk[bytes - 3], t2 = rk[bytes - 2], t3 = rk[bytes - 1];
		if ((bytes & 15U) == 0) { uint8_t q = t0; t0 = aes_sbox(t1) ^ rc; t1 = aes_sbox(t2); t2 = aes_sbox(t3); t3 = aes_sbox(q); rc = aes_xtime(rc); }
		rk[bytes] = rk[bytes - 16] ^ t0; rk[bytes + 1] = rk[bytes - 15] ^ t1;
		rk[bytes + 2] = rk[bytes - 14] ^ t2; rk[bytes + 3] = rk[bytes - 13] ^ t3; bytes += 4;
	}
}
static void aes_encrypt_expanded(const uint8_t rk[176], const uint8_t in[16], uint8_t out[16])
{
	uint8_t s[16];
	for (uint32_t i = 0; i < 16; i++) s[i] = in[i] ^ rk[i];
	for (uint32_t round = 1; round <= 10; round++) {
		uint8_t t[16];
		for (uint32_t i = 0; i < 16; i++) t[i] = aes_sbox(s[i]);
		for (uint32_t c = 0; c < 4; c++) {
			uint8_t a0=t[c*4], a1=t[c*4+1], a2=t[c*4+2], a3=t[c*4+3];
			s[c*4] = a0; s[c*4+1] = a1; s[c*4+2] = a2; s[c*4+3] = a3;
		}
		uint8_t u[16];
		for (uint32_t r = 0; r < 4; r++) for (uint32_t c = 0; c < 4; c++) u[c*4+r] = s[((c + r) & 3U) * 4 + r];
		for (uint32_t c = 0; c < 4; c++) {
			uint8_t a0=u[c*4], a1=u[c*4+1], a2=u[c*4+2], a3=u[c*4+3];
			if (round != 10) { s[c*4]=aes_gfmul(a0,2)^aes_gfmul(a1,3)^a2^a3; s[c*4+1]=a0^aes_gfmul(a1,2)^aes_gfmul(a2,3)^a3; s[c*4+2]=a0^a1^aes_gfmul(a2,2)^aes_gfmul(a3,3); s[c*4+3]=aes_gfmul(a0,3)^a1^a2^aes_gfmul(a3,2); }
			else { s[c*4]=a0; s[c*4+1]=a1; s[c*4+2]=a2; s[c*4+3]=a3; }
		}
		for (uint32_t i = 0; i < 16; i++) s[i] ^= rk[round * 16 + i];
	}
	for (uint32_t i = 0; i < 16; i++) out[i] = s[i];
}

static void aes_encrypt(const uint8_t key[16], const uint8_t in[16], uint8_t out[16])
{
	uint8_t rk[176];
	aes_expand(key, rk);
	aes_encrypt_expanded(rk, in, out);
}

static __attribute__((noinline)) void aes_ctr(const uint8_t key[16], const uint8_t iv[12], uint32_t pn,
			    const volatile uint8_t *in, uint8_t *out, uint32_t len)
{
	uint8_t ctr[16], stream[16], rk[176];
	aes_expand(key, rk);
	for (uint32_t i = 0; i < 12; i++) ctr[i] = iv[i];
	ctr[12] = 0; ctr[13] = 0; ctr[14] = 0; ctr[15] = 2;
	/* QUIC nonce is IV XOR packet number encoded in the low 8 bytes. */
	for (uint32_t i = 0; i < 4; i++) ctr[8 + i] ^= (uint8_t)(pn >> (24U - i * 8U));
	for (uint32_t off = 0; off < len; off += 16) {
		aes_encrypt_expanded(rk, ctr, stream);
		uint32_t n = len - off; if (n > 16) n = 16;
		for (uint32_t i = 0; i < n; i++) out[off + i] = in[off + i] ^ stream[i];
		for (int i = 15; i >= 12; i--) { ctr[i]++; if (ctr[i]) break; }
	}
}

static void zero_mem32(volatile uint32_t *dst, uint32_t words)
{
	for (uint32_t i = 0; i < words; i++)
		dst[i] = 0;
}

/* ---------- L7 Parsers (all strictly bounds-checked, zero libc) ---------- */

static uint16_t parse_tls_client_hello(const volatile uint8_t *p, uint32_t len,
				       char *out, uint32_t cap)
{
	uint32_t off, hs_len, ext_end;

	if (len < 4 || p[0] != 0x01)
		return 0;
	hs_len = ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3];
	if (!cap || hs_len < 38U || hs_len + 4U > len)
		return 0;
	len = hs_len + 4U;
	off = 4;
	/* client_version(2) + random(32) */
	off += 34;
	if (off >= len)
		return 0;
	/* session_id */
	uint32_t sid_len = p[off++];
	if (sid_len > 32 || off + sid_len + 2 > len)
		return 0;
	off += sid_len;
	/* cipher_suites */
	uint32_t cs_len = rd_be16(p + off);
	off += 2;
	if (cs_len == 0 || (cs_len & 1) || off + cs_len + 1 > len)
		return 0;
	off += cs_len;
	/* compression_methods */
	uint32_t cm_len = p[off++];
	if (cm_len == 0 || off + cm_len + 2 > len)
		return 0;
	off += cm_len;
	/* extensions */
	uint32_t ext_len = rd_be16(p + off);
	off += 2;
	ext_end = off + ext_len;
	if (ext_end > len)
		return 0;

	for (uint32_t iter = 0; iter < 64 && off + 4 <= ext_end; iter++) {
		uint16_t etype = rd_be16(p + off);
		uint16_t elen = rd_be16(p + off + 2);
		off += 4;
		if (off + elen > ext_end)
			break;
		if (etype == 0x0000 && elen >= 5) {
			uint32_t list_len = rd_be16(p + off);
			uint32_t pos = off + 2;
			uint32_t end = pos + list_len;
			if (end > off + elen)
				end = off + elen;
			if (pos + 3 <= end && p[pos] == 0x00) {
				uint16_t nlen = rd_be16(p + pos + 1);
				pos += 3;
				if (nlen > 0 && pos + nlen <= end) {
					uint16_t out_len = 0;
					for (uint32_t i = 0; i < nlen && (uint32_t)out_len + 1U < cap; i++) {
						uint8_t c = p[pos + i];
						if (!is_ascii_host_char(c))
							return 0;
						out[out_len++] = (char)ascii_lower(c);
					}
					out[out_len] = 0;
					return out_len;
				}
			}
		}
		off += elen;
	}
	return 0;
}

static uint16_t parse_tls_sni(const volatile uint8_t *p, uint32_t len,
			      char *out, uint32_t cap)
{
	if (len < 9 || p[0] != 0x16 || p[1] != 0x03 || p[2] < 0x01 || p[2] > 0x04)
		return 0;
	uint32_t rec_len = rd_be16(p + 3);
	if (rec_len > len - 5U || rec_len < 4U)
		return 0;
	return parse_tls_client_hello(p + 5, rec_len, out, cap);
}

static uint32_t quic_varint(const volatile uint8_t *p, uint32_t len, uint32_t *v)
{
	if (!len) return 0;
	uint8_t b = p[0]; uint32_t n = 1U << (b >> 6); if (n > len) return 0;
	uint32_t x = b & 0x3fU;
	for (uint32_t i = 1; i < n; i++) {
		if (x > 0x00ffffffU) return 0;
		x = (x << 8) | p[i];
	}
	*v = x; return n;
}

static uint32_t quic_skip_varint(const uint8_t *input, uint32_t length)
{
	if (!length) return 0;
	uint32_t size = 1U << (input[0] >> 6);
	return size <= length ? size : 0U;
}

static uint16_t quic_fallback_label(char *out, uint32_t cap, int version)
{
	if (version == 0) {
		if (cap < 11U) return 0;
		out[0]='q'; out[1]='u'; out[2]='i'; out[3]='c'; out[4]='-';
		out[5]='d'; out[6]='r'; out[7]='a'; out[8]='f'; out[9]='t'; out[10]=0;
		return 10;
	}
	if (cap < 8U) return 0;
	out[0]='q'; out[1]='u'; out[2]='i'; out[3]='c'; out[4]='-'; out[5]='v'; out[6]=version==2?'2':'1'; out[7]=0;
	return 7;
}

static void quic_keys(const volatile uint8_t *dcid, uint32_t dcid_len, int v2,
		      uint8_t key[16], uint8_t iv[12], uint8_t hp[16])
{
	volatile uint8_t salt[20], label[10];
	uint8_t initial[32], secret[32];
	if (v2) {
		salt[0]=0x0d; salt[1]=0xed; salt[2]=0xe3; salt[3]=0xde; salt[4]=0xf7;
		salt[5]=0x00; salt[6]=0xa6; salt[7]=0xdb; salt[8]=0x81; salt[9]=0x93;
		salt[10]=0x81; salt[11]=0xbe; salt[12]=0x6e; salt[13]=0x26; salt[14]=0x9d;
		salt[15]=0xcb; salt[16]=0xf9; salt[17]=0xbd; salt[18]=0x2e; salt[19]=0xd9;
	} else {
		salt[0]=0x38; salt[1]=0x76; salt[2]=0x2c; salt[3]=0xf7; salt[4]=0xf5;
		salt[5]=0x59; salt[6]=0x34; salt[7]=0xb3; salt[8]=0x4d; salt[9]=0x17;
		salt[10]=0x9a; salt[11]=0xe6; salt[12]=0xa4; salt[13]=0xc8; salt[14]=0x0c;
		salt[15]=0xad; salt[16]=0xcc; salt[17]=0xbb; salt[18]=0x7f; salt[19]=0x0a;
	}
	hkdf_extract(salt, dcid, dcid_len, initial);
	label[0]='c'; label[1]='l'; label[2]='i'; label[3]='e'; label[4]='n';
	label[5]='t'; label[6]=' '; label[7]='i'; label[8]='n';
	hkdf_expand_label(initial, label, 9, secret, 32);
	label[0]='q'; label[1]='u'; label[2]='i'; label[3]='c';
	uint32_t end = 4U;
	if (v2) { label[end++]='v'; label[end++]='2'; }
	label[end++]=' '; label[end]='k'; label[end+1]='e'; label[end+2]='y';
	hkdf_expand_label(secret, label, end+3, key, 16);
	label[end]='i'; label[end+1]='v';
	hkdf_expand_label(secret, label, end+2, iv, 12);
	label[end]='h'; label[end+1]='p';
	hkdf_expand_label(secret, label, end+2, hp, 16);
}

static __attribute__((noinline)) uint16_t parse_quic_initial_sni(const volatile uint8_t *p, uint32_t len,
				       char *out, uint32_t cap, uint16_t *ver_out,
				       uint32_t *flags_out)
{
	if (len < 7 || (p[0] & 0xc0U) != 0xc0U) return 0;
	uint32_t ver = rd_be32(p + 1); int v1 = ver == 1U, v2 = ver == 0x6b3343cfU;
	if ((v1 && (p[0] & 0x30U) != 0) || (v2 && (p[0] & 0x30U) != 0x10U)) return 0;
	if (ver_out) *ver_out = (uint16_t)ver;
	int version = v1 ? 1 : (v2 ? 2 : 0);
	if (!v1 && !v2) return ver ? quic_fallback_label(out, cap, version) : 0;
	uint32_t off = 5, n;
	uint8_t dcid_len = p[off++]; if (dcid_len > 20U || off + dcid_len + 1U > len) return quic_fallback_label(out, cap, version);
	const volatile uint8_t *dcid = p + off; off += dcid_len;
	uint8_t scid_len = p[off++]; if (scid_len > 20U || off + scid_len > len) return quic_fallback_label(out, cap, version); off += scid_len;
	uint32_t token_len; n = quic_varint(p + off, len - off, &token_len); if (!n || token_len > len - off - n) return quic_fallback_label(out, cap, version); off += n + token_len;
	uint32_t payload_len; n = quic_varint(p + off, len - off, &payload_len); if (!n) return quic_fallback_label(out, cap, version); off += n;
	if (payload_len > len - off) payload_len = len - off;
	uint32_t pn_offset = off;
	if (payload_len < 20U) return quic_fallback_label(out, cap, version);
	uint8_t key[16], iv[12], hp[16], sample[16], mask[16];
	quic_keys(dcid, dcid_len, v2, key, iv, hp);
	for (uint32_t i=0;i<16;i++) sample[i]=p[pn_offset+4+i];
	aes_encrypt(hp, sample, mask);
	uint8_t first = p[0] ^ (mask[0] & 0x0fU); uint32_t pn_len = (first & 3U) + 1U;
	if ((first & 0x0cU) || payload_len < pn_len + 16U) return quic_fallback_label(out, cap, version);
	uint32_t pn = 0; for (uint32_t i=0;i<pn_len;i++) { uint8_t q=p[pn_offset+i]^mask[i+1]; pn=(pn<<8)|q; }
	uint32_t ct_len = payload_len - pn_len - 16U; if (ct_len > 1152U) ct_len=1152U;
	uint8_t plain[1152]; aes_ctr(key, iv, pn, p + pn_offset + pn_len, plain, ct_len);
	uint32_t crypto_len=0, pos=0;
	while (pos < ct_len) {
		uint8_t ft=plain[pos++]; if (ft==0 || ft==1) continue;
		if (ft==2 || ft==3) {
			uint32_t value, ranges=0;
			for (uint32_t field=0; field<4; field++) {
				n=field==2 ? quic_varint(plain+pos,ct_len-pos,&value) :
					quic_skip_varint(plain+pos,ct_len-pos);
				if (!n) return quic_fallback_label(out,cap,version);
				pos+=n; if(field==2) ranges=value;
			}
			if (ranges > (ct_len-pos)/2U) break;
			uint32_t fields=ranges*2U+(ft==3 ? 3U : 0U);
			for (uint32_t field=0;field<fields;field++) {
				n=quic_skip_varint(plain+pos,ct_len-pos);
				if (!n) return quic_fallback_label(out,cap,version);
				pos+=n;
			}
			continue;
		}
		if (ft != 6) break;
		uint32_t co, cl; n=quic_varint(plain+pos,ct_len-pos,&co); if(!n)break; pos+=n;
		n=quic_varint(plain+pos,ct_len-pos,&cl); if(!n)break; pos+=n;
		if (cl>ct_len-pos || co != crypto_len || cl>sizeof(plain)-crypto_len) break;
		for (uint32_t i=0;i<cl;i++) plain[crypto_len+i]=plain[pos+i];
		crypto_len+=cl;
		pos += cl;
	}
	if (ver_out) *ver_out = (uint16_t)(ver & 0xffffU);
	uint16_t host_len=parse_tls_client_hello(plain, crypto_len, out, cap);
	if (host_len) { if (flags_out) *flags_out |= NPU_AUDIT_L7_FLAG_SNI_DECRYPTED; return host_len; }
	return quic_fallback_label(out, cap, version);
}

static uint16_t parse_http_host(const volatile uint8_t *p, uint32_t len,
				char *out, uint32_t cap, uint16_t *target_off,
				uint16_t *target_len)
{
	uint32_t w0;

	if (len < 16)
		return 0;
	w0 = rd_be32(p);
	/* GET , POST, HEAD, PUT , DELE, PATC, OPTI, CONN */
	if (w0 != 0x47455420U && w0 != 0x504f5354U && w0 != 0x48454144U &&
	    w0 != 0x50555420U && w0 != 0x44454c45U && w0 != 0x50415443U &&
	    w0 != 0x4f505449U && w0 != 0x434f4e4eU)
		return 0;

	uint32_t scan_lim = len > 512 ? 512 : len;
	uint32_t target = 0, end = 0;
	while (target < scan_lim && p[target] > ' ') target++;
	if (target < scan_lim && p[target] == ' ') {
		end = ++target;
		while (end < scan_lim && p[end] > ' ') end++;
		if (end < scan_lim && p[end] == ' ' && end + 6U < scan_lim &&
		    rd_be32(p + end + 1U) == 0x48545450U && p[end + 5U] == '/' && end > target) {
			*target_off = (uint16_t)target;
			*target_len = (uint16_t)(end - target > NPU_AUDIT_HTTP_TARGET_MAX ? NPU_AUDIT_HTTP_TARGET_MAX : end - target);
		}
	}
	for (uint32_t i = 4; i + 7 < scan_lim; i++) {
		if (p[i] == 0x0a &&
		    ascii_lower(p[i + 1]) == 'h' &&
		    ascii_lower(p[i + 2]) == 'o' &&
		    ascii_lower(p[i + 3]) == 's' &&
		    ascii_lower(p[i + 4]) == 't' &&
		    p[i + 5] == ':') {
			uint32_t pos = i + 6;
			while (pos < scan_lim && (p[pos] == ' ' || p[pos] == 0x09))
				pos++;
			uint16_t out_len = 0;
			while (pos < scan_lim && p[pos] != 0x0d && p[pos] != 0x0a &&
			       (uint32_t)out_len + 1U < cap) {
				uint8_t c = p[pos++];
				if (c == ' ' || c == 0x09)
					break;
				if (!is_ascii_host_char(c))
					return 0;
				out[out_len++] = (char)ascii_lower(c);
			}
			out[out_len] = 0;
			return out_len;
		}
		/* Stop at end of HTTP headers */
		if (p[i] == 0x0d && i + 3 < scan_lim &&
		    p[i + 1] == 0x0a && p[i + 2] == 0x0d && p[i + 3] == 0x0a)
			break;
	}
	return 0;
}

static uint16_t parse_dns_qname(const volatile uint8_t *p, uint32_t len,
				char *out, uint32_t cap, uint16_t *qtype_out)
{
	if (len < 17)
		return 0;
	/* QR=0 (query), OPCODE=0, QDCOUNT>=1 */
	if ((p[2] & 0xf8) != 0)
		return 0;
	uint16_t qdcount = rd_be16(p + 4);
	if (qdcount == 0 || qdcount > 8)
		return 0;

	uint32_t off = 12;
	uint16_t out_len = 0;
	for (uint32_t labels = 0; labels < 16 && off < len; labels++) {
		uint8_t llen = p[off++];
		if (llen == 0) {
			if (off + 2 <= len && qtype_out)
				*qtype_out = rd_be16(p + off);
			out[out_len] = 0;
			return out_len;
		}
		if ((llen & 0xc0) || llen > 63 || off + llen > len)
			return 0;
		if (out_len > 0 && (uint32_t)out_len + 1U < cap)
			out[out_len++] = '.';
		for (uint32_t i = 0; i < llen; i++) {
			uint8_t c = p[off++];
			if ((uint32_t)out_len + 1U < cap)
				out[out_len++] = is_ascii_host_char(c) ?
						 (char)ascii_lower(c) : '?';
		}
	}
	return 0;
}

/* ---------- L2/L3/L4 + L7 Packet Decoder ---------- */

static void capture_payload_head(struct parsed_pkt *out, const volatile uint8_t *payload,
				 uint32_t length)
{
	if (length > sizeof(out->payload_head))
		length = sizeof(out->payload_head);
	out->payload_head_len = (uint8_t)length;
	for (uint32_t index = 0; index < length; index++)
		out->payload_head[index] = payload[index];
}

static __attribute__((noinline)) int parse_packet(const volatile uint8_t *pkt, uint32_t len,
			struct parsed_pkt *out)
{
	uint32_t off = 12;
	uint16_t etype;

	out->ip_ver = 0;
	out->proto_l4 = 0;
	out->l7_type = NPU_AUDIT_L7_NONE;
	out->src_port = 0;
	out->dst_port = 0;
	out->aux_u16 = 0;
	out->host_len = 0;
	out->target_len = 0;
	out->flags = 0;
	out->payload_head_len = 0;
	out->host[0] = 0;
	for (uint32_t i = 0; i < 4; i++) {
		out->src_ip[i] = 0;
		out->dst_ip[i] = 0;
	}

	if (len < 34)
		return 0;

	etype = rd_be16(pkt + off);
	/* Skip optional 4-byte MTK DSA special tag (eth0 switch port) */
	if (etype != 0x0800 && etype != 0x86dd &&
	    etype != 0x8100 && etype != 0x88a8 && etype != 0x8864) {
		if (off + 6 <= len) {
			uint16_t next_et = rd_be16(pkt + off + 4);
			if (next_et == 0x0800 || next_et == 0x86dd ||
			    next_et == 0x8100 || next_et == 0x88a8 ||
			    next_et == 0x8864) {
				off += 4;
				etype = next_et;
			}
		}
	}

	/* Skip up to 2 VLAN tags */
	for (uint32_t v = 0; v < 2 && (etype == 0x8100 || etype == 0x88a8); v++) {
		off += 4;
		if (off + 2 > len)
			return 0;
		etype = rd_be16(pkt + off);
	}
	off += 2;

	/* Skip PPPoE session header (8 bytes) */
	if (etype == 0x8864) {
		if (off + 8 > len)
			return 0;
		uint16_t ppp_proto = rd_be16(pkt + off + 6);
		off += 8;
		if (ppp_proto == 0x0021)
			etype = 0x0800;
		else if (ppp_proto == 0x0057)
			etype = 0x86dd;
		else
			return 0;
	}

	uint32_t l4_off = 0, l3_end = len;
	if (etype == 0x0800) {
		if (off + 20 > len)
			return 0;
		if ((pkt[off] >> 4) != 4)
			return 0;
		uint32_t ihl = (uint32_t)(pkt[off] & 0x0f) * 4U;
		if (ihl < 20 || off + ihl > len)
			return 0;
		uint32_t tot_len = rd_be16(pkt + off + 2);
		if (tot_len >= ihl && off + tot_len <= len)
			l3_end = off + tot_len;
		out->ip_ver = 4;
		out->proto_l4 = pkt[off + 9];
		out->src_ip[0] = rd_be32(pkt + off + 12);
		out->dst_ip[0] = rd_be32(pkt + off + 16);
		if (rd_be16(pkt + off + 6) & 0x1fffU)
			return 1;
		l4_off = off + ihl;
	} else if (etype == 0x86dd) {
		if (off + 40 > len)
			return 0;
		if ((pkt[off] >> 4) != 6)
			return 0;
		uint32_t plen = rd_be16(pkt + off + 4);
		if (off + 40 + plen <= len)
			l3_end = off + 40 + plen;
		out->ip_ver = 6;
		out->proto_l4 = pkt[off + 6];
		for (uint32_t i = 0; i < 4; i++) {
			out->src_ip[i] = rd_be32(pkt + off + 8 + i * 4);
			out->dst_ip[i] = rd_be32(pkt + off + 24 + i * 4);
		}
		l4_off = off + 40;
	} else {
		return 0;
	}

	uint32_t app_off = 0, app_len = 0;
	if (out->proto_l4 == 6) {
		if (l4_off + 20 > l3_end)
			return 1;
		out->src_port = rd_be16(pkt + l4_off);
		out->dst_port = rd_be16(pkt + l4_off + 2);
		uint32_t doff = (uint32_t)(pkt[l4_off + 12] >> 4) * 4U;
		if (doff < 20 || l4_off + doff > l3_end)
			return 1;
		app_off = l4_off + doff;
		app_len = l3_end - app_off;
		if (app_len > 0) {
			capture_payload_head(out, pkt + app_off, app_len);
			uint16_t n = parse_tls_sni(pkt + app_off, app_len,
						   out->host, sizeof(out->host));
			if (n > 0) {
				out->l7_type = NPU_AUDIT_L7_TLS_SNI;
				out->host_len = n;
				return 1;
			}
			uint16_t target_off = 0;
			n = parse_http_host(pkt + app_off, app_len,
					    out->host, sizeof(out->host), &target_off, &out->target_len);
			if (n > 0 || out->target_len) {
				out->l7_type = NPU_AUDIT_L7_HTTP_HOST;
				out->host_len = n;
				out->target_off = (uint16_t)(app_off + target_off);
				return 1;
			}
		}
	} else if (out->proto_l4 == 17) {
		if (l4_off + 8 > l3_end)
			return 1;
		out->src_port = rd_be16(pkt + l4_off);
		out->dst_port = rd_be16(pkt + l4_off + 2);
		uint32_t ulen = rd_be16(pkt + l4_off + 4);
		if (ulen >= 8 && l4_off + ulen <= l3_end)
			app_len = ulen - 8;
		else
			app_len = l3_end - (l4_off + 8);
		app_off = l4_off + 8;
		if (app_len > 0) {
			capture_payload_head(out, pkt + app_off, app_len);
			if (out->dst_port == 53 || out->src_port == 53) {
				uint16_t qtype = 0;
				uint16_t n = parse_dns_qname(pkt + app_off, app_len,
							     out->host, sizeof(out->host),
							     &qtype);
				if (n > 0) {
					out->l7_type = NPU_AUDIT_L7_DNS_QUERY;
					out->aux_u16 = qtype;
					out->host_len = n;
					return 1;
				}
			}
			if (out->dst_port == 443 || out->dst_port == 8443) {
				uint16_t qver = 0;
				uint16_t n = parse_quic_initial_sni(pkt + app_off, app_len,
						out->host, sizeof(out->host), &qver, &out->flags);
				if (n > 0) {
					out->l7_type = (out->flags & NPU_AUDIT_L7_FLAG_SNI_DECRYPTED) ?
						NPU_AUDIT_L7_QUIC_SNI : NPU_AUDIT_L7_QUIC_INIT;
					out->aux_u16 = qver;
					out->host_len = n;
					return 1;
				}
			}
		}
	}

	return 1;
}

/* ---------- Core 5: PPE FOE DPI Auto-Clear with Peterson Lock ---------- */

/* ---------- Pure-text SQM Helpers (unit-testable on host) ---------- */

static uint32_t sqm_meter_rate_encode(uint32_t rate_kbps, uint32_t fast_tick_us)
{
	if (!rate_kbps || !fast_tick_us)
		return 0U;
	uint32_t q = rate_kbps / 125U;
	uint32_t r = rate_kbps % 125U;
	uint32_t raw = q * fast_tick_us + (r * fast_tick_us) / 125U;
	if (raw == 0U)
		raw = 1U;
	if (raw > 0x00ffffffU)
		raw = 0x00ffffffU;
	return raw;
}

static uint32_t sqm_meter_bucket_exp(uint32_t bucket_kib)
{
	if (bucket_kib < 4U)
		bucket_kib = 4U;
	uint32_t burst = bucket_kib << 10;
	uint32_t v = burst - 1U;
	uint32_t fls = 0U;
	while (v) {
		v >>= 1;
		fls++;
	}
	uint32_t exp = fls > 10U ? (fls - 10U) : 2U;
	if (exp < 2U)
		exp = 2U;
	if (exp > 17U)
		exp = 17U;
	return exp;
}

static inline uint32_t sqm_bucket_exp_for_rate(uint32_t rate_kbps, uint32_t bucket_kib)
{
	uint32_t bucket = bucket_kib ? bucket_kib : 128U;
	if (rate_kbps < 50000U) {
		uint32_t cap = rate_kbps / 400U;
		if (cap < 16U)
			cap = 16U;
		if (bucket > cap)
			bucket = cap;
	} else if (rate_kbps > 64000U) {
		uint32_t minimum = rate_kbps / 500U;
		if (minimum > 4096U)
			minimum = 4096U;
		if (bucket < minimum)
			bucket = minimum;
	}
	return sqm_meter_bucket_exp(bucket);
}

static uint32_t sqm_compute_word10(uint32_t old_w10, uint32_t pse_port,
				   uint32_t wan_pse_port, uint32_t wan_chan_ov,
				   uint32_t dl_kbps, uint8_t sqm_class,
				   int policy, uint32_t *wed_skipped)
{
	uint32_t w10 = old_w10 & ~(AIROHA_FOE_QID_MASK | AIROHA_FOE_SHAPER_MASK);
	uint32_t qid = sqm_class & 7U;
	uint32_t shaper = NPU_SQM_METER_NONE;
	uint32_t is_ul = (wan_pse_port != 0U && pse_port == wan_pse_port) ? 1U : 0U;

	if (pse_port == FE_PSE_PORT_GDM3) {
		/* Wi-Fi WED v1 requires FOE QID == 0 and preserves WED channel */
		if (qid != 0U && wed_skipped)
			(*wed_skipped)++;
		qid = 0U;
	} else if (is_ul && wan_chan_ov > 0U && wan_chan_ov <= 32U) {
		w10 = (w10 & ~AIROHA_FOE_CHAN_MASK) |
		      (((wan_chan_ov - 1U) & 0x1fU) << AIROHA_FOE_CHAN_SHIFT);
	}

	if (sqm_class == NPU_SQM_CLASS_BULK)
		shaper = is_ul ? NPU_SQM_METER_UL_BULK : NPU_SQM_METER_DL_BULK;
	else if (sqm_class == NPU_SQM_CLASS_BT)
		shaper = is_ul ? NPU_SQM_METER_UL_BT : NPU_SQM_METER_DL_BT;
	else if (pse_port == FE_PSE_PORT_GDM3 && sqm_class < NPU_SQM_CLASS_Q0 && dl_kbps > 0U)
		/* A new unclassified download uses the default ceiling until it
		 * ages into Bulk. Keep classified Q3 replies out of that bucket. */
		shaper = policy && sqm_class == NPU_SQM_CLASS_Q3 ?
			NPU_SQM_METER_DL_POLICY_Q3 : NPU_SQM_METER_DL_CEIL;

	w10 |= (qid << AIROHA_FOE_QID_SHIFT) | (shaper << AIROHA_FOE_SHAPER_SHIFT);
	return w10;
}

static inline uint32_t sqm_binding_word10(uint32_t data, uint32_t ib1, uint32_t ib2,
				   uint32_t wan, uint32_t override, uint32_t dl_kbps,
				   uint8_t cls, int policy, uint32_t *wed_skipped)
{
	volatile const struct npu_sqm_cfg *cfg = (void *)(NPU_AUDIT_SHM_UNCACHED + NPU_AUDIT_OFF_SQM_CFG);
	uint32_t pse = (ib2 >> 5) & 0xfU;
	uint32_t w10 = sqm_compute_word10(data, pse, wan, override, dl_kbps, cls, policy, wed_skipped);
	uint32_t chan = (w10 & AIROHA_FOE_CHAN_MASK) >> AIROHA_FOE_CHAN_SHIFT;

	if (sqm_wifi_download(ib1, pse, chan, cls, policy) && ifc_plain_binding(ib1, ib2, data)) {
		volatile const struct npu_sqm_stats *stats = (void *)(NPU_AUDIT_SHM_UNCACHED + NPU_AUDIT_OFF_SQM_STATS);
		uint32_t gen = stats->wifi_download_gen;

		if (gen && gen == cfg->gen && cfg->enabled && !stats->game_active && !stats->meter_pending)
			return (w10 & ~AIROHA_FOE_SHAPER_MASK) | (NPU_SQM_METER_DL_CEIL << AIROHA_FOE_SHAPER_SHIFT);
	}
	if (pse == FE_PSE_PORT_GDM3 && chan == 8U && wan == 1U && dl_kbps && !policy &&
	    (cls == NPU_SQM_CLASS_Q3 || cls == NPU_SQM_CLASS_BULK) &&
	    !(ib1 & ((7U << 25) | (1U << 30))) && ifc_plain_binding(ib1, ib2, data) &&
	    cfg->wed_ch8_kbps && cfg->wan_bank == 0U)
		return (w10 & ~AIROHA_FOE_SHAPER_MASK) | (NPU_SQM_METER_WED_CH8 << AIROHA_FOE_SHAPER_SHIFT);
	if (ifc_plain_binding(ib1, ib2, data) && sqm_tcp_shaped(cfg, !policy, ib1, cls, pse, chan))
		w10 = (w10 & ~AIROHA_FOE_SHAPER_MASK) | (NPU_SQM_METER_NONE << AIROHA_FOE_SHAPER_SHIFT);
	return w10;
}

static uint32_t sqm_restore_word10(uint32_t old_w10, uint32_t pse_port,
				   uint32_t wan_pse_port, uint32_t wan_chan_ov,
				   uint32_t wan_chan_orig)
{
	uint32_t w10 = old_w10 & ~(AIROHA_FOE_QID_MASK | AIROHA_FOE_SHAPER_MASK);
	if (wan_chan_ov > 0U && wan_pse_port != 0U && pse_port == wan_pse_port) {
		w10 = (w10 & ~AIROHA_FOE_CHAN_MASK) |
		      ((wan_chan_orig & 0x1fU) << AIROHA_FOE_CHAN_SHIFT);
	}
	return w10 | (NPU_SQM_METER_NONE << AIROHA_FOE_SHAPER_SHIFT);
}

static void sqm_normalize_key_v4(uint32_t sip, uint16_t sport,
				 uint32_t dip, uint16_t dport,
				 uint32_t *ip_lo, uint32_t *ip_hi,
				 uint16_t *p_lo, uint16_t *p_hi)
{
	if (sip < dip || (sip == dip && sport <= dport)) {
		*ip_lo = sip;
		*ip_hi = dip;
		*p_lo = sport;
		*p_hi = dport;
	} else {
		*ip_lo = dip;
		*ip_hi = sip;
		*p_lo = dport;
		*p_hi = sport;
	}
}

static uint32_t sqm_pol_hash(uint32_t ip_lo, uint32_t ip_hi,
			     uint16_t p_lo, uint16_t p_hi, uint8_t proto)
{
	uint32_t h = ip_lo ^ (ip_hi * 2654435761U);
	h ^= ((uint32_t)p_lo << 16) | (uint32_t)p_hi;
	h ^= (uint32_t)proto * 2246822519U;
	h ^= h >> 16;
	h *= 0x7feb352dU;
	h ^= h >> 15;
	return h & (NPU_SQM_FLOW_POL_CAP - 1U);
}

static uint8_t sqm_port_baseline_class(uint16_t sport, uint16_t dport, uint8_t proto)
{
	(void)proto;
	if (sport == 53U || dport == 53U)
		return NPU_SQM_CLASS_Q0;
	if (sport == 123U || dport == 123U || sport == 22U || dport == 22U)
		return NPU_SQM_CLASS_Q1;
	return NPU_SQM_CLASS_INHERIT;
}

static inline void sqm_pol_fence(void)
{
#ifndef NPU_AUDIT_HOST_TEST
	mem_fence();
#endif
}

static void sqm_pol_upsert(volatile struct npu_sqm_flow_pol *table,
			   uint32_t ip_lo, uint32_t ip_hi,
			   uint16_t p_lo, uint16_t p_hi,
			   uint8_t proto, uint8_t ip_ver,
			   uint8_t sqm_class, uint8_t flags,
			   uint16_t app_idx, uint16_t cat_idx,
			   uint32_t foe_hash, uint32_t ts_ms)
{
	uint32_t base = sqm_pol_hash(ip_lo, ip_hi, p_lo, p_hi, proto);
	uint32_t chosen = base;
	uint32_t oldest_age = 0U;

	for (uint32_t probe = 0; probe < 4U; probe++) {
		uint32_t idx = (base + probe) & (NPU_SQM_FLOW_POL_CAP - 1U);
		volatile struct npu_sqm_flow_pol *e = &table[idx];
		if ((e->flags & NPU_SQM_POL_VALID) &&
		    e->ip_lo == ip_lo && e->ip_hi == ip_hi &&
		    e->port_lo == p_lo && e->port_hi == p_hi &&
		    e->proto == proto && e->ip_ver == ip_ver) {
			chosen = idx;
			break;
		}
		/* Keep searching for the same key past a retired collision. */
		if (!(e->flags & NPU_SQM_POL_VALID) || e->retired_seq == e->seq) {
			if (oldest_age != ~0U)
				chosen = idx;
			oldest_age = ~0U;
			continue;
		}
		uint32_t age = ts_ms - e->ts_ms;
		if (probe == 0U || age > oldest_age) {
			oldest_age = age;
			chosen = idx;
		}
	}

	volatile struct npu_sqm_flow_pol *slot = &table[chosen];
	uint32_t next_seq = (slot->seq + 1U) | 1U;
	if (next_seq == ~0U)
		next_seq = 1U;
	if (next_seq + 1U == slot->retired_seq)
		next_seq = next_seq == 0xfffffffdU ? 1U : next_seq + 2U;
	slot->seq = next_seq;
	sqm_pol_fence();
	slot->ip_lo = ip_lo;
	slot->ip_hi = ip_hi;
	slot->port_lo = p_lo;
	slot->port_hi = p_hi;
	slot->proto = proto;
	slot->ip_ver = ip_ver;
	slot->sqm_class = sqm_class;
	slot->flags = (uint8_t)(flags | NPU_SQM_POL_VALID);
	slot->ts_ms = ts_ms;
	slot->app_idx = app_idx;
	slot->cat_idx = cat_idx;
	slot->foe_hash_fwd = foe_hash;
	sqm_pol_fence();
	slot->seq = next_seq + 1U;
}

static int sqm_pol_match(const volatile struct npu_sqm_flow_pol *table,
			  uint32_t ip_lo, uint32_t ip_hi,
			  uint16_t p_lo, uint16_t p_hi,
			  uint8_t proto, uint8_t ip_ver,
			  uint32_t now_ms, uint8_t *out_class, int *expired_game)
{
	uint32_t base = sqm_pol_hash(ip_lo, ip_hi, p_lo, p_hi, proto);

	for (uint32_t probe = 0; probe < 4U; probe++) {
		uint32_t idx = (base + probe) & (NPU_SQM_FLOW_POL_CAP - 1U);
		const volatile struct npu_sqm_flow_pol *e = &table[idx];
		uint32_t s1 = e->seq;
		if (!s1 || (s1 & 1U))
			continue;
		sqm_pol_fence();
		if (!(e->flags & NPU_SQM_POL_VALID))
			continue;
		if (e->ip_lo == ip_lo && e->ip_hi == ip_hi &&
		    e->port_lo == p_lo && e->port_hi == p_hi &&
		    e->proto == proto && e->ip_ver == ip_ver) {
			uint8_t cls = e->sqm_class;
			uint32_t ts = e->ts_ms;
			sqm_pol_fence();
			if (e->retired_seq == s1 || e->seq != s1)
				continue;
			if ((uint32_t)(now_ms - ts) > 300000U) {
				if (expired_game && cls == NPU_SQM_CLASS_GAME)
					*expired_game = 1;
				return 0;
			}
			*out_class = cls;
			return 1;
		}
	}
	return 0;
}

static int sqm_pol_lookup(const volatile struct npu_sqm_flow_pol *table,
			  uint32_t ip_lo, uint32_t ip_hi,
			  uint16_t p_lo, uint16_t p_hi,
			  uint8_t proto, uint8_t ip_ver,
			  uint32_t now_ms, uint8_t *out_class)
{
	return sqm_pol_match(table, ip_lo, ip_hi, p_lo, p_hi, proto, ip_ver, now_ms, out_class, 0);
}

static inline int sqm_udp_activity(volatile struct npu_udp_ring *ring,
				  const volatile struct npu_sqm_flow_pol *table,
				  uint32_t gen, uint32_t now_ms, uint32_t policy_ms)
{
	uint32_t tail = ring->tail, head = ring->head;
	int game = 0;

	sqm_pol_fence();
	if (gen != ring->gen || head - tail > NPU_UDP_ACTIVITY_CAP)
		tail = head;
	for (; tail != head; tail++) {
		const volatile struct npu_udp_activity *row = &ring->rows[tail % NPU_UDP_ACTIVITY_CAP];
		uint32_t lo, hi;
		uint16_t sport, dport;
		uint8_t cls;

		if (!gen || row->gen != gen || now_ms - row->tick > 250U)
			continue;
		sqm_normalize_key_v4(row->src, row->ports >> 16, row->dst, (uint16_t)row->ports,
				     &lo, &hi, &sport, &dport);
		if (sqm_pol_lookup(table, lo, hi, sport, dport, 17U, 4U, policy_ms, &cls) &&
		    cls == NPU_SQM_CLASS_GAME) {
			game = 1;
			break;
		}
	}
	sqm_pol_fence();
	ring->tail = head;
	ring->tick = now_ms;
	sqm_pol_fence();
	ring->gen = gen;
	return game;
}

static void sqm_eval_dynamic_rates(const struct npu_sqm_cfg *cfg,
				   uint32_t game_active,
				   uint32_t wan_rx_kbps, uint32_t wan_tx_kbps,
				   uint32_t lmgr_free_q0, uint32_t lmgr_free_q1,
				   uint32_t now_ms, uint32_t *hold_windows,
				   uint32_t *dl_bulk, uint32_t *dl_bt,
				   uint32_t *ul_bulk, uint32_t *ul_bt,
				   uint32_t *mode_out, uint32_t *reason_out)
{
	uint32_t bulk_idle = cfg->bulk_pct_idle ? cfg->bulk_pct_idle : 95U;
	uint32_t bulk_game = cfg->bulk_pct_game ? cfg->bulk_pct_game : 60U;
	uint32_t bt_idle = cfg->bt_pct_idle ? cfg->bt_pct_idle : 70U;
	uint32_t bt_game = cfg->bt_pct_game ? cfg->bt_pct_game : 25U;
	if (bulk_idle > 100U) bulk_idle = 100U;
	if (bulk_game > bulk_idle) bulk_game = bulk_idle;
	if (bt_idle > 100U) bt_idle = 100U;
	if (bt_game > bt_idle) bt_game = bt_idle;

	int rtt_spike = 0;
	if ((cfg->flags & NPU_SQM_FLAG_RTT_PROBE) &&
	    cfg->rtt_ms > 0U && cfg->rtt_base_ms > 0U) {
		uint32_t thresh = cfg->rtt_thresh_ms ? cfg->rtt_thresh_ms : 15U;
		if ((cfg->rtt_ts_ms == 0U || (uint32_t)(now_ms - cfg->rtt_ts_ms) < 5000U) &&
		    cfg->rtt_ms > cfg->rtt_base_ms + thresh)
			rtt_spike = 1;
	}

	int high_load = 0;
	if ((cfg->dl_kbps > 0U && wan_rx_kbps >= cfg->dl_kbps - cfg->dl_kbps / 4U) ||
	    (cfg->ul_kbps > 0U && wan_tx_kbps >= cfg->ul_kbps - cfg->ul_kbps / 4U) ||
	    (lmgr_free_q0 > 0U && lmgr_free_q0 < 512U) ||
	    (lmgr_free_q1 > 0U && lmgr_free_q1 < 512U))
		high_load = 1;

	/* An isolated 100 ms dip can otherwise move every aged flow back
	 * into the default queue and the shared WED ceiling. Require three
	 * quiet samples to release age pressure. Keep IFC gates independent.
	 */
	if (!cfg->auto_demote_en || game_active || rtt_spike)
		*hold_windows = 0U;
	else if (high_load)
		*hold_windows = 2U;
	else if (*hold_windows) {
		(*hold_windows)--;
		high_load = 1;
	}

	uint32_t bulk_pct, bt_pct, mode, reason;
	if (game_active) {
		mode = NPU_SQM_MODE_GAME;
		reason = NPU_SQM_REASON_GAME_ACTIVE;
		bulk_pct = bulk_game;
		bt_pct = bt_game;
	} else if (rtt_spike) {
		mode = NPU_SQM_MODE_RTT;
		reason = NPU_SQM_REASON_RTT_SPIKE;
		bulk_pct = bulk_game;
		bt_pct = bt_game;
	} else if (high_load) {
		mode = NPU_SQM_MODE_CONGESTION;
		reason = NPU_SQM_REASON_HIGH_LOAD;
		bulk_pct = (bulk_idle + bulk_game) / 2U;
		bt_pct = (bt_idle + bt_game) / 2U;
	} else {
		mode = NPU_SQM_MODE_IDLE;
		reason = NPU_SQM_REASON_IDLE_RECOVER;
		bulk_pct = bulk_idle;
		bt_pct = bt_idle;
	}

	if (cfg->dl_kbps > 0U) {
		uint32_t b = (cfg->dl_kbps / 100U) * bulk_pct + ((cfg->dl_kbps % 100U) * bulk_pct) / 100U;
		uint32_t p = (cfg->dl_kbps / 100U) * bt_pct + ((cfg->dl_kbps % 100U) * bt_pct) / 100U;
		*dl_bulk = b < 1000U ? 1000U : b;
		*dl_bt = p < 500U ? 500U : p;
	} else {
		*dl_bulk = 0U;
		*dl_bt = 0U;
	}

	if (cfg->ul_kbps > 0U) {
		uint32_t b = (cfg->ul_kbps / 100U) * bulk_pct + ((cfg->ul_kbps % 100U) * bulk_pct) / 100U;
		uint32_t p = (cfg->ul_kbps / 100U) * bt_pct + ((cfg->ul_kbps % 100U) * bt_pct) / 100U;
		*ul_bulk = b < 1000U ? 1000U : b;
		*ul_bt = p < 500U ? 500U : p;
	} else {
		*ul_bulk = 0U;
		*ul_bt = 0U;
	}

	*mode_out = mode;
	*reason_out = reason;
}

static uint32_t sqm_ramp_rate(uint32_t cur, uint32_t target)
{
	if (target == 0U || cur == 0U || target <= cur)
		return target;
	uint32_t step = target / 6U;
	if (step < 1000U)
		step = 1000U;
	if (cur + step >= target)
		return target;
	return cur + step;
}

/* Same 15-bit, one-second clock as airoha_ppe_get_entry_idle_time(). */
static inline uint32_t sqm_game_age(uint32_t now, uint32_t ib1)
{
	return (now - ib1) & 0x7fffU;
}

#ifndef NPU_AUDIT_HOST_TEST
static int foe_bakery_acquire(volatile struct npu_audit_bakery_lock *b, uint32_t id)
{
	uint32_t start = rd_mcycle();

	b->choosing[id] = 1U;
	mem_fence();
	uint32_t max_t = 0U;
	for (uint32_t j = 0; j < 3U; j++) {
		uint32_t t = b->ticket[j];
		if (t > max_t)
			max_t = t;
	}
	uint32_t my_t = max_t + 1U;
	if (my_t == 0U)
		my_t = 1U;
	b->ticket[id] = my_t;
	mem_fence();
	b->choosing[id] = 0U;
	mem_fence();

	for (uint32_t j = 0; j < 3U; j++) {
		if (j == id)
			continue;
		while (b->choosing[j]) {
			if ((uint32_t)(rd_mcycle() - start) > 200U * NPU_CYCLES_PER_US) {
				b->ticket[id] = 0U;
				mem_fence();
				return 0;
			}
		}
		for (;;) {
			uint32_t tj = b->ticket[j];
			if (tj == 0U || tj > my_t || (tj == my_t && j > id))
				break;
			if ((uint32_t)(rd_mcycle() - start) > 200U * NPU_CYCLES_PER_US) {
				b->ticket[id] = 0U;
				mem_fence();
				return 0;
			}
		}
	}
	mem_fence();
	return 1;
}

static void foe_bakery_release(volatile struct npu_audit_bakery_lock *b, uint32_t id)
{
	mem_fence();
	b->ticket[id] = 0U;
	mem_fence();
}

static int sram_lock_acquire(volatile struct npu_audit_sram_lock *lock)
{
	uint32_t start = rd_mcycle();

	lock->npu_want = 1;
	mem_fence();
	lock->turn = 0;
	mem_fence();

	while (lock->arm_want && lock->turn == 0) {
		if ((uint32_t)(rd_mcycle() - start) > 500U * NPU_CYCLES_PER_US) {
			lock->npu_want = 0;
			mem_fence();
			return 0;
		}
	}
	return 1;
}

static void sram_lock_release(volatile struct npu_audit_sram_lock *lock)
{
	mem_fence();
	lock->npu_want = 0;
	mem_fence();
}

static int ppe_ram_wait(uint32_t ctrl_reg)
{
	for (uint32_t i = 0; i < 4000; i++) {
		if (rd32(ctrl_reg) & 0x80000000U)
			return 1;
	}
	return 0;
}

/* The CPU shadow can be older than the live SRAM timestamp. Read only
 * the matched IPv4 UDP game tuples, under both existing access locks.
 * An unavailable sample retains protection for this sweep. */
static uint32_t sqm_game_udp_age(uint32_t idx, uint32_t ib1, uint32_t sip,
				 uint32_t dip, uint32_t ports, uint32_t *budget,
				 volatile struct npu_audit_sram_lock *lock)
{
	volatile struct npu_audit_bakery_lock *bakery =
		(volatile void *)(NPU_AUDIT_SHM_UNCACHED + NPU_AUDIT_OFF_FOE_LOCK);
	uint32_t ppe = idx < 8192U ? PPE1_BASE : PPE2_BASE;
	uint32_t ctrl = ppe + PPE_RAM_CTRL_OFF, entry = ppe + PPE_RAM_ENTRY_OFF;
	uint32_t age = sqm_game_age(rd32(FE_BASE + FE_FOE_TS_OFF), ib1);

	if (!age || idx >= NPU_AUDIT_FOE_SRAM_MAX)
		return age;
	if (!*budget)
		return 0U;
	(*budget)--;
	if (!foe_bakery_acquire(bakery, 0U))
		return 0U;
	if (!sram_lock_acquire(lock)) {
		foe_bakery_release(bakery, 0U);
		return 0U;
	}
	age = 0U;
	wr32(ctrl, (idx << 8) | 1U);
	if (ppe_ram_wait(ctrl)) {
		uint32_t live = rd32(entry);
		if (((live >> 25) & 63U) == 48U && rd32(entry + 4U) == sip &&
		    rd32(entry + 8U) == dip && rd32(entry + 12U) == ports)
			age = sqm_game_age(rd32(FE_BASE + FE_FOE_TS_OFF), live);
		else
			age = 2U;
	}
	sram_lock_release(lock);
	foe_bakery_release(bakery, 0U);
	return age;
}

static int clear_foe_dpi_bit(uint32_t foe_hash, uint32_t foe_dram_base,
			     volatile struct npu_audit_sram_lock *lock,
			     volatile struct npu_audit_stats *stats)
{
	volatile struct npu_audit_bakery_lock *bakery =
		(volatile struct npu_audit_bakery_lock *)(NPU_AUDIT_SHM_UNCACHED + NPU_AUDIT_OFF_FOE_LOCK);

	if (foe_hash >= NPU_AUDIT_FOE_MAX)
		return 0;

	if (!foe_bakery_acquire(bakery, 1U)) {
		stats->dpi_clear_busy++;
		return 0;
	}

	if (foe_hash >= NPU_AUDIT_FOE_SRAM_MAX) {
		/* DRAM FOE entry: directly clear word[10] bit 7 */
		if (!foe_dram_base) {
			foe_bakery_release(bakery, 1U);
			return 0;
		}
		uint32_t entry_addr = phys_to_uncached(foe_dram_base + foe_hash * 80U);
		uint32_t ib1 = rd32(entry_addr);
		if (((ib1 >> 28) & 3U) != 2U) {
			foe_bakery_release(bakery, 1U);
			return 0;
		}
		uint32_t w10 = rd32(entry_addr + 40U);
		if (!(w10 & AIROHA_FOE_DPI_BIT)) {
			foe_bakery_release(bakery, 1U);
			return 1;
		}
		wr32(entry_addr + 40U, w10 & ~AIROHA_FOE_DPI_BIT);
		mem_fence();
		stats->dpi_clears_ok++;
		stats->dpi_clears_dram++;
		foe_bakery_release(bakery, 1U);
		return 1;
	}

	/* SRAM FOE entry: serialize against ARM64 ppe_lock via Peterson lock */
	if (!sram_lock_acquire(lock)) {
		stats->dpi_clear_busy++;
		foe_bakery_release(bakery, 1U);
		return 0;
	}

	uint32_t ppe_base = foe_hash < 8192U ? PPE1_BASE : PPE2_BASE;
	uint32_t ctrl_reg = ppe_base + PPE_RAM_CTRL_OFF;
	uint32_t entry_reg = ppe_base + PPE_RAM_ENTRY_OFF;
	uint32_t words[20];
	int cleared = 0;

	wr32(ctrl_reg, (foe_hash << 8) | 1U);
	if (ppe_ram_wait(ctrl_reg)) {
		for (uint32_t i = 0; i < 20; i++)
			words[i] = rd32(entry_reg + i * 4U);
		if (((words[0] >> 28) & 3U) == 2U) {
			if (words[10] & AIROHA_FOE_DPI_BIT) {
				words[10] &= ~AIROHA_FOE_DPI_BIT;
				for (uint32_t i = 0; i < 20; i++)
					wr32(entry_reg + i * 4U, words[i]);
				mem_fence();
				wr32(ctrl_reg, (foe_hash << 8) | 3U);
				if (ppe_ram_wait(ctrl_reg)) {
					cleared = 1;
					/* Keep coherent DRAM shadow aligned */
					if (foe_dram_base) {
						uint32_t sh = phys_to_uncached(foe_dram_base + foe_hash * 80U);
						wr32(sh + 40U, words[10]);
					}
					stats->dpi_clears_ok++;
					stats->dpi_clears_sram++;
				}
			} else {
				cleared = 1;
			}
		}
	}

	sram_lock_release(lock);
	foe_bakery_release(bakery, 1U);
	return cleared;
}

static int sqm_drain_policy(const uint32_t *words)
{
	volatile const struct npu_sqm_flow_pol *table = (void *)(NPU_AUDIT_SHM_UNCACHED + NPU_AUDIT_OFF_SQM_FLOW_POL);
	volatile const struct npu_audit_stats *stats = (void *)(NPU_AUDIT_SHM_UNCACHED + NPU_AUDIT_OFF_STATS);
	for (uint32_t offset = 1; offset <= 5; offset += 4) {
		uint32_t lo, hi, ports = words[offset + 2];
		uint16_t sport, dport;
		uint8_t cls;
		sqm_normalize_key_v4(words[offset], ports >> 16, words[offset + 1], ports,
				     &lo, &hi, &sport, &dport);
		if (sqm_pol_lookup(table, lo, hi, sport, dport, 6U, 4U, stats->uptime_ms, &cls))
			return 1;
	}
	return 0;
}

static int sqm_rewrite_foe(uint32_t foe_hash, uint32_t foe_dram_base,
			   volatile struct npu_audit_sram_lock *sram_lock,
			   uint32_t core_idx, uint32_t wan_pse_port,
			   uint32_t wan_chan_ov, uint32_t wan_chan_orig,
			   uint32_t dl_kbps, uint8_t sqm_class, int policy, int restore,
			   volatile struct npu_sqm_stats *sqm_stats,
			   volatile uint8_t *foe_mark, uint32_t exact_seq,
			   volatile struct npu_ifc_observer *exact_box,
			   const struct ifc_small_lease *drain)
{
	volatile struct npu_audit_bakery_lock *bakery =
		(volatile struct npu_audit_bakery_lock *)(NPU_AUDIT_SHM_UNCACHED + NPU_AUDIT_OFF_FOE_LOCK);

	if (foe_hash >= NPU_AUDIT_FOE_MAX || (exact_seq && foe_hash >= NPU_AUDIT_FOE_SRAM_MAX))
		return 0;
	if (!foe_bakery_acquire(bakery, core_idx)) {
		sqm_stats->foe_rewrite_fail++;
		return 0;
	}

	int ok = 0;
	if (foe_hash >= NPU_AUDIT_FOE_SRAM_MAX) {
		if (!foe_dram_base) {
			foe_bakery_release(bakery, core_idx);
			return 0;
		}
		uint32_t ea = phys_to_uncached(foe_dram_base + foe_hash * 80U);
		uint32_t ib1 = rd32(ea);
		if (((ib1 >> 28) & 3U) == 2U) {
			uint32_t ptype = (ib1 >> 25) & 7U;
			uint32_t ib2_off = (ptype == 0U || ptype == 1U || ptype == 3U) ? 16U : 44U;
			uint32_t ib2 = rd32(ea + ib2_off);
			uint32_t pse_port = (ib2 >> 5) & 0xfU;
			uint32_t old_w10 = rd32(ea + 40U);
			uint32_t wed_sk = 0U;
			uint32_t new_w10 = restore ?
				sqm_restore_word10(old_w10, pse_port, wan_pse_port, wan_chan_ov, wan_chan_orig) :
				sqm_binding_word10(old_w10, ib1, ib2, wan_pse_port, wan_chan_ov, dl_kbps, sqm_class, policy, &wed_sk);
			if (new_w10 != old_w10) {
				wr32(ea + 40U, new_w10);
				mem_fence();
				if (restore) {
					sqm_stats->foe_restored++;
				} else {
					sqm_stats->foe_rewrite_ok++;
					sqm_stats->class_rewrites[sqm_class & 7U]++;
					if (wed_sk)
						sqm_stats->wed_qid_skipped += wed_sk;
				}
			}
			if (restore)
				foe_mark[foe_hash] = 0U;
			else
				foe_mark[foe_hash] = (uint8_t)((foe_mark[foe_hash] & 0xf0U) | 0x08U | (sqm_class & 7U));
			ok = 1;
		}
		foe_bakery_release(bakery, core_idx);
		return ok;
	}

	if (!sram_lock_acquire(sram_lock)) {
		sqm_stats->foe_rewrite_fail++;
		foe_bakery_release(bakery, core_idx);
		return 0;
	}

	uint32_t ppe_base = foe_hash < 8192U ? PPE1_BASE : PPE2_BASE;
	uint32_t ctrl_reg = ppe_base + PPE_RAM_CTRL_OFF;
	uint32_t entry_reg = ppe_base + PPE_RAM_ENTRY_OFF;
	uint32_t words[20];

	wr32(ctrl_reg, (foe_hash << 8) | 1U);
	if (ppe_ram_wait(ctrl_reg)) {
		for (uint32_t i = 0; i < 20; i++)
			words[i] = rd32(entry_reg + i * 4U);
		if (((words[0] >> 28) & 3U) == 2U) {
			uint32_t ptype = (words[0] >> 25) & 7U;
			uint32_t ib2 = (ptype == 0U || ptype == 1U || ptype == 3U) ? words[4] : words[11];
			uint32_t pse_port = (ib2 >> 5) & 0xfU;
			if (exact_seq) {
				volatile struct npu_ifc_observer *b = exact_box;
				volatile const struct npu_sqm_cfg *cfg = (void *)(NPU_AUDIT_SHM_UNCACHED + NPU_AUDIT_OFF_SQM_CFG);
				if (!b || b->seq != exact_seq || b->ack != exact_seq ||
				    !ifc_key_valid(b, foe_hash, words[0], words[1], words[2], words[3],
						   words[10], ib2, wan_pse_port) ||
				    (drain ? (sqm_class != NPU_SQM_CLASS_Q2 || wan_pse_port != 1U ||
					      wan_chan_ov != cfg->wan_chan_override || sqm_drain_policy(words) ||
					      !ifc_drain_allowed(b, drain, exact_seq, cfg, sqm_stats, words[10], pse_port, policy))
					   : b->decision != BULK) || b->seq != exact_seq) {
					sram_lock_release(sram_lock);
					foe_bakery_release(bakery, core_idx);
					return 0;
				}
			}
			uint32_t old_w10 = words[10];
			uint32_t wed_sk = 0U;
			uint32_t new_w10 = restore ?
				sqm_restore_word10(old_w10, pse_port, wan_pse_port, wan_chan_ov, wan_chan_orig) :
				sqm_binding_word10(old_w10, words[0], ib2, wan_pse_port, wan_chan_ov, dl_kbps, sqm_class, policy, &wed_sk);
			if (new_w10 != old_w10) {
				words[10] = new_w10;
				for (uint32_t i = 0; i < 20; i++)
					wr32(entry_reg + i * 4U, words[i]);
				mem_fence();
				wr32(ctrl_reg, (foe_hash << 8) | 3U);
				if (ppe_ram_wait(ctrl_reg)) {
					if (foe_dram_base) {
						uint32_t sh = phys_to_uncached(foe_dram_base + foe_hash * 80U);
						wr32(sh + 40U, words[10]);
					}
					if (restore) {
						sqm_stats->foe_restored++;
					} else {
						sqm_stats->foe_rewrite_ok++;
						sqm_stats->class_rewrites[sqm_class & 7U]++;
						if (wed_sk)
							sqm_stats->wed_qid_skipped += wed_sk;
					}
					ok = 1;
				} else {
					sqm_stats->foe_rewrite_fail++;
				}
			} else {
				ok = 1;
			}
			if (ok) {
				if (restore)
					foe_mark[foe_hash] = 0U;
				else
					foe_mark[foe_hash] = (uint8_t)((foe_mark[foe_hash] & 0xf0U) | 0x08U | (sqm_class & 7U));
			}
		}
	} else {
		sqm_stats->foe_rewrite_fail++;
	}

	sram_lock_release(sram_lock);
	foe_bakery_release(bakery, core_idx);
	return ok;
}

static int qdma_rl_wait(uint32_t qdma_base)
{
	for (uint32_t i = 0; i < 4000U; i++) {
		if (rd32(qdma_base + QDMA_INGRESS_TRTCM_PAR) & 0x40000000U)
			return 1;
	}
	return 0;
}

static int qdma_rl_read(uint32_t qdma_base, uint32_t meter_id, uint32_t ptype,
			uint32_t *lo, uint32_t *hi)
{
	uint32_t cmd = ((ptype & 3U) << 28) | ((meter_id & 0xffU) << 16);
	mem_fence();
	wr32(qdma_base + QDMA_INGRESS_TRTCM_PAR, cmd);
	if (!qdma_rl_wait(qdma_base))
		return 0;
	*lo = rd32(qdma_base + QDMA_INGRESS_TRTCM_LO);
	if (hi)
		*hi = rd32(qdma_base + QDMA_INGRESS_TRTCM_HI);
	return 1;
}

static int qdma_rl_write_verify(uint32_t qdma_base, uint32_t meter_id,
				uint32_t ptype, uint32_t lo, uint32_t hi,
				int verify)
{
	uint32_t cmd = 0x80000000U | ((ptype & 3U) << 28) | ((meter_id & 0xffU) << 16);
	uint32_t tries = verify ? 2U : 1U;

	for (uint32_t t = 0; t < tries; t++) {
		mem_fence();
		wr32(qdma_base + QDMA_INGRESS_TRTCM_LO, lo);
		wr32(qdma_base + QDMA_INGRESS_TRTCM_HI, hi);
		mem_fence();
		wr32(qdma_base + QDMA_INGRESS_TRTCM_PAR, cmd);
		if (!qdma_rl_wait(qdma_base))
			continue;
		if (!verify)
			return 1;
		uint32_t rlo = 0U, rhi = 0U;
		if (qdma_rl_read(qdma_base, meter_id, ptype, &rlo, &rhi) && rlo == lo)
			return 1;
	}
	return 0;
}

static int sqm_prog_meter(uint32_t qdma_base, uint32_t meter_id,
			  uint32_t rate_kbps, uint32_t bucket_kib,
			  volatile struct npu_audit_sram_lock *meter_lock,
			  volatile struct npu_sqm_stats *sqm_stats)
{
	if (!sram_lock_acquire(meter_lock)) {
		sqm_stats->meter_prog_fail++;
		return 0;
	}

	int ok = 1;
	if (rate_kbps == 0U) {
		ok &= qdma_rl_write_verify(qdma_base, meter_id, 0U, 0U, 0U, 1);
		ok &= qdma_rl_write_verify(qdma_base, meter_id, 1U, 0U, 0U, 0);
		ok &= qdma_rl_write_verify(qdma_base, meter_id, 2U, 0U, 0U, 0);
		ok &= qdma_rl_write_verify(qdma_base, meter_id, 3U, 0U, 0U, 0);
	} else {
		uint32_t cfg = rd32(qdma_base + QDMA_INGRESS_TRTCM_CFG);
		uint32_t fast_tick = cfg & 0xffffU;
		if (!fast_tick)
			fast_tick = 125U;
		uint32_t token_rate = sqm_meter_rate_encode(rate_kbps, fast_tick);
		uint32_t exp = meter_id == NPU_SQM_METER_WED_CH8 ? sqm_meter_bucket_exp(bucket_kib) :
			sqm_bucket_exp_for_rate(rate_kbps, bucket_kib);

		/* BIT(2) = TRTCM_METER_MODE (enabled, byte mode, fast tick) */
		ok &= qdma_rl_write_verify(qdma_base, meter_id, 0U, 4U, 0U, 1);
		ok &= qdma_rl_write_verify(qdma_base, meter_id, 1U, token_rate, 0U, 1);
		ok &= qdma_rl_write_verify(qdma_base, meter_id, 2U, exp, 0U, 1);

		/* Clamp/clear stale bucket balance after tightening rate or bucket */
		uint32_t bal_lo = 0U, bal_hi = 0U;
		if (qdma_rl_read(qdma_base, meter_id, 3U, &bal_lo, &bal_hi)) {
			int exceed = 0;
			if (exp < 16U) {
				uint32_t max_lo = 1U << (exp + 16U);
				if (bal_hi > 0U || bal_lo > max_lo)
					exceed = 1;
			} else {
				uint32_t max_hi = 1U << (exp - 16U);
				if (bal_hi > max_hi || (bal_hi == max_hi && bal_lo > 0U))
					exceed = 1;
			}
			if (exceed)
				qdma_rl_write_verify(qdma_base, meter_id, 3U, 0U, 0U, 0);
		}
	}

	sram_lock_release(meter_lock);
	if (ok)
		sqm_stats->meter_prog_ok++;
	else
		sqm_stats->meter_prog_fail++;
	return ok;
}

static void sqm_disable_all_meters(volatile struct npu_audit_sram_lock *meter_lock,
				   volatile struct npu_sqm_stats *sqm_stats)
{
	for (uint32_t id = NPU_SQM_METER_DL_BULK; id <= NPU_SQM_METER_DL_POLICY_Q3; id++) {
		sqm_prog_meter(QDMA0_BASE, id, 0U, 0U, meter_lock, sqm_stats);
		sqm_prog_meter(QDMA1_BASE, id, 0U, 0U, meter_lock, sqm_stats);
	}
	sqm_prog_meter(QDMA0_BASE, NPU_SQM_METER_WED_CH8, 0U, 0U, meter_lock, sqm_stats);
	sqm_stats->qdma0_bulk_kbps = 0U;
	sqm_stats->qdma0_bt_kbps = 0U;
	sqm_stats->qdma1_bulk_kbps = 0U;
	sqm_stats->qdma1_bt_kbps = 0U;
	sqm_stats->ul_bulk_kbps = 0U;
	sqm_stats->ul_bt_kbps = 0U;
}

static void sqm_restore_all_foe(uint32_t foe_dram_base,
				volatile struct npu_audit_sram_lock *sram_lock,
				uint32_t wan_pse_port, uint32_t wan_chan_ov,
				uint32_t wan_chan_orig,
				volatile struct npu_sqm_stats *sqm_stats,
				volatile uint8_t *foe_mark)
{
	for (uint32_t idx = 0; idx < NPU_AUDIT_FOE_MAX; idx++) {
		if (foe_mark[idx] & 0x08U)
			sqm_rewrite_foe(idx, foe_dram_base, sram_lock, 0U,
					wan_pse_port, wan_chan_ov, wan_chan_orig,
					0U, 0U, 0, 1, sqm_stats, foe_mark, 0, 0, 0);
		else if (foe_mark[idx])
			foe_mark[idx] = 0U;
	}
}

/* ---------- Core 5: Exclusive QDMA RX16 Polling & L7 DPI Engine ---------- */

static int init_rx16_ctx(struct rx16_ring_ctx *ctx, uint32_t qdma_base,
			 uint32_t expected_desc_phys, uint32_t expected_buf_phys,
			 uint32_t expected_ndesc)
{
	uint32_t base = rd32(qdma_base + RX16_RING_OFF);
	uint32_t size = rd32(qdma_base + RX16_RING_OFF + 4U) & 0xffffU;
	uint32_t cpu = rd32(qdma_base + RX16_RING_OFF + 8U) & 0xffffU;

	ctx->active = 0;
	if (base != expected_desc_phys || size != expected_ndesc || cpu >= expected_ndesc)
		return 0;

	/* Verify RX16 IRQ bits remain masked in all 4 IRQ banks */
	for (uint32_t bank = 0; bank < 4; bank++) {
		uint32_t irq_base = qdma_base + 0x740U + bank * 32U;
		uint32_t en2 = rd32(irq_base);
		uint32_t en3 = rd32(irq_base + 4U);
		if ((en2 & 0x00010001U) || (en3 & 0x00010000U))
			return 0;
	}

	ctx->qdma_base = qdma_base;
	ctx->desc_phys = expected_desc_phys;
	ctx->buf_phys = expected_buf_phys;
	ctx->ndesc = expected_ndesc;
	ctx->cpu_idx = cpu;
	ctx->tail_idx = (cpu + 1U) % expected_ndesc;
	ctx->active = 1;
	ctx->in_sg = 0;
	return 1;
}

static void emit_l7_event(volatile struct npu_audit_ring_meta *rings,
			  volatile struct npu_audit_l7_event *ev_ring,
			  uint32_t ts_ms, uint16_t qdma_id, uint16_t foe_hash,
			  uint8_t crsn, uint8_t sport, uint16_t pkt_len,
			  uint8_t dpi_cleared, const struct parsed_pkt *pkt,
			  const volatile uint8_t *buffer)
{
	uint32_t widx = rings->l7_write_idx;
	uint32_t slot_idx = widx % NPU_AUDIT_L7_CAP;
	volatile struct npu_audit_l7_event *ev = &ev_ring[slot_idx];

	if ((uint32_t)(widx - rings->l7_read_idx) >= NPU_AUDIT_L7_CAP)
		rings->l7_overflow++;

	ev->seq = 0;
	mem_fence();
	ev->ts_ms = ts_ms;
	ev->qdma_id = qdma_id;
	ev->foe_hash = foe_hash;
	ev->crsn = crsn;
	ev->sport = sport;
	ev->proto_l4 = pkt->proto_l4;
	ev->l7_type = pkt->l7_type;
	ev->pkt_len = pkt_len;
	ev->ip_ver = pkt->ip_ver;
	ev->dpi_cleared = dpi_cleared;
	ev->flags = pkt->flags | ((uint32_t)pkt->payload_head_len << NPU_AUDIT_L7_FLAG_PLEN_SHIFT);
	for (uint32_t i = 0; i < 4; i++) {
		ev->src_ip[i] = pkt->src_ip[i];
		ev->dst_ip[i] = pkt->dst_ip[i];
	}
	ev->src_port = pkt->src_port;
	ev->dst_port = pkt->dst_port;
	ev->aux_u16 = pkt->aux_u16;
	ev->host_len = pkt->host_len;
	for (uint32_t i = 0; i < sizeof(ev->host); i++)
		ev->host[i] = i < pkt->host_len ? pkt->host[i] : 0;
	for (uint32_t i = 0; i < sizeof(ev->payload_head); i++)
		ev->payload_head[i] = i < pkt->payload_head_len ? pkt->payload_head[i] : 0;
	if (pkt->l7_type == NPU_AUDIT_L7_HTTP_HOST) {
		volatile struct npu_audit_http_target *targets = (volatile void *)(NPU_AUDIT_SHM_UNCACHED + NPU_AUDIT_OFF_HTTP_TARGETS);
		volatile struct npu_audit_http_target *target = &targets[slot_idx];
		target->len = pkt->target_len;
		for (uint32_t index = 0; index < pkt->target_len; index++)
			target->text[index] = (char)buffer[pkt->target_off + index];
	}

	mem_fence();
	ev->seq = widx + 1U;
	mem_fence();
	rings->l7_write_idx = widx + 1U;
	mem_fence();
}

static __attribute__((noinline)) uint32_t poll_rx16_ring(struct rx16_ring_ctx *ctx, uint16_t qdma_id,
			       uint32_t ts_ms, uint32_t max_sample_pkts,
			       uint32_t foe_dram_base,
			       volatile struct npu_audit_sram_lock *lock,
			       volatile struct npu_audit_stats *stats,
			       volatile struct npu_audit_ring_meta *rings,
			       volatile struct npu_audit_l7_event *ev_ring,
			       volatile uint8_t *foe_pkt_cnt,
			       volatile uint16_t *foe_sig,
			       int draining)
{
	if (!ctx->active)
		return 0;

	volatile struct qdma_rx_desc *descs =
		(volatile struct qdma_rx_desc *)phys_to_uncached(ctx->desc_phys);
	uint32_t handled = 0;

	while (handled < 32U) {
		uint32_t tail = ctx->tail_idx;
		uint32_t ctrl = descs[tail].ctrl;
		if (!(ctrl & QDMA_DESC_DONE))
			break;

		uint32_t pkt_len = ctrl & 0xffffU;
		uint32_t msg1 = descs[tail].msg1;
		uint32_t addr = descs[tail].addr;
		uint32_t is_cont = ctx->in_sg;
		ctx->in_sg = (ctrl & QDMA_DESC_MORE) ? 1U : 0U;

		uint8_t crsn = (uint8_t)((msg1 >> 16) & 0x1fU);
		uint8_t sport = (uint8_t)((msg1 >> 21) & 0x1fU);
		uint16_t foe_hash = (uint16_t)(msg1 & 0xffffU);

		if (!is_cont)
			stats->rx16_pkts++;

		if (!draining && !is_cont && crsn == 0x1bU && addr >= ctx->buf_phys &&
		    addr < ctx->buf_phys + ctx->ndesc * NPU_AUDIT_RX_BUF_SIZE) {
			stats->rx16_crsn_dpi++;

			uint32_t scan_len = pkt_len;
			if (scan_len > NPU_AUDIT_RX_BUF_SIZE)
				scan_len = NPU_AUDIT_RX_BUF_SIZE;

			struct parsed_pkt pkt;
			const volatile uint8_t *buf =
				(const volatile uint8_t *)phys_to_uncached(addr);
			int parsed = parse_packet(buf, scan_len, &pkt);

			uint16_t sig = (uint16_t)((pkt.src_port ^ pkt.dst_port ^
						   (pkt.dst_ip[0] & 0xffffU)) | 1U);
			uint8_t state = 0;
			if (foe_hash < NPU_AUDIT_FOE_MAX) {
				if (foe_sig[foe_hash] != sig) {
					foe_sig[foe_hash] = sig;
					foe_pkt_cnt[foe_hash] = 0;
				}
				state = foe_pkt_cnt[foe_hash];
			}

			uint8_t cnt = state & NPU_AUDIT_MAX_SAMPLE_PKTS;
			uint8_t emitted = state & 0xc0U;
			if (cnt < NPU_AUDIT_MAX_SAMPLE_PKTS)
				cnt++;

			uint8_t cleared = 0;
			int should_clear = (pkt.l7_type != NPU_AUDIT_L7_NONE) ||
					   (cnt >= max_sample_pkts);
			if (should_clear && foe_hash < NPU_AUDIT_FOE_MAX)
				cleared = (uint8_t)clear_foe_dpi_bit(foe_hash,
								     foe_dram_base,
								     lock, stats);

			if (pkt.l7_type != NPU_AUDIT_L7_NONE) {
				if (pkt.l7_type == NPU_AUDIT_L7_TLS_SNI)
					stats->l7_tls++;
				else if (pkt.l7_type == NPU_AUDIT_L7_HTTP_HOST)
					stats->l7_http++;
				else if (pkt.l7_type == NPU_AUDIT_L7_DNS_QUERY)
					stats->l7_dns++;
				else if (pkt.l7_type == NPU_AUDIT_L7_QUIC_INIT ||
					 pkt.l7_type == NPU_AUDIT_L7_QUIC_SNI)
					stats->l7_quic++;
				if (!(emitted & 0x80U)) {
					emit_l7_event(rings, ev_ring, ts_ms, qdma_id,
						      foe_hash, crsn, sport,
							      (uint16_t)pkt_len, cleared, &pkt, buf);
					emitted |= 0x80U;
				}
			} else {
				stats->l7_other++;
				if (parsed && !emitted && pkt.payload_head_len) {
					pkt.l7_type = NPU_AUDIT_L7_SAMPLE;
					emit_l7_event(rings, ev_ring, ts_ms, qdma_id,
						      foe_hash, crsn, sport,
							      (uint16_t)pkt_len, cleared, &pkt, buf);
					emitted |= 0x40U;
				}
			}

			if (foe_hash < NPU_AUDIT_FOE_MAX)
				foe_pkt_cnt[foe_hash] = (uint8_t)(emitted | cnt);
		} else if (!is_cont) {
			stats->rx16_other++;
		}

		/* Sentinel-preserving recycle:
		 * - tail becomes the new empty sentinel
		 * - previous sentinel (cpu_idx) is re-armed for hardware DMA
		 * - RX_CPU_IDX advances to tail
		 */
		uint32_t old_cpu = ctx->cpu_idx;
		descs[tail].ctrl = 0;
		descs[tail].addr = 0;
		descs[tail].data = 0;
		descs[tail].msg0 = 0;
		descs[tail].msg1 = 0;
		descs[tail].msg2 = 0;
		descs[tail].msg3 = 0;

		descs[old_cpu].tcp_ts_reply = 0;
		descs[old_cpu].addr = ctx->buf_phys + old_cpu * NPU_AUDIT_RX_BUF_SIZE;
		descs[old_cpu].data = (old_cpu + 1U) % ctx->ndesc;
		descs[old_cpu].msg0 = 0;
		descs[old_cpu].msg1 = 0;
		descs[old_cpu].msg2 = 0;
		descs[old_cpu].msg3 = 0;
		mem_fence();
		descs[old_cpu].ctrl = NPU_AUDIT_RX_BUF_SIZE;
		mem_fence();

		wr32(ctx->qdma_base + RX16_RING_OFF + 8U, tail);
		ctx->cpu_idx = tail;
		ctx->tail_idx = (tail + 1U) % ctx->ndesc;
		handled++;
	}

	return handled;
}

static __attribute__((noinline)) void poll_prebind_ring(uint32_t ts_ms,
			      volatile struct npu_audit_stats *stats,
			      volatile struct npu_audit_ring_meta *rings,
			      volatile struct npu_audit_l7_event *ev_ring)
{
	volatile struct npu_audit_prebind_hdr *phdr =
		(volatile struct npu_audit_prebind_hdr *)(NPU_AUDIT_SHM_UNCACHED + NPU_AUDIT_OFF_PREBIND_RING);
	volatile struct npu_audit_prebind_slot *slots =
		(volatile struct npu_audit_prebind_slot *)(NPU_AUDIT_SHM_UNCACHED + NPU_AUDIT_OFF_PREBIND_RING + sizeof(*phdr));

	uint32_t cap = phdr->capacity;
	if (cap != NPU_AUDIT_PREBIND_CAP)
		return;

	uint32_t ridx = phdr->read_idx;
	uint32_t widx = phdr->write_idx;
	if (widx == ridx)
		return;
	if ((uint32_t)(widx - ridx) > cap)
		ridx = widx - cap;

	for (uint32_t batch = 0; ridx != widx && batch < 8U; batch++) {
		uint32_t sidx = ridx % cap;
		volatile struct npu_audit_prebind_slot *sl = &slots[sidx];
		uint32_t seq = sl->seq;
		mem_fence();
		if (seq != ridx + 1U)
			break;

		uint32_t pkt_len = sl->pkt_len;
		uint8_t sport = sl->sport;
		if (pkt_len >= 34U && pkt_len <= NPU_AUDIT_PREBIND_DATA_MAX) {
			struct parsed_pkt pkt;
			int parsed = parse_packet(sl->data, pkt_len, &pkt);
			stats->rx16_pkts++;
			stats->rx16_crsn_dpi++;
			if (pkt.l7_type != NPU_AUDIT_L7_NONE) {
				if (pkt.l7_type == NPU_AUDIT_L7_TLS_SNI)
					stats->l7_tls++;
				else if (pkt.l7_type == NPU_AUDIT_L7_HTTP_HOST)
					stats->l7_http++;
				else if (pkt.l7_type == NPU_AUDIT_L7_DNS_QUERY)
					stats->l7_dns++;
				else if (pkt.l7_type == NPU_AUDIT_L7_QUIC_INIT ||
					 pkt.l7_type == NPU_AUDIT_L7_QUIC_SNI)
					stats->l7_quic++;
				emit_l7_event(rings, ev_ring, ts_ms, 0U,
					      NPU_AUDIT_FOE_PREBIND, 0x1bU, sport,
					      (uint16_t)pkt_len, 1U, &pkt, sl->data);
			} else {
				stats->l7_other++;
				if (parsed && pkt.payload_head_len) {
					pkt.l7_type = NPU_AUDIT_L7_SAMPLE;
					emit_l7_event(rings, ev_ring, ts_ms, 0U,
						      NPU_AUDIT_FOE_PREBIND, 0x1bU, sport,
						      (uint16_t)pkt_len, 1U, &pkt, sl->data);
				}
			}
		}

		ridx++;
		phdr->consumed_pkts++;
		phdr->read_idx = ridx;
		mem_fence();
	}
}

static uint32_t run_core5(uint32_t arg, volatile struct airoha_npu_aux_slot *slot)
{
	volatile struct npu_audit_hdr *hdr =
		(volatile struct npu_audit_hdr *)(NPU_AUDIT_SHM_UNCACHED + NPU_AUDIT_OFF_HDR);
	volatile struct npu_audit_sram_lock *lock =
		(volatile struct npu_audit_sram_lock *)(NPU_AUDIT_SHM_UNCACHED + NPU_AUDIT_OFF_SRAM_LOCK);
	volatile struct npu_audit_stats *stats =
		(volatile struct npu_audit_stats *)(NPU_AUDIT_SHM_UNCACHED + NPU_AUDIT_OFF_STATS);
	volatile struct npu_audit_ring_meta *rings =
		(volatile struct npu_audit_ring_meta *)(NPU_AUDIT_SHM_UNCACHED + NPU_AUDIT_OFF_RINGS);
	volatile struct npu_audit_l7_event *ev_ring =
		(volatile struct npu_audit_l7_event *)(NPU_AUDIT_SHM_UNCACHED + NPU_AUDIT_OFF_L7_EVENTS);
	volatile uint8_t *foe_pkt_cnt =
		(volatile uint8_t *)(NPU_AUDIT_SHM_UNCACHED + NPU_AUDIT_OFF_FOE_PKT_CNT);
	volatile uint16_t *foe_sig =
		(volatile uint16_t *)(NPU_AUDIT_SHM_UNCACHED + NPU_AUDIT_OFF_FOE_SIG);

	if (hdr->magic != NPU_AUDIT_MAGIC || hdr->version != NPU_AUDIT_ABI_VERSION || (arg & 1U)) {
		zero_mem32((volatile uint32_t *)hdr, sizeof(*hdr) / 4U);
		zero_mem32((volatile uint32_t *)lock, sizeof(*lock) / 4U);
		zero_mem32((volatile uint32_t *)stats, sizeof(*stats) / 4U);
		zero_mem32((volatile uint32_t *)rings, sizeof(*rings) / 4U);
		zero_mem32((volatile uint32_t *)(NPU_AUDIT_SHM_UNCACHED + NPU_AUDIT_OFF_CORE6_HDR), sizeof(struct npu_audit_core6_hdr) / 4U);
		zero_mem32((volatile uint32_t *)(NPU_AUDIT_SHM_UNCACHED + NPU_AUDIT_OFF_RULE_HITS), (NPU_AUDIT_RULE_HIT_CAP * sizeof(struct npu_audit_rule_hit)) / 4U);
		zero_mem32((volatile uint32_t *)(NPU_AUDIT_SHM_UNCACHED + NPU_AUDIT_OFF_RISK), sizeof(struct npu_audit_risk) / 4U);
		zero_mem32((volatile uint32_t *)(NPU_AUDIT_SHM_UNCACHED + NPU_AUDIT_OFF_RULES), (NPU_AUDIT_MAX_RULES * sizeof(struct npu_audit_rule)) / 4U);
		zero_mem32((volatile uint32_t *)(NPU_AUDIT_SHM_UNCACHED + NPU_AUDIT_OFF_OAF_DB), sizeof(struct npu_oaf_db_hdr) / 4U);
		zero_mem32((volatile uint32_t *)(NPU_AUDIT_SHM_UNCACHED + NPU_AUDIT_OFF_SQM_CFG), sizeof(struct npu_sqm_cfg) / 4U);
		zero_mem32((volatile uint32_t *)(NPU_AUDIT_SHM_UNCACHED + NPU_AUDIT_OFF_FOE_LOCK), sizeof(struct npu_audit_bakery_lock) / 4U);
		zero_mem32((volatile uint32_t *)(NPU_AUDIT_SHM_UNCACHED + NPU_AUDIT_OFF_SQM_STATS), sizeof(struct npu_sqm_stats) / 4U);
		zero_mem32((volatile uint32_t *)(NPU_AUDIT_SHM_UNCACHED + NPU_AUDIT_OFF_SQM_V6), NPU_SQM_V6_CAP * sizeof(struct npu_sqm_v6_policy) / 4U);
		zero_mem32((volatile uint32_t *)(NPU_AUDIT_SHM_UNCACHED + NPU_AUDIT_OFF_SQM_FLOW_POL), (NPU_SQM_FLOW_POL_CAP * sizeof(struct npu_sqm_flow_pol)) / 4U);
		zero_mem32((volatile uint32_t *)(NPU_AUDIT_SHM_UNCACHED + NPU_AUDIT_OFF_SQM_FOE_MARK), NPU_AUDIT_FOE_MAX / 4U);
		zero_mem32((volatile uint32_t *)(NPU_AUDIT_SHM_UNCACHED + NPU_AUDIT_OFF_PREBIND_RING), sizeof(struct npu_audit_prebind_hdr) / 4U);
		((volatile struct npu_audit_prebind_hdr *)(NPU_AUDIT_SHM_UNCACHED + NPU_AUDIT_OFF_PREBIND_RING))->capacity = NPU_AUDIT_PREBIND_CAP;
		hdr->version = NPU_AUDIT_ABI_VERSION;
		hdr->max_sample_pkts = NPU_AUDIT_DEF_MAX_SAMPLE_PKTS;
		hdr->port_scan_thresh = NPU_AUDIT_DEF_PORT_SCAN_THRESH;
		hdr->fanout_thresh = NPU_AUDIT_DEF_FANOUT_THRESH;
		hdr->flow_flood_thresh = NPU_AUDIT_DEF_FLOW_FLOOD_THRESH;
		hdr->window_ms = NPU_AUDIT_DEF_WINDOW_MS;
		rings->l7_capacity = NPU_AUDIT_L7_CAP;
		rings->alert_capacity = NPU_AUDIT_ALERT_CAP;
		rings->client_capacity = NPU_AUDIT_MAX_CLIENTS;
		rings->rule_hit_capacity = NPU_AUDIT_RULE_HIT_CAP;
		mem_fence();
		hdr->magic = NPU_AUDIT_MAGIC;
	}

	/* Reset Core 5 per-FOE tracking arrays */
	zero_mem32((volatile uint32_t *)foe_pkt_cnt, NPU_AUDIT_FOE_MAX / 4U);
	zero_mem32((volatile uint32_t *)foe_sig, NPU_AUDIT_FOE_MAX / 2U);

	hdr->core5_state = NPU_AUDIT_STATE_INIT;
	hdr->core5_error = 0;

	struct rx16_ring_ctx q0, q1;
	int ok0 = init_rx16_ctx(&q0, QDMA0_BASE, NPU_AUDIT_RX16_Q0_DESC_PHYS,
				NPU_AUDIT_RX16_Q0_BUF_PHYS, NPU_AUDIT_RX16_Q0_NDESC);
	int ok1 = init_rx16_ctx(&q1, QDMA1_BASE, NPU_AUDIT_RX16_Q1_DESC_PHYS,
				NPU_AUDIT_RX16_Q1_BUF_PHYS, NPU_AUDIT_RX16_Q1_NDESC);
	if (!ok0) {
		hdr->core5_error = 1;
		hdr->core5_state = NPU_AUDIT_STATE_ERROR;
		mem_fence();
		return 0xdead0051U;
	}

	uint32_t tb_base = rd32(PPE1_BASE + PPE_TB_BASE_OFF);
	uint32_t foe_dram_base = 0;
	if (tb_base >= 0x80000000U + NPU_AUDIT_FOE_SRAM_MAX * 80U)
		foe_dram_base = tb_base - NPU_AUDIT_FOE_SRAM_MAX * 80U;
	stats->foe_tb_base = foe_dram_base;

	/* Arm Peterson lock for kernel SRAM synchronization */
	lock->npu_want = 0;
	mem_fence();
	lock->npu_active = 1;
	mem_fence();

	uint32_t prev_cyc = rd_mcycle();
	uint32_t rem_cyc = 0;
	uint32_t ts_ms = 0;
	uint32_t polls = 0;

	hdr->core5_state = NPU_AUDIT_STATE_RUNNING;
	mem_fence();

	while (slot->cmd != NPU_AUX_CMD_STOP) {
		uint32_t now_cyc = rd_mcycle();
		uint32_t delta = now_cyc - prev_cyc;
		prev_cyc = now_cyc;
		rem_cyc += delta;
		while (rem_cyc >= NPU_CYCLES_PER_MS) {
			rem_cyc -= NPU_CYCLES_PER_MS;
			ts_ms++;
		}

		uint32_t max_pkts = hdr->max_sample_pkts;
		if (max_pkts == 0 || max_pkts > NPU_AUDIT_MAX_SAMPLE_PKTS)
			max_pkts = NPU_AUDIT_DEF_MAX_SAMPLE_PKTS;

		poll_rx16_ring(&q0, 0, ts_ms, max_pkts, foe_dram_base, lock,
			       stats, rings, ev_ring, foe_pkt_cnt, foe_sig, 0);
		if (ok1)
			poll_rx16_ring(&q1, 1, ts_ms, max_pkts, foe_dram_base, lock,
				       stats, rings, ev_ring, foe_pkt_cnt, foe_sig, 0);
		poll_prebind_ring(ts_ms, stats, rings, ev_ring);

		polls++;
		if ((polls & 0x3ffU) == 0U) {
			hdr->core5_polls = polls;
			hdr->core5_heartbeat = ts_ms;
			stats->uptime_ms = ts_ms;
			stats->rx16_q0_dma = rd32(QDMA0_BASE + RX16_RING_OFF + 12U) & 0xffffU;
			stats->rx16_q0_cpu = q0.cpu_idx;
			if (ok1) {
				stats->rx16_q1_dma = rd32(QDMA1_BASE + RX16_RING_OFF + 12U) & 0xffffU;
				stats->rx16_q1_cpu = q1.cpu_idx;
			}
			mem_fence();
		}
	}

	/* Drain any already-completed descriptors cleanly before stopping */
	poll_rx16_ring(&q0, 0, ts_ms, 1, foe_dram_base, lock,
		       stats, rings, ev_ring, foe_pkt_cnt, foe_sig, 1);
	if (ok1)
		poll_rx16_ring(&q1, 1, ts_ms, 1, foe_dram_base, lock,
			       stats, rings, ev_ring, foe_pkt_cnt, foe_sig, 1);

	lock->npu_want = 0;
	lock->npu_active = 0;
	mem_fence();

	hdr->core5_polls = polls;
	hdr->core5_heartbeat = ts_ms;
	stats->rx16_q0_dma = rd32(QDMA0_BASE + RX16_RING_OFF + 12U) & 0xffffU;
	stats->rx16_q0_cpu = q0.cpu_idx;
	hdr->core5_state = NPU_AUDIT_STATE_STOPPED;
	mem_fence();
	return stats->rx16_crsn_dpi;
}

/* ---------- Core 4: FOE L3/L4 Behavior, Anomaly & GDM MIB Engine ---------- */

static volatile struct npu_sqm_v6_policy *sqm_v6_slot(const uint32_t *src, uint16_t sport,
						      const uint32_t *dst, uint16_t dport, uint8_t proto)
{
	uint32_t hash = proto ^ sport ^ dport;
	for (uint32_t word = 0; word < 4; word++)
		hash = (hash ^ src[word] ^ dst[word]) * 2654435761U;
	hash ^= hash >> 16;
	volatile struct npu_sqm_v6_policy *table = (volatile void *)(NPU_AUDIT_SHM_UNCACHED + NPU_AUDIT_OFF_SQM_V6);
	return &table[hash & (NPU_SQM_V6_CAP - 1U)];
}

static void sqm_v6_store(const struct npu_audit_l7_event *event, uint8_t cls, uint32_t now)
{
	volatile struct npu_sqm_v6_policy *entry = sqm_v6_slot(event->src_ip, event->src_port,
								event->dst_ip, event->dst_port, event->proto_l4);
	entry->seq++;
	mem_fence();
	for (uint32_t word = 0; word < 4; word++) {
		entry->src[word] = event->src_ip[word];
		entry->dst[word] = event->dst_ip[word];
	}
	entry->sport = event->src_port;
	entry->dport = event->dst_port;
	entry->proto = event->proto_l4;
	entry->cls = cls;
	entry->ts_ms = now;
	entry->valid = 1U;
	mem_fence();
	entry->seq++;
}

static uint8_t sqm_v6_lookup(uint32_t address, uint16_t sport, uint16_t dport, uint8_t proto, uint32_t now)
{
	uint32_t src[4], dst[4];
	for (uint32_t word = 0; word < 4; word++) {
		src[word] = rd32(address + 4U + word * 4U);
		dst[word] = rd32(address + 20U + word * 4U);
	}
	const volatile struct npu_sqm_v6_policy *entry = sqm_v6_slot(src, sport, dst, dport, proto);
	uint32_t seq = entry->seq;
	mem_fence();
	if (!(seq & 1U) && entry->valid && entry->proto == proto && now - entry->ts_ms <= 300000U) {
		int forward = sport == entry->sport && dport == entry->dport;
		int reverse = sport == entry->dport && dport == entry->sport;
		for (uint32_t word = 0; word < 4; word++) {
			forward &= src[word] == entry->src[word] && dst[word] == entry->dst[word];
			reverse &= src[word] == entry->dst[word] && dst[word] == entry->src[word];
		}
		uint8_t cls = entry->cls;
		mem_fence();
		if ((forward || reverse) && seq == entry->seq && cls < NPU_SQM_CLASS_COUNT)
			return cls;
	}
	return sqm_port_baseline_class(sport, dport, proto);
}

static volatile uint32_t *audit_client_v6(uint32_t index)
{
	return (volatile uint32_t *)(NPU_AUDIT_SHM_UNCACHED + NPU_AUDIT_OFF_CLIENT_V6 + index * 16U);
}

static int same_v6(const volatile uint32_t *left, const uint32_t *right)
{
	for (uint32_t word = 0; word < 4; word++)
		if (left[word] != right[word])
			return 0;
	return 1;
}

static void add_unique_v6(volatile struct npu_audit_client_set *set, volatile uint32_t *count,
			  const uint32_t *address)
{
	uint32_t used = *count;
	if (used >= NPU_AUDIT_CLIENT_SET_CAP)
		return;
	for (uint32_t index = 0; index < used; index++)
		if (same_v6(set->destinations_v6[index], address))
			return;
	for (uint32_t word = 0; word < 4; word++)
		set->destinations_v6[used][word] = address[word];
	*count = used + 1U;
}

static int find_or_alloc_client(volatile struct npu_audit_client *clients,
				volatile struct npu_audit_client_set *sets,
				volatile struct npu_audit_ring_meta *rings,
				uint32_t ip_hbo, const uint32_t *src_v6, uint32_t now_ms)
{
	uint32_t count = rings->client_count;
	int oldest = -1;
	uint32_t oldest_age = 0;

	if (count > NPU_AUDIT_MAX_CLIENTS)
		count = NPU_AUDIT_MAX_CLIENTS;

	for (uint32_t i = 0; i < count; i++) {
		if (clients[i].ip_hbo == ip_hbo && (src_v6 ?
		    clients[i].ip_ver == 6U && same_v6(audit_client_v6(i), src_v6) :
		    clients[i].ip_ver != 6U))
			return (int)i;
		uint32_t age = now_ms - clients[i].last_seen_ms;
		if (oldest < 0 || age > oldest_age) {
			oldest = (int)i;
			oldest_age = age;
		}
	}

	int idx;
	if (count < NPU_AUDIT_MAX_CLIENTS) {
		idx = (int)count;
		rings->client_count = count + 1U;
	} else {
		idx = oldest >= 0 ? oldest : 0;
	}

	zero_mem32((volatile uint32_t *)&clients[idx], sizeof(clients[idx]) / 4U);
	zero_mem32((volatile uint32_t *)&sets[idx], sizeof(sets[idx]) / 4U);
	if (src_v6)
		for (uint32_t word = 0; word < 4; word++)
			audit_client_v6(idx)[word] = src_v6[word];
	clients[idx].ip_ver = src_v6 ? 6U : 4U;
	clients[idx].ip_hbo = ip_hbo;
	clients[idx].window_start_ms = now_ms;
	clients[idx].last_seen_ms = now_ms;
	return idx;
}

#endif /* !NPU_AUDIT_HOST_TEST */

static void add_unique_u16(volatile uint16_t *arr, volatile uint32_t *cnt_ptr,
			   uint16_t val)
{
	uint32_t cnt = *cnt_ptr;
	uint32_t lim = cnt < NPU_AUDIT_CLIENT_SET_CAP ? cnt : NPU_AUDIT_CLIENT_SET_CAP;

	for (uint32_t i = 0; i < lim; i++) {
		if (arr[i] == val)
			return;
	}
	if (cnt < NPU_AUDIT_CLIENT_SET_CAP) {
		arr[cnt] = val;
		*cnt_ptr = cnt + 1U;
	}
}

static void add_unique_u32(volatile uint32_t *arr, volatile uint32_t *cnt_ptr,
			   uint32_t val)
{
	uint32_t cnt = *cnt_ptr;
	uint32_t lim = cnt < NPU_AUDIT_CLIENT_SET_CAP ? cnt : NPU_AUDIT_CLIENT_SET_CAP;

	for (uint32_t i = 0; i < lim; i++) {
		if (arr[i] == val)
			return;
	}
	if (cnt < NPU_AUDIT_CLIENT_SET_CAP) {
		arr[cnt] = val;
		*cnt_ptr = cnt + 1U;
	}
}

#ifndef NPU_AUDIT_HOST_TEST
static void emit_alert(volatile struct npu_audit_ring_meta *rings,
		       volatile struct npu_audit_alert *alert_ring,
		       volatile struct npu_audit_stats *stats,
		       uint32_t ts_ms, uint32_t alert_type, uint32_t client_ip,
		       uint32_t metric_val, uint32_t threshold,
		       uint32_t sample_dip, uint32_t sample_dport,
		       uint32_t active_flows, const volatile uint32_t *source, const volatile uint32_t *destination)
{
	uint32_t widx = rings->alert_write_idx;
	uint32_t slot_idx = widx % NPU_AUDIT_ALERT_CAP;
	volatile struct npu_audit_alert *al = &alert_ring[slot_idx];

	if ((uint32_t)(widx - rings->alert_read_idx) >= NPU_AUDIT_ALERT_CAP)
		rings->alert_overflow++;

	al->seq = 0;
	mem_fence();
	al->ts_ms = ts_ms;
	al->alert_type = alert_type;
	al->proto = source ? NPU_AUDIT_ALERT_V6 : 0U;
	al->client_ip = client_ip;
	al->metric_val = metric_val;
	al->threshold = threshold;
	al->sample_dst_ip = sample_dip;
	al->sample_dst_port = sample_dport;
	al->active_flows = active_flows;
	for (uint32_t word = 0; word < 3; word++) {
		al->reserved[word] = source ? source[word + 1U] : 0U;
		al->reserved[word + 3U] = source ? destination[word + 1U] : 0U;
	}

	al->seq = widx + 1U;
	mem_fence();
	rings->alert_write_idx = widx + 1U;
	stats->alerts_total++;
	mem_fence();
}

static void sample_gdm_mib(volatile struct npu_audit_stats *stats)
{
	/* GDM1..4 RX/TX packet & byte counters (FE + 0x2400..0x2700) */
	uint32_t bases[4];
	bases[0] = FE_BASE + GDM_MIB_BASE_1;
	bases[1] = FE_BASE + GDM_MIB_BASE_2;
	bases[2] = FE_BASE + GDM_MIB_BASE_3;
	bases[3] = FE_BASE + GDM_MIB_BASE_4;

	for (uint32_t i = 0; i < 4; i++) {
		stats->gdm_tx_pkts[i] = rd32(bases[i] + 0x104U);
		stats->gdm_tx_bytes[i] = rd32(bases[i] + 0x10cU);
		stats->gdm_rx_pkts[i] = rd32(bases[i] + 0x148U);
		stats->gdm_rx_bytes[i] = rd32(bases[i] + 0x15cU);
	}
}

static void observe_ifc(volatile struct npu_ifc_observer *box,
			struct elephant *meter, uint32_t now, uint32_t *last, uint32_t *seen,
			struct ifc_small_lease *lease, volatile const struct npu_sqm_cfg *cfg,
			volatile const struct npu_sqm_stats *stats)
{
	uint32_t seq = box->seq;
	if (box->small_seq && (seq != *seen || !ifc_small_owner(lease, box) ||
	    !ifc_small_config(cfg, stats, lease->policy_gen)))
		box->small_seq = 0;
	if (!seq || (seq & 1U) || seq == *seen) {
		if (meter->generation && now - *last > 1250U) {
			box->small_seq = 0;
			box->ack = 0;
			mem_fence();
			box->decision = box->kbps = meter->generation = 0;
		}
		return;
	}
	mem_fence();
	uint32_t magic = box->magic, epoch = box->epoch, ms = box->ms;
	uint64_t bytes = ((uint64_t)box->bytes_hi << 32) | box->bytes_lo;
	uint64_t packets = ((uint64_t)box->packets_hi << 32) | box->packets_lo;
	uint64_t delta_bytes = bytes - meter->bytes, delta_packets = packets - meter->packets;
	int same = ifc_small_owner(lease, box) && meter->generation == epoch;
	uint32_t previous_ms = meter->ms, previous_epoch = meter->generation;
	mem_fence();
	if (seq != box->seq || (magic != NPU_IFC_UDP && magic != NPU_IFC_TCP))
		return;
	*seen = seq;
	*last = now;
	box->ack = 0;
	box->small_seq = 0;
	mem_fence();
	if (magic == NPU_IFC_TCP)
		box->decision = elephant_tcp4(meter, epoch, ms, bytes, packets, IFC_BULK_KBPS);
	else
		box->decision = elephant_sample(meter, epoch, ms, bytes, packets, IFC_BULK_KBPS, 66, epoch != 0);
	box->kbps = box->decision ? meter->kbps : 0;
	if (meter->ms != previous_ms || meter->generation != previous_epoch) {
		lease->epoch = epoch;
		lease->gen_lo = box->gen_lo;
		lease->gen_hi = box->gen_hi;
		lease->policy_gen = box->policy_gen;
		lease->slot = box->slot;
		lease->sip = box->sip;
		lease->dip = box->dip;
		lease->ports = box->ports;
		if (!ifc_small_owner(lease, box) || !ifc_small_config(cfg, stats, lease->policy_gen) ||
		    box->seq != seq)
			lease->epoch = 0;
	} else if (!same) {
		lease->epoch = 0;
	}
	if (same && lease->epoch && ifc_small_sample(box->decision, box->kbps, delta_bytes, delta_packets) &&
	    box->seq == seq)
		box->small_seq = seq;
	mem_fence();
	box->ack = seq;
}

static uint32_t run_core4(uint32_t arg, volatile struct airoha_npu_aux_slot *slot)
{
	volatile struct npu_audit_hdr *hdr =
		(volatile struct npu_audit_hdr *)(NPU_AUDIT_SHM_UNCACHED + NPU_AUDIT_OFF_HDR);
	volatile struct npu_audit_stats *stats =
		(volatile struct npu_audit_stats *)(NPU_AUDIT_SHM_UNCACHED + NPU_AUDIT_OFF_STATS);
	volatile struct npu_audit_ring_meta *rings =
		(volatile struct npu_audit_ring_meta *)(NPU_AUDIT_SHM_UNCACHED + NPU_AUDIT_OFF_RINGS);
	volatile struct npu_audit_client *clients =
		(volatile struct npu_audit_client *)(NPU_AUDIT_SHM_UNCACHED + NPU_AUDIT_OFF_CLIENTS);
	volatile struct npu_audit_alert *alert_ring =
		(volatile struct npu_audit_alert *)(NPU_AUDIT_SHM_UNCACHED + NPU_AUDIT_OFF_ALERTS);
	volatile uint16_t *seen_sig =
		(volatile uint16_t *)(NPU_AUDIT_SHM_UNCACHED + NPU_AUDIT_OFF_SEEN_SIG);
	volatile struct npu_audit_client_set *sets =
		(volatile struct npu_audit_client_set *)(NPU_AUDIT_SHM_UNCACHED + NPU_AUDIT_OFF_CLIENT_SETS);
	volatile struct npu_audit_sram_lock *sram_lock =
		(volatile struct npu_audit_sram_lock *)(NPU_AUDIT_SHM_UNCACHED + NPU_AUDIT_OFF_SRAM_LOCK);
	volatile struct npu_sqm_cfg *sqm_cfg =
		(volatile struct npu_sqm_cfg *)(NPU_AUDIT_SHM_UNCACHED + NPU_AUDIT_OFF_SQM_CFG);
	volatile struct npu_sqm_stats *sqm_stats =
		(volatile struct npu_sqm_stats *)(NPU_AUDIT_SHM_UNCACHED + NPU_AUDIT_OFF_SQM_STATS);
	volatile struct npu_sqm_flow_pol *flow_pol =
		(volatile struct npu_sqm_flow_pol *)(NPU_AUDIT_SHM_UNCACHED + NPU_AUDIT_OFF_SQM_FLOW_POL);
	volatile uint8_t *foe_mark =
		(volatile uint8_t *)(NPU_AUDIT_SHM_UNCACHED + NPU_AUDIT_OFF_SQM_FOE_MARK);

	if (hdr->magic != NPU_AUDIT_MAGIC) {
		zero_mem32((volatile uint32_t *)hdr, sizeof(*hdr) / 4U);
		hdr->magic = NPU_AUDIT_MAGIC;
		hdr->version = NPU_AUDIT_ABI_VERSION;
		hdr->max_sample_pkts = NPU_AUDIT_DEF_MAX_SAMPLE_PKTS;
		hdr->port_scan_thresh = NPU_AUDIT_DEF_PORT_SCAN_THRESH;
		hdr->fanout_thresh = NPU_AUDIT_DEF_FANOUT_THRESH;
		hdr->flow_flood_thresh = NPU_AUDIT_DEF_FLOW_FLOOD_THRESH;
		hdr->window_ms = NPU_AUDIT_DEF_WINDOW_MS;
		rings->l7_capacity = NPU_AUDIT_L7_CAP;
		rings->alert_capacity = NPU_AUDIT_ALERT_CAP;
		rings->client_capacity = NPU_AUDIT_MAX_CLIENTS;
	}

	/* Clear Core 4 private tables */
	zero_mem32((volatile uint32_t *)seen_sig, NPU_AUDIT_FOE_MAX / 2U);
	zero_mem32((volatile uint32_t *)clients,
		   (NPU_AUDIT_MAX_CLIENTS * sizeof(struct npu_audit_client)) / 4U);
	zero_mem32((volatile uint32_t *)sets,
		   (NPU_AUDIT_MAX_CLIENTS * sizeof(struct npu_audit_client_set)) / 4U);
	rings->client_count = 0;

	/* Optional arg overrides: bits[7:0] port_scan_thresh, bits[15:8] fanout_thresh */
	if (arg & 0xffU)
		hdr->port_scan_thresh = arg & 0xffU;
	if ((arg >> 8) & 0xffU)
		hdr->fanout_thresh = (arg >> 8) & 0xffU;

	hdr->core4_state = NPU_AUDIT_STATE_INIT;
	hdr->core4_error = 0;

	uint32_t tb_base = rd32(PPE1_BASE + PPE_TB_BASE_OFF);
	if (tb_base < 0x80000000U + NPU_AUDIT_FOE_SRAM_MAX * 80U) {
		hdr->core4_error = 1;
		hdr->core4_state = NPU_AUDIT_STATE_ERROR;
		mem_fence();
		return 0xdead0041U;
	}
	uint32_t foe_dram_base = tb_base - NPU_AUDIT_FOE_SRAM_MAX * 80U;
	uint32_t foe_uncached = phys_to_uncached(foe_dram_base);
	stats->foe_tb_base = foe_dram_base;

	uint32_t prev_cyc = rd_mcycle();
	uint32_t rem_cyc = 0;
	uint32_t ts_ms = 0;
	uint32_t last_mib_ms = 0;
	uint32_t last_sqm_ms = 0;
	uint32_t last_sec_ms = 0;
	uint32_t cursor = 0;
	uint32_t scans = 0;

	uint32_t acc_bound = 0, acc_v4 = 0, acc_v6 = 0, acc_dpi = 0;
	uint32_t acc_class_flows[NPU_SQM_CLASS_COUNT];
	for (uint32_t c = 0; c < NPU_SQM_CLASS_COUNT; c++)
		acc_class_flows[c] = 0U;
	uint32_t acc_game_flows = 0U, last_game_poll = 0U, game_budget = 0U;
	int poll_games = 0, fresh_game = 0;
	uint32_t was_sqm_en = 0U;
	uint32_t prev_wan_rx = 0U, prev_wan_tx = 0U;
	uint32_t prev_rx_pkts = 0, prev_tx_pkts = 0, game_mask = 0;
	uint32_t prev_lan_tx = 0U, lan_tx_kbps = 0U, lan_gen = 0U;
	uint32_t cur_dl_bulk = 0U, cur_dl_bt = 0U, cur_ul_bulk = 0U, cur_ul_bt = 0U;
	uint32_t cur_mode = NPU_SQM_MODE_IDLE, hold_windows = 0U;
	int sec_tick = 0;

	/* Arm Peterson meter_lock for kernel rx-meter synchronization */
	sqm_cfg->meter_lock.npu_want = 0U;
	mem_fence();
	sqm_cfg->meter_lock.npu_active = 1U;
	mem_fence();

	volatile uint32_t *pol_ready = (void *)(NPU_AUDIT_SHM_UNCACHED + NPU_AUDIT_OFF_POL_READY);
	*pol_ready = NPU_SQM_POL_READY;
	volatile struct npu_udp_ring *activity = (void *)(NPU_AUDIT_SHM_UNCACHED + NPU_AUDIT_OFF_UDP_ACTIVITY);
	activity->gen = 0;
	activity->tail = activity->head;
	mem_fence();
	activity->magic = NPU_UDP_ACTIVITY_MAGIC;
	volatile struct npu_ifc_map *map = (void *)(NPU_AUDIT_SHM_UNCACHED + NPU_AUDIT_OFF_IFC_MAP);
	uint32_t map_seq = 0, map_gen = 0, map_ms = 0, map_word = 0;
	struct ifc_load_history ifc_load = {0};
	uint32_t recent_load = 0, map_retained = 0, map_bulk = 0;
	int publish = 0;
	map->magic = map->seq = 0;
	volatile struct npu_ifc_observer *boxes[NPU_IFC_GROUPS];
	struct elephant meters[NPU_IFC_GROUPS];
	struct ifc_small_lease small[NPU_IFC_GROUPS];
	zero_mem32((volatile uint32_t *)small, sizeof(small) / 4U);
	uint32_t last_ifc[NPU_IFC_GROUPS], seen_ifc[NPU_IFC_GROUPS];
	zero_mem32((volatile uint32_t *)meters, sizeof(meters) / 4U);
	for (uint32_t g = 0; g < NPU_IFC_GROUPS; g++) {
		boxes[g] = (void *)(NPU_AUDIT_SHM_UNCACHED + NPU_AUDIT_OFF_IFC + g * NPU_IFC_STRIDE);
		last_ifc[g] = seen_ifc[g] = 0;
		boxes[g]->drain_seq = boxes[g]->small_seq = boxes[g]->sample_direction = 0;
		boxes[g]->ack = boxes[g]->decision = boxes[g]->kbps = 0;
		mem_fence();
		boxes[g]->ready = NPU_IFC_V3;
	}
	hdr->core4_state = NPU_AUDIT_STATE_RUNNING;
	mem_fence();

	while (slot->cmd != NPU_AUX_CMD_STOP) {
		uint32_t now_cyc = rd_mcycle();
		uint32_t delta = now_cyc - prev_cyc;
		prev_cyc = now_cyc;
		rem_cyc += delta;
		while (rem_cyc >= NPU_CYCLES_PER_MS) {
			rem_cyc -= NPU_CYCLES_PER_MS;
			ts_ms++;
		}

		for (uint32_t g = 0; g < NPU_IFC_GROUPS; g++)
			observe_ifc(boxes[g], &meters[g], ts_ms, &last_ifc[g], &seen_ifc[g],
				    &small[g], sqm_cfg, sqm_stats);
		uint32_t win_ms = hdr->window_ms;
		if (win_ms < 500U || win_ms > 60000U)
			win_ms = NPU_AUDIT_DEF_WINDOW_MS;

		uint32_t sqm_en = sqm_cfg->enabled;
		uint32_t wan_pse = sqm_cfg->wan_pse_port;
		uint32_t wan_ch_ov = sqm_cfg->wan_chan_override;
		uint32_t wan_ch_orig = sqm_cfg->wan_chan_orig;
		uint32_t cfg_dl = sqm_cfg->dl_kbps;
		uint32_t demote_en = sqm_cfg->auto_demote_en;
		uint32_t demote_sec = sqm_cfg->auto_demote_sec ? sqm_cfg->auto_demote_sec : 3U;
		if (demote_sec > 15U)
			demote_sec = 15U;

		/* Transition from enabled -> disabled: restore all modified FOE and meters */
		if (!sqm_en && was_sqm_en) {
			sqm_stats->wifi_download_gen = 0U;
			activity->gen = 0;
			sqm_restore_all_foe(foe_dram_base, sram_lock, wan_pse, wan_ch_ov, wan_ch_orig, sqm_stats, foe_mark);
			sqm_disable_all_meters(&sqm_cfg->meter_lock, sqm_stats);
			sqm_stats->meter_pending = 0U;
			sqm_stats->game_last_ms = 0U;
			sqm_stats->qdma0_bulk_kbps = sqm_stats->qdma1_bulk_kbps = 0U;
			sqm_stats->qdma0_bt_kbps = sqm_stats->qdma1_bt_kbps = 0U;
			sqm_stats->ul_bulk_kbps = sqm_stats->ul_bt_kbps = 0U;
			sqm_stats->dl_bucket_kib = sqm_stats->ul_bucket_kib = 0U;
			sqm_stats->game_active = 0U;
			sqm_stats->game_flows = 0U;
			sqm_stats->mode_state = NPU_SQM_MODE_IDLE;
			sqm_stats->last_adjust_reason = NPU_SQM_REASON_DISABLED;
			sqm_stats->last_adjust_ms = ts_ms;
			for (uint32_t c = 0; c < NPU_SQM_CLASS_COUNT; c++)
				sqm_stats->class_flows[c] = 0U;
			cur_dl_bulk = cur_dl_bt = cur_ul_bulk = cur_ul_bt = 0U;
			was_sqm_en = 0U;
			acc_game_flows = 0U;
			hold_windows = 0U;
			ifc_load.latest = ifc_load.previous = recent_load = 0;
			cur_mode = NPU_SQM_MODE_IDLE;
			for (uint32_t cls = 0; cls < NPU_SQM_CLASS_COUNT; cls++)
				acc_class_flows[cls] = 0U;
			mem_fence();
			sqm_stats->active = 0U;
		} else if (sqm_en && !was_sqm_en) {
			sqm_stats->active = 1U;
			sqm_stats->active_gen = 0U;
			sqm_stats->last_adjust_reason = NPU_SQM_REASON_INIT;
			sqm_stats->last_adjust_ms = ts_ms;
			sample_gdm_mib(stats);
			uint32_t bank_index = sqm_cfg->wan_gdm_idx & 3U;
			prev_wan_rx = stats->gdm_rx_bytes[bank_index];
			prev_wan_tx = stats->gdm_tx_bytes[bank_index];
			prev_rx_pkts = stats->gdm_rx_pkts[bank_index];
			prev_tx_pkts = stats->gdm_tx_pkts[bank_index];
			game_mask = 0;
			last_sqm_ms = ts_ms;
			was_sqm_en = 1U;
			mem_fence();
		}

		if (cursor == 0U && (uint32_t)(ts_ms - last_sec_ms) >= 1000U) {
			sec_tick = 1;
			last_sec_ms = ts_ms;
		}

		if (!cursor) {
			publish = !map_seq || ts_ms - map_ms >= 100U;
			map_gen = sqm_cfg->gen;
			map_retained = map_bulk = 0;
			poll_games = sqm_en && (!last_game_poll || ts_ms - last_game_poll >= 100U);
			if (poll_games) {
				last_game_poll = ts_ms;
				game_budget = 32U;
				fresh_game = 0;
			}
		}

		/* Incremental scan: 256 FOE entries per tick from coherent DRAM */
		uint32_t end = cursor + 256U;
		for (uint32_t idx = cursor; idx < end; idx++) {
			/* Flush the preceding complete word even when this slot is empty. */
			if (publish && !(idx & 31U) && idx && idx <= NPU_AUDIT_FOE_SRAM_MAX) {
				map->slots[(map_seq + 1U) & 1U][(idx >> 5) - 1U] = map_word;
				map_word = 0;
			}
			uint32_t ea = foe_uncached + idx * 80U;
			uint32_t ib1 = rd32(ea);
			uint32_t state = (ib1 >> 28) & 3U;
			if (state != 2U) {
				seen_sig[idx] = 0;
				foe_mark[idx] = 0U;
				continue;
			}
			acc_bound++;
			uint32_t ptype = (ib1 >> 25) & 7U;
			uint32_t data = rd32(ea + 40U);
			if (data & AIROHA_FOE_DPI_BIT)
				acc_dpi++;

			if (ptype == 0U || ptype == 1U || ptype == 3U || ptype == 5U) {
				if (ptype == 5U)
					acc_v6++;
				else
					acc_v4++;
				uint32_t sip = rd32(ea + 4U);
				uint32_t dip = rd32(ea + 8U);
				uint32_t ports = rd32(ea + (ptype == 5U ? 36U : 12U));
				uint16_t dport = (uint16_t)(ports & 0xffffU);
				uint16_t sport = (uint16_t)(ports >> 16);

				if (sqm_en) {
					uint8_t proto = ((ib1 >> 30) & 1U) ? 17U : 6U;
					uint32_t ib2 = rd32(ea + (ptype == 5U ? 44U : 16U));
					uint32_t pse_port = (ib2 >> 5) & 0xfU;
					uint32_t ip_lo, ip_hi;
					uint16_t p_lo, p_hi;
					uint8_t cls = NPU_SQM_CLASS_INHERIT;
					int matched = 0, demoted = 0, expired_game = 0;
					uint32_t game_age = 0U;

					if (ptype == 5U) {
						cls = sqm_v6_lookup(ea, sport, dport, proto, stats->uptime_ms);
						matched = cls < NPU_SQM_CLASS_COUNT;
					} else {
						sqm_normalize_key_v4(sip, sport, dip, dport,
								     &ip_lo, &ip_hi, &p_lo, &p_hi);
						matched = sqm_pol_match(flow_pol, ip_lo, ip_hi, p_lo, p_hi,
									proto, 4U, stats->uptime_ms, &cls, &expired_game);
					}
					if (!matched && ptype == 0U) {
						uint32_t nsip = rd32(ea + 20U);
						uint32_t ndip = rd32(ea + 24U);
						uint32_t nports = rd32(ea + 28U);
						uint16_t ndport = (uint16_t)(nports & 0xffffU);
						uint16_t nsport = (uint16_t)(nports >> 16);
						sqm_normalize_key_v4(nsip, nsport, ndip, ndport,
								     &ip_lo, &ip_hi, &p_lo, &p_hi);
						matched = sqm_pol_match(flow_pol, ip_lo, ip_hi, p_lo, p_hi,
									proto, 4U, stats->uptime_ms, &cls, &expired_game);
					}
					if (ptype == 0U && proto == 17U) {
						int retain = !matched && expired_game &&
							(foe_mark[idx] & 0x0fU) == (0x08U | NPU_SQM_CLASS_GAME) &&
							(data & (AIROHA_FOE_QID_MASK | AIROHA_FOE_DPI_BIT)) ==
							(NPU_SQM_CLASS_GAME << AIROHA_FOE_QID_SHIFT);
						if (poll_games && (retain || cls == NPU_SQM_CLASS_GAME))
							game_age = sqm_game_udp_age(idx, ib1, sip, dip, ports,
										   &game_budget, sram_lock);
						if (retain && game_age <= 1U) {
							cls = NPU_SQM_CLASS_GAME;
							matched = 1;
						}
					}
					int policy = matched;
					uint32_t exact_seq = 0;
					volatile struct npu_ifc_observer *ifc = 0;
					const struct ifc_small_lease *drain = 0;
					if (!matched) {
						uint8_t base_cls = sqm_port_baseline_class(sport, dport, proto);
						if (publish && idx < NPU_AUDIT_FOE_SRAM_MAX &&
						    ifc_candidate(ib1, ib2, data, wan_pse, policy, base_cls))
							map_word |= 1U << (idx & 31U);
						int g = ifc_owner(boxes[0], boxes[1], idx);
						if (base_cls < NPU_SQM_CLASS_COUNT) {
							cls = base_cls;
							matched = 1;
						} else if (g >= 0) {
							ifc = boxes[g];
							/* The exact lease supersedes age only for its own slot. */
							uint32_t qid = (data & AIROHA_FOE_QID_MASK) >> AIROHA_FOE_QID_SHIFT;
							uint32_t retained = ifc_tcp_retained(sqm_cfg, ib1, pse_port,
								(data & AIROHA_FOE_CHAN_MASK) >> AIROHA_FOE_CHAN_SHIFT,
								qid,
								(data & AIROHA_FOE_SHAPER_MASK) >> AIROHA_FOE_SHAPER_SHIFT,
								lan_gen == sqm_cfg->gen ? lan_tx_kbps : 0U, recent_load);
							if (ifc->decision == BULK && ts_ms - last_ifc[g] <= 1250U &&
							    ifc->policy_gen == sqm_cfg->gen &&
							    ifc_key_valid(ifc, idx, ib1, sip, dip, ports, data, ib2, wan_pse) &&
							    ifc_pressure(ifc->direction, sqm_cfg, sqm_stats, retained) &&
							    ifc_sample_current(ifc, seen_ifc[g], meters[g].generation, qid)) {
								map_retained |= retained;
								map_bulk |= ifc->direction;
								exact_seq = seen_ifc[g];
								cls = NPU_SQM_CLASS_BULK;
								demoted = matched = 1;
							} else if (ifc->drain_seq && ts_ms - last_ifc[g] <= 1250U &&
								   ifc->epoch == meters[g].generation &&
								   ifc_key_valid(ifc, idx, ib1, sip, dip, ports, data, ib2, wan_pse) &&
								   ifc_drain_allowed(ifc, &small[g], seen_ifc[g], sqm_cfg,
										     sqm_stats, data, pse_port, policy)) {
								drain = &small[g];
								exact_seq = seen_ifc[g];
								cls = NPU_SQM_CLASS_Q2;
								matched = 1;
							}
						} else if (g == -1 && demote_en) {
							uint8_t mk = foe_mark[idx];
							uint8_t age = (uint8_t)(mk >> 4);
							if (sec_tick && age < 15U) {
								age++;
								foe_mark[idx] = (uint8_t)((age << 4) | (mk & 0x0fU));
							}
							if (age >= demote_sec &&
							    (sqm_stats->game_active || cur_mode != NPU_SQM_MODE_IDLE)) {
								cls = NPU_SQM_CLASS_BULK;
								demoted = 1;
								matched = 1;
							}
						}
					}
					if (!matched || cls >= NPU_SQM_CLASS_COUNT)
						cls = NPU_SQM_CLASS_Q3;
					acc_class_flows[cls]++;
					if (poll_games && cls == NPU_SQM_CLASS_GAME) {
						/* Tolerate the second boundary without extending the hold. */
						if (game_age <= 1U)
							acc_game_flows++;
						fresh_game |= game_age == 0U;
					}
					uint32_t want = sqm_binding_word10(data, ib1, ib2, wan_pse, wan_ch_ov, cfg_dl, cls, policy, 0);
					if (want != data) {
						uint8_t previous = foe_mark[idx] & 0x0fU;
						if (sqm_rewrite_foe(idx, foe_dram_base, sram_lock, 0U,
								    wan_pse, wan_ch_ov, wan_ch_orig, cfg_dl,
								    cls, policy, 0, sqm_stats, foe_mark, exact_seq, ifc, drain)) {
							sqm_stats->foe_rev_sync++;
							if (demoted && previous != (0x08U | NPU_SQM_CLASS_BULK))
								sqm_stats->auto_demoted++;
						}
					} else if (!(foe_mark[idx] & 0x08U)) {
						foe_mark[idx] = (uint8_t)((foe_mark[idx] & 0xf0U) | 0x08U | cls);
					}
				}

				/* Track private LAN client sources (10/8, 172.16/12, 192.168/16) */
				uint32_t b0 = sip >> 24;
				uint32_t b1 = (sip >> 16) & 0xffU;
				int is_lan = (b0 == 10U) ||
					     (b0 == 192U && b1 == 168U) ||
					     (b0 == 172U && b1 >= 16U && b1 <= 31U);
				if (hdr->ctrl_flags & NPU_AUDIT_CLASSIFY_ONLY)
					continue;
				uint32_t src_v6[4], dst_v6[4];
				if (ptype == 5U) {
					uint32_t uplink = sqm_en ? wan_pse : ((hdr->ctrl_flags >> 8) & 15U);
					if (!uplink || ((rd32(ea + 44U) >> 5) & 15U) != uplink)
						continue;
					for (uint32_t word = 0; word < 4; word++) {
						src_v6[word] = rd32(ea + 4U + word * 4U);
						dst_v6[word] = rd32(ea + 20U + word * 4U);
					}
					dip = dst_v6[0];
				} else if (!is_lan) {
					continue;
				}
				int cidx = find_or_alloc_client(clients, sets, rings, sip,
								ptype == 5U ? src_v6 : 0, ts_ms);
				clients[cidx].last_seen_ms = ts_ms;
				sets[cidx].active_acc++;

				/* Slide window if expired */
				if ((uint32_t)(ts_ms - clients[cidx].window_start_ms) >= win_ms) {
					clients[cidx].window_start_ms = ts_ms;
					clients[cidx].new_flows_win = 0;
					clients[cidx].uniq_dports = 0;
					clients[cidx].uniq_dips = 0;
				}

				uint16_t sig = (uint16_t)(((sip ^ dip ^
							    ((uint32_t)sport << 1) ^ dport) & 0xffffU) | 1U);
				if (ptype == 5U) {
					uint32_t hash = sig;
					for (uint32_t word = 0; word < 4; word++)
						hash = (hash ^ src_v6[word] ^ dst_v6[word]) * 2654435761U;
					sig = (uint16_t)((hash ^ (hash >> 16)) | 1U);
				}
				if (seen_sig[idx] != sig) {
					seen_sig[idx] = sig;
					clients[cidx].new_flows_win++;
					if (ptype == 0U || ptype == 3U || ptype == 5U)
						add_unique_u16(sets[cidx].dports,
							       &clients[cidx].uniq_dports,
							       dport);
					if (ptype == 5U) {
						add_unique_v6(&sets[cidx], &clients[cidx].uniq_dips, dst_v6);
						for (uint32_t word = 0; word < 4; word++)
							sets[cidx].sample_v6[word] = dst_v6[word];
					} else {
						add_unique_u32(sets[cidx].dips, &clients[cidx].uniq_dips, dip);
					}
					sets[cidx].sample_dip = dip;
					sets[cidx].sample_dport = dport;
				}
			} else if (ptype == 4U || ptype == 7U) {
				acc_v6++;
			}
		}

		cursor = end;
		if (cursor >= NPU_AUDIT_FOE_MAX) {
			cursor = 0;
			scans++;
			if (publish) {
				map_ms = ts_ms;
				map->seq = 0;
				mem_fence();
				map->gen = map_gen == sqm_cfg->gen && sqm_en && !demote_en ? map_gen : 0;
				map->pressure = NPU_IFC_MAP_TCP |
					ifc_direction_pressure(1, sqm_cfg, sqm_stats, map_retained, game_mask | map_bulk) |
					(ifc_direction_pressure(2, sqm_cfg, sqm_stats, map_retained, game_mask | map_bulk) << 1);
				map->magic = NPU_IFC_MAP_MAGIC;
				mem_fence();
				if (!++map_seq)
					map_seq = 2;
				map->seq = map_seq;
			}

			stats->foe_bound_total = acc_bound;
			stats->foe_v4_bound = acc_v4;
			stats->foe_v6_bound = acc_v6;
			stats->foe_dpi_marked = acc_dpi;

			uint32_t ps_th = hdr->port_scan_thresh;
			uint32_t fo_th = hdr->fanout_thresh;
			uint32_t fl_th = hdr->flow_flood_thresh;
			if (!ps_th) ps_th = NPU_AUDIT_DEF_PORT_SCAN_THRESH;
			if (!fo_th) fo_th = NPU_AUDIT_DEF_FANOUT_THRESH;
			if (!fl_th) fl_th = NPU_AUDIT_DEF_FLOW_FLOOD_THRESH;

			uint32_t ccount = rings->client_count;
			if (ccount > NPU_AUDIT_MAX_CLIENTS)
				ccount = NPU_AUDIT_MAX_CLIENTS;

			uint32_t live_clients = 0;
			for (uint32_t i = 0; i < ccount; i++) {
				if ((uint32_t)(ts_ms - clients[i].window_start_ms) >= win_ms) {
					clients[i].window_start_ms = ts_ms;
					clients[i].new_flows_win = 0;
					clients[i].uniq_dports = 0;
					clients[i].uniq_dips = 0;
				}
				const volatile uint32_t *source = clients[i].ip_ver == 6U ? audit_client_v6(i) : 0;
				uint32_t af = sets[i].active_acc;
				clients[i].active_flows = af;
				sets[i].active_acc = 0;
				if (af > 0U || (uint32_t)(ts_ms - clients[i].last_seen_ms) < win_ms)
					live_clients++;

				if (clients[i].uniq_dports >= ps_th &&
				    (clients[i].cooldown_ms[0] == 0U ||
				     (uint32_t)(ts_ms - clients[i].cooldown_ms[0]) >= NPU_AUDIT_DEF_COOLDOWN_MS)) {
					clients[i].cooldown_ms[0] = ts_ms ? ts_ms : 1U;
					clients[i].alert_mask |= (1U << NPU_AUDIT_ALERT_PORT_SCAN);
					emit_alert(rings, alert_ring, stats, ts_ms,
						   NPU_AUDIT_ALERT_PORT_SCAN,
						   clients[i].ip_hbo,
						   clients[i].uniq_dports, ps_th,
						   sets[i].sample_dip, sets[i].sample_dport, af, source, sets[i].sample_v6);
				}
				if (clients[i].uniq_dips >= fo_th &&
				    (clients[i].cooldown_ms[1] == 0U ||
				     (uint32_t)(ts_ms - clients[i].cooldown_ms[1]) >= NPU_AUDIT_DEF_COOLDOWN_MS)) {
					clients[i].cooldown_ms[1] = ts_ms ? ts_ms : 1U;
					clients[i].alert_mask |= (1U << NPU_AUDIT_ALERT_HIGH_FANOUT);
					emit_alert(rings, alert_ring, stats, ts_ms,
						   NPU_AUDIT_ALERT_HIGH_FANOUT,
						   clients[i].ip_hbo,
						   clients[i].uniq_dips, fo_th,
						   sets[i].sample_dip, sets[i].sample_dport, af, source, sets[i].sample_v6);
				}
				if (af >= fl_th &&
				    (clients[i].cooldown_ms[2] == 0U ||
				     (uint32_t)(ts_ms - clients[i].cooldown_ms[2]) >= NPU_AUDIT_DEF_COOLDOWN_MS)) {
					clients[i].cooldown_ms[2] = ts_ms ? ts_ms : 1U;
					clients[i].alert_mask |= (1U << NPU_AUDIT_ALERT_FLOW_FLOOD);
					emit_alert(rings, alert_ring, stats, ts_ms,
						   NPU_AUDIT_ALERT_FLOW_FLOOD,
						   clients[i].ip_hbo,
						   af, fl_th,
						   sets[i].sample_dip, sets[i].sample_dport, af, source, sets[i].sample_v6);
				}
			}

			stats->active_clients = live_clients;
			rings->client_generation++;
			hdr->core4_scans = scans;
			hdr->core4_heartbeat = ts_ms;

			acc_bound = 0;
			acc_v4 = 0;
			acc_v6 = 0;
			acc_dpi = 0;
			if (sqm_en) {
				for (uint32_t c = 0; c < NPU_SQM_CLASS_COUNT; c++) {
					sqm_stats->class_flows[c] = acc_class_flows[c];
					acc_class_flows[c] = 0U;
				}
				if (poll_games) {
					sqm_stats->game_flows = acc_game_flows;
					if (fresh_game)
						sqm_stats->game_last_ms = ts_ms;
				}
				acc_game_flows = 0U;
			}
			sec_tick = 0;
			mem_fence();
		}

		if ((uint32_t)(ts_ms - last_mib_ms) >= 200U) {
			sample_gdm_mib(stats);
			last_mib_ms = ts_ms;
			mem_fence();
		}

		if (sqm_en && (uint32_t)(ts_ms - last_sqm_ms) >= 100U) {
			uint32_t dt_ms = ts_ms - last_sqm_ms;
			last_sqm_ms = ts_ms;
			if (!dt_ms)
				dt_ms = 100U;

			sample_gdm_mib(stats);
			uint32_t gidx = sqm_cfg->wan_gdm_idx & 3U;
			uint32_t rx_now = stats->gdm_rx_bytes[gidx];
			uint32_t tx_now = stats->gdm_tx_bytes[gidx];
			uint32_t rx_pkts = stats->gdm_rx_pkts[gidx];
			uint32_t tx_pkts = stats->gdm_tx_pkts[gidx];
			uint32_t lan_now = stats->gdm_tx_bytes[3]; /* CT wired GDM4 */
			uint32_t lan_delta = lan_now - prev_lan_tx;
			prev_lan_tx = lan_now;
			lan_tx_kbps = lan_gen == sqm_cfg->gen ?
				(lan_delta / dt_ms) * 8U + ((lan_delta % dt_ms) * 8U) / dt_ms : 0U;
			lan_gen = sqm_cfg->gen;
			uint32_t rx_delta = rx_now - prev_wan_rx;
			uint32_t tx_delta = tx_now - prev_wan_tx;
			prev_wan_rx = rx_now;
			prev_wan_tx = tx_now;

			uint32_t rx_kbps = (rx_delta / dt_ms) * 8U + ((rx_delta % dt_ms) * 8U) / dt_ms;
			uint32_t tx_kbps = (tx_delta / dt_ms) * 8U + ((tx_delta % dt_ms) * 8U) / dt_ms;
			uint32_t lmgr0 = rd32(QDMA0_BASE + QDMA_LMGR_FREE_OFF) & 0x3ffffU;
			uint32_t lmgr1 = rd32(QDMA1_BASE + QDMA_LMGR_FREE_OFF) & 0x3ffffU;
			uint32_t p7_oq = rd32(FE_BASE + FE_PSE_P7_OQ_OFF);

			sqm_stats->wan_rx_kbps = rx_kbps;
			sqm_stats->wan_tx_kbps = tx_kbps;
			sqm_stats->lmgr_free_q0 = lmgr0;
			sqm_stats->lmgr_free_q1 = lmgr1;
			sqm_stats->pse_p7_oq = p7_oq;

			uint32_t hold_ms = sqm_cfg->game_hold_ms ? sqm_cfg->game_hold_ms : 3000U;
			uint32_t active_gen = sqm_stats->active_gen;
			if (sqm_udp_activity(activity, flow_pol, active_gen, ts_ms, stats->uptime_ms) &&
			    sqm_cfg->enabled && sqm_cfg->gen == active_gen && !sqm_stats->meter_pending)
				sqm_stats->game_last_ms = ts_ms;
			uint32_t g_act = (sqm_stats->game_flows > 0U ||
					  (sqm_stats->game_last_ms > 0U &&
					   (uint32_t)(ts_ms - sqm_stats->game_last_ms) < hold_ms)) ? 1U : 0U;
			sqm_stats->game_active = g_act;
			if (g_act && ifc_pressure_ready(sqm_cfg, sqm_stats)) {
				game_mask = ifc_game_demand(tx_delta, tx_pkts - prev_tx_pkts, dt_ms, game_mask & 1U) |
					(ifc_game_demand(rx_delta, rx_pkts - prev_rx_pkts, dt_ms, game_mask & 2U) << 1);
			} else {
				game_mask = 0;
			}
			prev_rx_pkts = rx_pkts;
			prev_tx_pkts = tx_pkts;

			struct npu_sqm_cfg cfg_copy;
			for (uint32_t b = 0; b < sizeof(cfg_copy); b++)
				((uint8_t *)&cfg_copy)[b] = ((const volatile uint8_t *)sqm_cfg)[b];

			recent_load = ifc_sample_load(&ifc_load, &cfg_copy, sqm_stats, dt_ms);
			uint32_t tgt_dl_bulk = 0U, tgt_dl_bt = 0U, tgt_ul_bulk = 0U, tgt_ul_bt = 0U;
			uint32_t next_mode = NPU_SQM_MODE_IDLE, reason = NPU_SQM_REASON_NONE;
			if (cfg_copy.gen != sqm_stats->active_gen)
				hold_windows = 0U;
			sqm_eval_dynamic_rates(&cfg_copy, g_act, rx_kbps, tx_kbps,
					       lmgr0, lmgr1, ts_ms, &hold_windows,
					       &tgt_dl_bulk, &tgt_dl_bt,
					       &tgt_ul_bulk, &tgt_ul_bt,
					       &next_mode, &reason);

			int cfg_changed = (cfg_copy.gen != sqm_stats->active_gen);
			uint32_t next_dl_bulk = cfg_changed ? tgt_dl_bulk : sqm_ramp_rate(cur_dl_bulk, tgt_dl_bulk);
			uint32_t next_dl_bt = cfg_changed ? tgt_dl_bt : sqm_ramp_rate(cur_dl_bt, tgt_dl_bt);
			uint32_t next_ul_bulk = cfg_changed ? tgt_ul_bulk : sqm_ramp_rate(cur_ul_bulk, tgt_ul_bulk);
			uint32_t next_ul_bt = cfg_changed ? tgt_ul_bt : sqm_ramp_rate(cur_ul_bt, tgt_ul_bt);
			uint32_t bkt = cfg_copy.bucket_kib ? cfg_copy.bucket_kib : 128U;

			if (cfg_changed || sqm_stats->meter_pending || next_dl_bulk != cur_dl_bulk || next_dl_bt != cur_dl_bt ||
			    next_ul_bulk != cur_ul_bulk || next_ul_bt != cur_ul_bt) {
				int programmed = 1;
				sqm_stats->meter_pending = 1U;
				programmed &= sqm_prog_meter(QDMA0_BASE, NPU_SQM_METER_DL_BULK, next_dl_bulk, bkt,
					       &sqm_cfg->meter_lock, sqm_stats);
				programmed &= sqm_prog_meter(QDMA0_BASE, NPU_SQM_METER_DL_BT, next_dl_bt, bkt,
					       &sqm_cfg->meter_lock, sqm_stats);
				programmed &= sqm_prog_meter(QDMA1_BASE, NPU_SQM_METER_DL_BULK, next_dl_bulk, bkt,
					       &sqm_cfg->meter_lock, sqm_stats);
				programmed &= sqm_prog_meter(QDMA1_BASE, NPU_SQM_METER_DL_BT, next_dl_bt, bkt,
					       &sqm_cfg->meter_lock, sqm_stats);
				programmed &= sqm_prog_meter(QDMA0_BASE, NPU_SQM_METER_UL_BULK, next_ul_bulk, bkt,
					       &sqm_cfg->meter_lock, sqm_stats);
				programmed &= sqm_prog_meter(QDMA0_BASE, NPU_SQM_METER_UL_BT, next_ul_bt, bkt,
					       &sqm_cfg->meter_lock, sqm_stats);
				programmed &= sqm_prog_meter(QDMA1_BASE, NPU_SQM_METER_UL_BULK, next_ul_bulk, bkt,
					       &sqm_cfg->meter_lock, sqm_stats);
				programmed &= sqm_prog_meter(QDMA1_BASE, NPU_SQM_METER_UL_BT, next_ul_bt, bkt,
					       &sqm_cfg->meter_lock, sqm_stats);
				programmed &= sqm_prog_meter(QDMA0_BASE, NPU_SQM_METER_DL_CEIL, cfg_copy.dl_kbps, bkt,
					       &sqm_cfg->meter_lock, sqm_stats);
				programmed &= sqm_prog_meter(QDMA1_BASE, NPU_SQM_METER_DL_CEIL, cfg_copy.dl_kbps, bkt,
					       &sqm_cfg->meter_lock, sqm_stats);
				programmed &= sqm_prog_meter(QDMA0_BASE, NPU_SQM_METER_UL_CEIL, cfg_copy.ul_kbps, bkt,
					       &sqm_cfg->meter_lock, sqm_stats);
				programmed &= sqm_prog_meter(QDMA1_BASE, NPU_SQM_METER_UL_CEIL, cfg_copy.ul_kbps, bkt,
					       &sqm_cfg->meter_lock, sqm_stats);
				programmed &= sqm_prog_meter(QDMA0_BASE, NPU_SQM_METER_DL_POLICY_Q3, cfg_copy.dl_kbps, bkt,
						       &sqm_cfg->meter_lock, sqm_stats);
				programmed &= sqm_prog_meter(QDMA1_BASE, NPU_SQM_METER_DL_POLICY_Q3, cfg_copy.dl_kbps, bkt,
						       &sqm_cfg->meter_lock, sqm_stats);
				if (cfg_copy.wed_ch8_kbps) {
					uint32_t rate = cfg_copy.wed_ch8_kbps < next_dl_bulk ? cfg_copy.wed_ch8_kbps : next_dl_bulk;
					programmed &= sqm_prog_meter(QDMA0_BASE, NPU_SQM_METER_WED_CH8, rate, 32U,
								     &sqm_cfg->meter_lock, sqm_stats);
				}
				if (!programmed || sqm_cfg->gen != cfg_copy.gen || !sqm_cfg->enabled)
					continue;
				sqm_stats->dl_bucket_kib = next_dl_bulk ? 1U << sqm_bucket_exp_for_rate(next_dl_bulk, bkt) : 0U;
				sqm_stats->ul_bucket_kib = next_ul_bulk ? 1U << sqm_bucket_exp_for_rate(next_ul_bulk, bkt) : 0U;
				cur_dl_bulk = next_dl_bulk;
				cur_dl_bt = next_dl_bt;
				cur_ul_bulk = next_ul_bulk;
				cur_ul_bt = next_ul_bt;
				sqm_stats->qdma0_bulk_kbps = cur_dl_bulk;
				sqm_stats->qdma0_bt_kbps = cur_dl_bt;
				sqm_stats->qdma1_bulk_kbps = cur_dl_bulk;
				sqm_stats->qdma1_bt_kbps = cur_dl_bt;
				sqm_stats->ul_bulk_kbps = cur_ul_bulk;
				sqm_stats->ul_bt_kbps = cur_ul_bt;
				sqm_stats->active_gen = cfg_copy.gen;
				sqm_stats->last_adjust_reason = cfg_changed ? NPU_SQM_REASON_INIT : reason;
				sqm_stats->last_adjust_ms = ts_ms;
				sqm_stats->adjust_count++;
				mem_fence();
				sqm_stats->meter_pending = 0U;
			}
			cur_mode = next_mode;
			sqm_stats->mode_state = next_mode;
			sqm_stats->wifi_download_gen = sqm_wifi_download_gen(&cfg_copy, next_mode, tx_kbps, lmgr0, lmgr1);
			mem_fence();
		}
	}

	if (was_sqm_en) {
		sqm_stats->wifi_download_gen = 0U;
		sqm_restore_all_foe(foe_dram_base, sram_lock, sqm_cfg->wan_pse_port,
				    sqm_cfg->wan_chan_override, sqm_cfg->wan_chan_orig,
				    sqm_stats, foe_mark);
		sqm_disable_all_meters(&sqm_cfg->meter_lock, sqm_stats);
		sqm_stats->active = 0U;
		sqm_stats->last_adjust_reason = NPU_SQM_REASON_DISABLED;
	}
	sqm_cfg->meter_lock.npu_want = 0U;
	sqm_cfg->meter_lock.npu_active = 0U;
	mem_fence();

	sample_gdm_mib(stats);
	hdr->core4_scans = scans;
	hdr->core4_heartbeat = ts_ms;
	*pol_ready = 0;
	activity->magic = activity->gen = 0;
	map->magic = map->seq = 0;
	for (uint32_t g = 0; g < NPU_IFC_GROUPS; g++)
		boxes[g]->ready = boxes[g]->ack = boxes[g]->decision = boxes[g]->kbps = boxes[g]->small_seq = 0;
	hdr->core4_state = NPU_AUDIT_STATE_STOPPED;
	mem_fence();
	return scans;
}

/* ---------- Core 6: watchlist matcher and per-client risk scorer ---------- */

#endif

static int c6_domain_equal(const char *a, const volatile char *b, uint32_t n)
{
	for (uint32_t i = 0; i < n; i++) {
		uint8_t x = ascii_lower((uint8_t)a[i]);
		uint8_t y = ascii_lower((uint8_t)b[i]);
		if (x != y) return 0;
	}
	return 1;
}

static int c6_rule_match(const struct npu_audit_rule *r,
			 const struct npu_audit_l7_event *ev)
{
	if (!r->enabled) return 0;
	if (r->type == NPU_AUDIT_RULE_DST_IP)
		return ev->ip_ver == 4U && ((ev->dst_ip[0] & r->mask) == (r->ip & r->mask));
	if (r->type == NPU_AUDIT_RULE_DST_PORT)
		return ev->dst_port == (uint16_t)r->port;
	uint32_t hlen = ev->host_len;
	if (hlen > sizeof(ev->host)) hlen = sizeof(ev->host);
	uint32_t plen = 0; while (plen < sizeof(r->domain) && r->domain[plen]) plen++;
	uint32_t start = 0;
	if (r->type == NPU_AUDIT_RULE_DOMAIN_SUFFIX) {
		if (plen >= 2U && r->domain[0] == '*' && r->domain[1] == '.') start = 2U;
		else if (plen && r->domain[0] == '.') start = 1U;
	}
	if (plen == start || !hlen) return 0;
	if (r->type == NPU_AUDIT_RULE_DOMAIN_EXACT)
		return plen - start == hlen && c6_domain_equal(ev->host, r->domain + start, hlen);
	if (r->type == NPU_AUDIT_RULE_DOMAIN_SUFFIX) {
		if (plen <= start || hlen < plen - start) return 0;
		uint32_t slen = plen - start;
		if (c6_domain_equal(ev->host + hlen - slen, r->domain + start, slen))
			return hlen == slen || ev->host[hlen - slen - 1U] == '.';
	}
	return 0;
}

static int oaf_wildcard(const char *host, uint32_t host_len,
			const volatile char *pattern, uint32_t pattern_len)
{
	uint32_t hpos = 0, ppos = 0, retry = 0, star = 0;
	while (hpos < host_len) {
		if (ppos < pattern_len && pattern[ppos] == '*') {
			star = ++ppos;
			retry = hpos;
		} else if (ppos < pattern_len &&
			   ascii_lower(host[hpos]) == ascii_lower(pattern[ppos])) {
			hpos++;
			ppos++;
		} else if (star) {
			hpos = ++retry;
			ppos = star;
		} else {
			return 0;
		}
	}
	while (ppos < pattern_len && pattern[ppos] == '*') ppos++;
	return ppos == pattern_len;
}

static int oaf_ports(uint16_t port, uint16_t minimum, uint16_t maximum)
{
	return !minimum || (port >= minimum && port <= maximum);
}

static int oaf_url_match(const struct npu_audit_http_target *target,
			 const volatile char *pattern, uint32_t length)
{
	if (!target || !length || target->len > sizeof(target->text) || length > target->len) return 0;
	for (uint32_t offset = 0; offset <= target->len - length; offset++) {
		uint32_t byte = 0;
		while (byte < length && target->text[offset + byte] == pattern[byte]) byte++;
		if (byte == length) return 1;
	}
	return 0;
}

static uint16_t oaf_classify(const struct npu_oaf_db_hdr *db, const volatile uint8_t *base,
			     const struct npu_audit_l7_event *event, const struct npu_audit_http_target *target)
{
	const volatile struct npu_oaf_rule *rules = (const volatile void *)(base + db->rules_off);
	uint32_t host_len = event->host_len;
	if (host_len > sizeof(event->host) || event->l7_type == NPU_AUDIT_L7_QUIC_INIT)
		host_len = 0;
	for (uint32_t index = 0; index < host_len; index++) {
		if (event->host[index] == ':') {
			host_len = index;
			break;
		}
	}
	if (host_len && event->host[host_len - 1U] == '.') host_len--;
	uint32_t payload_len = (event->flags & NPU_AUDIT_L7_FLAG_PLEN_MASK) >> NPU_AUDIT_L7_FLAG_PLEN_SHIFT;
	if (payload_len > sizeof(event->payload_head)) payload_len = 0;
	uint16_t fallback = NPU_OAF_UNCLASSIFIED, best = NPU_OAF_UNCLASSIFIED;
	uint32_t specificity = 0;
	for (uint32_t index = 0; index < db->rule_count; index++) {
		const volatile struct npu_oaf_rule *rule = &rules[index];
		uint16_t app_idx = rule->app_idx;
		uint32_t kind = rule->match_kind, proto = rule->proto;
		if (app_idx >= db->app_count) continue;
		uint16_t sport = rule->sport_min, dport = rule->dport_min;
		uint32_t sig_count = rule->sig_count;
		if (proto && proto != event->proto_l4 &&
		    !(kind != NPU_OAF_PORT_SIG && proto == 6U &&
		      event->l7_type == NPU_AUDIT_L7_QUIC_SNI && !sport && !dport && !sig_count))
			continue;
		if (!oaf_ports(event->src_port, sport, rule->sport_max) ||
		    !oaf_ports(event->dst_port, dport, rule->dport_max) || sig_count > sizeof(rule->sig_off))
			continue;
		uint32_t sig = 0;
		for (; sig < sig_count; sig++) {
			uint32_t offset = rule->sig_off[sig];
			if (offset >= payload_len || event->payload_head[offset] != rule->sig_val[sig]) break;
		}
		if (sig != sig_count) continue;
		if (kind == NPU_OAF_PORT_SIG) {
			if (fallback == NPU_OAF_UNCLASSIFIED && payload_len) {
				fallback = app_idx;
				if (!host_len && !target) break;
			}
			continue;
		}
		uint32_t len = rule->str_len, off = rule->str_off, url_len = rule->url_len;
		if (len > sizeof(event->host) || off > db->strings_size || len + url_len > db->strings_size - off)
			continue;
		const volatile char *pattern = (const volatile char *)(base + db->strings_off + off);
		uint32_t bonus = 0;
		if (kind == NPU_OAF_HTTP_URL || kind == NPU_OAF_HTTP_URL_SUFFIX || kind == NPU_OAF_HTTP_URL_WILDCARD) {
			if (event->l7_type != NPU_AUDIT_L7_HTTP_HOST || !oaf_url_match(target, pattern + len, url_len)) continue;
			if (kind == NPU_OAF_HTTP_URL) {
				if (specificity < 2U) { best = app_idx; specificity = 2U; }
				continue;
			}
			bonus = sizeof(event->host) + 2U;
			kind = kind == NPU_OAF_HTTP_URL_SUFFIX ? NPU_OAF_DOMAIN_SUFFIX : NPU_OAF_DOMAIN_WILDCARD;
		}
		if (!host_len || !len) continue;
		if (kind == NPU_OAF_DOMAIN_SUFFIX && len <= host_len && len + 2U + bonus > specificity &&
		    (len == host_len || event->host[host_len - len - 1U] == '.') &&
		    c6_domain_equal(event->host + host_len - len, pattern, len)) {
			best = app_idx;
			specificity = len + 2U + bonus;
			if (len == host_len && (!target || bonus)) break;
		} else if (kind == NPU_OAF_DOMAIN_WILDCARD && 1U + bonus > specificity &&
			   oaf_wildcard(event->host, host_len, pattern, len)) {
			best = app_idx;
			specificity = 1U + bonus;
		}
	}
	return best != NPU_OAF_UNCLASSIFIED ? best : fallback;
}

static uint32_t c6_severity_points(uint32_t sev)
{
	if (sev == NPU_AUDIT_RULE_SEV_HIGH) return 40U;
	if (sev == NPU_AUDIT_RULE_SEV_MED) return 25U;
	return 10U;
}

static void c6_decay_client(volatile struct npu_audit_risk *risk, uint32_t client, uint32_t now)
{
	uint32_t elapsed = (uint32_t)(now - risk->last_ms[client]) / 1000U;
	if (!elapsed) return;
	uint32_t score = risk->score[client];
	risk->score[client] = (uint8_t)(score > elapsed ? score - elapsed : 0U);
	risk->last_ms[client] += elapsed * 1000U;
}

static void c6_add_risk(volatile struct npu_audit_risk *risk, uint32_t c,
				uint32_t points, uint32_t kind, uint32_t now)
{
	if (c >= NPU_AUDIT_MAX_CLIENTS) return;
	c6_decay_client(risk, c, now);
	uint32_t s = risk->score[c] + points; risk->score[c] = (uint8_t)(s > 100U ? 100U : s);
	if (kind == 1U && risk->port_scan[c] != 65535U) risk->port_scan[c]++;
	if (kind == 2U && risk->high_fanout[c] != 65535U) risk->high_fanout[c]++;
	if (kind == 3U && risk->flow_flood[c] != 65535U) risk->flow_flood[c]++;
}

static void c6_decay(volatile struct npu_audit_risk *risk, uint32_t count, uint32_t now)
{
	if (count > NPU_AUDIT_MAX_CLIENTS) count = NPU_AUDIT_MAX_CLIENTS;
	for (uint32_t i = 0; i < count; i++) {
		c6_decay_client(risk, i, now);
	}
}

#ifndef NPU_AUDIT_HOST_TEST
#define OAF_COUNTS ((volatile struct npu_oaf_app_count *)(NPU_AUDIT_SHM_UNCACHED + NPU_AUDIT_OFF_OAF_APP_COUNTS))

static void oaf_add_bytes(volatile uint32_t *low, volatile uint32_t *high, uint32_t bytes)
{
	uint32_t previous = *low;
	*low = previous + bytes;
	if (previous + bytes < previous) (*high)++;
}

static void oaf_count(volatile struct npu_audit_oaf_telem *telem,
		      const struct npu_audit_l7_event *event, uint16_t app, uint16_t cat)
{
	if (app != NPU_OAF_UNCLASSIFIED) {
		telem->classified_events++;
		telem->cat_hits[cat]++;
		oaf_add_bytes(&telem->cat_bytes_lo[cat], &telem->cat_bytes_hi[cat], event->pkt_len);
		volatile struct npu_oaf_app_count *count = &OAF_COUNTS[app];
		oaf_add_bytes(&count->bytes_lo, &count->bytes_hi, event->pkt_len);
		if (count->hits != 0xffffffffU) count->hits++;
		volatile struct npu_oaf_top_app *candidate = &telem->top_apps[0];
		for (uint32_t index = 0; index < NPU_OAF_TOP_CAP; index++) {
			volatile struct npu_oaf_top_app *top = &telem->top_apps[index];
			if (!top->hits || top->app_idx == app) {
				candidate = top;
				break;
			}
			if (top->hits < candidate->hits) candidate = top;
		}
		if (candidate->app_idx == app || candidate->hits < count->hits) {
			candidate->app_idx = app;
			candidate->cat_idx = cat;
			candidate->hits = count->hits;
			candidate->bytes_lo = count->bytes_lo;
			candidate->bytes_hi = count->bytes_hi;
		}
	} else {
		telem->unclassified_events++;
	}
	if (event->ip_ver != 4U) return;
	uint32_t ip = event->src_ip[0];
	for (uint32_t index = 0; index < NPU_OAF_EDGE_CAP; index++) {
		volatile struct npu_oaf_edge *edge = &telem->sankey_edges[index];
		if (!edge->hits || (edge->client_ip == ip && edge->app_idx == app)) {
			if (!edge->hits) telem->edge_count++;
			edge->client_ip = ip;
			edge->app_idx = app;
			edge->cat_idx = cat;
			if (edge->hits != 0xffffffffU) edge->hits++;
			uint32_t bytes = edge->bytes_lo;
			edge->bytes_lo = bytes > 0xffffffffU - event->pkt_len ? 0xffffffffU : bytes + event->pkt_len;
			break;
		}
	}
}

static void oaf_reset(volatile struct npu_audit_oaf_telem *telem,
		      volatile struct npu_audit_event_class *classes, uint32_t generation)
{
	telem->seq++;
	mem_fence();
	zero_mem32((volatile uint32_t *)telem, (sizeof(*telem) - sizeof(telem->seq)) / 4U);
	zero_mem32((volatile uint32_t *)OAF_COUNTS, NPU_OAF_MAX_APPS * sizeof(*OAF_COUNTS) / 4U);
	for (uint32_t index = 0; index < NPU_AUDIT_L7_CAP; index++) {
		classes[index].event_seq = 0;
		classes[index].app_idx = NPU_OAF_UNCLASSIFIED;
		classes[index].cat_idx = NPU_OAF_UNCLASSIFIED;
	}
	telem->active_oaf_gen = generation;
	mem_fence();
	telem->seq++;
}

static int c6_copy_event(const volatile struct npu_audit_l7_event *source,
			 struct npu_audit_l7_event *event, uint32_t cursor)
{
	for (uint32_t byte = 0; byte < sizeof(*event); byte++)
		((uint8_t *)event)[byte] = ((const volatile uint8_t *)source)[byte];
	mem_fence();
	return event->seq == cursor + 1U && source->seq == event->seq;
}

static uint32_t audit_identity(const volatile struct npu_audit_client *clients, uint32_t index)
{
	uint32_t key = clients[index].ip_hbo;
	if (clients[index].ip_ver == 6U)
		for (uint32_t word = 1; word < 4; word++)
			key = (key ^ audit_client_v6(index)[word]) * 2654435761U;
	return key;
}

static uint32_t run_core6(uint32_t arg, volatile struct airoha_npu_aux_slot *slot)
{
	(void)arg;
	volatile struct npu_audit_hdr *hdr = (volatile struct npu_audit_hdr *)(NPU_AUDIT_SHM_UNCACHED + NPU_AUDIT_OFF_HDR);
	volatile struct npu_audit_core6_hdr *c6 = (volatile struct npu_audit_core6_hdr *)(NPU_AUDIT_SHM_UNCACHED + NPU_AUDIT_OFF_CORE6_HDR);
	volatile struct npu_audit_ring_meta *rings = (volatile struct npu_audit_ring_meta *)(NPU_AUDIT_SHM_UNCACHED + NPU_AUDIT_OFF_RINGS);
	volatile struct npu_audit_client *clients = (volatile struct npu_audit_client *)(NPU_AUDIT_SHM_UNCACHED + NPU_AUDIT_OFF_CLIENTS);
	volatile struct npu_audit_alert *alerts = (volatile struct npu_audit_alert *)(NPU_AUDIT_SHM_UNCACHED + NPU_AUDIT_OFF_ALERTS);
	volatile struct npu_audit_l7_event *events = (volatile struct npu_audit_l7_event *)(NPU_AUDIT_SHM_UNCACHED + NPU_AUDIT_OFF_L7_EVENTS);
	volatile struct npu_audit_rule *rules = (volatile struct npu_audit_rule *)(NPU_AUDIT_SHM_UNCACHED + NPU_AUDIT_OFF_RULES);
	volatile struct npu_audit_rule_hit *hits = (volatile struct npu_audit_rule_hit *)(NPU_AUDIT_SHM_UNCACHED + NPU_AUDIT_OFF_RULE_HITS);
	volatile struct npu_audit_risk *risk = (volatile struct npu_audit_risk *)(NPU_AUDIT_SHM_UNCACHED + NPU_AUDIT_OFF_RISK);
	const volatile struct npu_oaf_db_hdr *db = (const volatile void *)(NPU_AUDIT_SHM_UNCACHED + NPU_AUDIT_OFF_OAF_DB);
	volatile struct npu_audit_event_class *classes = (volatile void *)(NPU_AUDIT_SHM_UNCACHED + NPU_AUDIT_OFF_EVENT_CLASS);
	volatile struct npu_audit_oaf_telem *telem = (volatile void *)(NPU_AUDIT_SHM_UNCACHED + NPU_AUDIT_OFF_OAF_TELEM);
	const volatile struct npu_audit_http_target *targets = (const volatile void *)(NPU_AUDIT_SHM_UNCACHED + NPU_AUDIT_OFF_HTTP_TARGETS);
	volatile struct npu_audit_stats *stats = (volatile void *)(NPU_AUDIT_SHM_UNCACHED + NPU_AUDIT_OFF_STATS);
	volatile struct npu_audit_sram_lock *sram_lock = (volatile void *)(NPU_AUDIT_SHM_UNCACHED + NPU_AUDIT_OFF_SRAM_LOCK);
	volatile struct npu_sqm_cfg *sqm_cfg = (volatile void *)(NPU_AUDIT_SHM_UNCACHED + NPU_AUDIT_OFF_SQM_CFG);
	volatile struct npu_sqm_stats *sqm_stats = (volatile void *)(NPU_AUDIT_SHM_UNCACHED + NPU_AUDIT_OFF_SQM_STATS);
	volatile struct npu_sqm_flow_pol *flow_pol = (volatile void *)(NPU_AUDIT_SHM_UNCACHED + NPU_AUDIT_OFF_SQM_FLOW_POL);
	volatile uint8_t *foe_mark = (volatile uint8_t *)(NPU_AUDIT_SHM_UNCACHED + NPU_AUDIT_OFF_SQM_FOE_MARK);
	uint32_t wait_start = rd_mcycle();
	while (hdr->magic != NPU_AUDIT_MAGIC && slot->cmd != NPU_AUX_CMD_STOP &&
	       (uint32_t)(rd_mcycle() - wait_start) < 200U * NPU_CYCLES_PER_MS) { }
	mem_fence();
	if (slot->cmd == NPU_AUX_CMD_STOP) {
		c6->core6_state = NPU_AUDIT_STATE_STOPPED;
		mem_fence();
		return c6->rule_hits_total;
	}
	if (hdr->magic != NPU_AUDIT_MAGIC || hdr->version != NPU_AUDIT_ABI_VERSION) {
		c6->core6_error = 1;
		c6->core6_state = NPU_AUDIT_STATE_ERROR;
		mem_fence();
		return 0xdead0061U;
	}
	c6->core6_error = 0;
	rings->rule_hit_capacity = NPU_AUDIT_RULE_HIT_CAP;
	telem->seq = (telem->seq + 1U) & ~1U;
	oaf_reset(telem, classes, 0);
	c6->core6_state = NPU_AUDIT_STATE_RUNNING;
	mem_fence();
	uint32_t l7_cursor = c6->l7_cursor, alert_cursor = c6->alert_cursor;
	uint32_t oaf_cursor = l7_cursor;
	struct npu_oaf_db_hdr layout;
	uint32_t active_gen = 0;
	int valid_layout = 0;
	uint32_t previous_cycles = rd_mcycle(), remainder_cycles = 0;
	uint32_t now_ms = c6->core6_heartbeat;
	uint32_t client_ips[NPU_AUDIT_MAX_CLIENTS];
	for (uint32_t client = 0; client < NPU_AUDIT_MAX_CLIENTS; client++)
		client_ips[client] = audit_identity(clients, client);
	while (slot->cmd != NPU_AUX_CMD_STOP) {
		uint32_t cycles = rd_mcycle(), delta = cycles - previous_cycles;
		previous_cycles = cycles;
		now_ms += delta / NPU_CYCLES_PER_MS;
		remainder_cycles += delta % NPU_CYCLES_PER_MS;
		if (remainder_cycles >= NPU_CYCLES_PER_MS) {
			remainder_cycles -= NPU_CYCLES_PER_MS;
			now_ms++;
		}
		uint32_t l7_write = rings->l7_write_idx;
		if (l7_write - l7_cursor > NPU_AUDIT_L7_CAP)
			l7_cursor = l7_write - NPU_AUDIT_L7_CAP;
		uint32_t alert_write = rings->alert_write_idx;
		if (alert_write - alert_cursor > NPU_AUDIT_ALERT_CAP)
			alert_cursor = alert_write - NPU_AUDIT_ALERT_CAP;
		mem_fence();
		uint32_t generation = db->gen;
		if (!(generation & 1U)) {
			if (generation != active_gen) {
				mem_fence();
				for (uint32_t byte = 0; byte < sizeof(layout); byte++)
					((uint8_t *)&layout)[byte] = ((const volatile uint8_t *)db)[byte];
				mem_fence();
				if (generation == db->gen) {
					valid_layout = npu_oaf_layout_valid(&layout);
					oaf_reset(telem, classes, generation);
					active_gen = generation;
				}
			}
			if (l7_write - oaf_cursor > NPU_AUDIT_L7_CAP)
				oaf_cursor = l7_write - NPU_AUDIT_L7_CAP;
			for (uint32_t batch = 0; oaf_cursor != l7_write && batch < 16U && active_gen == db->gen;
			     batch++, oaf_cursor++) {
				uint32_t index = oaf_cursor % NPU_AUDIT_L7_CAP;
				struct npu_audit_l7_event event;
				if (!c6_copy_event(&events[index], &event, oaf_cursor)) continue;
				uint16_t app = NPU_OAF_UNCLASSIFIED, cat = NPU_OAF_UNCLASSIFIED;
				if (valid_layout) {
					const volatile uint8_t *base = (const volatile uint8_t *)db;
					struct npu_audit_http_target target;
					const struct npu_audit_http_target *request = 0;
					if (event.l7_type == NPU_AUDIT_L7_HTTP_HOST) {
						target.len = targets[index].len;
						if (target.len && target.len <= sizeof(target.text)) {
							for (uint32_t byte = 0; byte < target.len; byte++) target.text[byte] = targets[index].text[byte];
							request = &target;
						}
					}
					app = oaf_classify(&layout, base, &event, request);
					if (app != NPU_OAF_UNCLASSIFIED) {
						const volatile struct npu_oaf_app *apps = (const volatile void *)(base + layout.apps_off);
						cat = apps[app].cat_idx;
						if (cat >= layout.cat_count) app = cat = NPU_OAF_UNCLASSIFIED;
					}
				}
				mem_fence();
				if (active_gen != db->gen) break;
				if (events[index].seq != event.seq) continue;
				telem->seq++;
				mem_fence();
				classes[index].app_idx = app;
				classes[index].cat_idx = cat;
				classes[index].event_seq = event.seq;
				oaf_count(telem, &event, app, cat);
				mem_fence();
				telem->seq++;

				if (sqm_cfg->enabled) {
					uint8_t cls = NPU_SQM_CLASS_INHERIT;
					if (valid_layout && app != NPU_OAF_UNCLASSIFIED && cat < layout.cat_count) {
						const volatile uint8_t *base = (const volatile uint8_t *)db;
						const volatile struct npu_oaf_app *apps = (const volatile void *)(base + layout.apps_off);
						const volatile struct npu_oaf_cat *cats = (const volatile void *)(base + layout.cats_off);
						cls = apps[app].sqm_class;
						if (cls == NPU_SQM_CLASS_INHERIT)
							cls = cats[cat].sqm_class;
						if (cls >= NPU_SQM_CLASS_COUNT)
							cls = NPU_SQM_CLASS_Q3;
					} else {
						cls = sqm_port_baseline_class(event.src_port, event.dst_port, event.proto_l4);
					}
					if (cls < NPU_SQM_CLASS_COUNT) {
						uint32_t foe_base = stats->foe_tb_base;
						if (event.ip_ver == 6U) {
							sqm_v6_store(&event, cls, stats->uptime_ms);
						} else if (event.ip_ver == 4U) {
							uint32_t ip_lo, ip_hi;
							uint16_t p_lo, p_hi;
							sqm_normalize_key_v4(event.src_ip[0], event.src_port,
									     event.dst_ip[0], event.dst_port,
									     &ip_lo, &ip_hi, &p_lo, &p_hi);
							sqm_pol_upsert(flow_pol, ip_lo, ip_hi, p_lo, p_hi,
								       event.proto_l4, 4U, cls, 0U,
								       app, cat, event.foe_hash, stats->uptime_ms);
							if (event.foe_hash < NPU_AUDIT_FOE_MAX && foe_base) {
								uint32_t ea = phys_to_uncached(foe_base + (uint32_t)event.foe_hash * 80U);
								uint32_t ib1 = rd32(ea);
								if (((ib1 >> 28) & 3U) == 2U && (((ib1 >> 25) & 7U) == 0U)) {
									uint32_t osip = rd32(ea + 4U);
									uint32_t odip = rd32(ea + 8U);
									uint32_t oports = rd32(ea + 12U);
									uint16_t odport = (uint16_t)(oports & 0xffffU);
									uint16_t osport = (uint16_t)(oports >> 16);
									uint32_t olo, ohi;
									uint16_t oplo, ophi;
									sqm_normalize_key_v4(osip, osport, odip, odport,
											     &olo, &ohi, &oplo, &ophi);
									if (olo != ip_lo || ohi != ip_hi || oplo != p_lo || ophi != p_hi)
										sqm_pol_upsert(flow_pol, olo, ohi, oplo, ophi,
											       event.proto_l4, 4U, cls, 0U,
											       app, cat, event.foe_hash, stats->uptime_ms);
								}
							}
						}
						if (event.foe_hash < NPU_AUDIT_FOE_MAX && foe_base)
							sqm_rewrite_foe(event.foe_hash, foe_base, sram_lock, 2U,
									sqm_cfg->wan_pse_port, sqm_cfg->wan_chan_override,
									sqm_cfg->wan_chan_orig, sqm_cfg->dl_kbps,
									cls, 1, 0, sqm_stats, foe_mark, 0, 0, 0);
					}
				}
			}
		}
		uint32_t active = rings->client_count;
		if (active > NPU_AUDIT_MAX_CLIENTS) active = NPU_AUDIT_MAX_CLIENTS;
		for (uint32_t client = 0; client < active; client++) {
			uint32_t ip = audit_identity(clients, client);
			if (client_ips[client] == ip) continue;
			client_ips[client] = ip;
			risk->score[client] = 0;
			risk->port_scan[client] = 0;
			risk->high_fanout[client] = 0;
			risk->flow_flood[client] = 0;
			risk->watch_hits[client] = 0;
			risk->last_ms[client] = now_ms;
		}
		if (hdr->ctrl_flags & NPU_AUDIT_CLASSIFY_ONLY) {
			l7_cursor = l7_write;
			alert_cursor = alert_write;
		}
		uint32_t rules_active = c6->rules_active;
		if (rules_active > NPU_AUDIT_MAX_RULES) rules_active = NPU_AUDIT_MAX_RULES;
		for (; l7_cursor != l7_write; l7_cursor++) {
			struct npu_audit_l7_event event;
			if (!c6_copy_event(&events[l7_cursor % NPU_AUDIT_L7_CAP], &event, l7_cursor)) continue;
			for (uint32_t rule_index = 0; rule_index < rules_active; rule_index++) {
				struct npu_audit_rule rule;
				uint32_t generation = c6->rules_gen;
				if (generation & 1U) break;
				mem_fence();
				for (uint32_t byte = 0; byte < sizeof(rule); byte++)
					((uint8_t *)&rule)[byte] = ((volatile uint8_t *)&rules[rule_index])[byte];
				mem_fence();
				if (generation != c6->rules_gen || !c6_rule_match(&rule, &event)) continue;
				uint32_t write_index = rings->rule_hit_write_idx;
				volatile struct npu_audit_rule_hit *hit = &hits[write_index % NPU_AUDIT_RULE_HIT_CAP];
				if (write_index - rings->rule_hit_read_idx >= NPU_AUDIT_RULE_HIT_CAP)
					rings->rule_hit_overflow++;
				hit->seq = 0;
				mem_fence();
				hit->ts_ms = event.ts_ms;
				hit->rule_idx = rule_index;
				hit->severity = rule.severity;
				hit->client_ip = event.src_ip[0];
				hit->event_seq = event.seq;
				hit->dst_ip = event.dst_ip[0];
				hit->dst_port = event.dst_port;
				for (uint32_t byte = 0; byte < sizeof(hit->host); byte++)
					hit->host[byte] = byte < event.host_len && byte < 79U ? event.host[byte] : 0;
				hit->seq = write_index + 1U;
				mem_fence();
				rings->rule_hit_write_idx = write_index + 1U;
				c6->rule_hits_total++;
				rules[rule_index].match_count++;
				for (uint32_t client = 0; client < active; client++) {
					if (clients[client].ip_hbo != event.src_ip[0]) continue;
					if (event.ip_ver == 6U ? clients[client].ip_ver != 6U ||
					    !same_v6(audit_client_v6(client), event.src_ip) : clients[client].ip_ver == 6U) continue;
					c6_add_risk(risk, client, c6_severity_points(rule.severity), 0, now_ms);
					if (risk->watch_hits[client] != 65535U) risk->watch_hits[client]++;
					break;
				}
			}
		}
		for (; alert_cursor != alert_write; alert_cursor++) {
			struct npu_audit_alert alert;
			volatile struct npu_audit_alert *source = &alerts[alert_cursor % NPU_AUDIT_ALERT_CAP];
			for (uint32_t byte = 0; byte < sizeof(alert); byte++)
				((uint8_t *)&alert)[byte] = ((volatile uint8_t *)source)[byte];
			mem_fence();
			if (alert.seq != alert_cursor + 1U || source->seq != alert.seq ||
			    alert.alert_type < 1U || alert.alert_type > 3U) continue;
			for (uint32_t client = 0; client < active; client++) {
				if (clients[client].ip_hbo != alert.client_ip) continue;
				if (alert.proto & NPU_AUDIT_ALERT_V6) {
					uint32_t source_ip[4] = { alert.client_ip, alert.reserved[0], alert.reserved[1], alert.reserved[2] };
					if (clients[client].ip_ver != 6U || !same_v6(audit_client_v6(client), source_ip)) continue;
				} else if (clients[client].ip_ver == 6U) continue;
				uint32_t points = alert.alert_type == NPU_AUDIT_ALERT_PORT_SCAN ? 30U :
					(alert.alert_type == NPU_AUDIT_ALERT_HIGH_FANOUT ? 25U : 20U);
				c6_add_risk(risk, client, points, alert.alert_type, now_ms);
				break;
			}
		}
		if (now_ms - c6->last_decay_ms >= 1000U) {
			c6_decay(risk, active, now_ms);
			c6->last_decay_ms = now_ms;
		}
		c6->core6_heartbeat = now_ms;
		c6->core6_loops++;
		c6->l7_cursor = l7_cursor;
		c6->alert_cursor = alert_cursor;
		mem_fence();
	}
	c6->core6_state = NPU_AUDIT_STATE_STOPPED;
	mem_fence();
	return c6->rule_hits_total;
}

__attribute__((section(".text.entry")))
uint32_t _start(uint32_t hart_id, uint32_t arg, volatile struct airoha_npu_aux_slot *slot)
{
	if (hart_id == 4U)
		return run_core4(arg, slot);
	if (hart_id == 5U)
		return run_core5(arg, slot);
	if (hart_id == 6U)
		return run_core6(arg, slot);
	return 0xdead0004U;
}
#endif /* !NPU_AUDIT_HOST_TEST */
