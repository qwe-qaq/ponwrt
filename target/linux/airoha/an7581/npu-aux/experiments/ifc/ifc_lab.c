// SPDX-License-Identifier: GPL-2.0-only
/* HG5585F-CT lab only. Two fixed IPv4/UDP tuples, accounting only.
 * Derived from pce_dpi_probe.c and the AN7581 ifc_get_acnt ABI.
 * Run exclusively on the CPU-init build with IFC disabled and no IFC owner.
 */
#include <fcntl.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/file.h>
#include <sys/mman.h>
#include <time.h>
#include <unistd.h>

typedef uint32_t u32;
static volatile u32 *fe;
static volatile sig_atomic_t stop;
static void cancel(int sig) { stop = sig; }
#define REG(off) fe[(off) / 4]
#define barrier() __sync_synchronize()

static int access_page(unsigned bank, unsigned id, unsigned page, int write,
                       u32 *words, unsigned n)
{
	if (write)
		for (unsigned i = 0; i < n; i++)
			REG(0x210 + i * 4) = words[i];
	barrier();
	REG(0x204) = 1 | (write << 1) | (bank << 4) | (page << 8) | (id << 16);
	barrier();
	for (int tries = 0; tries < 10000; tries++) {
		if (!(REG(0x204) & 0x80000000U))
			continue;
		barrier();
		if (!write)
			for (unsigned i = 0; i < n; i++)
				words[i] = REG(0x210 + i * 4);
		return 0;
	}
	return -1;
}

struct row { u32 tcam[2][9][2], action[3][3]; };
enum operation { SNAPSHOT, RESTORE, INSTALL };

static int transfer(unsigned id, struct row *r, enum operation op)
{
	static const unsigned size[] = {2, 3, 1};
	/* Write a key/mask via bank 0. Snapshot and restore both banks. */
	for (int b = 0; b < (op == INSTALL ? 1 : 2); b++)
		for (int p = 0; p < 9; p++)
			if (access_page(b, id, p, op != SNAPSHOT, r->tcam[b][p], 2))
				return -1;
	for (int p = 0; p < 3; p++)
		if (access_page(2, id, p, op != SNAPSHOT, r->action[p], size[p]))
			return -1;
	return 0;
}

static int sample(void)
{
	struct timespec ts;
	unsigned long long v[4];
	for (unsigned i = 0; i < 2; i++) {
		u32 w[4];
		if (access_page(3, 30 + i, 0, 0, w, 4))
			return -1;
		v[2*i] = ((uint64_t)w[1] << 32) | w[0];
		v[2*i+1] = ((uint64_t)(w[3] & 0xffffff) << 32) | w[2];
	}
	clock_gettime(CLOCK_MONOTONIC, &ts);
	printf("%lld.%09ld %llu %llu %llu %llu\n", (long long)ts.tv_sec,
	       ts.tv_nsec, v[0], v[1], v[2], v[3]);
	return 0;
}

int main(int argc, char **argv)
{
	struct row saved[2] = {0};
	int rc = 1;
	char board[64];
	FILE *f = fopen("/tmp/sysinfo/board_name", "r");
	if (!f || !fgets(board, sizeof(board), f) ||
	    strcmp(board, "fiberhome,hg5585f-ct\n"))
		return 1;
	fclose(f);
	int down = argc == 2 && !strcmp(argv[1], "--down");
	int dpi = argc == 2 && !strcmp(argv[1], "--dpi");
	u32 port = dpi ? 8443U : 47611U;
	if (argc > 2 || (argc == 2 && !down && !dpi && strcmp(argv[1], "--measure")))
		return 1;
	int fd = open("/dev/mem", O_RDWR | O_SYNC);
	if (fd < 0 || flock(fd, LOCK_EX | LOCK_NB))
		return 1;
	fe = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0x1fb50000);
	if (fe == MAP_FAILED)
		return 1;
	u32 cfg = REG(0x200);
	if ((cfg & 1) || !(REG(0x70) & 4))
		return 1;
	for (unsigned i = 0; i < 2; i++) {
		if (transfer(50+i, &saved[i], SNAPSHOT) || saved[i].action[2][0] & 0x80000000U)
			return 1;
	}
	if (sample() || sample())
		return 1;
	if (argc == 1)
		return 0;
	signal(SIGINT, cancel);
	signal(SIGTERM, cancel);
	signal(SIGHUP, cancel);
	signal(SIGPIPE, SIG_IGN);
	for (unsigned i = 0; i < 2; i++) {
		struct row r = {0}, check = {0};
		r.tcam[0][1][0] = 17;
		r.tcam[0][1][1] = 0xff;
		r.tcam[0][2][0] = down ? 0x0a0a1401 : 0x0a0a1402;
		r.tcam[0][3][0] = down ? 0x0a0a1402 : 0x0a0a0a0a;
		r.tcam[0][6][0] = down ? (port << 16) | (47601U+i) :
					     ((47601U+i) << 16) | port;
		r.tcam[0][2][1] = r.tcam[0][3][1] = r.tcam[0][6][1] = ~0U;
		r.tcam[0][8][0] = 0x42;
		r.tcam[0][8][1] = 0xc2;
		r.action[2][0] = 0xc8000000U | ((30+i) << 16);
		if (transfer(50+i, &r, INSTALL) || transfer(50+i, &check, SNAPSHOT) ||
		    memcmp(r.action, check.action, sizeof(r.action)))
			goto restore;
	}
	barrier();
	REG(0x200) = cfg | 1;
	barrier();
	for (int i = 0; i <= 360 && !stop; i++) {
		if (sample())
			goto restore;
		usleep(100000);
	}
	rc = 0;
restore:
	REG(0x200) = cfg;
	barrier();
	for (unsigned i = 0; i < 2; i++) {
		struct row check = {0};
		if (transfer(50+i, &saved[i], RESTORE) || transfer(50+i, &check, SNAPSHOT) ||
		    memcmp(&saved[i], &check, sizeof(check)))
			rc = 2;
	}
	if (REG(0x200) != cfg)
		rc = 2;
	fprintf(stderr, "result=%d cfg=%08x\n", rc, REG(0x200));
	return rc;
}
