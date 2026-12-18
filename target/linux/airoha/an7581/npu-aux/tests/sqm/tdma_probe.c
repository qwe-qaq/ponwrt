// SPDX-License-Identifier: GPL-2.0-only
/* CT lab only. Sample completed TDMA0 descriptors for split_burst(). */
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/mman.h>
#include <unistd.h>

static void sample(volatile const uint32_t *desc, volatile const uint32_t *pool,
		   unsigned port)
{
	uint32_t status = desc[1], addr = desc[2], cookie = desc[4];
	unsigned slot = (cookie & 0x7fffffff) >> 14;
	volatile const uint32_t *rx;
	uint32_t word[31];

	if (!(status >> 31) || (status & 65535) != 293 || slot >= 3000 ||
	    addr != 0x94000000 + slot * 2048 + 74)
		return;
	rx = pool + slot * 512;
	if (rx[29] != 0x78527463 || __builtin_bswap16(rx[27]) != port ||
	    __builtin_bswap16(rx[27] >> 16) != port + 1000)
		return;
	for (unsigned i = 0; i < 31; i++)
		word[i] = rx[i];
	__sync_synchronize();
	if (desc[1] != status || desc[2] != addr || desc[4] != cookie ||
	    rx[14] != word[14] || rx[30] != word[30] || word[29] != 0x78527463 ||
	    __builtin_bswap16(word[27]) != port || __builtin_bswap16(word[27] >> 16) != port + 1000)
		return;
	unsigned seq = __builtin_bswap32(word[30]);
	if (seq >= 1200)
		return;
	printf("%u %u %u %x %x %x %x %x %x %x %x %x %x %u %u\n",
	       seq, word[4] & 3, word[1] & 1023, word[0] & 0xf800ffff, word[1] & 0x9ffff800,
	       word[2] & 0xbfafe000, word[3] & 0x64430000, word[6] & 0xffff, word[8] & 0xf000f,
	       word[21] >> 16, word[22] & 255, word[23] & 0xff3f0000, word[24] & 0xff00,
	       !!(word[28] >> 16), !!(word[10] | (word[11] & 65535)));
}

int main(int argc, char **argv)
{
	unsigned port = argc == 2 ? strtoul(argv[1], NULL, 10) : 0;
	if (port < 47600 || port >= 47680)
		return 1;
	int fd = open("/dev/mem", O_RDONLY | O_SYNC);
	if (fd < 0)
		return 2;
	volatile const uint32_t *regs = mmap(NULL, 4096, PROT_READ, MAP_SHARED, fd, 0x1fb50000);
	volatile const uint32_t *sram = mmap(NULL, 0xa000, PROT_READ, MAP_SHARED, fd, 0x1e800000);
	volatile const uint32_t *pool = mmap(NULL, 0x5dc000, PROT_READ, MAP_SHARED, fd, 0x94000000);
	close(fd);
	if (regs == MAP_FAILED || sram == MAP_FAILED || pool == MAP_FAILED)
		return 3;
	if (regs[0x800 / 4] != 0x1e801780 || regs[0x804 / 4] != 1024)
		return 4;
	unsigned tail = regs[0x80c / 4];
	if (tail >= 1024)
		return 5;
	puts("ready");
	fflush(stdout);
	for (unsigned tick = 0; tick < 12000; tick++) {
		unsigned head = regs[0x80c / 4];
		if (head >= 1024)
			return 6;
		while (head != tail) {
			sample(sram + 0x1780 / 4 + tail * 8, pool, port);
			tail = (tail + 1) & 1023;
		}
		usleep(1000);
	}
	return 0;
}
