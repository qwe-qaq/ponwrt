/* CT LAN receiver for test_tdma_retry_live.py. */
#include <arpa/inet.h>
#include <errno.h>
#include <poll.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

int main(int argc, char **argv)
{
	struct sockaddr_in local = { .sin_family = AF_INET };
	struct sockaddr_in peer = { .sin_family = AF_INET };
	struct pollfd pfd = { .events = POLLIN };
	unsigned char buf[252], expected[251] = { 0 };
	int size = 1024 * 1024, port, count = 0, ret;

	if (argc != 3 || inet_pton(AF_INET, argv[1], &peer.sin_addr) != 1)
		return 1;
	port = atoi(argv[2]);
	if (port < 47600 || port >= 47680)
		return 1;
	peer.sin_port = htons(port);
	local.sin_addr.s_addr = inet_addr("10.10.10.1");
	local.sin_port = htons(port + 1000);
	alarm(25);
	pfd.fd = socket(AF_INET, SOCK_DGRAM, 0);
	if (pfd.fd < 0 ||
	    setsockopt(pfd.fd, SOL_SOCKET, SO_RCVBUF, &size, sizeof(size)) ||
	    bind(pfd.fd, (void *)&local, sizeof(local)) ||
	    connect(pfd.fd, (void *)&peer, sizeof(peer))) {
		perror("CT receiver");
		return 2;
	}
	memcpy(expected, "ctRx", 4);
	puts("ready");
	fflush(stdout);
	while ((ret = poll(&pfd, 1, count ? 1500 : 5000)) > 0) {
		uint32_t index;

		if (recv(pfd.fd, buf, sizeof(buf), 0) != sizeof(expected))
			return 3;
		memcpy(&index, buf + 4, sizeof(index));
		memcpy(expected + 4, &index, sizeof(index));
		if (memcmp(buf, expected, sizeof(expected)))
			return 4;
		printf("%u\n", ntohl(index));
		count++;
	}
	close(pfd.fd);
	return ret < 0 || !count || fflush(stdout);
}
