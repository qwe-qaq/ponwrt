/* Temporary hostapd controls for the CT 2.4 GHz rekey test. */
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/un.h>
#include <unistd.h>

int main(int argc, char **argv)
{
	struct sockaddr_un local = { .sun_family = AF_UNIX };
	struct sockaddr_un ap = {
		.sun_family = AF_UNIX,
		.sun_path = "/var/run/hostapd/phy0-ap0",
	};
	struct timeval tv = { .tv_sec = 2 };
	const char *msg;
	char buf[64];
	int fd, n;

	if (argc != 2)
		return 1;
	if (!strcmp(argv[1], "start"))
		msg = "SET wpa_ptk_rekey 12";
	else if (!strcmp(argv[1], "stop"))
		msg = "SET wpa_ptk_rekey 0";
	else if (!strcmp(argv[1], "detail"))
		msg = "SET logger_syslog_level 1";
	else if (!strcmp(argv[1], "normal"))
		msg = "SET logger_syslog_level 2";
	else if (!strcmp(argv[1], "reload"))
		msg = "RELOAD_BSS";
	else
		return 1;
	fd = socket(AF_UNIX, SOCK_DGRAM, 0);
	if (fd < 0 || bind(fd, (void *)&local, sizeof(sa_family_t)) ||
	    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv)) ||
	    sendto(fd, msg, strlen(msg), 0, (void *)&ap, sizeof(ap)) < 0) {
		perror("hostapd control");
		return 2;
	}
	n = recv(fd, buf, sizeof(buf), 0);
	close(fd);
	if (n < 0)
		perror("hostapd reply");
	return n != 3 || memcmp(buf, "OK\n", 3);
}
