#define _POSIX_C_SOURCE 200809L
#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <getopt.h>
#include <inttypes.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>
#include "oaf.h"

#ifndef DEBUGFS_ROOT
#define DEBUGFS_ROOT "/sys/kernel/debug"
#endif
#ifndef AUDIT_LOCK
#define AUDIT_LOCK "/var/lock/airoha-npu-audit.lock"
#endif
#define AUX DEBUGFS_ROOT "/airoha_npu_aux/"
#define DPI DEBUGFS_ROOT "/ppe/audit_dpi_mode"
#define PPE_CONFIG DEBUGFS_ROOT "/ppe/config"
#define SQM_QOS DEBUGFS_ROOT "/ppe/sqm_qos"
#define IFC_STATUS DEBUGFS_ROOT "/ppe/ifc_status"
#define IFC_TEST DEBUGFS_ROOT "/ppe/ifc_test"
#define IFC_AUTO DEBUGFS_ROOT "/ppe/ifc_auto"
#define SNAP_END (NPU_AUDIT_OFF_CLIENT_V6 + NPU_AUDIT_MAX_CLIENTS * 16U)

_Static_assert(__BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__, "SHM requires little endian");

struct aux_core {
	unsigned int state, cmd, fault_mcause, fault_mepc, fault_mtval;
	bool found;
};

struct snapshot {
	_Alignas(uint32_t) unsigned char data[SNAP_END];
	struct aux_core aux[3];
	int dpi_mode;
	struct npu_oaf_db_hdr db;
	struct npu_oaf_cat cats[NPU_OAF_MAX_CATS];
	struct npu_oaf_app apps[NPU_OAF_MAX_APPS];
	struct npu_audit_event_class classes[NPU_AUDIT_L7_CAP];
	struct npu_audit_oaf_telem telem;
	bool loaded, have_telem;
	struct npu_sqm_cfg sqm_cfg;
	struct npu_sqm_stats sqm_stats;
	bool have_sqm;
	uint32_t q_tx[2][8], q_drop[2][8];
	uint32_t q_chan[2], chan_rate[2];
	uint32_t dl_egress_bucket_kib, ul_egress_bucket_kib;
	bool q_armed[2], wred_en[2];
};

static void pause_poll(void)
{
	struct timespec delay = { .tv_nsec = 10000000 };
	while (nanosleep(&delay, &delay) && errno == EINTR)
		;
}

static int transfer(int fd, void *buffer, size_t length, off_t offset, bool writing)
{
	unsigned char *bytes = buffer;
	size_t done = 0;
	while (done < length) {
		ssize_t count = writing ? pwrite(fd, bytes + done, length - done, offset + done) :
			pread(fd, bytes + done, length - done, offset + done);
		if (count < 0 && errno == EINTR)
			continue;
		if (count <= 0) {
			if (!count)
				errno = EIO;
			return -1;
		}
		done += (size_t)count;
	}
	return 0;
}

static int write_text(const char *path, const char *text)
{
	int fd = open(path, O_WRONLY | O_CLOEXEC);
	ssize_t count;
	if (fd < 0)
		return -1;
	do {
		count = write(fd, text, strlen(text));
	} while (count < 0 && errno == EINTR);
	if (count >= 0 && (size_t)count != strlen(text)) {
		errno = EIO;
		count = -1;
	}
	int saved = errno;
	if (close(fd) && count >= 0)
		return -1;
	errno = saved;
	return count < 0 ? -1 : 0;
}

static int read_aux(struct aux_core cores[3])
{
	char *line = NULL;
	size_t capacity = 0;
	FILE *file = fopen(AUX "status", "r");
	memset(cores, 0, 3 * sizeof(*cores));
	if (!file)
		return -1;
	while (getline(&line, &capacity, file) >= 0) {
		unsigned int core;
		if (sscanf(line, "core=%u enabled=", &core) != 1 || core < 4 || core > 6)
			continue;
		struct aux_core *entry = &cores[core - 4];
		char *state = strstr(line, " state="), *cmd = strstr(line, " cmd=");
		char *cause = strstr(line, " fault_mcause="), *epc = strstr(line, " fault_mepc=");
		char *tval = strstr(line, " fault_mtval=");
		if (state && cmd && cause && epc && tval &&
		    sscanf(state, " state=%x", &entry->state) == 1 &&
		    sscanf(cmd, " cmd=%x", &entry->cmd) == 1 &&
		    sscanf(cause, " fault_mcause=%x", &entry->fault_mcause) == 1 &&
		    sscanf(epc, " fault_mepc=%x", &entry->fault_mepc) == 1 &&
		    sscanf(tval, " fault_mtval=%x", &entry->fault_mtval) == 1)
			entry->found = true;
	}
	int failed = ferror(file);
	free(line);
	fclose(file);
	if (failed || !cores[0].found || !cores[1].found || !cores[2].found) {
		errno = EIO;
		return -1;
	}
	return 0;
}

static int ensure_debugfs(void)
{
	if (!access(AUX "ctrl", F_OK))
		return 0;
	if (mount("debugfs", DEBUGFS_ROOT, "debugfs", 0, NULL) && errno != EBUSY)
		return -1;
	return access(AUX "ctrl", F_OK);
}

static int wait_ppe(void)
{
	for (unsigned int poll = 0; poll <= 500; poll++) {
		FILE *file = fopen(PPE_CONFIG, "r");
		if (file) {
			char line[128];
			bool ready = false;
			while (fgets(line, sizeof(line), file)) {
				if (!strcmp(line, "ppe_initialized: 1\n")) {
					ready = true;
					break;
				}
			}
			int saved = ferror(file) ? EIO : 0;
			fclose(file);
			if (saved) {
				errno = saved;
				return -1;
			}
			if (ready) return 0;
		} else if (errno != ENOENT) {
			return -1;
		}
		if (poll < 500) pause_poll();
	}
	fprintf(stderr, "PPE did not initialize\n");
	errno = ETIMEDOUT;
	return -1;
}

static int wait_sqm(int fd, bool enabled, uint32_t generation)
{
	struct npu_sqm_stats stats;
	for (unsigned int poll = 0; poll < 150; poll++) {
		if (transfer(fd, &stats, sizeof(stats), NPU_AUDIT_OFF_SQM_STATS, false))
			return -1;
		if (enabled ? stats.active && !stats.meter_pending && stats.active_gen == generation : !stats.active)
			return 0;
		pause_poll();
	}
	errno = ETIMEDOUT;
	return -1;
}

/* An armed test has no samples yet. Cancel it too, before changing the
 * policy generation or stopping the core that acknowledges IFC samples. */
static int cancel_ifc(void)
{
	FILE *file = fopen(IFC_STATUS, "r");
	if (!file)
		return errno == ENOENT ? 0 : -1;
	char line[1024];
	bool ok = fgets(line, sizeof(line), file) && strchr(line, '\n');
	fclose(file);
	if (!ok) {
		errno = EIO;
		return -1;
	}
	if (strstr(line, " active=1 ") || strstr(line, " arming=1 "))
		return write_text(strstr(line, " persistent=1 ") ? IFC_AUTO : IFC_TEST, "0\n");
	return 0;
}

static int start_ifc_auto(void)
{
	for (unsigned int poll = 0; poll < 150; poll++) {
		if (!write_text(IFC_AUTO, "1\n"))
			return 0;
		if (errno != EAGAIN)
			return -1;
		pause_poll();
	}
	errno = ETIMEDOUT;
	return -1;
}

static int stop_sqm_hw(void)
{
	if (cancel_ifc())
		return -1;
	/* Reserved RAM can retain RUNNING and active across a warm reboot.
	 * Only a live Core 4 can acknowledge a meter shutdown. */
	struct aux_core cores[3];
	if (read_aux(cores))
		return -1;
	int fd = open(AUX "shm", O_RDWR | O_CLOEXEC);
	if (fd < 0)
		return -1;
	struct npu_sqm_cfg cfg;
	struct npu_audit_hdr header;
	int result = transfer(fd, &header, sizeof(header), 0, false);
	if (!result && cores[0].state == 2 && header.magic == NPU_AUDIT_MAGIC &&
	    header.version == NPU_AUDIT_ABI_VERSION) {
		result = transfer(fd, &cfg, sizeof(cfg), NPU_AUDIT_OFF_SQM_CFG, false);
		if (!result && cfg.enabled) {
			cfg.enabled = 0;
			result = transfer(fd, &cfg.enabled, sizeof(cfg.enabled),
					  NPU_AUDIT_OFF_SQM_CFG + offsetof(struct npu_sqm_cfg, enabled), true);
		}
		if (!result && header.core4_state == NPU_AUDIT_STATE_RUNNING)
			result = wait_sqm(fd, false, 0);
	}
	int saved = errno;
	close(fd);
	if (result) {
		errno = saved;
		return -1;
	}
	if (!access(SQM_QOS, F_OK))
		return write_text(SQM_QOS, "reset\n");
	return errno == ENOENT ? 0 : -1;
}

static int stop_audit(void)
{
	struct aux_core cores[3];
	int failed = 0, saved = 0;
	if (access(AUX "ctrl", F_OK) && errno == ENOENT && access(DPI, F_OK))
		return 0;
	if (stop_sqm_hw()) {
		failed = -1;
		saved = errno;
	}
	if (write_text(DPI, "0\n"))
		return -1;
	for (int core = 6; core >= 4; core--) {
		char command[32];
		snprintf(command, sizeof(command), "stop %d\n", core);
		if (write_text(AUX "ctrl", command)) {
			failed = -1;
			saved = errno;
		}
	}
	for (unsigned int poll = 0; poll <= 100; poll++) {
		if (read_aux(cores))
			return -1;
		bool stopped = true;
		for (unsigned int index = 0; index < 3; index++)
			if (cores[index].state == 2 || cores[index].cmd)
				stopped = false;
		if (stopped) {
			if (failed)
				errno = saved;
			return failed;
		}
		if (poll < 100)
			pause_poll();
	}
	errno = ETIMEDOUT;
	return -1;
}

static int wait_core(int fd, unsigned int core)
{
	struct npu_audit_hdr header;
	struct npu_audit_core6_hdr core6;
	for (unsigned int poll = 0; poll <= 50; poll++) {
		if (transfer(fd, &header, sizeof(header), 0, false) ||
		    transfer(fd, &core6, sizeof(core6), NPU_AUDIT_OFF_CORE6_HDR, false))
			return -1;
		uint32_t state = core == 4 ? header.core4_state :
			core == 5 ? header.core5_state : core6.core6_state;
		uint32_t error = core == 4 ? header.core4_error :
			core == 5 ? header.core5_error : core6.core6_error;
		if (header.magic == NPU_AUDIT_MAGIC && header.version == NPU_AUDIT_ABI_VERSION &&
		    state == NPU_AUDIT_STATE_RUNNING && !error)
			return 0;
		if (poll < 50)
			pause_poll();
	}
	errno = ETIMEDOUT;
	return -1;
}

static int number(const char *text, uint32_t minimum, uint32_t maximum, uint32_t *value)
{
	char *end;
	errno = 0;
	unsigned long parsed = strtoul(text, &end, 10);
	if (errno || !*text || *end || *text == '-' || parsed < minimum || parsed > maximum) {
		errno = EINVAL;
		return -1;
	}
	*value = (uint32_t)parsed;
	return 0;
}

static int parse_rules(const char *path, struct npu_audit_rule rules[64], uint32_t *count)
{
	FILE *file = fopen(path, "r");
	char *line = NULL;
	size_t capacity = 0;
	unsigned int line_number = 0;
	int result = -1;
	*count = 0;
	memset(rules, 0, 64 * sizeof(*rules));
	if (!file)
		return -1;
	while (getline(&line, &capacity, file) >= 0) {
		line_number++;
		char *comment = strchr(line, '#');
		if (comment)
			*comment = 0;
		char *context, *type = strtok_r(line, " \t\r\n", &context);
		if (!type)
			continue;
		char *severity = strtok_r(NULL, " \t\r\n", &context);
		char *value = strtok_r(NULL, " \t\r\n", &context);
		if (!severity || !value || strtok_r(NULL, " \t\r\n", &context) || *count == 64)
			goto invalid;
		struct npu_audit_rule *rule = &rules[*count];
		rule->enabled = 1;
		if (!strcmp(severity, "low"))
			rule->severity = 1;
		else if (!strcmp(severity, "med"))
			rule->severity = 2;
		else if (!strcmp(severity, "high"))
			rule->severity = 3;
		else if (number(severity, 1, 3, &rule->severity))
			goto invalid;
		if (!strcmp(type, "suffix") || !strcmp(type, "exact")) {
			rule->type = !strcmp(type, "suffix") ? NPU_AUDIT_RULE_DOMAIN_SUFFIX : NPU_AUDIT_RULE_DOMAIN_EXACT;
			if (rule->type == NPU_AUDIT_RULE_DOMAIN_SUFFIX) {
				if (!strncmp(value, "*.", 2))
					value += 2;
				else if (*value == '.')
					value++;
			}
			size_t length = strlen(value);
			if (!length || length >= sizeof(rule->domain))
				goto invalid;
			for (size_t index = 0; index < length; index++) {
				unsigned char character = (unsigned char)value[index];
				if (character < 33 || character > 126)
					goto invalid;
				rule->domain[index] = (char)tolower(character);
			}
		} else if (!strcmp(type, "ip")) {
			struct in_addr address;
			uint32_t prefix = 32;
			char *slash = strchr(value, '/');
			if (slash) {
				*slash++ = 0;
				if (number(slash, 0, 32, &prefix))
					goto invalid;
			}
			if (inet_pton(AF_INET, value, &address) != 1)
				goto invalid;
			rule->type = NPU_AUDIT_RULE_DST_IP;
			rule->mask = prefix ? UINT32_MAX << (32 - prefix) : 0;
			rule->ip = ntohl(address.s_addr) & rule->mask;
		} else if (!strcmp(type, "port")) {
			rule->type = NPU_AUDIT_RULE_DST_PORT;
			if (number(value, 1, 65535, &rule->port))
				goto invalid;
		} else {
			goto invalid;
		}
		(*count)++;
	}
	if (ferror(file))
		goto done;
	result = 0;
	goto done;
invalid:
	fprintf(stderr, "%s:%u: invalid rule (maximum 64 rules)\n", path, line_number);
	errno = EINVAL;
done:
	free(line);
	int saved = errno;
	fclose(file);
	errno = saved;
	return result;
}

static int publish_rules(int fd, struct npu_audit_rule rules[64], uint32_t count)
{
	struct npu_audit_hdr header;
	uint32_t generation, control[2];
	if (transfer(fd, &header, sizeof(header), 0, false))
		return -1;
	if (header.magic != NPU_AUDIT_MAGIC || header.version != NPU_AUDIT_ABI_VERSION) {
		errno = EPROTO;
		return -1;
	}
	if (transfer(fd, &generation, 4, NPU_AUDIT_OFF_CORE6_HDR + 16, false))
		return -1;
	control[0] = (generation & 1) ? generation : generation + 1;
	control[1] = 0;
	if (transfer(fd, control, sizeof(control), NPU_AUDIT_OFF_CORE6_HDR + 16, true) ||
	    transfer(fd, rules, 64 * sizeof(*rules), NPU_AUDIT_OFF_RULES, true) ||
	    transfer(fd, &count, 4, NPU_AUDIT_OFF_CORE6_HDR + 20, true))
		return -1;
	generation = control[0] + 1;
	return transfer(fd, &generation, 4, NPU_AUDIT_OFF_CORE6_HDR + 16, true);
}

static int load_rules(const char *path)
{
	struct npu_audit_rule rules[64];
	uint32_t count;
	if (parse_rules(path, rules, &count))
		return -1;
	int fd = open(AUX "shm", O_RDWR | O_CLOEXEC);
	if (fd < 0)
		return -1;
	int result = publish_rules(fd, rules, count), saved = errno;
	close(fd);
	errno = saved;
	return result;
}

static int publish_oaf(int fd, struct npu_oaf_db_hdr *db)
{
	struct npu_audit_hdr header;
	uint32_t gen;
	const size_t offset = offsetof(struct npu_oaf_db_hdr, gen);
	const size_t tail = offset + sizeof(gen);
	if (transfer(fd, &header, sizeof(header), NPU_AUDIT_OFF_HDR, false)) return -1;
	if (header.magic != NPU_AUDIT_MAGIC || header.version != NPU_AUDIT_ABI_VERSION) {
		errno = EPROTO;
		return -1;
	}
	if (transfer(fd, &gen, sizeof(gen), NPU_AUDIT_OFF_OAF_DB + offset, false)) return -1;
	gen |= 1U;
	if (transfer(fd, &gen, sizeof(gen), NPU_AUDIT_OFF_OAF_DB + offset, true) ||
	    transfer(fd, db, offset, NPU_AUDIT_OFF_OAF_DB, true) ||
	    transfer(fd, (char *)db + tail, db->total_bytes - tail, NPU_AUDIT_OFF_OAF_DB + tail, true))
		return -1;
	db->gen = gen == UINT32_MAX ? 2 : gen + 1U;
	return transfer(fd, &db->gen, sizeof(db->gen), NPU_AUDIT_OFF_OAF_DB + offset, true);
}

static int load_oaf(const char *db_path, const char *cfg_path)
{
	struct npu_oaf_db_hdr *db = oaf_import(db_path, cfg_path);
	if (!db) return -1;
	int fd = open(AUX "shm", O_RDWR | O_CLOEXEC);
	int result = fd < 0 ? -1 : publish_oaf(fd, db);
	int saved = errno;
	if (fd >= 0) close(fd);
	if (!result)
		printf("{\"ok\":true,\"has_db\":%s,\"has_cfg\":%s,\"cats\":%u,\"apps\":%u,\"rules\":%u,\"bytes\":%u,\"gen\":%u}\n",
		       db->source_flags & NPU_OAF_SOURCE_DB ? "true" : "false",
		       db->source_flags & NPU_OAF_SOURCE_CFG ? "true" : "false", db->cat_count,
		       db->app_count, db->rule_count, db->total_bytes, db->gen);
	free(db);
	errno = saved;
	return result;
}

static int start_audit(const char *firmware, uint32_t mode, uint32_t port_scan,
		       uint32_t fanout, uint32_t flood, uint32_t samples, uint32_t flags, const char *rule_file,
		       const char *db_path, const char *cfg_path)
{
	struct stat info;
	struct npu_audit_rule rules[64];
	uint32_t rule_count = 0;
	bool have_rules = rule_file != NULL;
	int input = -1, output = -1, shm = -1, result = -1;
	if (have_rules && parse_rules(rule_file, rules, &rule_count)) {
		if (errno != ENOENT)
			return -1;
		have_rules = false;
	}
	struct npu_oaf_db_hdr *db = oaf_import(db_path, cfg_path);
	if (!db) return -1;
	input = open(firmware, O_RDONLY | O_CLOEXEC);
	if (input < 0) goto done;
	if (fstat(input, &info))
		goto done;
	if (!S_ISREG(info.st_mode) || info.st_size <= 0 || info.st_size > 0x100000) {
		errno = EINVAL;
		goto done;
	}
	if (ensure_debugfs() || wait_ppe() || stop_audit())
		goto done;
	output = open(AUX "payload", O_WRONLY | O_CLOEXEC);
	if (output < 0)
		goto cleanup;
	unsigned char buffer[4096];
	off_t total = 0;
	while (total < info.st_size) {
		size_t length = info.st_size - total > (off_t)sizeof(buffer) ? sizeof(buffer) : (size_t)(info.st_size - total);
		if (transfer(input, buffer, length, total, false) || transfer(output, buffer, length, total, true))
			goto cleanup;
		total += length;
	}
	if (close(output)) {
		output = -1;
		goto cleanup;
	}
	output = -1;
	shm = open(AUX "shm", O_RDWR | O_CLOEXEC);
	/* Invalidate any previous handshake before the new Core 5 initializes SHM. */
	uint32_t invalid_magic = 0;
	if (shm < 0 || transfer(shm, &invalid_magic, sizeof(invalid_magic), 0, true) ||
	    write_text(AUX "ctrl", "run 5 84420000 1\n") || wait_core(shm, 5))
		goto cleanup;
	uint32_t thresholds[5] = { flags, samples, port_scan, fanout, flood };
	if (transfer(shm, thresholds, sizeof(thresholds), offsetof(struct npu_audit_hdr, ctrl_flags), true))
		goto cleanup;
	char command[64];
	snprintf(command, sizeof(command), "run 4 84420000 %x\n", (port_scan & 255) | ((fanout & 255) << 8));
	if (write_text(AUX "ctrl", command) || wait_core(shm, 4) ||
	    write_text(AUX "ctrl", "run 6 84420000 0\n") || wait_core(shm, 6) ||
	    (have_rules && publish_rules(shm, rules, rule_count)) || publish_oaf(shm, db))
		goto cleanup;
	snprintf(command, sizeof(command), "%u\n", mode);
	if (write_text(DPI, command))
		goto cleanup;
	result = 0;
	goto done;
cleanup: {
	int saved = errno;
	if (stop_audit())
		perror("auditor cleanup");
	errno = saved;
}
done: {
	int saved = errno;
	free(db);
	if (input >= 0)
		close(input);
	if (output >= 0)
		close(output);
	if (shm >= 0)
		close(shm);
	errno = saved;
	return result;
}
}

static size_t utf8_width(const unsigned char *text, size_t length)
{
	unsigned int lead = text[0];
	size_t width = lead < 0xc2 || lead > 0xf4 ? 0 : lead < 0xe0 ? 2 : lead < 0xf0 ? 3 : 4;
	if (!width || width > length) return 0;
	for (size_t index = 1; index < width; index++)
		if ((text[index] & 0xc0) != 0x80) return 0;
	if ((lead == 0xe0 && text[1] < 0xa0) || (lead == 0xed && text[1] > 0x9f) ||
	    (lead == 0xf0 && text[1] < 0x90) || (lead == 0xf4 && text[1] > 0x8f)) return 0;
	return width;
}

static void json_text(const char *text, size_t length, bool utf8)
{
	putchar('"');
	for (size_t index = 0; index < length && text[index]; index++) {
		unsigned char character = (unsigned char)text[index];
		size_t width = utf8 && character >= 128 ? utf8_width((const unsigned char *)text + index, length - index) : 0;
		if (width) {
			fwrite(text + index, 1, width, stdout);
			index += width - 1;
			continue;
		}
		if (character == '"' || character == '\\')
			printf("\\%c", character);
		else if (character < 32 || character >= 127)
			printf("\\u%04x", character);
		else
			putchar(character);
	}
	putchar('"');
}

static void json_string(const char *text, size_t length)
{
	json_text(text, length, false);
}

static void json_ip(const uint32_t *words, unsigned int version)
{
	uint32_t network[4];
	char text[INET6_ADDRSTRLEN];
	for (unsigned int index = 0; index < 4; index++)
		network[index] = htonl(version == 6 ? words[index] : words[0]);
	if (!inet_ntop(version == 6 ? AF_INET6 : AF_INET, network, text, sizeof(text)))
		strcpy(text, "0.0.0.0");
	json_string(text, sizeof(text));
}

static void json_v4(uint32_t address)
{
	uint32_t words[4] = { address, 0, 0, 0 };
	json_ip(words, 4);
}

static const char *l7_name(uint32_t type)
{
	static const char *const names[] = { "NONE", "TLS_SNI", "HTTP_HOST", "DNS_QUERY", "QUIC_INIT", "SAMPLE", "QUIC_SNI" };
	return type < sizeof(names) / sizeof(names[0]) ? names[type] : "UNKNOWN";
}

static const char *alert_name(uint32_t type)
{
	static const char *const names[] = { "UNKNOWN", "PORT_SCAN", "HIGH_FANOUT", "FLOW_FLOOD" };
	return type < sizeof(names) / sizeof(names[0]) ? names[type] : "UNKNOWN";
}

static int read_oaf_snapshot(int fd, struct snapshot *snapshot)
{
	struct npu_oaf_db_hdr *db = &snapshot->db;
	const off_t gen_off = NPU_AUDIT_OFF_OAF_DB + offsetof(struct npu_oaf_db_hdr, gen);
	const off_t seq_off = NPU_AUDIT_OFF_OAF_TELEM + offsetof(struct npu_audit_oaf_telem, seq);
	for (unsigned int attempt = 0; attempt < 8; attempt++) {
		uint32_t seq, seq_after, gen, gen_after;
		if (transfer(fd, &gen, sizeof(gen), gen_off, false)) return -1;
		if (gen & 1U) continue;
		if (transfer(fd, db, sizeof(*db), NPU_AUDIT_OFF_OAF_DB, false)) return -1;
		if (db->gen != gen) continue;
		bool valid = npu_oaf_layout_valid(db);
		if (valid &&
		    ((db->cat_count && transfer(fd, snapshot->cats, db->cat_count * sizeof(snapshot->cats[0]), NPU_AUDIT_OFF_OAF_DB + db->cats_off, false)) ||
		     (db->app_count && transfer(fd, snapshot->apps, db->app_count * sizeof(snapshot->apps[0]), NPU_AUDIT_OFF_OAF_DB + db->apps_off, false))))
			return -1;
		if (transfer(fd, &gen_after, sizeof(gen_after), gen_off, false)) return -1;
		if (gen != gen_after) continue;
		snapshot->loaded = valid;
		for (unsigned int read = 0; read < 8; read++) {
			if (transfer(fd, &seq, sizeof(seq), seq_off, false)) return -1;
			if (seq & 1U) continue;
			if (transfer(fd, &snapshot->telem, sizeof(snapshot->telem), NPU_AUDIT_OFF_OAF_TELEM, false) ||
			    transfer(fd, snapshot->classes, sizeof(snapshot->classes), NPU_AUDIT_OFF_EVENT_CLASS, false) ||
			    transfer(fd, &seq_after, sizeof(seq_after), seq_off, false) ||
			    transfer(fd, &gen_after, sizeof(gen_after), gen_off, false)) return -1;
			if (gen != gen_after) break;
			if (seq != seq_after || seq != snapshot->telem.seq) continue;
			snapshot->have_telem = snapshot->telem.active_oaf_gen == gen;
			return 0;
		}
		if (gen == gen_after) return 0;
		snapshot->loaded = false;
	}
	return 0;
}

static uint32_t sqm_egress_bucket(uint32_t kib)
{
	if (kib < 4U)
		return 4U;
	return 1U << (31 - __builtin_clz(kib));
}

static void read_sqm_qos_file(struct snapshot *snapshot)
{
	const struct npu_sqm_cfg *cfg = &snapshot->sqm_cfg;
	unsigned int seen[2] = { 0 };
	uint32_t channel[2] = { 0 };
	FILE *file = fopen(SQM_QOS, "r");
	if (!file)
		return;
	char line[256];
	while (fgets(line, sizeof(line), file)) {
		unsigned int bank, ch, en, rate, bkt, mode;
		unsigned int q[8];
		if (sscanf(line, "wred qdma=%u enabled=%u", &bank, &en) == 2 && bank < 2) {
			snapshot->wred_en[bank] = !!en;
		} else if (sscanf(line, "chan qdma=%u ch=%u rate_kbps=%u bucket_kib=%u mode=%u",
				  &bank, &ch, &rate, &bkt, &mode) == 5 && bank < 2 && ch < 32) {
			if (rate > snapshot->chan_rate[bank])
				snapshot->chan_rate[bank] = rate;
			if (!cfg->enabled || !rate || !bkt)
				continue;
			if (bank == cfg->wan_bank && ch == cfg->wan_chan && rate == cfg->ul_kbps)
				snapshot->ul_egress_bucket_kib = sqm_egress_bucket(bkt);
			else if (bank == 0 && ch + 1 == cfg->lan_qdma0_chan && rate == cfg->dl_kbps)
				snapshot->dl_egress_bucket_kib = sqm_egress_bucket(bkt);
		} else if (!strncmp(line, "queue_", 6)) {
			char kind[5], extra;
			int n = sscanf(line, "queue_%4s qdma=%u ch=%u %u %u %u %u %u %u %u %u %c",
				       kind, &bank, &ch, &q[0], &q[1], &q[2], &q[3],
				       &q[4], &q[5], &q[6], &q[7], &extra);
			if (n < 2 || bank >= 2)
				continue;
			unsigned int bit = !strcmp(kind, "tx") ? 1 : !strcmp(kind, "drop") ? 2 : 0;
			if (!bit)
				continue;
			if (n != 11 || ch >= 32 || (seen[bank] & bit) ||
			    (seen[bank] && channel[bank] != ch)) {
				seen[bank] = 4; /* Reject this bank for the whole snapshot. */
				continue;
			}
			channel[bank] = ch;
			seen[bank] |= bit;
			uint32_t *dst = bit == 1 ? snapshot->q_tx[bank] : snapshot->q_drop[bank];
			for (int i = 0; i < 8; i++)
				dst[i] = q[i];
		}
	}
	for (unsigned int bank = 0; bank < 2; bank++) {
		snapshot->q_armed[bank] = seen[bank] == 3 && !ferror(file);
		if (snapshot->q_armed[bank]) {
			snapshot->q_chan[bank] = channel[bank];
		} else {
			memset(snapshot->q_tx[bank], 0, sizeof(snapshot->q_tx[bank]));
			memset(snapshot->q_drop[bank], 0, sizeof(snapshot->q_drop[bank]));
		}
	}
	fclose(file);
}

static int read_snapshot(struct snapshot *snapshot, bool full)
{
	if (read_aux(snapshot->aux))
		return -1;
	if (snapshot->aux[0].state != 2 && snapshot->aux[1].state != 2 &&
	    snapshot->aux[2].state != 2)
		goto hardware;
	int fd = open(AUX "shm", O_RDONLY | O_CLOEXEC);
	if (fd < 0)
		return -1;
	int result = transfer(fd, snapshot->data, full ? 0x18000 : 0x140, 0, false);
	if (!result)
		result = transfer(fd, snapshot->data + NPU_AUDIT_OFF_CORE6_HDR,
			full ? SNAP_END - NPU_AUDIT_OFF_CORE6_HDR : 64, NPU_AUDIT_OFF_CORE6_HDR, false);
	const struct npu_audit_hdr *header = (const void *)snapshot->data;
	if (!result && full && header->magic == NPU_AUDIT_MAGIC && header->version == NPU_AUDIT_ABI_VERSION)
		result = read_oaf_snapshot(fd, snapshot);
	if (!result && header->magic == NPU_AUDIT_MAGIC && header->version >= 4U) {
		if (!transfer(fd, &snapshot->sqm_cfg, sizeof(snapshot->sqm_cfg), NPU_AUDIT_OFF_SQM_CFG, false) &&
		    !transfer(fd, &snapshot->sqm_stats, sizeof(snapshot->sqm_stats), NPU_AUDIT_OFF_SQM_STATS, false))
			snapshot->have_sqm = true;
	}
	int saved = errno;
	close(fd);
	errno = saved;
	if (result)
		return -1;
	if (snapshot->aux[0].state != 2)
		memset(&snapshot->sqm_stats, 0, sizeof(snapshot->sqm_stats));
hardware:
	read_sqm_qos_file(snapshot);
	FILE *file = fopen(DPI, "r");
	if (!file)
		return -1;
	result = fscanf(file, "%d", &snapshot->dpi_mode) == 1 ? 0 : -1;
	fclose(file);
	if (result)
		errno = EIO;
	return result;
}

#define REGION(snapshot, type, offset) ((const struct type *)((snapshot)->data + (offset)))
#define FIELD(object, field) printf("\"" #field "\":%" PRIu32 ",", (object)->field)

static bool is_running(const struct snapshot *snapshot)
{
	const struct npu_audit_hdr *header = REGION(snapshot, npu_audit_hdr, 0);
	const struct npu_audit_core6_hdr *core6 = REGION(snapshot, npu_audit_core6_hdr, NPU_AUDIT_OFF_CORE6_HDR);
	return header->magic == NPU_AUDIT_MAGIC && header->version == NPU_AUDIT_ABI_VERSION &&
		snapshot->aux[0].state == 2 && snapshot->aux[1].state == 2 && snapshot->aux[2].state == 2 &&
		header->core4_state == 2 && header->core5_state == 2 && core6->core6_state == 2 &&
		!header->core4_error && !header->core5_error && !core6->core6_error &&
		!snapshot->aux[0].fault_mcause && !snapshot->aux[1].fault_mcause && !snapshot->aux[2].fault_mcause;
}

static const struct npu_oaf_app *find_app(const struct snapshot *snapshot, uint16_t index)
{
	return snapshot->loaded && index < snapshot->db.app_count ? &snapshot->apps[index] : NULL;
}

static const struct npu_oaf_cat *find_cat(const struct snapshot *snapshot, const struct npu_oaf_app *app)
{
	return app && app->cat_idx < snapshot->db.cat_count ? &snapshot->cats[app->cat_idx] : NULL;
}

static void print_identity(const struct snapshot *snapshot, uint16_t index)
{
	const struct npu_oaf_app *app = find_app(snapshot, index);
	const struct npu_oaf_cat *cat = find_cat(snapshot, app);
	printf("\"app_id\":%u,\"app_name\":", app ? app->app_id : 0);
	json_text(app ? app->name : "", app ? sizeof(app->name) : 0, true);
	printf(",\"cat_id\":%u,\"cat_name\":", cat ? cat->cat_id : 0);
	json_text(cat ? cat->name : "", cat ? sizeof(cat->name) : 0, true);
}

static uint64_t byte_total(uint32_t lo, uint32_t hi)
{
	return ((uint64_t)hi << 32) | lo;
}

static int compare_apps(const void *left, const void *right)
{
	const struct npu_oaf_top_app *first = left, *second = right;
	if (first->hits != second->hits) return first->hits < second->hits ? 1 : -1;
	return (int)first->app_idx - (int)second->app_idx;
}

static void print_oaf(const struct snapshot *snapshot)
{
	const struct npu_oaf_db_hdr empty = {0};
	const struct npu_oaf_db_hdr *db = snapshot->loaded ? &snapshot->db : &empty;
	const struct npu_audit_oaf_telem *telem = &snapshot->telem;
	bool ready = snapshot->have_telem;
	printf(",\"oaf\":{\"loaded\":%s,\"has_db\":%s,\"has_cfg\":%s,\"gen\":%u,\"cats\":%u,\"apps\":%u,\"rules\":%u,\"bytes\":%u,"
	       "\"classified_events\":%u,\"unclassified_events\":%u},\"categories\":[",
	       db->rule_count ? "true" : "false", db->source_flags & NPU_OAF_SOURCE_DB ? "true" : "false",
	       db->source_flags & NPU_OAF_SOURCE_CFG ? "true" : "false", db->gen, db->cat_count, db->app_count,
	       db->rule_count, db->total_bytes, ready ? telem->classified_events : 0, ready ? telem->unclassified_events : 0);
	for (uint32_t index = 0; index < db->cat_count; index++) {
		const struct npu_oaf_cat *cat = &snapshot->cats[index];
		printf("%s{\"cat_idx\":%u,\"cat_id\":%u,\"name\":", index ? "," : "", index, cat->cat_id);
		json_text(cat->name, sizeof(cat->name), true);
		printf(",\"hits\":%u,\"bytes\":%" PRIu64 "}", ready ? telem->cat_hits[index] : 0,
		       ready ? byte_total(telem->cat_bytes_lo[index], telem->cat_bytes_hi[index]) : 0);
	}
	printf("],\"top_apps\":[");
	bool comma = false;
	if (ready) {
		struct npu_oaf_top_app top[NPU_OAF_TOP_CAP];
		memcpy(top, telem->top_apps, sizeof(top));
		qsort(top, NPU_OAF_TOP_CAP, sizeof(top[0]), compare_apps);
		for (uint32_t index = 0; index < NPU_OAF_TOP_CAP && top[index].hits; index++) {
			const struct npu_oaf_app *app = find_app(snapshot, top[index].app_idx);
			const struct npu_oaf_cat *cat = find_cat(snapshot, app);
			if (!cat || app->cat_idx != top[index].cat_idx) continue;
			printf("%s{\"app_idx\":%u,\"app_id\":%u,\"name\":", comma ? "," : "", top[index].app_idx, app->app_id);
			json_text(app->name, sizeof(app->name), true);
			printf(",\"cat_idx\":%u,\"cat_name\":", app->cat_idx);
			json_text(cat->name, sizeof(cat->name), true);
			printf(",\"hits\":%u,\"bytes\":%" PRIu64 "}", top[index].hits, byte_total(top[index].bytes_lo, top[index].bytes_hi));
			comma = true;
		}
	}
	printf("],\"sankey_edges\":[");
	comma = false;
	for (uint32_t index = 0; ready && index < telem->edge_count && index < NPU_OAF_EDGE_CAP; index++) {
		const struct npu_oaf_edge *edge = &telem->sankey_edges[index];
		if (!edge->hits) continue;
		printf("%s{\"client_ip\":", comma ? "," : "");
		json_v4(edge->client_ip);
		printf(",\"app_idx\":%u,\"cat_idx\":%u,", edge->app_idx, edge->cat_idx);
		print_identity(snapshot, edge->app_idx);
		printf(",\"hits\":%u,\"bytes\":%u}", edge->hits, edge->bytes_lo);
		comma = true;
	}
	putchar(']');
}

static const char *sqm_mode_name(uint32_t m)
{
	static const char *const names[] = { "idle", "game", "congestion", "rtt" };
	return m < 4 ? names[m] : "idle";
}

static const char *sqm_reason_name(uint32_t r)
{
	static const char *const names[] = { "none", "init", "idle_recover", "game_active", "high_load", "rtt_spike", "disabled" };
	return r < 7 ? names[r] : "none";
}

static void print_sqm(const struct snapshot *snapshot)
{
	const struct npu_sqm_cfg *c = &snapshot->sqm_cfg;
	const struct npu_sqm_stats *s = &snapshot->sqm_stats;
	printf(",\"sqm\":{\"config_gen\":%u,\"active_gen\":%u,\"meter_pending\":%u,"
	       "\"wan_bank\":%u,\"wan_chan\":%u,\"dl_bucket_kib\":%u,\"ul_bucket_kib\":%u,",
	       c->gen, s->active_gen, s->meter_pending, c->wan_bank, c->wan_chan,
	       s->dl_bucket_kib, s->ul_bucket_kib);
	printf("\"dl_egress_bucket_kib\":%u,\"ul_egress_bucket_kib\":%u,",
	       snapshot->dl_egress_bucket_kib, snapshot->ul_egress_bucket_kib);
	printf("\"ifc_auto_supported\":%s,", access(IFC_AUTO, R_OK | W_OK) ? "false" : "true");
	printf("\"available\":%s,\"enabled\":%s,\"active\":%s,\"mode_state\":%u,\"mode_name\":\"%s\","
	       "\"last_adjust_reason\":%u,\"reason_name\":\"%s\",\"last_adjust_ms\":%u,\"adjust_count\":%u,"
	       "\"ul_kbps\":%u,\"dl_kbps\":%u,\"wed_ch8_kbps\":%u,\"bulk_pct_idle\":%u,\"bulk_pct_game\":%u,"
	       "\"bt_pct_idle\":%u,\"bt_pct_game\":%u,\"bucket_kib\":%u,\"auto_demote_en\":%s,"
	       "\"auto_demote_sec\":%u,\"game_hold_ms\":%u,\"wan_pse_port\":%u,\"wan_gdm_idx\":%u,"
	       "\"flags\":%u,\"rtt_ms\":%u,\"rtt_base_ms\":%u,\"rtt_thresh_ms\":%u,"
	       "\"game_active\":%s,\"game_flows\":%u,\"game_last_ms\":%u,"
	       "\"wan_rx_kbps\":%u,\"wan_tx_kbps\":%u,\"lmgr_free_q0\":%u,\"lmgr_free_q1\":%u,\"pse_p7_oq\":%u,"
	       "\"qdma0_bulk_kbps\":%u,\"qdma0_bt_kbps\":%u,\"qdma1_bulk_kbps\":%u,\"qdma1_bt_kbps\":%u,"
	       "\"ul_bulk_kbps\":%u,\"ul_bt_kbps\":%u,"
	       "\"foe_rewrite_ok\":%u,\"foe_rewrite_fail\":%u,\"foe_rev_sync\":%u,\"foe_restored\":%u,"
	       "\"auto_demoted\":%u,\"meter_prog_ok\":%u,\"meter_prog_fail\":%u,\"wed_qid_skipped\":%u,"
	       "\"wred\":[%s,%s],\"queue_armed\":[%s,%s],\"queue_chan\":[%u,%u],\"chan_rate\":[%u,%u],\"class_flows\":[",
	       snapshot->have_sqm ? "true" : "false", c->enabled ? "true" : "false", s->active ? "true" : "false",
	       s->mode_state, sqm_mode_name(s->mode_state),
	       s->last_adjust_reason, sqm_reason_name(s->last_adjust_reason), s->last_adjust_ms, s->adjust_count,
	       c->ul_kbps, c->dl_kbps, c->wed_ch8_kbps, c->bulk_pct_idle, c->bulk_pct_game,
	       c->bt_pct_idle, c->bt_pct_game, c->bucket_kib, c->auto_demote_en ? "true" : "false",
	       c->auto_demote_sec, c->game_hold_ms, c->wan_pse_port, c->wan_gdm_idx,
	       c->flags, c->rtt_ms, c->rtt_base_ms, c->rtt_thresh_ms,
	       s->game_active ? "true" : "false", s->game_flows, s->game_last_ms,
	       s->wan_rx_kbps, s->wan_tx_kbps, s->lmgr_free_q0, s->lmgr_free_q1, s->pse_p7_oq,
	       s->qdma0_bulk_kbps, s->qdma0_bt_kbps, s->qdma1_bulk_kbps, s->qdma1_bt_kbps,
	       s->ul_bulk_kbps, s->ul_bt_kbps,
	       s->foe_rewrite_ok, s->foe_rewrite_fail, s->foe_rev_sync, s->foe_restored,
	       s->auto_demoted, s->meter_prog_ok, s->meter_prog_fail, s->wed_qid_skipped,
	       snapshot->wred_en[0] ? "true" : "false", snapshot->wred_en[1] ? "true" : "false",
	       snapshot->q_armed[0] ? "true" : "false", snapshot->q_armed[1] ? "true" : "false",
	       snapshot->q_chan[0], snapshot->q_chan[1], snapshot->chan_rate[0], snapshot->chan_rate[1]);
	for (int i = 0; i < 8; i++)
		printf("%s%u", i ? "," : "", s->class_flows[i]);
	printf("],\"class_rewrites\":[");
	for (int i = 0; i < 8; i++)
		printf("%s%u", i ? "," : "", s->class_rewrites[i]);
	printf("],\"queue_tx\":[[");
	for (int i = 0; i < 8; i++)
		printf("%s%u", i ? "," : "", snapshot->q_tx[0][i]);
	printf("],[");
	for (int i = 0; i < 8; i++)
		printf("%s%u", i ? "," : "", snapshot->q_tx[1][i]);
	printf("]],\"queue_drop\":[[");
	for (int i = 0; i < 8; i++)
		printf("%s%u", i ? "," : "", snapshot->q_drop[0][i]);
	printf("],[");
	for (int i = 0; i < 8; i++)
		printf("%s%u", i ? "," : "", snapshot->q_drop[1][i]);
	printf("]]}");
}

static void print_json(const struct snapshot *snapshot, bool full, uint32_t limit)
{
	const struct npu_audit_hdr *header = REGION(snapshot, npu_audit_hdr, 0);
	const struct npu_audit_stats *stats = REGION(snapshot, npu_audit_stats, NPU_AUDIT_OFF_STATS);
	const struct npu_audit_ring_meta *rings = REGION(snapshot, npu_audit_ring_meta, NPU_AUDIT_OFF_RINGS);
	const struct npu_audit_core6_hdr *core6 = REGION(snapshot, npu_audit_core6_hdr, NPU_AUDIT_OFF_CORE6_HDR);
	printf("{\"available\":true,\"running\":%s,\"dpi_mode\":%d,\"hdr\":{", is_running(snapshot) ? "true" : "false", snapshot->dpi_mode);
	FIELD(header, magic); FIELD(header, version); FIELD(header, ctrl_flags);
	FIELD(header, max_sample_pkts); FIELD(header, port_scan_thresh); FIELD(header, fanout_thresh);
	FIELD(header, flow_flood_thresh); FIELD(header, window_ms); FIELD(header, core4_state); FIELD(header, core5_state);
	FIELD(header, core4_heartbeat); FIELD(header, core5_heartbeat); FIELD(header, core4_scans); FIELD(header, core5_polls);
	FIELD(header, core4_error); printf("\"core5_error\":%u},\"core6\":{", header->core5_error);
	printf("\"state\":%u,\"heartbeat\":%u,\"loops\":%u,\"error\":%u,", core6->core6_state, core6->core6_heartbeat, core6->core6_loops, core6->core6_error);
	FIELD(core6, rules_gen); FIELD(core6, rules_active); FIELD(core6, l7_cursor); FIELD(core6, alert_cursor);
	FIELD(core6, last_decay_ms); printf("\"rule_hits_total\":%u},\"stats\":{", core6->rule_hits_total);
	FIELD(stats, rx16_pkts); FIELD(stats, rx16_crsn_dpi); FIELD(stats, rx16_other); FIELD(stats, rx16_drops);
	FIELD(stats, dpi_clears_ok); FIELD(stats, dpi_clears_sram); FIELD(stats, dpi_clears_dram); FIELD(stats, dpi_clear_busy);
	FIELD(stats, l7_tls); FIELD(stats, l7_http); FIELD(stats, l7_dns); FIELD(stats, l7_quic); FIELD(stats, l7_other);
	FIELD(stats, rx16_q0_dma); FIELD(stats, rx16_q0_cpu); FIELD(stats, rx16_q1_dma); FIELD(stats, rx16_q1_cpu);
	FIELD(stats, foe_bound_total); FIELD(stats, foe_v4_bound); FIELD(stats, foe_v6_bound); FIELD(stats, foe_dpi_marked);
	FIELD(stats, active_clients); FIELD(stats, alerts_total); FIELD(stats, foe_tb_base);
	const uint32_t *arrays[] = { stats->gdm_rx_pkts, stats->gdm_tx_pkts, stats->gdm_rx_bytes, stats->gdm_tx_bytes };
	const char *names[] = { "gdm_rx_pkts", "gdm_tx_pkts", "gdm_rx_bytes", "gdm_tx_bytes" };
	for (unsigned int index = 0; index < 4; index++)
		printf("\"%s\":[%u,%u,%u,%u],", names[index], arrays[index][0], arrays[index][1], arrays[index][2], arrays[index][3]);
	printf("\"uptime_ms\":%u},\"rings\":{", stats->uptime_ms);
	FIELD(rings, l7_write_idx); FIELD(rings, l7_capacity); FIELD(rings, l7_overflow);
	FIELD(rings, alert_write_idx); FIELD(rings, alert_capacity); FIELD(rings, alert_overflow);
	FIELD(rings, client_count); FIELD(rings, client_capacity); FIELD(rings, rule_hit_write_idx); FIELD(rings, rule_hit_capacity);
	printf("\"rule_hit_overflow\":%u},\"aux\":[", rings->rule_hit_overflow);
	for (unsigned int index = 0; index < 3; index++) {
		const struct aux_core *core = &snapshot->aux[index];
		printf("%s{\"core\":%u,\"state\":%u,\"cmd\":%u,\"fault_mcause\":%u,\"fault_mepc\":%u,\"fault_mtval\":%u}",
		       index ? "," : "", index + 4, core->state, core->cmd, core->fault_mcause, core->fault_mepc, core->fault_mtval);
	}
	putchar(']');
	if (!full) {
		puts("}");
		return;
	}
	/* SQM still consumes L7 samples internally when auditing is off. */
	bool classify_only = header->ctrl_flags & NPU_AUDIT_CLASSIFY_ONLY;
	if (classify_only)
		limit = 0;
	const struct npu_audit_risk *risk = REGION(snapshot, npu_audit_risk, NPU_AUDIT_OFF_RISK);
	const struct npu_audit_client *clients = REGION(snapshot, npu_audit_client, NPU_AUDIT_OFF_CLIENTS);
	printf(",\"clients\":[");
	bool comma = false;
	for (unsigned int index = 0; !classify_only && index < NPU_AUDIT_MAX_CLIENTS; index++) {
		const struct npu_audit_client *client = &clients[index];
		if (!client->ip_hbo || !client->active_flows)
			continue;
		printf("%s{\"ip\":", comma ? "," : ""); comma = true;
		if (client->ip_ver == 6)
			json_ip((const uint32_t *)(snapshot->data + NPU_AUDIT_OFF_CLIENT_V6 + index * 16U), 6);
		else
			json_v4(client->ip_hbo);
		putchar(',');
		FIELD(client, active_flows); FIELD(client, new_flows_win); FIELD(client, uniq_dports); FIELD(client, uniq_dips);
		FIELD(client, last_seen_ms); FIELD(client, alert_mask);
		printf("\"risk_score\":%u,\"port_scan_hits\":%u,\"high_fanout_hits\":%u,\"flow_flood_hits\":%u,\"watch_hits\":%u}",
		       risk->score[index], risk->port_scan[index], risk->high_fanout[index], risk->flow_flood[index], risk->watch_hits[index]);
	}
	printf("],\"events\":["); comma = false;
	const struct npu_audit_l7_event *events = REGION(snapshot, npu_audit_l7_event, NPU_AUDIT_OFF_L7_EVENTS);
	uint32_t count = rings->l7_write_idx < NPU_AUDIT_L7_CAP ? rings->l7_write_idx : NPU_AUDIT_L7_CAP;
	for (uint32_t index = 0; index < count && index < limit; index++) {
		uint32_t expected = rings->l7_write_idx - index;
		uint32_t slot = (expected - 1) % NPU_AUDIT_L7_CAP;
		const struct npu_audit_l7_event *event = &events[slot];
		if (!event->seq || event->seq != expected)
			continue;
		printf("%s{", comma ? "," : ""); comma = true;
		FIELD(event, seq); FIELD(event, ts_ms);
		printf("\"qdma\":%u,\"foe_hash\":%u,\"crsn\":%u,\"sport\":%u,\"proto\":", event->qdma_id, event->foe_hash, event->crsn, event->sport);
		char protocol[16];
		snprintf(protocol, sizeof(protocol), "%u", event->proto_l4);
		const char *proto = event->proto_l4 == 6 ? "TCP" : event->proto_l4 == 17 ? "UDP" :
			event->proto_l4 == 1 ? "ICMP" : event->proto_l4 == 58 ? "ICMPv6" : protocol;
		json_string(proto, strlen(proto)); printf(",\"l7\":");
		const char *name = l7_name(event->l7_type);
		json_string(name, strlen(name));
		printf(",\"sni_decrypted\":%s,\"pkt_len\":%u,\"ip_ver\":%u,\"dpi_cleared\":%s,\"src_ip\":",
		       event->flags & NPU_AUDIT_L7_FLAG_SNI_DECRYPTED ? "true" : "false", event->pkt_len, event->ip_ver, event->dpi_cleared ? "true" : "false");
		json_ip(event->src_ip, event->ip_ver); printf(",\"dst_ip\":"); json_ip(event->dst_ip, event->ip_ver);
		printf(",\"src_port\":%u,\"dst_port\":%u,\"host\":", event->src_port, event->dst_port);
		bool abi_v3 = header->version >= 3U;
		size_t capacity = abi_v3 ? sizeof(event->host) : sizeof(event->host) + sizeof(event->payload_head);
		json_string((const char *)event + offsetof(struct npu_audit_l7_event, host),
		            event->host_len < capacity ? event->host_len : capacity);
		const char *engine = event->l7_type == NPU_AUDIT_L7_SAMPLE ? "SIGNATURE" : name;
		printf(",\"engine\":"); json_string(engine, strlen(engine));
		uint32_t payload_len = abi_v3 ? (event->flags & NPU_AUDIT_L7_FLAG_PLEN_MASK) >> NPU_AUDIT_L7_FLAG_PLEN_SHIFT : 0;
		printf(",\"payload_head_len\":%u,", payload_len <= sizeof(event->payload_head) ? payload_len : 0);
		const struct npu_audit_event_class *class = &snapshot->classes[slot];
		const struct npu_oaf_app *app = find_app(snapshot, class->app_idx);
		bool classified = snapshot->have_telem && class->event_seq == event->seq && app && app->cat_idx == class->cat_idx;
		print_identity(snapshot, classified ? class->app_idx : NPU_OAF_UNCLASSIFIED);
		putchar('}');
	}
	printf("],\"alerts\":["); comma = false;
	const struct npu_audit_alert *alerts = REGION(snapshot, npu_audit_alert, NPU_AUDIT_OFF_ALERTS);
	count = rings->alert_write_idx < NPU_AUDIT_ALERT_CAP ? rings->alert_write_idx : NPU_AUDIT_ALERT_CAP;
	for (uint32_t index = 0; index < count && index < limit; index++) {
		const struct npu_audit_alert *alert = &alerts[(rings->alert_write_idx - 1 - index) % NPU_AUDIT_ALERT_CAP];
		if (!alert->seq)
			continue;
		printf("%s{", comma ? "," : ""); comma = true;
		FIELD(alert, seq); FIELD(alert, ts_ms); printf("\"type\":");
		const char *name = alert_name(alert->alert_type);
		unsigned int version = alert->proto & NPU_AUDIT_ALERT_V6 ? 6 : 4;
		uint32_t source[4] = { alert->client_ip, alert->reserved[0], alert->reserved[1], alert->reserved[2] };
		uint32_t destination[4] = { alert->sample_dst_ip, alert->reserved[3], alert->reserved[4], alert->reserved[5] };
		json_string(name, strlen(name)); printf(",\"client_ip\":"); json_ip(source, version);
		printf(",\"metric\":%u,\"threshold\":%u,\"sample_dst_ip\":", alert->metric_val, alert->threshold);
		json_ip(destination, version);
		printf(",\"sample_dst_port\":%u,\"active_flows\":%u}", alert->sample_dst_port, alert->active_flows);
	}
	printf("],\"rule_hits\":["); comma = false;
	const struct npu_audit_rule_hit *hits = REGION(snapshot, npu_audit_rule_hit, NPU_AUDIT_OFF_RULE_HITS);
	count = rings->rule_hit_write_idx < NPU_AUDIT_RULE_HIT_CAP ? rings->rule_hit_write_idx : NPU_AUDIT_RULE_HIT_CAP;
	for (uint32_t index = 0; index < count && index < limit; index++) {
		const struct npu_audit_rule_hit *hit = &hits[(rings->rule_hit_write_idx - 1 - index) % NPU_AUDIT_RULE_HIT_CAP];
		if (!hit->seq)
			continue;
		printf("%s{", comma ? "," : ""); comma = true;
		FIELD(hit, seq); FIELD(hit, ts_ms); FIELD(hit, rule_idx); FIELD(hit, severity);
		printf("\"client_ip\":"); json_v4(hit->client_ip); printf(",\"event_seq\":%u,\"dst_ip\":", hit->event_seq);
		json_v4(hit->dst_ip); printf(",\"dst_port\":%u,\"host\":", hit->dst_port);
		json_string(hit->host, sizeof(hit->host)); putchar('}');
	}
	printf("],\"rules\":[");
	const struct npu_audit_rule *rules = REGION(snapshot, npu_audit_rule, NPU_AUDIT_OFF_RULES);
	for (uint32_t index = 0; index < core6->rules_active && index < NPU_AUDIT_MAX_RULES; index++) {
		const struct npu_audit_rule *rule = &rules[index];
		printf("%s{\"idx\":%u,", index ? "," : "", index);
		FIELD(rule, enabled); FIELD(rule, type); FIELD(rule, severity); FIELD(rule, port);
		printf("\"ip\":"); json_v4(rule->ip); printf(",\"mask\":"); json_v4(rule->mask); putchar(',');
		FIELD(rule, match_count); printf("\"domain\":"); json_string(rule->domain, sizeof(rule->domain)); putchar('}');
	}
	putchar(']');
	print_oaf(snapshot);
	print_sqm(snapshot);
	puts("}");
}

struct sqm_apply_args {
	uint32_t ul_kbps, dl_kbps, wed_ch8_kbps;
	uint32_t bulk_idle, bulk_game, bt_idle, bt_game;
	uint32_t bucket_kib, auto_demote, auto_demote_sec, game_hold_ms, ifc_auto;
	int wan_bank, wan_chan, wan_pse_port, wan_gdm_idx;
	int lan_bank, lan_chan;
	uint32_t wan_chan_ov, wan_chan_orig;
	uint32_t wred, rtt_probe, rtt_base_ms, rtt_thresh_ms, dscp_mark;
};

static uint32_t sqm_scaled_bucket(uint32_t rate_kbps, uint32_t bucket_kib)
{
	uint32_t b = bucket_kib ? bucket_kib : 128U;
	if (rate_kbps > 0U && rate_kbps < 50000U) {
		uint32_t cap = rate_kbps / 400U;
		if (cap < 16U)
			cap = 16U;
		if (b > cap)
			b = cap;
	}
	return sqm_egress_bucket(b);
}

static bool sqm_channels_match(const struct sqm_apply_args *a)
{
	FILE *file = fopen(SQM_QOS, "r");
	if (!file)
		return false;
	char line[256];
	const unsigned int expected = (1U << a->lan_chan) | (1U << a->wan_chan);
	unsigned int channels = 0, weights = 0;
	bool wred = false, override = false, valid = true;
	while (valid && fgets(line, sizeof(line), file)) {
		unsigned int bank, chan, rate, bucket, mode, value;
		char extra;
		if (!strncmp(line, "chan ", 5)) {
			if (sscanf(line, "chan qdma=%u ch=%u rate_kbps=%u bucket_kib=%u mode=%u %c",
			           &bank, &chan, &rate, &bucket, &mode, &extra) != 5 || bank || mode != 3 ||
			    (chan != 0 && chan != 2) || (channels & (1U << chan)) ||
			    rate != (chan ? a->ul_kbps : a->dl_kbps) || bucket != sqm_scaled_bucket(rate, a->bucket_kib))
				valid = false;
			else
				channels |= 1U << chan;
		} else if (!strncmp(line, "weights ", 8)) {
			int end = 0;
			if (sscanf(line, "weights qdma=0 ch=%u%n", &chan, &end) != 1 ||
			    strcmp(line + end, " 1 4 10 16 24 32 0 0\n") ||
			    (chan != 0 && chan != 2) || (weights & (1U << chan)))
				valid = false;
			else
				weights |= 1U << chan;
		} else if (sscanf(line, "wred qdma=0 enabled=%u", &value) == 1) {
			valid = !wred && value == a->wred;
			wred = true;
		} else if (sscanf(line, "wan_chan_override=%u", &value) == 1) {
			valid = !override && value == a->wan_chan_ov;
			override = true;
		}
	}
	valid = valid && !ferror(file) && override && wred && channels == expected && weights == channels;
	fclose(file);
	return valid;
}

static bool sqm_can_switch(int fd, const struct sqm_apply_args *a, struct npu_sqm_cfg current,
			   const struct npu_sqm_cfg *next)
{
	struct npu_sqm_stats stats;
	if (a->wan_bank != 0 || a->wan_chan != 2 || a->wan_pse_port != 1 || a->wan_chan_ov != 3 ||
	    a->lan_bank != 0 || a->lan_chan != 0 || a->rtt_probe || !current.enabled || !current.gen ||
	    !next->gen || current.auto_demote_en == a->auto_demote || current.auto_demote_en != a->ifc_auto)
		return false;
	current.auto_demote_en = next->auto_demote_en;
	return !memcmp(&current.ul_kbps, &next->ul_kbps, sizeof(current) - offsetof(struct npu_sqm_cfg, ul_kbps)) &&
	       !transfer(fd, &stats, sizeof(stats), NPU_AUDIT_OFF_SQM_STATS, false) &&
	       stats.active && stats.active_gen == current.gen && !stats.meter_pending && sqm_channels_match(a);
}

static int sqm_apply(const struct sqm_apply_args *a)
{
	if (ensure_debugfs())
		return -1;
	int wan_bank = a->wan_bank >= 0 ? a->wan_bank : 1;
	int wan_chan = a->wan_chan >= 0 ? a->wan_chan : 2;
	int wan_pse = a->wan_pse_port >= 0 ? a->wan_pse_port : 2;
	int wan_gdm = a->wan_gdm_idx >= 0 ? a->wan_gdm_idx : 1;
	bool separate_lan = a->lan_bank >= 0 && a->lan_chan >= 0 &&
		(a->lan_bank != wan_bank || a->lan_chan != wan_chan);

	if (a->bulk_game > a->bulk_idle || a->bt_game > a->bt_idle || a->dscp_mark ||
	    (a->wed_ch8_kbps && (a->wed_ch8_kbps < 1000 || a->wed_ch8_kbps > a->dl_kbps ||
	                         wan_pse != 1 || wan_bank != 0)) ||
	    (a->ifc_auto && (a->auto_demote || wan_pse != 1))) {
		errno = EINVAL;
		return -1;
	}
	if (a->ifc_auto && access(IFC_AUTO, R_OK | W_OK))
		return -1;
	struct npu_audit_hdr header;
	int check_fd = open(AUX "shm", O_RDONLY | O_CLOEXEC);
	if (check_fd < 0)
		return -1;
	int check = transfer(check_fd, &header, sizeof(header), 0, false);
	close(check_fd);
	struct aux_core cores[3];
	if (check || read_aux(cores) || cores[0].state != 2 ||
	    header.magic != NPU_AUDIT_MAGIC || header.version != NPU_AUDIT_ABI_VERSION ||
	    header.core4_state != NPU_AUDIT_STATE_RUNNING) {
		errno = ENODEV;
		return -1;
	}
	if (access(SQM_QOS, W_OK))
		return -1;
	struct npu_sqm_cfg cfg;
	int fd = open(AUX "shm", O_RDWR | O_CLOEXEC);
	if (fd < 0)
		return -1;
	if (transfer(fd, &cfg, sizeof(cfg), NPU_AUDIT_OFF_SQM_CFG, false)) {
		close(fd);
		return -1;
	}
	struct npu_sqm_cfg current = cfg;
	cfg.enabled = 0;
	cfg.wan_bank = wan_bank;
	cfg.wan_chan = wan_chan;
	cfg.lan_qdma0_chan = separate_lan && !a->lan_bank && a->dl_kbps ? (uint32_t)a->lan_chan + 1U : 0;
	cfg.rtt_ms = cfg.rtt_ts_ms = 0;
	cfg.ul_kbps = a->ul_kbps;
	cfg.dl_kbps = a->dl_kbps;
	cfg.wed_ch8_kbps = a->wed_ch8_kbps;
	cfg.bulk_pct_idle = a->bulk_idle;
	cfg.bulk_pct_game = a->bulk_game;
	cfg.bt_pct_idle = a->bt_idle;
	cfg.bt_pct_game = a->bt_game;
	cfg.bucket_kib = a->bucket_kib;
	cfg.auto_demote_en = a->auto_demote;
	cfg.auto_demote_sec = a->auto_demote_sec;
	cfg.game_hold_ms = a->game_hold_ms;
	cfg.wan_pse_port = (uint32_t)wan_pse;
	cfg.wan_gdm_idx = (uint32_t)wan_gdm;
	cfg.flags = a->rtt_probe ? NPU_SQM_FLAG_RTT_PROBE : 0U;
	cfg.rtt_base_ms = a->rtt_base_ms;
	cfg.rtt_thresh_ms = a->rtt_thresh_ms;
	cfg.wan_chan_override = a->wan_chan_ov;
	cfg.wan_chan_orig = a->wan_chan_orig;
	cfg.gen++;
	int result;
	if (sqm_can_switch(fd, a, current, &cfg)) {
		if (cancel_ifc()) {
			close(fd);
			return -1;
		}
		result = transfer(fd, &cfg.auto_demote_en, sizeof(cfg.auto_demote_en),
		                  NPU_AUDIT_OFF_SQM_CFG + offsetof(struct npu_sqm_cfg, auto_demote_en), true);
		if (!result)
			result = transfer(fd, &cfg.gen, sizeof(cfg.gen),
			                  NPU_AUDIT_OFF_SQM_CFG + offsetof(struct npu_sqm_cfg, gen), true);
		goto acknowledge;
	}
	close(fd);
	if (stop_sqm_hw())
		return -1;
	{
		char cmd[128];
		uint32_t ul_bkt = sqm_scaled_bucket(a->ul_kbps, a->bucket_kib);
		uint32_t dl_bkt = sqm_scaled_bucket(a->dl_kbps, a->bucket_kib);
		if (separate_lan) {
			snprintf(cmd, sizeof(cmd), "chan %d %d %u %u sp2wrr6\n",
				 a->lan_bank, a->lan_chan, a->dl_kbps, dl_bkt);
			if (write_text(SQM_QOS, cmd))
				goto reset;
		}
		snprintf(cmd, sizeof(cmd), "chan %d %d %u %u sp2wrr6\n",
			 wan_bank, wan_chan, a->ul_kbps, ul_bkt);
		if (write_text(SQM_QOS, cmd))
			goto reset;
		snprintf(cmd, sizeof(cmd), "wred %d %u\n", wan_bank, a->wred);
		if (write_text(SQM_QOS, cmd))
			goto reset;
	}

	fd = open(AUX "shm", O_RDWR | O_CLOEXEC);
	if (fd < 0)
		goto reset;
	off_t off = (off_t)(NPU_AUDIT_OFF_SQM_CFG + offsetof(struct npu_sqm_cfg, gen));
	result = transfer(fd, &cfg.gen, sizeof(cfg) - offsetof(struct npu_sqm_cfg, gen), off, true);
	cfg.enabled = 1;
	if (!result)
		result = transfer(fd, &cfg.enabled, sizeof(cfg.enabled),
				  NPU_AUDIT_OFF_SQM_CFG + offsetof(struct npu_sqm_cfg, enabled), true);
acknowledge:
	if (!result)
		result = wait_sqm(fd, true, cfg.gen);
	if (!result && a->ifc_auto)
		result = start_ifc_auto();
	int saved = errno;
	close(fd);
	if (!result)
		return 0;
	errno = saved;
reset:
	saved = errno;
	if (stop_sqm_hw())
		perror("sqm cleanup");
	errno = saved;
	return -1;
}

static int sqm_update_rtt(uint32_t rtt_ms, uint32_t base_ms, bool has_base)
{
	int fd = open(AUX "shm", O_RDWR | O_CLOEXEC);
	if (fd < 0)
		return -1;
	struct npu_audit_stats stats;
	struct npu_sqm_cfg cfg;
	int result = transfer(fd, &stats, sizeof(stats), NPU_AUDIT_OFF_STATS, false);
	if (!result)
		result = transfer(fd, &cfg, sizeof(cfg), NPU_AUDIT_OFF_SQM_CFG, false);
	if (!result) {
		cfg.rtt_ms = rtt_ms;
		if (has_base)
			cfg.rtt_base_ms = base_ms;
		else if (!cfg.rtt_base_ms || rtt_ms < cfg.rtt_base_ms)
			cfg.rtt_base_ms = rtt_ms;
		cfg.rtt_ts_ms = stats.uptime_ms;
		off_t off = (off_t)(NPU_AUDIT_OFF_SQM_CFG + offsetof(struct npu_sqm_cfg, rtt_ms));
		result = transfer(fd, &cfg.rtt_ms, 4 * sizeof(uint32_t), off, true);
	}
	int saved = errno;
	close(fd);
	errno = saved;
	return result;
}

static int show_sqm_status(bool json)
{
	if ((access(AUX "shm", F_OK) && errno == ENOENT) || (access(DPI, F_OK) && errno == ENOENT)) {
		puts("{\"available\":false,\"running\":false}");
		return 0;
	}
	struct snapshot *snapshot = calloc(1, sizeof(*snapshot));
	if (!snapshot)
		return -1;
	int result = read_snapshot(snapshot, false);
	if (!result) {
		if (json) {
			printf("{\"available\":true,\"running\":%s", is_running(snapshot) ? "true" : "false");
			print_sqm(snapshot);
			puts("}");
		} else {
			const struct npu_sqm_cfg *c = &snapshot->sqm_cfg;
			const struct npu_sqm_stats *s = &snapshot->sqm_stats;
			printf("NPU SQM: %s mode=%s reason=%s ul=%ukbps dl=%ukbps game_active=%u game_flows=%u\n"
			       "Meters: dl_bulk=%u dl_bt=%u ul_bulk=%u ul_bt=%u (prog ok=%u fail=%u)\n"
			       "FOE: rewrite_ok=%u rev_sync=%u restored=%u auto_demoted=%u wed_qid_skip=%u\n"
			       "WAN: rx=%ukbps tx=%ukbps lmgr_q0=%u lmgr_q1=%u\n",
			       s->active ? "ACTIVE" : "OFF", sqm_mode_name(s->mode_state),
			       sqm_reason_name(s->last_adjust_reason), c->ul_kbps, c->dl_kbps,
			       s->game_active, s->game_flows,
			       s->qdma0_bulk_kbps, s->qdma0_bt_kbps, s->ul_bulk_kbps, s->ul_bt_kbps,
			       s->meter_prog_ok, s->meter_prog_fail,
			       s->foe_rewrite_ok, s->foe_rev_sync, s->foe_restored,
			       s->auto_demoted, s->wed_qid_skipped,
			       s->wan_rx_kbps, s->wan_tx_kbps, s->lmgr_free_q0, s->lmgr_free_q1);
		}
	}
	int saved = errno;
	free(snapshot);
	errno = saved;
	return result;
}

static int show_status(bool json, bool full, uint32_t limit)
{
	if ((access(AUX "shm", F_OK) && errno == ENOENT) || (access(DPI, F_OK) && errno == ENOENT)) {
		puts("{\"available\":false,\"running\":false}");
		return 0;
	}
	struct snapshot *snapshot = calloc(1, sizeof(*snapshot));
	if (!snapshot)
		return -1;
	int result = read_snapshot(snapshot, full);
	if (!result) {
		if (json || full)
			print_json(snapshot, full, limit);
		else {
			const struct npu_audit_hdr *header = REGION(snapshot, npu_audit_hdr, 0);
			const struct npu_audit_core6_hdr *core6 = REGION(snapshot, npu_audit_core6_hdr, NPU_AUDIT_OFF_CORE6_HDR);
			const struct npu_audit_stats *stats = REGION(snapshot, npu_audit_stats, NPU_AUDIT_OFF_STATS);
			printf("NPU audit ABI %u: %s dpi_mode=%d\nCore 4: state=%u heartbeat=%u error=%u\nCore 5: state=%u heartbeat=%u error=%u\nCore 6: state=%u heartbeat=%u error=%u rules=%u hits=%u\nRX16=%u clears=%u bound=%u dpi_marked=%u clients=%u alerts=%u\n",
			       header->version, is_running(snapshot) ? "RUNNING" : "STOPPED", snapshot->dpi_mode,
			       header->core4_state, header->core4_heartbeat, header->core4_error,
			       header->core5_state, header->core5_heartbeat, header->core5_error,
			       core6->core6_state, core6->core6_heartbeat, core6->core6_error, core6->rules_active, core6->rule_hits_total,
			       stats->rx16_pkts, stats->dpi_clears_ok, stats->foe_bound_total, stats->foe_dpi_marked, stats->active_clients, stats->alerts_total);
			for (unsigned int index = 0; index < 3; index++)
				printf("Aux core %u: state=%u cmd=%u fault_mcause=0x%x fault_mepc=0x%x fault_mtval=0x%x\n", index + 4,
				       snapshot->aux[index].state, snapshot->aux[index].cmd, snapshot->aux[index].fault_mcause,
				       snapshot->aux[index].fault_mepc, snapshot->aux[index].fault_mtval);
		}
	}
	int saved = errno;
	free(snapshot);
	errno = saved;
	return result;
}

static void usage(const char *program)
{
	fprintf(stderr, "Usage: %s start [--firmware PATH] [--dpi-mode 0|1|2] [--audit 0|1] [--wan-pse-port N] [--port-scan 5..32] [--fanout 5..32] [--flow-flood N] [--max-sample-pkts 1..63] [--rules FILE] [--oaf-db PATH] [--oaf-cfg PATH]\n"
	        "       %s stop | rules-load FILE | status [--json] | snapshot [--json] [--limit 0..512]\n"
	        "       %s compile-db CFG DB | oaf-load [--db PATH] [--cfg PATH] | oaf-clear\n"
	        "       %s sqm-apply [--ul-kbps N] [--dl-kbps N] [--wed-ch8-kbps N] [--bulk-idle PCT] [--bulk-game PCT] [--bt-idle PCT] [--bt-game PCT] [--bucket-kib N] [--auto-demote 0|1] [--ifc-auto 0|1] [--game-hold-ms N] [--wan-bank 0|1] [--wan-chan N] [--wan-pse-port N] [--wan-gdm-idx 0..3] [--lan-bank 0|1] [--lan-chan N] [--wred 0|1] [--rtt-probe 0|1] [--rtt-thresh-ms N]\n"
	        "       %s sqm-stop | sqm-status [--json] | sqm-rtt RTT_MS [BASE_MS]\n", program, program, program, program, program);
}

int main(int argc, char **argv)
{
	static const struct option options[] = {
		{ "firmware", required_argument, NULL, 'f' }, { "dpi-mode", required_argument, NULL, 'd' },
		{ "audit", required_argument, NULL, 1024 },
		{ "port-scan", required_argument, NULL, 'p' }, { "fanout", required_argument, NULL, 'a' },
		{ "flow-flood", required_argument, NULL, 'w' }, { "max-sample-pkts", required_argument, NULL, 'm' },
		{ "rules", required_argument, NULL, 'r' }, { "json", no_argument, NULL, 'j' },
		{ "db", required_argument, NULL, 'D' }, { "cfg", required_argument, NULL, 'C' },
		{ "oaf-db", required_argument, NULL, 'D' }, { "oaf-cfg", required_argument, NULL, 'C' },
		{ "limit", required_argument, NULL, 'l' },
		{ "ul-kbps", required_argument, NULL, 1001 }, { "dl-kbps", required_argument, NULL, 1002 },
		{ "bulk-idle", required_argument, NULL, 1003 }, { "bulk-game", required_argument, NULL, 1004 },
		{ "bt-idle", required_argument, NULL, 1005 }, { "bt-game", required_argument, NULL, 1006 },
		{ "bucket-kib", required_argument, NULL, 1007 }, { "auto-demote", required_argument, NULL, 1008 },
		{ "auto-demote-sec", required_argument, NULL, 1009 }, { "game-hold-ms", required_argument, NULL, 1010 },
		{ "wan-bank", required_argument, NULL, 1011 }, { "wan-chan", required_argument, NULL, 1012 },
		{ "wan-pse-port", required_argument, NULL, 1013 }, { "wan-gdm-idx", required_argument, NULL, 1014 },
		{ "lan-bank", required_argument, NULL, 1015 }, { "lan-chan", required_argument, NULL, 1016 },
		{ "wred", required_argument, NULL, 1017 }, { "rtt-probe", required_argument, NULL, 1018 },
		{ "rtt-base-ms", required_argument, NULL, 1019 }, { "rtt-thresh-ms", required_argument, NULL, 1020 },
		{ "dscp-mark", required_argument, NULL, 1021 },
		{ "wan-chan-ov", required_argument, NULL, 1022 }, { "wan-chan-orig", required_argument, NULL, 1023 },
		{ "ifc-auto", required_argument, NULL, 1025 },
		{ "wed-ch8-kbps", required_argument, NULL, 1026 },
		{ NULL, 0, NULL, 0 }
	};
	if (argc < 2) {
		usage(argv[0]);
		return 2;
	}
	if (!strcmp(argv[1], "compile-db")) {
		if (argc != 4) goto invalid;
		if (!oaf_compile(argv[2], argv[3])) return 0;
		perror(argv[1]);
		return 1;
	}
	if (!strcmp(argv[1], "sqm-rtt")) {
		uint32_t rtt_ms = 0, base_ms = 0;
		if (argc < 3 || argc > 4 || number(argv[2], 1, 60000, &rtt_ms)) goto invalid;
		if (argc == 4 && number(argv[3], 1, 60000, &base_ms)) goto invalid;
		if (!sqm_update_rtt(rtt_ms, base_ms, argc == 4)) return 0;
		perror(argv[1]);
		return 1;
	}
	bool start = !strcmp(argv[1], "start"), status = !strcmp(argv[1], "status");
	bool snapshot = !strcmp(argv[1], "snapshot"), stop = !strcmp(argv[1], "stop");
	bool rules = !strcmp(argv[1], "rules-load"), json = false;
	bool load = !strcmp(argv[1], "oaf-load"), clear = !strcmp(argv[1], "oaf-clear");
	bool sq_apply = !strcmp(argv[1], "sqm-apply"), sq_stop = !strcmp(argv[1], "sqm-stop");
	bool sq_status = !strcmp(argv[1], "sqm-status");
	const char *firmware = "/lib/firmware/airoha/npu_audit.bin", *rule_file = NULL;
	const char *db_path = OAF_DEFAULT_DB, *cfg_path = OAF_DEFAULT_CFG;
	uint32_t audit = 1, audit_pse = 0, mode = 1, port_scan = 20, fanout = 30, flood = 128, samples = 8, limit = 100;
	struct sqm_apply_args sq = {
		.ul_kbps = 100000, .dl_kbps = 500000,
		.bulk_idle = 95, .bulk_game = 60, .bt_idle = 70, .bt_game = 25,
		.bucket_kib = 128, .auto_demote = 0, .auto_demote_sec = 3, .game_hold_ms = 3000,
		.wan_bank = -1, .wan_chan = -1, .wan_pse_port = -1, .wan_gdm_idx = -1,
		.lan_bank = -1, .lan_chan = -1,
		.wred = 1, .rtt_probe = 0, .rtt_base_ms = 0, .rtt_thresh_ms = 15, .dscp_mark = 0,
	};
	int option;
	optind = 2;
	while ((option = getopt_long(argc, argv, "", options, NULL)) != -1) {
		uint32_t tmp;
		if (option == 'j' && (status || snapshot || sq_status))
			json = true;
		else if (option == 'D' && (start || load))
			db_path = optarg;
		else if (option == 'C' && (start || load))
			cfg_path = optarg;
		else if (option == 'l' && snapshot) {
			if (number(optarg, 0, 512, &limit)) goto invalid;
		} else if (start) {
			switch (option) {
			case 'f': firmware = optarg; break;
			case 'r': rule_file = optarg; break;
			case 'd': if (number(optarg, 0, 2, &mode)) goto invalid; break;
			case 1013: if (number(optarg, 0, 15, &audit_pse)) goto invalid; break;
			case 1024: if (number(optarg, 0, 1, &audit)) goto invalid; break;
			case 'p': if (number(optarg, 5, NPU_AUDIT_CLIENT_SET_CAP, &port_scan)) goto invalid; break;
			case 'a': if (number(optarg, 5, NPU_AUDIT_CLIENT_SET_CAP, &fanout)) goto invalid; break;
			case 'w': if (number(optarg, 16, 4096, &flood)) goto invalid; break;
			case 'm': if (number(optarg, 1, NPU_AUDIT_MAX_SAMPLE_PKTS, &samples)) goto invalid; break;
			default: goto invalid;
			}
		} else if (sq_apply) {
			switch (option) {
			case 1001: if (number(optarg, 0, 10000000, &sq.ul_kbps)) goto invalid; break;
			case 1002: if (number(optarg, 0, 10000000, &sq.dl_kbps)) goto invalid; break;
			case 1003: if (number(optarg, 10, 100, &sq.bulk_idle)) goto invalid; break;
			case 1004: if (number(optarg, 10, 100, &sq.bulk_game)) goto invalid; break;
			case 1005: if (number(optarg, 5, 100, &sq.bt_idle)) goto invalid; break;
			case 1006: if (number(optarg, 5, 100, &sq.bt_game)) goto invalid; break;
			case 1007: if (number(optarg, 4, 1024, &sq.bucket_kib)) goto invalid; break;
			case 1008: if (number(optarg, 0, 1, &sq.auto_demote)) goto invalid; break;
			case 1009: if (number(optarg, 1, 15, &sq.auto_demote_sec)) goto invalid; break;
			case 1010: if (number(optarg, 500, 30000, &sq.game_hold_ms)) goto invalid; break;
			case 1011: if (number(optarg, 0, 1, &tmp)) goto invalid; sq.wan_bank = (int)tmp; break;
			case 1012: if (number(optarg, 0, 31, &tmp)) goto invalid; sq.wan_chan = (int)tmp; break;
			case 1013: if (number(optarg, 0, 15, &tmp)) goto invalid; sq.wan_pse_port = (int)tmp; break;
			case 1014: if (number(optarg, 0, 3, &tmp)) goto invalid; sq.wan_gdm_idx = (int)tmp; break;
			case 1015: if (number(optarg, 0, 1, &tmp)) goto invalid; sq.lan_bank = (int)tmp; break;
			case 1016: if (number(optarg, 0, 31, &tmp)) goto invalid; sq.lan_chan = (int)tmp; break;
			case 1017: if (number(optarg, 0, 1, &sq.wred)) goto invalid; break;
			case 1018: if (number(optarg, 0, 1, &sq.rtt_probe)) goto invalid; break;
			case 1019: if (number(optarg, 0, 5000, &sq.rtt_base_ms)) goto invalid; break;
			case 1020: if (number(optarg, 1, 1000, &sq.rtt_thresh_ms)) goto invalid; break;
			case 1021: if (number(optarg, 0, 1, &sq.dscp_mark)) goto invalid; break;
			case 1022: if (number(optarg, 0, 32, &sq.wan_chan_ov)) goto invalid; break;
			case 1023: if (number(optarg, 0, 31, &sq.wan_chan_orig)) goto invalid; break;
			case 1025: if (number(optarg, 0, 1, &sq.ifc_auto)) goto invalid; break;
			case 1026: if (number(optarg, 0, 10000000, &sq.wed_ch8_kbps)) goto invalid; break;
			default: goto invalid;
			}
		} else goto invalid;
	}
	if (rules && optind + 1 == argc)
		rule_file = argv[optind++];
	if (optind != argc || (!start && !status && !snapshot && !stop && !rules && !load && !clear && !sq_apply && !sq_stop && !sq_status) || (rules && !rule_file))
		goto invalid;
	int lock = -1, result;
	if (start || stop || rules || load || clear || sq_apply || sq_stop) {
		lock = open(AUDIT_LOCK, O_CREAT | O_RDWR | O_CLOEXEC, 0600);
		if (lock < 0 || flock(lock, LOCK_EX)) {
			perror("audit lock");
			if (lock >= 0) close(lock);
			return 1;
		}
	}
	if (start)
		result = start_audit(firmware, mode, port_scan, fanout, flood, samples,
				     (audit_pse << 8) | (audit ? 0U : NPU_AUDIT_CLASSIFY_ONLY), rule_file, db_path, cfg_path);
	else if (stop)
		result = stop_audit();
	else if (rules)
		result = load_rules(rule_file);
	else if (load || clear)
		result = load_oaf(clear ? NULL : db_path, clear ? NULL : cfg_path);
	else if (sq_apply)
		result = sqm_apply(&sq);
	else if (sq_stop)
		result = stop_sqm_hw();
	else if (sq_status)
		result = show_sqm_status(json);
	else
		result = show_status(json, snapshot, limit);
	if (result)
		perror(argv[1]);
	else if (start || stop || rules || sq_apply || sq_stop)
		printf("%s: OK\n", argv[1]);
	if (lock >= 0)
		close(lock);
	return result ? 1 : 0;
invalid:
	usage(argv[0]);
	return 2;
}
