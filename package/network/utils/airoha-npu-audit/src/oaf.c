#define _POSIX_C_SOURCE 200809L
#include <ctype.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/stat.h>
#include <unistd.h>
#include "oaf.h"

struct oaf_builder {
	uint32_t cats, apps, rules, strings_size, sources, skipped;
	struct npu_oaf_cat cat[NPU_OAF_MAX_CATS];
	struct npu_oaf_app app[NPU_OAF_MAX_APPS];
	struct npu_oaf_rule rule[NPU_OAF_MAX_RULES];
	char strings[NPU_AUDIT_OAF_DB_MAX];
};

static uint32_t oaf_crc32(const unsigned char *bytes, size_t length)
{
	uint32_t crc = UINT32_MAX;
	while (length--) {
		crc ^= *bytes++;
		for (unsigned int bit = 0; bit < 8; bit++)
			crc = (crc >> 1) ^ ((0U - (crc & 1U)) & 0xedb88320U);
	}
	return ~crc;
}

static uint32_t body_crc(const struct npu_oaf_db_hdr *db)
{
	return oaf_crc32((const unsigned char *)(db + 1), db->total_bytes - sizeof(*db));
}

static bool valid_range(uint16_t min, uint16_t max)
{
	return min ? min <= max : max == 0;
}

static uint8_t parse_sqm_tag(const char *tag)
{
	if (!tag)
		return NPU_SQM_CLASS_INHERIT;
	if (*tag == '@')
		tag++;
	size_t len = strcspn(tag, " \t\r\n#");
	if (len == 2 && !strncasecmp(tag, "bt", 2))
		return NPU_SQM_CLASS_BT;
	if (len == 4 && !strncasecmp(tag, "bulk", 4))
		return NPU_SQM_CLASS_BULK;
	if (len == 2 && !strncasecmp(tag, "q4", 2))
		return NPU_SQM_CLASS_Q4;
	if (len == 2 && !strncasecmp(tag, "q3", 2))
		return NPU_SQM_CLASS_Q3;
	if (len == 2 && !strncasecmp(tag, "q2", 2))
		return NPU_SQM_CLASS_Q2;
	if (len == 2 && !strncasecmp(tag, "q1", 2))
		return NPU_SQM_CLASS_Q1;
	if (len == 2 && !strncasecmp(tag, "q0", 2))
		return NPU_SQM_CLASS_Q0;
	if (len == 4 && !strncasecmp(tag, "game", 4))
		return NPU_SQM_CLASS_GAME;
	return NPU_SQM_CLASS_INHERIT;
}

static bool host_char(unsigned char ch)
{
	return (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') ||
	       (ch >= '0' && ch <= '9') || ch == '.' || ch == '-' || ch == '_' || ch == '*';
}

bool oaf_image_valid(const struct npu_oaf_db_hdr *db, size_t bytes)
{
	if (bytes < sizeof(*db) || !npu_oaf_layout_valid(db) || db->total_bytes != bytes ||
	    db->flags || (db->source_flags & ~(NPU_OAF_SOURCE_DB | NPU_OAF_SOURCE_CFG)) || db->crc32 != body_crc(db))
		return false;
	const char *base = (const char *)db;
	const struct npu_oaf_cat *cats = (const void *)(base + db->cats_off);
	const struct npu_oaf_app *apps = (const void *)(base + db->apps_off);
	const struct npu_oaf_rule *rules = (const void *)(base + db->rules_off);
	for (uint32_t index = 0; index < db->cat_count; index++) {
		if (!cats[index].cat_id || !cats[index].name[0] || !memchr(cats[index].name, 0, sizeof(cats[index].name)))
			return false;
		for (uint32_t prior = 0; prior < index; prior++)
			if (cats[prior].cat_id == cats[index].cat_id || !strcmp(cats[prior].name, cats[index].name))
				return false;
	}
	for (uint32_t index = 0; index < db->app_count; index++) {
		if (!apps[index].app_id || apps[index].cat_idx >= db->cat_count || !apps[index].name[0] ||
		    !memchr(apps[index].name, 0, sizeof(apps[index].name)))
			return false;
		for (uint32_t prior = 0; prior < index; prior++)
			if (apps[prior].app_id == apps[index].app_id)
				return false;
	}
	for (uint32_t index = 0; index < db->rule_count; index++) {
		const struct npu_oaf_rule *rule = &rules[index];
		if (rule->app_idx >= db->app_count || (rule->proto && rule->proto != 6 && rule->proto != 17) ||
		    !valid_range(rule->sport_min, rule->sport_max) || !valid_range(rule->dport_min, rule->dport_max) ||
		    rule->sig_count > sizeof(rule->sig_off))
			return false;
		for (unsigned int sig = 0; sig < rule->sig_count; sig++)
			if (rule->sig_off[sig] >= sizeof(((struct npu_audit_l7_event *)0)->payload_head))
				return false;
		if (rule->match_kind == NPU_OAF_PORT_SIG) {
			if (rule->str_len || rule->str_off || rule->url_len || (!rule->sport_min && !rule->dport_min && !rule->sig_count))
				return false;
			continue;
		}
		bool url = rule->match_kind >= NPU_OAF_HTTP_URL && rule->match_kind <= NPU_OAF_HTTP_URL_WILDCARD;
		bool wildcard = rule->match_kind == NPU_OAF_DOMAIN_WILDCARD || rule->match_kind == NPU_OAF_HTTP_URL_WILDCARD;
		if ((!url && rule->match_kind != NPU_OAF_DOMAIN_SUFFIX && rule->match_kind != NPU_OAF_DOMAIN_WILDCARD) ||
		    (!!rule->url_len != url) || rule->url_len > NPU_AUDIT_HTTP_TARGET_MAX ||
		    (!!rule->str_len == (rule->match_kind == NPU_OAF_HTTP_URL)) ||
		    rule->str_len >= sizeof(((struct npu_audit_l7_event *)0)->host) ||
		    rule->str_off > db->strings_size || rule->str_len + rule->url_len > db->strings_size - rule->str_off)
			return false;
		const char *host = base + db->strings_off + rule->str_off;
		bool literal = false, star = false;
		for (uint16_t byte = 0; byte < rule->str_len; byte++) {
			if (!host_char((unsigned char)host[byte])) return false;
			literal |= host[byte] != '*';
			star |= host[byte] == '*';
		}
		if ((rule->str_len && !literal) || star != wildcard)
			return false;
		for (uint16_t byte = rule->str_len; byte < rule->str_len + rule->url_len; byte++)
			if ((unsigned char)host[byte] <= ' ' || (unsigned char)host[byte] >= 127) return false;
	}
	return true;
}

static int bound_error(void)
{
	errno = E2BIG;
	return -1;
}

static int add_cat(struct oaf_builder *builder, const char *name, uint16_t id, uint8_t sqm_class)
{
	for (uint32_t index = 0; index < builder->cats; index++) {
		if (!strcmp(builder->cat[index].name, name)) {
			if (sqm_class < NPU_SQM_CLASS_COUNT)
				builder->cat[index].sqm_class = sqm_class;
			return (int)index;
		}
	}
	if (builder->cats == NPU_OAF_MAX_CATS || strlen(name) >= sizeof(builder->cat[0].name))
		return bound_error();
	for (uint32_t index = 0; index < builder->cats; index++) {
		if (builder->cat[index].cat_id == id) {
			id = 0;
			break;
		}
	}
	for (uint16_t next = 1; !id; next++) {
		bool available = true;
		for (uint32_t index = 0; index < builder->cats; index++)
			available &= builder->cat[index].cat_id != next;
		if (available) id = next;
	}
	struct npu_oaf_cat *cat = &builder->cat[builder->cats];
	cat->cat_id = id;
	cat->sqm_class = sqm_class < NPU_SQM_CLASS_COUNT ? sqm_class : NPU_SQM_CLASS_Q3;
	strcpy(cat->name, name);
	return (int)builder->cats++;
}

static int add_app(struct oaf_builder *builder, uint32_t id, const char *name, int cat, uint8_t sqm_class, bool overlay)
{
	for (uint32_t index = 0; index < builder->apps; index++) {
		if (builder->app[index].app_id != id) continue;
		if (overlay && (builder->app[index].cat_idx != cat || strcmp(builder->app[index].name, name))) {
			errno = EINVAL;
			return -1;
		}
		if (sqm_class < NPU_SQM_CLASS_COUNT)
			builder->app[index].sqm_class = sqm_class;
		return (int)index;
	}
	if (builder->apps == NPU_OAF_MAX_APPS || strlen(name) >= sizeof(builder->app[0].name))
		return bound_error();
	struct npu_oaf_app *app = &builder->app[builder->apps];
	app->app_id = id;
	app->cat_idx = (uint16_t)cat;
	app->sqm_class = sqm_class < NPU_SQM_CLASS_COUNT ? sqm_class : NPU_SQM_CLASS_INHERIT;
	strcpy(app->name, name);
	return (int)builder->apps++;
}

static int add_rule(struct oaf_builder *builder, struct npu_oaf_rule rule, const char *pattern)
{
	uint32_t size = rule.str_len + rule.url_len;
	for (uint32_t index = 0; index < builder->rules; index++) {
		const struct npu_oaf_rule *old = &builder->rule[index];
		if (old->app_idx != rule.app_idx || old->str_len != rule.str_len) continue;
		rule.str_off = old->str_off;
		if (!memcmp(old, &rule, sizeof(rule)) &&
		    (!size || !memcmp(builder->strings + rule.str_off, pattern, size)))
			return 0;
	}
	if (builder->rules == NPU_OAF_MAX_RULES || size > sizeof(builder->strings) - builder->strings_size)
		return bound_error();
	rule.str_off = 0;
	if (size) {
		rule.str_off = builder->strings_size;
		memcpy(builder->strings + builder->strings_size, pattern, size);
		builder->strings_size += size;
	}
	builder->rule[builder->rules++] = rule;
	return 0;
}

static char *trim(char *text)
{
	while (isspace((unsigned char)*text)) text++;
	char *end = text + strlen(text);
	while (end > text && isspace((unsigned char)end[-1])) *--end = 0;
	return text;
}

static int parse_uint(const char *text, int base, uint32_t minimum, uint32_t max, uint32_t *value)
{
	char *end;
	if (!*text || (base == 10 ? !isdigit((unsigned char)*text) : !isxdigit((unsigned char)*text)))
		return -1;
	errno = 0;
	unsigned long parsed = strtoul(text, &end, base);
	if (errno || *end || parsed < minimum || parsed > max) return -1;
	*value = (uint32_t)parsed;
	return 0;
}

static int parse_ports(char *text, uint16_t *min, uint16_t *max)
{
	if (!*text || !strcmp(text, "*") || !strcmp(text, "0")) return 0;
	char *range = strchr(text, '-');
	if (range) *range++ = 0;
	uint32_t lo, hi;
	if (parse_uint(trim(text), 10, 1, UINT16_MAX, &lo)) return -1;
	hi = lo;
	if (range && parse_uint(trim(range), 10, lo, UINT16_MAX, &hi)) return -1;
	*min = (uint16_t)lo;
	*max = (uint16_t)hi;
	return 0;
}

static int parse_block(struct oaf_builder *builder, int app, char *block)
{
	if (!*trim(block)) goto skip;
	char *fields[6];
	for (unsigned int index = 0; index < 6; index++) {
		char *next = strchr(block, ';');
		if ((next != NULL) != (index < 5)) goto invalid;
		if (next) *next++ = 0;
		fields[index] = trim(block);
		block = next;
	}
	struct npu_oaf_rule rule = { .app_idx = (uint16_t)app };
	if (!strcasecmp(fields[0], "tcp")) rule.proto = 6;
	else if (!strcasecmp(fields[0], "udp")) rule.proto = 17;
	else if (*fields[0] && strcmp(fields[0], "*") && strcmp(fields[0], "0") && strcasecmp(fields[0], "any"))
		goto invalid;
	if (parse_ports(fields[1], &rule.sport_min, &rule.sport_max) ||
	    parse_ports(fields[2], &rule.dport_min, &rule.dport_max)) goto invalid;
	char *signature = fields[5];
	while (*signature) {
		char *next = strchr(signature, '|');
		if (next) *next++ = 0;
		char *value = strchr(signature, ':');
		if (!value || (next && !*next)) goto invalid;
		*value++ = 0;
		uint32_t offset, byte;
		if (parse_uint(trim(signature), 16, 0, UINT32_MAX, &offset) ||
		    parse_uint(trim(value), 16, 0, UINT8_MAX, &byte)) goto invalid;
		if (offset >= sizeof(((struct npu_audit_l7_event *)0)->payload_head) || rule.sig_count == sizeof(rule.sig_off))
			goto skip;
		rule.sig_off[rule.sig_count] = (uint8_t)offset;
		rule.sig_val[rule.sig_count++] = (uint8_t)byte;
		if (!next) break;
		signature = next;
	}
	char *host = fields[3];
	if (!strcmp(host, "*")) host++;
	if (*host == '.') host++;
	size_t len = strlen(host);
	if (len && host[len - 1] == '.') host[--len] = 0;
	if (len >= sizeof(((struct npu_audit_l7_event *)0)->host)) goto skip;
	const char *url = !strcmp(fields[4], "*") ? "" : fields[4];
	size_t url_len = strlen(url);
	if (url_len > NPU_AUDIT_HTTP_TARGET_MAX) goto skip;
	for (size_t byte = 0; byte < url_len; byte++)
		if ((unsigned char)url[byte] <= ' ' || (unsigned char)url[byte] >= 127) goto invalid;
	if (len) {
		for (size_t byte = 0; byte < len; byte++) {
			if (!host_char((unsigned char)host[byte])) goto invalid;
			host[byte] = (char)tolower((unsigned char)host[byte]);
		}
		if (strspn(host, "*") == len) goto skip;
		rule.str_len = (uint16_t)len;
		rule.match_kind = strchr(host, '*') ? (url_len ? NPU_OAF_HTTP_URL_WILDCARD : NPU_OAF_DOMAIN_WILDCARD) :
				  (url_len ? NPU_OAF_HTTP_URL_SUFFIX : NPU_OAF_DOMAIN_SUFFIX);
	} else if (url_len) {
		rule.match_kind = NPU_OAF_HTTP_URL;
	} else {
		if (!rule.sport_min && !rule.dport_min && !rule.sig_count) goto skip;
		rule.match_kind = NPU_OAF_PORT_SIG;
	}
	char pattern[sizeof(((struct npu_audit_l7_event *)0)->host) + NPU_AUDIT_HTTP_TARGET_MAX];
	rule.url_len = (uint8_t)url_len;
	memcpy(pattern, host, len);
	memcpy(pattern + len, url, url_len);
	return add_rule(builder, rule, pattern);
skip:
	builder->skipped++;
	return 0;
invalid:
	errno = EINVAL;
	return -1;
}

static int parse_cfg(struct oaf_builder *builder, const char *path, bool optional)
{
	FILE *file = fopen(path, "r");
	if (!file) return optional && errno == ENOENT ? 0 : -1;
	struct stat st;
	if (fstat(fileno(file), &st)) goto file_error;
	if (!S_ISREG(st.st_mode) || st.st_size > 16L * NPU_AUDIT_OAF_DB_MAX) {
		errno = EINVAL;
		goto file_error;
	}
	char *line = NULL;
	size_t cap = 0;
	ssize_t length;
	unsigned int line_no = 0;
	int cat = -1, result = -1;
	while ((length = getline(&line, &cap, file)) >= 0) {
		line_no++;
		if (memchr(line, 0, (size_t)length)) goto invalid;
		char *text = trim(line);
		if (!strncmp(text, "#class", 6) && isspace((unsigned char)text[6])) {
			char *name = trim(text + 6);
			char *tag = strchr(name, '@');
			uint8_t cat_sqm = NPU_SQM_CLASS_Q3;
			if (tag) {
				uint8_t parsed_tag = parse_sqm_tag(tag);
				if (parsed_tag < NPU_SQM_CLASS_COUNT)
					cat_sqm = parsed_tag;
				*tag = 0;
			}
			name = trim(name);
			if (!*name) goto invalid;
			cat = add_cat(builder, name, 0, cat_sqm);
			if (cat < 0) goto line_error;
		} else if (*text && *text != '#') {
			uint32_t id;
			char *name = text + strcspn(text, " \t");
			if (!*name) goto invalid;
			*name++ = 0;
			if (parse_uint(text, 10, 1, UINT32_MAX, &id)) goto invalid;
			char *blocks = strchr(name, ':');
			if (cat < 0 || !blocks) goto invalid;
			*blocks++ = 0;
			name = trim(name);
			if (!*name) goto invalid;
			int app = add_app(builder, id, name, cat, NPU_SQM_CLASS_INHERIT, true);
			if (app < 0) goto line_error;
			blocks = trim(blocks);
			while (*blocks == '[') {
				char *end = strchr(++blocks, ']');
				if (!end) goto invalid;
				*end++ = 0;
				if (parse_block(builder, app, blocks)) goto line_error;
				blocks = trim(end);
			}
			if (*blocks == '@') {
				uint8_t app_sqm = parse_sqm_tag(blocks);
				if (app_sqm < NPU_SQM_CLASS_COUNT)
					builder->app[app].sqm_class = app_sqm;
			} else if (*blocks && *blocks != '#') {
				goto invalid;
			}
		}
	}
	if (feof(file) && !ferror(file)) {
		if (builder->cats) builder->sources |= NPU_OAF_SOURCE_CFG;
		result = 0;
	}
	goto done;
invalid:
	errno = EINVAL;
line_error: {
	int saved = errno;
	fprintf(stderr, "%s:%u: %s\n", path, line_no, strerror(saved));
	errno = saved;
}
done:
	free(line);
	if (!result) return fclose(file);
file_error: {
	int saved = errno;
	fclose(file);
	errno = saved;
	return -1;
}
}

static int merge_db(struct oaf_builder *builder, const struct npu_oaf_db_hdr *db)
{
	const char *base = (const char *)db;
	const struct npu_oaf_cat *cats = (const void *)(base + db->cats_off);
	const struct npu_oaf_app *apps = (const void *)(base + db->apps_off);
	const struct npu_oaf_rule *rules = (const void *)(base + db->rules_off);
	int cat_map[NPU_OAF_MAX_CATS], app_map[NPU_OAF_MAX_APPS];
	for (uint32_t index = 0; index < db->cat_count; index++) {
		cat_map[index] = add_cat(builder, cats[index].name, cats[index].cat_id, cats[index].sqm_class);
		if (cat_map[index] < 0) return -1;
	}
	for (uint32_t index = 0; index < db->app_count; index++) {
		app_map[index] = add_app(builder, apps[index].app_id, apps[index].name, cat_map[apps[index].cat_idx], apps[index].sqm_class, false);
		if (app_map[index] < 0) return -1;
	}
	for (uint32_t index = 0; index < db->rule_count; index++) {
		struct npu_oaf_rule rule = rules[index];
		rule.app_idx = (uint16_t)app_map[rule.app_idx];
		if (add_rule(builder, rule, base + db->strings_off + rule.str_off)) return -1;
	}
	if (db->cat_count) builder->sources |= NPU_OAF_SOURCE_DB;
	return 0;
}

static int import_db(struct oaf_builder *builder, const char *path)
{
	FILE *file = fopen(path, "rb");
	if (!file) return errno == ENOENT ? 0 : -1;
	struct stat st;
	struct npu_oaf_db_hdr *db = NULL;
	int result = -1;
	if (fstat(fileno(file), &st)) goto done;
	if (!S_ISREG(st.st_mode) || st.st_size < 0 || st.st_size > NPU_AUDIT_OAF_DB_MAX) goto invalid;
	if (!st.st_size) {
		result = 0;
		goto done;
	}
	size_t size = (size_t)st.st_size;
	db = malloc(size);
	if (!db) goto done;
	if (fread(db, 1, size, file) != size || fgetc(file) != EOF || ferror(file) ||
	    !oaf_image_valid(db, size) || db->gen) goto invalid;
	result = merge_db(builder, db);
	goto done;
invalid:
	fprintf(stderr, "%s: invalid OAFD database\n", path);
	errno = EINVAL;
done: {
	int saved = errno;
	free(db);
	fclose(file);
	errno = saved;
	return result;
}
}

static struct npu_oaf_db_hdr *make_image(const struct oaf_builder *builder)
{
	struct npu_oaf_db_hdr layout = {
		.magic = NPU_OAF_DB_MAGIC, .version = NPU_OAF_DB_VERSION, .cat_count = builder->cats,
		.app_count = builder->apps, .rule_count = builder->rules, .cats_off = sizeof(layout),
		.strings_size = builder->strings_size, .source_flags = builder->sources,
	};
	layout.apps_off = layout.cats_off + builder->cats * sizeof(builder->cat[0]);
	layout.rules_off = layout.apps_off + builder->apps * sizeof(builder->app[0]);
	layout.strings_off = layout.rules_off + builder->rules * sizeof(builder->rule[0]);
	layout.total_bytes = layout.strings_off + layout.strings_size;
	if (layout.total_bytes > NPU_AUDIT_OAF_DB_MAX) {
		errno = E2BIG;
		return NULL;
	}
	struct npu_oaf_db_hdr *db = malloc(layout.total_bytes);
	if (!db) return NULL;
	*db = layout;
	char *base = (char *)db;
	memcpy(base + layout.cats_off, builder->cat, layout.apps_off - layout.cats_off);
	memcpy(base + layout.apps_off, builder->app, layout.rules_off - layout.apps_off);
	memcpy(base + layout.rules_off, builder->rule, layout.strings_off - layout.rules_off);
	memcpy(base + layout.strings_off, builder->strings, layout.strings_size);
	db->crc32 = body_crc(db);
	return db;
}

struct npu_oaf_db_hdr *oaf_import(const char *db_path, const char *cfg_path)
{
	struct oaf_builder *builder = calloc(1, sizeof(*builder));
	if (!builder) return NULL;
	struct npu_oaf_db_hdr *db = NULL;
	if (!(cfg_path && parse_cfg(builder, cfg_path, true)) && !(db_path && import_db(builder, db_path)))
		db = make_image(builder);
	if (db && builder->skipped)
		fprintf(stderr, "%s: skipped %u unsupported or empty rules\n", cfg_path, builder->skipped);
	free(builder);
	return db;
}

int oaf_compile(const char *cfg, const char *out)
{
	struct oaf_builder *builder = calloc(1, sizeof(*builder));
	if (!builder) return -1;
	struct npu_oaf_db_hdr *db = NULL;
	if (!parse_cfg(builder, cfg, false)) db = make_image(builder);
	uint32_t skipped = builder->skipped;
	free(builder);
	if (!db) return -1;
	size_t len = strlen(out) + sizeof(".XXXXXX");
	char *temp = malloc(len);
	int result = -1;
	if (!temp) goto done;
	snprintf(temp, len, "%s.XXXXXX", out);
	int fd = mkstemp(temp);
	if (fd < 0) goto done;
	FILE *file = fdopen(fd, "wb");
	if (file) {
		size_t written = fwrite(db, 1, db->total_bytes, file);
		int closed = fclose(file);
		if (written == db->total_bytes && !closed && !rename(temp, out)) {
			result = 0;
			printf("{\"cats\":%u,\"apps\":%u,\"rules\":%u,\"bytes\":%u,\"crc32\":%u,\"skipped_rules\":%u}\n",
			       db->cat_count, db->app_count, db->rule_count, db->total_bytes, db->crc32, skipped);
		}
	} else {
		close(fd);
	}
	if (result) {
		int saved = errno;
		unlink(temp);
		errno = saved;
	}
done:
	free(temp);
	free(db);
	return result;
}
