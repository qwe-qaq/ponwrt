#ifndef AUDIT_OAF_H
#define AUDIT_OAF_H

#include <stdbool.h>
#include <stddef.h>
#include "npu_audit_abi.h"

#define OAF_DEFAULT_DB "/etc/airoha-npu-audit/oaf.db"
#define OAF_DEFAULT_CFG "/etc/airoha-npu-audit/custom_oaf.cfg"

int oaf_compile(const char *cfg, const char *out);
struct npu_oaf_db_hdr *oaf_import(const char *db, const char *cfg);
bool oaf_image_valid(const struct npu_oaf_db_hdr *db, size_t bytes);

#endif
