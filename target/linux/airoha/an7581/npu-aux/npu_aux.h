#ifndef NPU_AUX_H
#define NPU_AUX_H

typedef unsigned int uint32_t;

struct airoha_npu_aux_slot {
    uint32_t magic;
    uint32_t hart_id;
    uint32_t state;
    uint32_t heartbeat;
    uint32_t mcycle;
    uint32_t cmd;
    uint32_t entry_addr;
    uint32_t arg_addr;
    uint32_t result;
    uint32_t fault_mcause;
    uint32_t fault_mepc;
    uint32_t fault_mtval;
    uint32_t runs;
    uint32_t reserved[3];
};

struct npu_audit_counter {
    uint32_t low;
    uint32_t high;
};

struct npu_audit_gdm {
    struct npu_audit_counter tx_packets;
    struct npu_audit_counter tx_bytes;
    struct npu_audit_counter rx_packets;
    struct npu_audit_counter rx_bytes;
};

struct npu_audit_qdma {
    uint32_t lmgr_total;
    uint32_t lmgr_free;
    uint32_t tx_forwarded;
    uint32_t tx_cpu;
};

struct npu_audit_ppe {
    uint32_t global_config;
    uint32_t tb_base;
    uint32_t scanned;
    uint32_t valid;
    uint32_t bound;
    uint32_t valid_ipv4;
    uint32_t valid_ipv6;
    uint32_t bound_ipv4;
    uint32_t bound_ipv6;
};

struct npu_audit_poc_telemetry {
    uint32_t magic;
    uint32_t version;
    uint32_t hart;
    uint32_t ticks;
    uint32_t mcycle;
    uint32_t sequence;
    uint32_t record_bytes;
    uint32_t arg;
    struct npu_audit_gdm gdm[4];
    struct npu_audit_qdma qdma[2];
    struct npu_audit_ppe ppe[2];
};

_Static_assert(sizeof(struct airoha_npu_aux_slot) == 64, "slot ABI");
_Static_assert(sizeof(struct npu_audit_poc_telemetry) <= 0x200, "record stride");

#endif
