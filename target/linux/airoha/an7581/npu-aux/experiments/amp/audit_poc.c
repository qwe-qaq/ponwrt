#include "npu_aux.h"

static inline uint32_t cycle(void)
{
    uint32_t value;

    __asm__ volatile ("csrr %0, mcycle" : "=r" (value));
    return value;
}

static inline void barrier(void)
{
    __asm__ volatile ("fence iorw, iorw" ::: "memory");
}

static inline uint32_t read_mmio(uint32_t address)
{
    return *(volatile uint32_t *)address;
}

static void counter(volatile struct npu_audit_counter *out,
                    uint32_t low, uint32_t high)
{
    uint32_t high_before;
    uint32_t high_after;
    uint32_t value;

    do {
        high_before = read_mmio(high);
        value = read_mmio(low);
        high_after = read_mmio(high);
    } while (high_before != high_after);
    out->low = value;
    out->high = high_after;
}

static void gdm(volatile struct npu_audit_gdm *out, uint32_t base)
{
    counter(&out->tx_packets, base + 0x104, base + 0x280);
    counter(&out->tx_bytes, base + 0x10c, base + 0x284);
    counter(&out->rx_packets, base + 0x148, base + 0x290);
    counter(&out->rx_bytes, base + 0x15c, base + 0x294);
}

static void qdma(volatile struct npu_audit_qdma *out, uint32_t base)
{
    out->lmgr_total = read_mmio(base + 0x1000) & 0x1ffff;
    out->lmgr_free = read_mmio(base + 0x10f0);
    out->tx_forwarded = read_mmio(base + 0x404);
    out->tx_cpu = read_mmio(base + 0x40c);
}

static void ppe(volatile struct npu_audit_ppe *out, uint32_t base)
{
    uint32_t tb_base = read_mmio(base + 0x220);
    uint32_t scanned = 0;
    uint32_t valid = 0;
    uint32_t bound = 0;
    uint32_t valid_ipv4 = 0;
    uint32_t valid_ipv6 = 0;
    uint32_t bound_ipv4 = 0;
    uint32_t bound_ipv6 = 0;

    out->global_config = read_mmio(base + 0x200);
    out->tb_base = tb_base;
    if (tb_base >= 0x80000000U && tb_base <= 0xbfffb000U &&
        !(tb_base & 3)) {
        uint32_t address = 0x40000000U | (tb_base & 0x3fffffffU);

        for (scanned = 0; scanned < 256; scanned++) {
            uint32_t ib1 = read_mmio(address + scanned * 80);
            uint32_t state = (ib1 >> 28) & 3;
            uint32_t type = (ib1 >> 25) & 7;
            uint32_t ipv4 = type == 0 || type == 1 || type == 3;
            uint32_t ipv6 = type == 4 || type == 5 || type == 7;

            if (state) {
                valid++;
                valid_ipv4 += ipv4;
                valid_ipv6 += ipv6;
                if (state == 2) {
                    bound++;
                    bound_ipv4 += ipv4;
                    bound_ipv6 += ipv6;
                }
            }
        }
    }
    out->scanned = scanned;
    out->valid = valid;
    out->bound = bound;
    out->valid_ipv4 = valid_ipv4;
    out->valid_ipv6 = valid_ipv6;
    out->bound_ipv4 = bound_ipv4;
    out->bound_ipv6 = bound_ipv6;
}

__attribute__((section(".text.entry")))
uint32_t _start(uint32_t hart, uint32_t arg,
                volatile struct airoha_npu_aux_slot *slot)
{
    volatile struct npu_audit_poc_telemetry *telemetry;
    uint32_t ticks = 0;
    uint32_t sample_start;

    if (hart < 4 || hart > 6)
        return 0xdead0002;
    telemetry = (void *)(0x44520000U + (hart - 4) * 0x200);
    for (;;) {
        sample_start = cycle();
        telemetry->sequence = ticks * 2 + 1;
        barrier();
        telemetry->magic = 0x41554431;
        telemetry->version = 1;
        telemetry->hart = hart;
        telemetry->ticks = ++ticks;
        telemetry->mcycle = sample_start;
        telemetry->record_bytes = sizeof(*telemetry);
        telemetry->arg = arg;
        gdm(&telemetry->gdm[0], 0x1fb50500);
        gdm(&telemetry->gdm[1], 0x1fb51500);
        gdm(&telemetry->gdm[2], 0x1fb51100);
        gdm(&telemetry->gdm[3], 0x1fb52500);
        qdma(&telemetry->qdma[0], 0x1fb54000);
        qdma(&telemetry->qdma[1], 0x1fb56000);
        ppe(&telemetry->ppe[0], 0x1fb50c00);
        ppe(&telemetry->ppe[1], 0x1fb51c00);
        barrier();
        telemetry->sequence = ticks * 2;
        do {
            uint32_t wait_start = cycle();
            uint32_t now;

            do {
                now = cycle();
            } while ((uint32_t)(now - wait_start) < 880000);
            slot->mcycle = now;
            slot->heartbeat++;
            barrier();
            if (slot->cmd == 2)
                return ticks;
        } while ((uint32_t)(cycle() - sample_start) < 88000000);
    }
}
