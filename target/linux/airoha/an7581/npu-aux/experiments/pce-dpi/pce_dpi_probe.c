#include "npu_aux.h"

#define FE 0x1fb50000U
#define SHM 0x44520000U
#define DONE 0x80000000U
#define RING 16U
#define RING_REG 0xe00U
#define LIMIT 24U

struct descriptor {
    uint32_t tcp_ts_reply;
    uint32_t ctrl;
    uint32_t addr;
    uint32_t data;
    uint32_t msg0;
    uint32_t msg1;
    uint32_t msg2;
    uint32_t msg3;
};

struct ring_state {
    uint32_t base;
    uint32_t size;
    uint32_t cpu;
    uint32_t dma;
    uint32_t ctrl;
    uint32_t index;
    uint32_t captured;
    uint32_t current_dma;
    uint32_t status[5];
    uint32_t irq[4][5];
};

struct event {
    uint32_t sequence;
    uint32_t qdma;
    uint32_t index;
    uint32_t length;
    uint32_t msg0;
    uint32_t msg1;
    uint32_t crsn;
    uint32_t sport;
    uint32_t src_ip;
    uint32_t dst_ip;
    uint32_t src_port;
    uint32_t dst_port;
    uint32_t proto;
    uint32_t ip_offset;
    unsigned char raw[64];
    unsigned char qname[128];
};

struct telemetry {
    uint32_t magic;
    uint32_t version;
    uint32_t bytes;
    uint32_t state;
    uint32_t error;
    uint32_t mode;
    uint32_t polls;
    uint32_t elapsed_ms;
    uint32_t captured;
    uint32_t restored;
    uint32_t original[5];
    uint32_t after[5];
    uint32_t tcam[2][9][2];
    uint32_t action[3][3];
    uint32_t acnt_before[4];
    uint32_t acnt_now[4];
    struct ring_state ring[2];
    struct event events[16];
    uint32_t foe_hash;
    uint32_t foe_error;
    uint32_t foe_before[20];
    uint32_t foe_after[20];
};

_Static_assert(sizeof(struct descriptor) == 32, "descriptor ABI");
_Static_assert(sizeof(struct telemetry) < 0x10000, "telemetry bounds");

static const uint32_t saved_registers[] = {
    FE + 0x200, FE + 0x1f4, FE + 0x428, FE + 0x1428, FE + 0x70
};
static const uint32_t status_offsets[] = {0x20, 0x24, 0x720, 0x724, 0x730};

static inline uint32_t read32(uint32_t address)
{
    return *(volatile uint32_t *)address;
}

static uint32_t constant(const uint32_t *address)
{
    return read32(0x40000000U | ((uint32_t)address & 0x3fffffffU));
}

static inline void fence(void)
{
    __asm__ volatile ("fence iorw, iorw" ::: "memory");
}

static inline void write32(uint32_t address, uint32_t value)
{
    *(volatile uint32_t *)address = value;
    fence();
}

static inline uint32_t cycle(void)
{
    uint32_t value;

    __asm__ volatile ("csrr %0, mcycle" : "=r" (value));
    return value;
}

static uint32_t irq_offset(uint32_t bank, uint32_t reg)
{
    if (reg < 2)
        return 0x28 + reg * 4 + bank * 8;
    if (reg == 4)
        return 0x750 + bank * 32;
    return 0x740 + (reg - 2) * 4 + bank * 32;
}

static int table(uint32_t bank, uint32_t page, uint32_t write,
                 volatile uint32_t *words, uint32_t count)
{
    uint32_t start = cycle();

    if (write)
        for (uint32_t word = 0; word < count; word++)
            write32(FE + 0x210 + word * 4, words[word]);
    write32(FE + 0x204, 1U | ((bank == 3 ? 31U : 50U) << 16) | (page << 8) | (bank << 4) |
            (write ? 2 : 0));
    while (!(read32(FE + 0x204) & DONE)) {
        if ((uint32_t)(cycle() - start) > 8800000)
            return 0;
    }
    if (!write)
        for (uint32_t word = 0; word < count; word++)
            words[word] = read32(FE + 0x210 + word * 4);
    return 1;
}

static uint32_t action_count(uint32_t page)
{
    return page == 0 ? 2 : page == 1 ? 3 : 1;
}

static int foe_table(uint32_t hash, uint32_t write, volatile uint32_t *words)
{
    uint32_t base = hash < 8192 ? FE + 0xc00 : FE + 0x1c00;
    uint32_t start = cycle();

    if (hash >= 16384)
        return 0;
    if (write)
        for (uint32_t word = 0; word < 20; word++)
            write32(base + 0x320 + word * 4, words[word]);
    write32(base + 0x31c, (hash << 8) | (write ? 3 : 1));
    while (!(read32(base + 0x31c) & DONE))
        if ((uint32_t)(cycle() - start) > 880000)
            return 0;
    if (!write)
        for (uint32_t word = 0; word < 20; word++)
            words[word] = read32(base + 0x320 + word * 4);
    return 1;
}

static int test_flow(volatile uint32_t *words)
{
    return ((words[0] >> 28) & 3) == 2 && !(words[0] & 0x0e000000) &&
           (words[0] & 0x40000000) && words[1] == 0x0a0a0a0a &&
           words[2] == 0x0a0a1402 && (words[3] & 0xffff) == 53535 &&
           (words[3] >> 16) >= 55302 && (words[3] >> 16) <= 55309;
}

static uint32_t network16(volatile unsigned char *packet)
{
    return ((uint32_t)packet[0] << 8) | packet[1];
}

static uint32_t network32(volatile unsigned char *packet)
{
    return (network16(packet) << 16) | network16(packet + 2);
}

static void parse(volatile struct event *event, volatile unsigned char *packet)
{
    uint32_t offset = 14;
    uint32_t ether_type;
    uint32_t header;
    uint32_t length = event->length;

    for (uint32_t index = 0; index < 64 && index < length; index++)
        event->raw[index] = packet[index];
    if (length < 14)
        return;
    ether_type = network16(packet + 12);
    if (ether_type != 0x800 && ether_type != 0x8100 && ether_type != 0x88a8) {
        if (length < 18)
            return;
        ether_type = network16(packet + 16);
        offset = 18;
    }
    for (uint32_t vlan = 0; vlan < 2 &&
         (ether_type == 0x8100 || ether_type == 0x88a8); vlan++) {
        if (length < offset + 4)
            return;
        ether_type = network16(packet + offset + 2);
        offset += 4;
    }
    if (ether_type != 0x800 || length < offset + 20 ||
        packet[offset] >> 4 != 4)
        return;
    header = (packet[offset] & 15) * 4;
    if (header < 20 || length < offset + header + 4)
        return;
    event->ip_offset = offset;
    event->proto = packet[offset + 9];
    event->src_ip = network32(packet + offset + 12);
    event->dst_ip = network32(packet + offset + 16);
    if (network16(packet + offset + 6) & 0x1fff)
        return;
    offset += header;
    if (event->proto != 17 && event->proto != 6)
        return;
    event->src_port = network16(packet + offset);
    event->dst_port = network16(packet + offset + 2);
    if (event->proto != 17 || event->dst_port != 53 || length < offset + 20)
        return;
    offset += 20;
    for (uint32_t output = 0, labels = 0; labels < 32 && offset < length; labels++) {
        uint32_t count = packet[offset++];

        if (!count || count > 63 || offset + count > length || output + count + 1 >= 128)
            break;
        if (output)
            event->qname[output++] = '.';
        for (uint32_t index = 0; index < count; index++) {
            unsigned char character = packet[offset++];

            event->qname[output++] = character >= 32 && character < 127 ? character : '?';
        }
        event->qname[output] = 0;
    }
}

static int snapshot_ring(volatile struct ring_state *ring, uint32_t base)
{
    volatile struct descriptor *descriptors;
    uint32_t words;

    ring->base = read32(base + RING_REG);
    ring->size = read32(base + RING_REG + 4);
    ring->cpu = read32(base + RING_REG + 8);
    ring->dma = read32(base + RING_REG + 12);
    ring->index = ring->dma & 0xffff;
    words = ring->size & 0xffff;
    if (ring->base < 0x80000000U || words != 32 || ring->cpu != words - 1 ||
        ring->index >= words - 1)
        return 0;
    for (uint32_t bank = 0; bank < 4; bank++) {
        for (uint32_t reg = 0; reg < 5; reg++)
            ring->irq[bank][reg] = read32(base + irq_offset(bank, reg));
        if ((ring->irq[bank][2] & 0x10001) || (ring->irq[bank][3] & 0x10000))
            return 0;
    }
    descriptors = (void *)(0x40000000U | (ring->base & 0x3fffffffU));
    ring->ctrl = descriptors[ring->index].ctrl;
    if (ring->ctrl != 0x680 || descriptors[words - 1].addr ||
        descriptors[words - 1].ctrl)
        return 0;
    for (uint32_t index = 0; index < words - 1; index++)
        if (descriptors[index].ctrl != ring->ctrl || !descriptors[index].addr)
            return 0;
    return 1;
}

static int poll_ring(volatile struct telemetry *telemetry, uint32_t number)
{
    volatile struct ring_state *ring = &telemetry->ring[number];
    volatile struct descriptor *descriptor;
    volatile struct event *event;
    volatile unsigned char *bytes;
    uint32_t index = ring->index;
    uint32_t ctrl;

    for (uint32_t scanned = 0; scanned < (ring->size & 0xffff) - 1; scanned++) {
        if (index >= (ring->size & 0xffff) - 1)
            index = 0;
        descriptor = (void *)((0x40000000U | (ring->base & 0x3fffffffU)) + index * 32);
        ctrl = descriptor->ctrl;
        if (ctrl & DONE)
            break;
        index++;
    }
    if (!(ctrl & DONE))
        return 1;
    fence();
    event = &telemetry->events[telemetry->captured & 15];
    for (uint32_t word = 0; word < sizeof(*event) / 4; word++)
        ((volatile uint32_t *)event)[word] = 0;
    event->qdma = number;
    event->index = index;
    event->length = ctrl & 0xffff;
    event->msg0 = descriptor->msg0;
    event->msg1 = descriptor->msg1;
    event->crsn = (event->msg1 >> 16) & 31;
    event->sport = (event->msg1 >> 21) & 31;
    if (event->length > (ring->ctrl & 0xffff))
        event->length = ring->ctrl & 0xffff;
    bytes = (void *)(0x40000000U | (descriptor->addr & 0x3fffffffU));
    parse(event, bytes);
    fence();
    event->sequence = telemetry->captured + 1;
    descriptor->ctrl = ring->ctrl;
    __asm__ volatile ("fence rw, w" ::: "memory");
    ring->index = index + 1;
    ring->captured++;
    telemetry->captured++;
    return telemetry->captured < LIMIT;
}

static void diagnostics(volatile struct telemetry *telemetry)
{
    for (uint32_t number = 0; number < 2; number++) {
        uint32_t base = 0x1fb54000U + number * 0x2000;

        telemetry->ring[number].current_dma = read32(base + RING_REG + 12);
        for (uint32_t reg = 0; reg < 5; reg++)
            telemetry->ring[number].status[reg] = read32(base + constant(&status_offsets[reg]));
    }
    table(3, 0, 0, telemetry->acnt_now, 4);
}

__attribute__((section(".text.entry")))
uint32_t _start(uint32_t hart, uint32_t arg,
                volatile struct airoha_npu_aux_slot *slot)
{
    volatile struct telemetry *telemetry = (void *)SHM;
    uint32_t pair[3];
    uint32_t last_ms;
    uint32_t last_poll;
    uint32_t configured = 0;
    uint32_t foe_changed = 0;

    if (hart != 5)
        return 0xdead0005;
    for (uint32_t word = 0; word < sizeof(*telemetry) / 4; word++)
        ((volatile uint32_t *)telemetry)[word] = 0;
    telemetry->magic = 0x50434532;
    telemetry->version = 1;
    telemetry->bytes = sizeof(*telemetry);
    telemetry->mode = arg;
    telemetry->state = 1;
    for (uint32_t reg = 0; reg < 5; reg++)
        telemetry->original[reg] = read32(constant(&saved_registers[reg]));
    for (uint32_t bank = 0; bank < 2; bank++)
        for (uint32_t page = 0; page < 9; page++)
            if (!table(bank, page, 0, telemetry->tcam[bank][page], 2)) {
                telemetry->error = 1;
                goto finish;
            }
    for (uint32_t page = 0; page < 3; page++)
        if (!table(2, page, 0, telemetry->action[page], action_count(page))) {
            telemetry->error = 2;
            goto finish;
        }
    table(3, 0, 0, telemetry->acnt_before, 4);
    if (!snapshot_ring(&telemetry->ring[0], 0x1fb54000) ||
        !snapshot_ring(&telemetry->ring[1], 0x1fb56000)) {
        telemetry->error = 3;
        goto finish;
    }
    if (arg == 255)
        goto finish;
    if (!(telemetry->original[4] & 4)) {
        telemetry->error = 4;
        goto finish;
    }
    if (arg & 0x200) {
        telemetry->foe_hash = arg >> 16;
        if (!foe_table(telemetry->foe_hash, 0, telemetry->foe_before) ||
            !test_flow(telemetry->foe_before)) {
            telemetry->foe_error = 1;
            goto finish;
        }
    }
    configured = 1;
    pair[0] = 0;
    pair[1] = 0;
    if (!table(0, 8, 1, pair, 2))
        goto restore;
    write32(FE + 0x428, (telemetry->original[2] & ~0x1f000000U) | (RING << 24));
    write32(FE + 0x1428, (telemetry->original[3] & ~0x1f000000U) | (RING << 24));
    for (uint32_t page = 0; page < 8; page++) {
        pair[0] = pair[1] = page == 1 ? 17 : page == 6 ? (arg & 0x100 ? 53535 : 53) : 0;
        if (!table(0, page, 1, pair, 2))
            goto restore;
    }
    for (uint32_t page = 0; page < 3; page++) {
        uint32_t act1 = (arg & 4) ? 0U : 0x100U;

        if (arg & 2)
            act1 |= 0x200U;
        if (arg & 1)
            act1 |= 0x4000U;
        pair[0] = page == 2 ? (arg & 1 ? 0xd0000000U : 0xc0000000U) : 0;
        if (page == 2 && (arg & 0x400))
            pair[0] |= 0x081f0000;
        pair[1] = (page == 1 && !(arg & 4)) ? 0x04000000U : 0;
        pair[2] = page == 1 ? act1 : 0;
        if (!table(2, page, 1, pair, action_count(page)))
            goto restore;
    }
    pair[0] = 0x42;
    pair[1] = 0xc2;
    if (!table(0, 8, 1, pair, 2))
        goto restore;
    write32(FE + 0x200, telemetry->original[0] | (arg & 0x800 ? 0 : 1));
    if (arg & 0x200) {
        for (uint32_t word = 0; word < 20; word++)
            telemetry->foe_after[word] = telemetry->foe_before[word];
        telemetry->foe_after[10] |= 0x80;
        foe_changed = 1;
        if (!foe_table(telemetry->foe_hash, 1, telemetry->foe_after) ||
            !foe_table(telemetry->foe_hash, 0, telemetry->foe_after) ||
            !(telemetry->foe_after[10] & 0x80)) {
            telemetry->foe_error = 2;
            goto restore;
        }
    }
    telemetry->state = 2;
    last_ms = last_poll = cycle();
    while (slot->cmd != 2 && telemetry->elapsed_ms < 30000) {
        uint32_t now = cycle();

        if (!poll_ring(telemetry, 0) || !poll_ring(telemetry, 1))
            break;
        telemetry->polls++;
        if ((uint32_t)(now - last_ms) >= 880000) {
            uint32_t elapsed = (uint32_t)(now - last_ms) / 880000;

            last_ms += elapsed * 880000;
            telemetry->elapsed_ms += elapsed;
            slot->heartbeat++;
            slot->mcycle = now;
            if (telemetry->elapsed_ms % 100 == 0)
                diagnostics(telemetry);
        }
        while ((uint32_t)(cycle() - last_poll) < 8800)
            ;
        last_poll = cycle();
    }
restore:
    telemetry->state = 3;
    if (foe_changed) {
        if (!foe_table(telemetry->foe_hash, 0, telemetry->foe_after) ||
            !test_flow(telemetry->foe_after)) {
            telemetry->foe_error = 3;
        } else {
            telemetry->foe_after[10] = (telemetry->foe_after[10] & ~0x80U) |
                                      (telemetry->foe_before[10] & 0x80);
            if (!foe_table(telemetry->foe_hash, 1, telemetry->foe_after) ||
                !foe_table(telemetry->foe_hash, 0, telemetry->foe_after) ||
                telemetry->foe_after[10] != telemetry->foe_before[10])
                telemetry->foe_error = 4;
        }
    }
    pair[0] = pair[1] = 0;
    if (!table(0, 8, 1, pair, 2))
        telemetry->error |= 0x10;
    write32(FE + 0x200, telemetry->original[0] & ~1U);
    diagnostics(telemetry);
    for (uint32_t bank = 0; bank < 2; bank++)
        for (uint32_t page = 0; page < 9; page++)
            if (!table(bank, page, 1, telemetry->tcam[bank][page], 2))
                telemetry->error |= 0x20;
    for (uint32_t page = 0; page < 3; page++)
        if (!table(2, page, 1, telemetry->action[page], action_count(page)))
            telemetry->error |= 0x40;
    write32(FE + 0x1f4, telemetry->original[1]);
    write32(FE + 0x428, telemetry->original[2]);
    write32(FE + 0x1428, telemetry->original[3]);
    write32(FE + 0x200, telemetry->original[0]);
finish:
    for (uint32_t reg = 0; reg < 5; reg++)
        telemetry->after[reg] = read32(constant(&saved_registers[reg]));
    telemetry->restored = configured && !telemetry->error && !telemetry->foe_error;
    telemetry->state = 4;
    fence();
    return telemetry->captured;
}
