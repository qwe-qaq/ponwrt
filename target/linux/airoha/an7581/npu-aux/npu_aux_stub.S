.section .text.entry,"ax",@progbits
.option norvc
.option norelax
.global _start
_start:
.option rvc
    .rept 8
    c.nop
    .endr
    fence.i
    fence iorw, iorw
    csrci mstatus, 8
    csrw mie, zero
    csrr s1, mhartid
    addi t0, s1, -4
    li t1, 2
    bgtu t0, t1, stub_park
    la t1, stub_trap
    csrw mtvec, t1
    li s0, 0x44401000
    slli t1, t0, 6
    add s0, s0, t1
    li t1, 1
    sw t1, 8(s0)
stub_idle_entry:
    csrr s1, mhartid
    addi t0, s1, -4
    li sp, 0x8440c000
    slli t1, t0, 15
    add sp, sp, t1
    li s0, 0x44401000
    slli t1, t0, 6
    add s0, s0, t1
    li t1, 0x41555831
    sw t1, 0(s0)
    sw s1, 4(s0)
stub_idle:
    csrr t0, mcycle
    li t2, 880000
stub_wait:
    csrr t1, mcycle
    sub t3, t1, t0
    bltu t3, t2, stub_wait
    sw t1, 16(s0)
    lw t0, 12(s0)
    addi t0, t0, 1
    sw t0, 12(s0)
    fence rw, w
    lw t0, 20(s0)
    li t1, 2
    beq t0, t1, stub_stop
    li t1, 1
    bne t0, t1, stub_idle
    fence r, rw
    lw t0, 24(s0)
    li t1, 0x84420000
    bltu t0, t1, stub_bad_entry
    li t1, 0x84520000
    bgeu t0, t1, stub_bad_entry
    andi t1, t0, 3
    bnez t1, stub_bad_entry
    li t1, 2
    sw t1, 8(s0)
    fence iorw, iorw
    fence.i
    mv a0, s1
    lw a1, 28(s0)
    mv a2, s0
    jalr t0
    sw a0, 32(s0)
    lw t0, 48(s0)
    addi t0, t0, 1
    sw t0, 48(s0)
stub_stop:
    sw zero, 20(s0)
    li t0, 1
    sw t0, 8(s0)
    fence rw, w
    j stub_idle
stub_bad_entry:
    li t0, 0xdead0001
    sw t0, 32(s0)
    fence rw, w
    sw zero, 20(s0)
    j stub_idle
.balign 4
stub_trap:
    csrr s1, mhartid
    addi t0, s1, -4
    li s0, 0x44401000
    slli t0, t0, 6
    add s0, s0, t0
    csrr t0, mcause
    sw t0, 36(s0)
    csrr t0, mepc
    sw t0, 40(s0)
    csrr t0, mtval
    sw t0, 44(s0)
    sw zero, 20(s0)
    li t0, 3
    sw t0, 8(s0)
    fence rw, w
    addi t0, s1, -4
    slli t0, t0, 15
    li sp, 0x8440c000
    add sp, sp, t0
    la t0, stub_idle_entry
    csrw mepc, t0
    li t0, 0x88
    csrc mstatus, t0
    csrw mie, zero
    mret
stub_park:
    wfi
    j stub_park
