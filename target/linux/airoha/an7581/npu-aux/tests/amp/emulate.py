import pathlib
import re
import struct
import sys

from unicorn import Uc, UC_ARCH_RISCV, UC_MODE_RISCV32, UC_HOOK_CODE, UC_HOOK_MEM_WRITE
from unicorn.riscv_const import (
    UC_RISCV_REG_X0, UC_RISCV_REG_PC, UC_RISCV_REG_SP,
    UC_RISCV_REG_MSTATUS, UC_RISCV_REG_MIE, UC_RISCV_REG_MTVEC,
    UC_RISCV_REG_MCAUSE, UC_RISCV_REG_MEPC, UC_RISCV_REG_MTVAL,
)

output = pathlib.Path(sys.argv[1])
stub = (output / 'npu_aux_stub.bin').read_bytes()
payload = (output / 'audit_poc.bin').read_bytes()
symbols = dict((name, int(address, 16)) for address, name in re.findall(
    r'^([0-9a-f]+) <([^>]+)>:', (output / 'npu_aux_stub.dis').read_text(), re.M))


class Machine:
    def __init__(self, hart):
        self.hart = hart
        self.clock = 0xffff0000
        self.machine = Uc(UC_ARCH_RISCV, UC_MODE_RISCV32)
        self.machine.mem_map(0x84400000, 0x220000)
        self.machine.mem_map(0x44400000, 0x220000)
        self.machine.mem_map(0x1fb50000, 0x10000)
        self.machine.mem_map(0x41000000, 0x10000)
        self.machine.mem_write(0x84400000, stub)
        self.machine.mem_write(0x84420000, payload)
        self.machine.hook_add(UC_HOOK_CODE, self.instruction)
        self.machine.hook_add(UC_HOOK_MEM_WRITE, self.write)
        self.slot = 0x44401000 + max(hart - 4, 0) * 64

    def instruction(self, machine, address, size, unused):
        instruction = int.from_bytes(machine.mem_read(address, size), 'little')
        csr = instruction & 0xfffff07f
        if size == 4 and csr in (0xf1402073, 0xb0002073):
            if csr == 0xb0002073:
                self.clock = (self.clock + 880001) & 0xffffffff
                value = self.clock
            else:
                value = self.hart
            machine.reg_write(UC_RISCV_REG_X0 + ((instruction >> 7) & 31), value)
            machine.reg_write(UC_RISCV_REG_PC, address + 4)

    def write(self, machine, access, address, size, value, unused):
        slot = 0x44401000 + (self.hart - 4) * 64
        telemetry = 0x44520000 + (self.hart - 4) * 0x200
        stack = 0x84404000 + (self.hart - 4) * 0x8000
        assert any(start <= address and address + size <= end for start, end in (
            (slot, slot + 64), (telemetry, telemetry + 0x200),
            (stack, stack + 0x8000))), f'unexpected store {address:#x}'

    def get(self, address):
        return struct.unpack('<I', self.machine.mem_read(address, 4))[0]

    def put(self, address, value):
        self.machine.mem_write(address, struct.pack('<I', value))

    def run_until(self, condition, start=None):
        def stop(machine, address, size, unused):
            if condition():
                machine.emu_stop()

        hook = self.machine.hook_add(UC_HOOK_CODE, stop)
        self.machine.emu_start(start or self.machine.reg_read(UC_RISCV_REG_PC),
                               0xffffffff, count=100000)
        self.machine.hook_del(hook)
        assert condition(), f'condition timed out at {self.machine.reg_read(UC_RISCV_REG_PC):#x}'


for hart in range(4, 7):
    test = Machine(hart)
    test.machine.reg_write(UC_RISCV_REG_MSTATUS, 0x88)
    test.machine.reg_write(UC_RISCV_REG_MIE, 0xffffffff)
    test.run_until(lambda: test.get(test.slot + 12) >= 2, 0x84400000)
    assert test.get(test.slot) == 0x41555831
    assert test.get(test.slot + 4) == hart
    assert test.get(test.slot + 8) == 1
    assert test.machine.reg_read(UC_RISCV_REG_SP) == 0x8440c000 + (hart - 4) * 0x8000
    assert test.machine.reg_read(UC_RISCV_REG_MSTATUS) & 8 == 0
    assert test.machine.reg_read(UC_RISCV_REG_MIE) == 0
    assert test.machine.reg_read(UC_RISCV_REG_MTVEC) == symbols['stub_trap']

    for entry in (0x8441fffc, 0x84520000, 0x84420002):
        test.put(test.slot + 24, entry)
        test.put(test.slot + 32, 0)
        test.put(test.slot + 20, 1)
        test.run_until(lambda: test.get(test.slot + 20) == 0)
        assert test.get(test.slot + 32) == 0xdead0001

    test.machine.reg_write(UC_RISCV_REG_MCAUSE, 2)
    test.machine.reg_write(UC_RISCV_REG_MEPC, 0x84420010)
    test.machine.reg_write(UC_RISCV_REG_MTVAL, 0xffffffff)
    test.machine.reg_write(UC_RISCV_REG_MSTATUS, 0x1880)
    test.machine.reg_write(UC_RISCV_REG_SP, 0xdeadbeef)
    heartbeat = test.get(test.slot + 12)
    test.run_until(lambda: test.get(test.slot + 12) >= heartbeat + 2, symbols['stub_trap'])
    assert test.get(test.slot + 8) == 3
    assert test.get(test.slot + 36) == 2
    assert test.get(test.slot + 40) == 0x84420010
    assert test.get(test.slot + 44) == 0xffffffff
    assert test.machine.reg_read(UC_RISCV_REG_MSTATUS) & 8 == 0
    assert test.machine.reg_read(UC_RISCV_REG_SP) == 0x8440c000 + (hart - 4) * 0x8000
    test.put(test.slot + 20, 2)
    test.run_until(lambda: test.get(test.slot + 8) == 1)
    assert test.get(test.slot + 20) == 0

    for index, base in enumerate((0x1fb50500, 0x1fb51500, 0x1fb51100, 0x1fb52500)):
        for offset in (0x104, 0x10c, 0x148, 0x15c, 0x280, 0x284, 0x290, 0x294):
            test.put(base + offset, index * 0x1000 + offset)
    for index, base in enumerate((0x1fb54000, 0x1fb56000)):
        for offset in (0x1000, 0x10f0, 0x404, 0x40c):
            test.put(base + offset, index * 0x10000 + offset)
    for index, base in enumerate((0x1fb50c00, 0x1fb51c00)):
        test.put(base + 0x200, 0x12340001 + index)
        test.put(base + 0x220, 0x81000000 + index * 0x8000)
        for entry, ib1 in enumerate((0, 0x20000000, 0x22000000, 0x28000000,
                                      0x2a000000, 0x1e000000, 0x34000000)):
            test.put(0x41000000 + index * 0x8000 + entry * 80, ib1)
    test.put(test.slot + 24, 0x84420000)
    test.put(test.slot + 28, 0x12345678)
    test.put(test.slot + 20, 1)
    telemetry = 0x44520000 + (hart - 4) * 0x200
    test.run_until(lambda: test.get(telemetry + 12) >= 2 and test.get(telemetry + 20) == 4)
    assert test.get(telemetry) == 0x41554431
    assert test.get(telemetry + 4) == 1
    assert test.get(telemetry + 8) == hart
    assert test.get(telemetry + 24) == 264
    assert test.get(telemetry + 28) == 0x12345678
    for index in range(4):
        values = struct.unpack('<8I', test.machine.mem_read(telemetry + 32 + index * 32, 32))
        assert values == tuple(index * 0x1000 + offset for offset in
                               (0x104, 0x280, 0x10c, 0x284, 0x148, 0x290, 0x15c, 0x294))
    for index in range(2):
        values = struct.unpack('<4I', test.machine.mem_read(telemetry + 160 + index * 16, 16))
        assert values == tuple(index * 0x10000 + offset for offset in (0x1000, 0x10f0, 0x404, 0x40c))
        values = struct.unpack('<9I', test.machine.mem_read(telemetry + 192 + index * 36, 36))
        assert values == (0x12340001 + index, 0x81000000 + index * 0x8000, 256, 6, 4, 2, 3, 2, 2)
    test.put(test.slot + 20, 2)
    test.run_until(lambda: test.get(test.slot + 48) == 1 and test.get(test.slot + 8) == 1)
    assert test.get(test.slot + 32) == 2
    assert test.get(test.slot + 20) == 0
    print(f'hart {hart}: boot, cycle wrap, entry bounds, fault mret, sticky FAULT, '
          'STOP, telemetry, FOE decode, payload return passed')

for hart in (0, 1, 2, 3, 7):
    test = Machine(hart)
    test.run_until(lambda: test.machine.reg_read(UC_RISCV_REG_PC) == symbols['stub_park'], 0x84400000)
    print(f'hart {hart}: parked')
