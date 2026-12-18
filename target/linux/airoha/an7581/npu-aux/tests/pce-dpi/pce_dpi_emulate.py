import argparse
import struct
from pathlib import Path

from elftools.elf.elffile import ELFFile
from unicorn import Uc, UC_ARCH_RISCV, UC_MODE_RISCV32, UC_HOOK_CODE, UC_HOOK_MEM_WRITE
from unicorn.riscv_const import UC_RISCV_REG_X0, UC_RISCV_REG_PC, UC_RISCV_REG_SP


def check(binary, mode, encapsulation, masked=True):
    machine = Uc(UC_ARCH_RISCV, UC_MODE_RISCV32)
    for base, size in [(0x84400000, 0x30000), (0x44400000, 0x200000),
                       (0x1fb50000, 0x10000), (0x59957000, 0x1000),
                       (0x59b1d000, 0x1000), (0x429d0000, 0x10000)]:
        machine.mem_map(base, size)
    machine.mem_write(0x84420000, binary.read_bytes())
    machine.mem_write(0x44420000, binary.read_bytes())
    with binary.with_suffix('.elf').open('rb') as source:
        rodata = ELFFile(source).get_section_by_name('.rodata')
        machine.mem_write(rodata['sh_addr'], b'\xa5' * rodata['sh_size'])

    def get(address):
        return struct.unpack('<I', machine.mem_read(address, 4))[0]

    def put(address, value):
        machine.mem_write(address, struct.pack('<I', value))

    originals = {0x1fb50200: 0xffbb1e, 0x1fb501f4: 0xfffffe0e,
                 0x1fb50428: 0x10106, 0x1fb51428: 0x10106, 0x1fb50070: 7}
    for address, value in originals.items():
        put(address, value)
    tables = {(bank, page): [0x800 + bank * 16 + page, 0x900 + page]
              for bank in range(2) for page in range(9)}
    tables.update({(2, 0): [0x123, 0x456], (2, 1): [0x789, 0xabc, 0xdef],
                   (2, 2): [0x123456], (3, 0): [0, 0, 0, 0]})
    before = {key: values[:] for key, values in tables.items()}
    foe = [0] * 20
    foe[:4] = [0x6100054b, 0x0a0a0a0a, 0x0a0a1402, (55302 << 16) | 53535]
    foe[10] = 0x7f0000
    foe_before = foe[:]
    for number, desc_base in enumerate([0x99957000, 0x99b1d000]):
        base = 0x1fb54000 + number * 0x2000
        for offset, value in [(0xe00, desc_base), (0xe04, 0x40020),
                               (0xe08, 31), (0xe0c, 2)]:
            put(base + offset, value)
        for index in range(31):
            address = (desc_base & 0x3fffffff) | 0x40000000
            put(address + index * 32 + 4, 0x680)
            put(address + index * 32 + 8, 0x829d3040)
    if not masked:
        put(0x1fb54740, 1)
    slot = 0x44401040
    pending = []
    clock = 0xffff0000
    injected = False
    stopped = False

    def writes(cpu, access, address, size, value, unused):
        if 0x1fb50000 <= address < 0x1fb60000:
            assert address in originals or address == 0x1fb50204 or 0x1fb50210 <= address <= 0x1fb5021c or 0x1fb50f1c <= address <= 0x1fb50f6c, hex(address)
            if address == 0x1fb50204:
                pending.append((address, value))
            if address == 0x1fb50f1c:
                pending.append((address, value))

    def instruction(cpu, address, size, unused):
        nonlocal clock, injected, stopped
        if pending:
            target, command = pending.pop()
            assert command & 1
            if target == 0x1fb50f1c:
                assert (command >> 8) == 0xcd8
                if command & 2:
                    foe[:] = [get(0x1fb50f20 + word * 4) for word in range(20)]
                else:
                    for word, value in enumerate(foe):
                        put(0x1fb50f20 + word * 4, value)
                put(target, command | 0x80000000)
                return
            key = ((command >> 4) & 7, (command >> 8) & 15)
            assert (command >> 16) & 255 == (31 if key[0] == 3 else 50)
            count = len(tables[key])
            if command & 2:
                tables[key] = [get(0x1fb50210 + word * 4) for word in range(count)]
            else:
                for word, value in enumerate(tables[key]):
                    put(0x1fb50210 + word * 4, value)
            put(0x1fb50204, command | 0x80000000)
        if get(0x4452000c) == 2 and not injected and mode != 255:
            if mode & 0x200:
                assert foe[10] == foe_before[10] | 0x80
            injected = True
            dns = b'\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00' + b'\x0cnpu-dpi-test\x07example\x03com\x00\x00\x01\x00\x01'
            packet = b'\x00' * 12 + encapsulation
            packet += b'\x45\x00' + struct.pack('!H', 28 + len(dns)) + b'\x00\x00\x00\x00\x40\x11\x00\x00\x0a\x0a\x0a\x0b\x0a\x0a\x0a\x01'
            packet += struct.pack('!HHHH', 54321, 53, 8 + len(dns), 0) + dns
            machine.mem_write(0x429d3040, packet)
            put(0x59957044, 0x80000000 | len(packet))
            put(0x59957054, (4 << 21) | (27 << 16))
        if get(0x44520020):
            put(slot + 20, 2)
        if get(0x4452000c) == 4:
            stopped = True
            cpu.emu_stop()
            return
        opcode = int.from_bytes(cpu.mem_read(address, size), 'little')
        if size == 4 and opcode & 0xfffff07f == 0xb0002073:
            clock = (clock + 880001) & 0xffffffff
            cpu.reg_write(UC_RISCV_REG_X0 + ((opcode >> 7) & 31), clock)
            cpu.reg_write(UC_RISCV_REG_PC, address + 4)

    machine.hook_add(UC_HOOK_CODE, instruction)
    machine.hook_add(UC_HOOK_MEM_WRITE, writes)
    machine.reg_write(UC_RISCV_REG_SP, 0x84414000)
    machine.reg_write(UC_RISCV_REG_X0 + 10, 5)
    machine.reg_write(UC_RISCV_REG_X0 + 11, mode)
    machine.reg_write(UC_RISCV_REG_X0 + 12, slot)
    machine.emu_start(0x84420000, 0xffffffff, count=500000)
    assert stopped
    assert all(get(address) == value for address, value in originals.items())
    assert tables == before
    assert foe == foe_before
    assert get(0x1fb54e08) == 31
    expected = int(masked and mode != 255)
    assert get(0x44520020) == expected
    if expected:
        assert get(0x59957044) == 0x680
        assert bytes(machine.mem_read(0x44520000 + 556 + 120, 24)).startswith(b'npu-dpi-test.example.com')
    else:
        assert get(0x44520010) == (0 if masked else 3)
    print(f'mode={mode} masked={masked} encapsulation={encapsulation.hex()}: capture/restore passed')


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('binary', type=Path)
    args = parser.parse_args()
    for encap in [b'\x08\x00', b'\x00\x00\x00\x00\x08\x00',
                  b'\x81\x00\x00\x01\x08\x00']:
        check(args.binary, 0, encap)
    check(args.binary, 1, b'\x08\x00')
    check(args.binary, 2, b'\x08\x00')
    check(args.binary, 4, b'\x08\x00')
    check(args.binary, 255, b'\x08\x00')
    check(args.binary, 0, b'\x08\x00', False)
    check(args.binary, 0x0cd80300, b'\x08\x00')
    check(args.binary, 0x0cd80704, b'\x08\x00')
    check(args.binary, 0x502, b'\x08\x00')
