import argparse
import hashlib
import json
import struct
from pathlib import Path

from elftools.elf.elffile import ELFFile
from unicorn import Uc, UC_ARCH_ARM64, UC_MODE_ARM, UC_HOOK_CODE
from unicorn.arm64_const import UC_ARM64_REG_X0, UC_ARM64_REG_X1
from unicorn.arm64_const import UC_ARM64_REG_SP, UC_ARM64_REG_LR, UC_ARM64_REG_PC


def extract(module, port):
    machine = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    bases = {}
    calls = {}
    tables = {}
    registers = {}
    trace = []
    with module.open('rb') as source:
        elf = ELFFile(source)
        symbols = list(elf.get_section_by_name('.symtab').iter_symbols())
        for index, section in enumerate(elf.iter_sections()):
            if not section['sh_flags'] & 2:
                continue
            base = 0x10000000 + index * 0x100000
            bases[index] = base
            machine.mem_map(base, (section['sh_size'] + 4095) & ~4095 or 4096)
            if section['sh_type'] != 'SHT_NOBITS':
                machine.mem_write(base, section.data())

        def address(symbol):
            return bases[symbol['st_shndx']] + symbol['st_value']

        names = {symbol.name: address(symbol) for symbol in symbols
                 if symbol['st_shndx'] in bases}
        for section in elf.iter_sections():
            if section['sh_type'] != 'SHT_RELA' or section['sh_info'] not in bases:
                continue
            for relocation in section.iter_relocations():
                place = bases[section['sh_info']] + relocation['r_offset']
                symbol = symbols[relocation['r_info_sym']]
                kind = relocation['r_info_type']
                target = (address(symbol) + relocation['r_addend']
                          if symbol['st_shndx'] in bases else None)
                word = struct.unpack('<I', machine.mem_read(place, 4))[0]
                if kind in (282, 283):
                    if target is None:
                        calls[place] = (symbol.name, kind == 282)
                        continue
                    word = (0x94000000 if kind == 283 else 0x14000000) | (
                        ((target - place) // 4) & 0x3ffffff)
                elif kind == 275 and target is not None:
                    immediate = ((target >> 12) - (place >> 12)) & 0x1fffff
                    word = ((word & ~0x60ffffe0) | ((immediate & 3) << 29)
                            | ((immediate >> 2) << 5))
                elif kind == 277 and target is not None:
                    word = (word & ~0x3ffc00) | ((target & 4095) << 10)
                elif kind == 257 and target is not None:
                    machine.mem_write(place, struct.pack('<Q', target))
                    continue
                else:
                    continue
                machine.mem_write(place, struct.pack('<I', word))
    for base, size in [(0x30000000, 4096), (0x40000000, 0x20000),
                       (0x50000000, 4096)]:
        machine.mem_map(base, size)

    def hook(cpu, pc, size, user):
        if pc not in calls:
            return
        name, tail = calls[pc]
        first = cpu.reg_read(UC_ARM64_REG_X0)
        second = cpu.reg_read(UC_ARM64_REG_X1)
        if name == 'set_frame_engine_data':
            register = first & 0x1fffffff
            registers[register] = second & 0xffffffff
            trace.append([register, second & 0xffffffff])
            if register == 0x1fb50204:
                key = ((second >> 4) & 7, (second >> 16) & 255,
                       (second >> 8) & 15)
                count = 2 if key[0] < 2 else (2, 3, 1)[key[2]]
                if second & 2:
                    tables[key] = [registers.get(0x1fb50210 + 4 * index, 0)
                                   for index in range(count)]
                else:
                    for index, value in enumerate(tables.get(key, [0] * count)):
                        registers[0x1fb50210 + 4 * index] = value
                registers[register] = second | 0x80000000
            cpu.reg_write(UC_ARM64_REG_X0, 0)
        elif name == 'get_frame_engine_data':
            cpu.reg_write(UC_ARM64_REG_X0, registers.get(first & 0x1fffffff, 0))
        elif name == '_printk':
            cpu.reg_write(UC_ARM64_REG_X0, 0)
        else:
            raise AssertionError('Unexpected external call: ' + name)
        cpu.reg_write(UC_ARM64_REG_PC,
                      cpu.reg_read(UC_ARM64_REG_LR) if tail else pc + 4)

    machine.hook_add(UC_HOOK_CODE, hook)

    def call(name, parameter):
        machine.mem_write(0x50000000, bytes(parameter))
        machine.reg_write(UC_ARM64_REG_X0, 0x50000000)
        machine.reg_write(UC_ARM64_REG_SP, 0x40010000)
        machine.reg_write(UC_ARM64_REG_LR, 0x30000000)
        machine.emu_start(names[name], 0x30000000, count=100000)
        assert machine.reg_read(UC_ARM64_REG_PC) == 0x30000000, name

    for field, lower, upper in [('IPv4VLD', 1, 1), ('ip_protocol', 17, 17),
                                ('dport', port, port)]:
        parameter = bytearray(64)
        parameter[0x10] = 1
        struct.pack_into('<I', parameter, 0x14, 50)
        struct.pack_into('<II', parameter, 0x1c, lower, upper)
        call('ifc_set_field_' + field, parameter)
    parameter = bytearray(64)
    parameter[0x12] = 1
    struct.pack_into('<IIIIIII', parameter, 0x14, 50, 1, 1, 0, 13, 1, 16)
    call('ifc_set_action_dpi', parameter)
    dpi = {page: tables[(2, 50, page)][:] for page in range(3)}
    struct.pack_into('<I', parameter, 0x24, 18)
    call('ifc_set_action_owf', parameter)
    dpi_owf = {page: tables[(2, 50, page)][:] for page in range(3)}
    parameter[0x12] = 0
    call('ifc_set_action_owf', parameter)
    parameter[0x12] = 1
    struct.pack_into('<II', parameter, 0x24, 15, 31)
    call('ifc_set_action_mib', parameter)
    dpi_mib = {page: tables[(2, 50, page)][:] for page in range(3)}
    struct.pack_into('<II', parameter, 0x24, 14, 1)
    call('ifc_set_action_forceCPU', parameter)
    force_cpu = {page: tables[(2, 50, page)][:] for page in range(3)}
    return dict(module_sha256=hashlib.sha256(module.read_bytes()).hexdigest(),
                row=50, port=port, parameters=dict(action=13, enable=1),
                tcam={page: tables[(0, 50, page)] for page in range(9)},
                dpi=dpi, dpi_owf=dpi_owf, dpi_mib=dpi_mib,
                dpi_mib_force_cpu=force_cpu, writes=trace)


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--module', type=Path, required=True)
    parser.add_argument('--port', type=int, default=53)
    parser.add_argument('--output', type=Path, required=True)
    arguments = parser.parse_args()
    result = extract(arguments.module, arguments.port)
    arguments.output.write_text(json.dumps(result, indent=2) + '\n')
    print(json.dumps({key: value for key, value in result.items() if key != 'writes'}))
