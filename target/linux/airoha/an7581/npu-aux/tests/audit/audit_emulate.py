#!/usr/bin/env python3
"""Offline Unicorn RV32IMC verification for npu_audit.bin."""

import argparse
import re
import struct
import sys
from pathlib import Path

from unicorn import Uc, UC_ARCH_RISCV, UC_MODE_RISCV32, UC_HOOK_CODE, UC_HOOK_BLOCK, UC_HOOK_MEM_READ, UC_HOOK_MEM_WRITE
from unicorn.riscv_const import UC_RISCV_REG_A0, UC_RISCV_REG_A1, UC_RISCV_REG_A2, UC_RISCV_REG_PC, UC_RISCV_REG_RA, UC_RISCV_REG_SP, UC_RISCV_REG_X0

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / 'audit'))
from npu_audit_cli import (decode_shm, encode_rules, NPU_AUDIT_MAGIC, NPU_AUDIT_ABI_VERSION, OFF_CORE6,
                           OFF_RINGS, OFF_CLIENTS, OFF_L7, OFF_ALERTS, OFF_LOCK,
                           OFF_RULES, OFF_RULE_HITS, OFF_RISK, OFF_OAF_DB,
                           OFF_OAF_TELEM, OFF_EVENT_CLASS, L7_FMT)


def build_tls_packet(sni=b'tls.example.com'):
    sni_body = struct.pack('>HBH', len(sni) + 3, 0, len(sni)) + sni
    exts = struct.pack('>HH', 0, len(sni_body)) + sni_body
    hs_body = b'\x03\x03' + (b'\xaa' * 32) + b'\x00' + b'\x00\x02\x13\x01' + b'\x01\x00' + struct.pack('>H', len(exts)) + exts
    hs = b'\x01' + len(hs_body).to_bytes(3, 'big') + hs_body
    tls = b'\x16\x03\x01' + struct.pack('>H', len(hs)) + hs
    tcp = struct.pack('>HHIIBBHHH', 54321, 443, 1, 0, 0x50, 0x18, 65535, 0, 0) + tls
    ip = struct.pack('>BBHHHBBHII', 0x45, 0, 20 + len(tcp), 1, 0, 64, 6, 0, 0x0A0A0A0A, 0x01010101)
    return b'\x00' * 12 + b'\x08\x00' + ip + tcp


def build_rfc_quic_packet():
    vectors = Path(__file__).with_name('audit_rfc9001.h').read_text()
    source = vectors.split('rfc9001_packet_hex[] =', 1)[1].split(';', 1)[0]
    payload = bytes.fromhex(''.join(re.findall(r'"([0-9a-f]+)"', source)))
    udp = struct.pack('>HHHH', 54321, 443, 8 + len(payload), 0) + payload
    ip = struct.pack('>BBHHHBBHII', 0x45, 0, 20 + len(udp), 1, 0, 64, 17, 0, 0x0A0A0A0A, 0x01010101)
    return b'\0' * 12 + b'\x08\x00' + ip + udp


def encapsulate(packet, ipv6, pppoe, tagged):
    header = packet[:12]
    if tagged:
        header += struct.pack('>IHHHH', 0x00010000, 0x88a8, 100, 0x8100, 200)
    payload = packet[14:]
    if ipv6:
        segment = payload[20:]
        payload = struct.pack('>IHBB8I', 6 << 28, len(segment), payload[9], 64,
                              0x20010db8, 0, 0, 1, 0x20010db8, 0, 0, 2) + segment
    if pppoe:
        header += struct.pack('>HBBHHH', 0x8864, 0x11, 0, 7, len(payload) + 2, 0x0057 if ipv6 else 0x0021)
    else:
        header += struct.pack('>H', 0x86dd if ipv6 else 0x0800)
    return header + payload


def core4_machine(binary_path):
    machine = Uc(UC_ARCH_RISCV, UC_MODE_RISCV32)
    for address, size in [(0x84400000, 0x40000), (0x44400000, 0x320000),
                          (0x1fb50000, 0x10000), (0x5a300000, 0x280000)]:
        machine.mem_map(address, size)
    blob = Path(binary_path).read_bytes()
    machine.mem_write(0x84420000, blob)
    machine.mem_write(0x1fb50e20, struct.pack('<I', 0x9a440000))
    machine.mem_write(0x44520000, struct.pack('<II', NPU_AUDIT_MAGIC, NPU_AUDIT_ABI_VERSION))
    machine.reg_write(UC_RISCV_REG_SP, 0x84410000)
    machine.reg_write(UC_RISCV_REG_A0, 4)
    machine.reg_write(UC_RISCV_REG_A2, 0x44401000)
    return machine, blob


def run_core4(machine, blob, cycle):
    for offset in range(0, len(blob) - 3, 2):
        if struct.unpack_from('<I', blob, offset)[0] & 0xfffff07f == 0xb0002073:
            address = 0x84420000 + offset
            machine.hook_add(UC_HOOK_CODE, cycle, begin=address, end=address)
    machine.emu_start(0x84420000, 0x84400000, count=50000000)


def emulate_core4(binary_path):
    machine, blob = core4_machine(binary_path)
    base = 0x44520000
    config, stats = base + 0xc6000, base + 0xc7000
    table = 0x5a440000

    def write(address, value):
        machine.mem_write(address, struct.pack('<I', value))

    def read(address):
        return struct.unpack('<I', machine.mem_read(address, 4))[0]

    write(config + 16, 7)
    write(config + 20, 1)
    write(config + 24, 100000)
    write(config + 28, 500000)
    write(config + 64, 2)
    for index in range(40):
        entry = table + 80 * index
        write(entry, 2 << 28)
        write(entry + 4, 0x0a0a0a0a)
        write(entry + 8, 0x01010101 + min(index, 32))
        write(entry + 12, ((45000 + index) << 16) | 53)
    src, dst = (0x20010db8, 0, 0, 1), (0x20010db8, 0, 0, 2)
    v6_cases = []
    v6_policies = {}

    def v6_slot(left, right, sport, dport, proto):
        key = proto ^ sport ^ dport
        for source, destination in zip(left, right):
            key = ((key ^ source ^ destination) * 2654435761) & 0xffffffff
        return (key ^ (key >> 16)) & 511

    def add_v6(label, flow, pse, queue):
        left, right, sport, dport, proto = flow
        entry = table + (40 + len(v6_cases)) * 80
        binding = (2 << 28) | (5 << 25) | (int(proto == 17) << 30)
        channel = 8 if pse == 3 else 0
        machine.mem_write(entry, struct.pack('<12I', binding, *left, *right,
                          sport << 16 | dport, channel << 11, pse << 5))
        v6_cases.append((label, entry, pse, queue, channel))

    for name, proto, port in (('TCP', 6, 50000), ('UDP', 17, 50001)):
        forward = (src, dst, port, 443, proto)
        reverse = (dst, src, 443, port, proto)
        slot = v6_slot(*forward)
        assert slot not in v6_policies and v6_slot(*reverse) == slot
        v6_policies[slot] = struct.pack('<8IHHBBHII', *src, *dst, port, 443, proto, 7, 1, 0, 2)
        add_v6(name + ' forward', forward, 2, 7)
        add_v6(name + ' reverse', reverse, 9, 7)
        add_v6(name + ' WED reverse', reverse, 3, 0)
        for index, field in enumerate(('source', 'destination')):
            for word in range(4):
                changed = list(reverse)
                address = list(changed[index])
                address[word] ^= 1 << 25
                changed[index] = tuple(address)
                assert v6_slot(*changed) == slot
                add_v6(f'{name} reverse {field}[{word}]', changed, 9, 3)
        mask = next(delta for delta in range(1, 65536)
                    if v6_slot(dst, src, 443 ^ delta, port, proto) == slot)
        for index, field in ((2, 'sport'), (3, 'dport')):
            changed = list(reverse)
            changed[index] ^= mask
            assert v6_slot(*changed) == slot
            add_v6(f'{name} reverse {field}', changed, 9, 3)

    def complete_meter(_machine, _access, address, _size, _value, _data):
        write(address, read(address) | 0x40000000)

    ticks = 0
    elapsed = 0
    seeded = False
    step = 0
    activity = base + 0xcfc00
    activity_step = 0
    activity_tick = 0
    client, server = 0x0a0a0a0a, 0x01020304
    policy_hash = (server ^ (client * 2654435761) ^ (48634 << 16 | 47634) ^ (17 * 2246822519)) & 0xffffffff
    policy_hash = ((policy_hash ^ (policy_hash >> 16)) * 0x7feb352d) & 0xffffffff
    policy = base + 0xe1000 + ((policy_hash ^ (policy_hash >> 15)) & 2047) * 40

    def exercise_activity(index):
        assert read(activity) == 0x55445031 and read(activity + 4) == 7
        assert read(activity + 8) == read(activity + 12)
        assert not read(stats + 12) and not read(stats + 27 * 4)
        last = read(stats + 16)
        assert bool(last) == (index >= 5)
        assert read(stats + 8) == int(last > 0 and read(activity + 16) - last < 500), index
        if index == 5:
            assert last == read(activity + 16)
        if index == 10:
            assert read(stats + 8) == read(stats + 20) == 0
        if index >= 6:
            return
        write(config + 60, 500)
        machine.mem_write(policy, struct.pack('<IIHHBBBB6I', server, client, 48634, 47634,
                          17, 4, 3 if index == 3 else 7, 1, 0, 2, 0, 65535, 0, 2 if index in (2, 5) else 0))
        head = read(activity + 8)
        tick = (read(activity + 16) - (300 if index == 1 else 0)) & 0xffffffff
        machine.mem_write(activity + 20 + (head % 32) * 20,
                          struct.pack('<5I', client, server, 47634 << 16 | 48634, 6 if not index else 7, tick))
        write(activity + 8, head + 1)

    def cycle(_machine, address, _size, _data):
        nonlocal ticks, elapsed, seeded, step, activity_step, activity_tick
        ticks += 1
        register = (read(address) >> 7) & 31
        elapsed += 100 if ticks <= 4 or seeded else 1
        machine.reg_write(UC_RISCV_REG_X0 + register, (elapsed * 800000) & 0xffffffff)
        machine.reg_write(UC_RISCV_REG_PC, address + 4)
        box = base + 0xfd000
        if ticks >= 5 and step <= 6 and read(box + 68) == min(step*2, 10):
            i = step
            step += 1
            second = box + 128
            assert read(box + 64) == read(second + 64) == 0x49464333
            if i:
                assert read(second + 68) == i * 2
                assert read(second + 72) == (640 if i >= 2 else 0)
                assert read(second + 76) == int(i >= 2)
            machine.mem_write(second, struct.pack('<4IQQ', 2*i+2, 0x49464332, 7,
                              i*500, i*66400, i*400))
            if i:
                assert read(box + 68) == (i * 2 if i < 6 else 10)
                assert read(box + 72) == (16000 if 2 <= i <= 4 else 0)
                assert read(box + 76) == [0, 0, 1, 1, 2, 0, 0][i]
            machine.mem_write(box, struct.pack('<4IQQ', 2*i+2 if i != 5 else 11,
                              0x49464332, 7 if i < 4 else 8, i*500,
                              0xffffffff + i*1066000, 0xffffffff + i*1000))
        if 7 <= step <= 13 and read(box + 68) == step * 2:
            j = step - 7
            second = box + 128
            assert read(second + 68) == step * 2
            assert read(second + 76) == (2 if j >= 3 else 1)
            if j < 6:
                machine.mem_write(second, struct.pack('<4IQQ', step*2+2, 0x49464332, 7,
                                  3500+j*500, 398400+(j+1)*1066000, 2400+(j+1)*1000))
            # j=0 still reports the previous UDP interval across the odd sequence.
            assert read(box + 72) == (16000 if j in (0, 2, 3, 4) else 0), (j, read(box + 72))
            assert read(box + 76) == [1, 0, 1, 1, 2, 2, 1][j]
            if j < 6:
                machine.mem_write(box, struct.pack('<4IQQ', step*2 + 2, 0x49464354, 9,
                                  4000 + j*500, min(j, 3)*1158000 + max(0, j-3)*84000, j*1000))
            step += 1
        if ticks == 4:
            assert read(stats + 44 * 4) and not read(stats + 4)
            for port in (0x1fb54074, 0x1fb56074):
                machine.hook_add(UC_HOOK_MEM_READ, complete_meter, begin=port, end=port + 3)
        if seeded and activity_step < 11 and read(activity + 16) != activity_tick:
            activity_tick = read(activity + 16)
            exercise_activity(activity_step)
            activity_step += 1
        if read(base + 48) == 1 and not seeded:
            seeded = True
            activity_tick = read(activity + 16)
            assert read(stats + 4) == 7 and not read(stats + 44 * 4)
            assert read(stats + 12) == 0 and read(stats + 26 * 4) == 40
            snapshot = decode_shm(bytes(machine.mem_read(base, 0x58800)))
            assert [client['ip'] for client in snapshot['clients']] == ['10.10.10.10', '2001:db8::1']
            assert read(base + OFF_CLIENTS + 16) == 32
            assert read(base + OFF_RINGS + 16) == 1
            bitmap = base + 0xfe000
            assert read(bitmap) == 0x49464d31 and read(bitmap + 4) == 1
            assert not any(machine.mem_read(bitmap + 16 + 2048, 2048))
            machine.mem_write(table, bytes(40 * 80))
            write(config + 64, 1)
            for index, binding, port, pse in (
                    (31, 0x61000000, 47790, 1), (32, 0x61000000, 53, 1), (33, 0x21000000, 47790, 1),
                    (64, 0x21400000, 47790, 1), (65, 0x61400000, 47790, 9),
                    (66, 0x21010000, 47790, 9), (67, 0x61010000, 47790, 1),
                    (255, 0x61000000, 47791, 3), (16383, 0x61000000, 47792, 9)):
                entry = 0x5a300000 + 80 * index
                machine.mem_write(entry, struct.pack('<5I', binding, 0x01010101, 0x02020202,
                                  (45001 << 16) | port, pse << 5))
            for slot, record in v6_policies.items():
                machine.mem_write(base + 0x59000 + 48 * slot, record)
            for label, entry, pse, queue, channel in v6_cases:
                data = read(entry + 40)
                assert (data >> 8) & 7 == (0 if pse == 3 else 3), label
                if queue == 3:
                    write(entry + 40, data | (7 << 8))
        if read(base + 48) == 2:
            assert step == 14
            write(0x1fb50604, (ticks * 2000) & 0xffffffff)
            write(0x1fb5060c, (ticks * 132000) & 0xffffffff)
            write(0x1fb50648, (ticks * 125) & 0xffffffff)
            write(0x1fb5065c, (ticks * 160000) & 0xffffffff)
            for label, entry, pse, queue, channel in v6_cases:
                data = read(entry + 40)
                actual = ((data >> 8) & 7, (data >> 11) & 31, (data >> 16) & 255)
                assert actual == (queue, channel, 127), (label, actual, queue, channel)
                assert read(entry + 44) == pse << 5, label
            assert read(stats + 12) == 6 and read(stats + 27 * 4) == 6
            assert read(base + OFF_CLIENTS + 16) == 0
            assert read(base + OFF_RINGS + 16) == 1
        if read(base + 48) == 3:
            bitmap = base + 0xfe000
            assert read(bitmap + 4) == 2 and read(bitmap + 8) == 7, (read(bitmap+4), read(bitmap+8), ticks, elapsed)
            assert read(bitmap + 16) == read(bitmap + 16 + 511 * 4) == 1 << 31
            assert read(stats + 8) and read(stats + 60) == 12800 and read(stats + 64) == 10560
            assert read(bitmap + 12) == 6 and read(bitmap + 20) == 2
            assert not any(machine.mem_read(bitmap + 24, 509 * 4))
            machine.emu_stop()

    run_core4(machine, blob, cycle)
    assert seeded and activity_step == 11 and read(base + 48) == 3, ticks
    print('Unicorn Core 4 PASS: IFC bitmap excludes PPPoE and VLAN for TCP and UDP')
    print('Unicorn Core 4 PASS: game protection schedules a sub-cap download and skips reverse ACKs')
    print(f'Unicorn Core 4 PASS: {len(v6_cases)} IPv6 TCP/UDP cases, bidirectional Q7, WED Q0 and same-slot address/port isolation')
    print('Unicorn Core 4 PASS: unbound UDP game hold, stale generation, age, retirement and Q3 exclusion')
    print('Unicorn Core 4 PASS: dual IFC isolation, carry, TCP lower bound, padded ACKs, hysteresis, epoch and odd sequence, meter retry, DNS, IPv6 reverse policy, unique cap and stale alerts')


def emulate_long_game(binary_path):
    machine, blob = core4_machine(binary_path)
    base = 0x44520000
    config, stats, bitmap = base + 0xc6000, base + 0xc7000, base + 0xfe000
    uptime = base + 0x50 + 40 * 4
    client, wan, server = 0x0a0a0a0a, 0x0a0a1401, 0x0a0a1402
    up, down = 0x130c, 0xddc
    ctrl = 0x1fb50f1c
    elapsed = step = stamp = 0

    def write(address, *values):
        machine.mem_write(address, struct.pack(f'<{len(values)}I', *values))

    def read(address):
        return struct.unpack('<I', machine.mem_read(address, 4))[0]

    def entry(slot):
        return 0x5a300000 + 80 * slot

    def policy_address(local):
        key = (local ^ (server * 2654435761) ^ (43635 << 16 | 53635) ^ (17 * 2246822519)) & 0xffffffff
        key = ((key ^ (key >> 16)) * 0x7feb352d) & 0xffffffff
        return base + 0xe1000 + ((key ^ (key >> 15)) & 2047) * 40

    def policy(local, queue, seq):
        machine.mem_write(policy_address(local), struct.pack('<IIHHBBBB6I', local, server, 43635, 53635,
                          17, 4, queue, 1, read(uptime), seq, 0, up, 0, 0))

    def complete(_machine, _access, address, _size, _value, _data):
        command = read(address)
        if address != ctrl:
            write(address, command | 0x40000000)
            return
        slot = command >> 8
        assert slot in (up, down)
        if not command & 2:
            machine.mem_write(ctrl + 4, bytes(machine.mem_read(entry(slot), 80)))
            write(ctrl + 4, 0x61000000 | stamp)
        write(ctrl, command | 0x80000000)

    def check(queues, candidates):
        seq = read(bitmap + 4)
        assert seq == step and read(bitmap + 8) == 7, (seq, step)
        for slot, queue, eligible in zip((up, down), queues, candidates):
            actual = (read(entry(slot) + 40) >> 8) & 7
            word = read(bitmap + 16 + (seq & 1) * 2048 + (slot // 32) * 4)
            assert actual == queue, (step, slot, actual, queue)
            assert bool(word & (1 << (slot % 32))) == eligible, (step, slot, word)

    def cycle(_machine, address, _size, _data):
        nonlocal elapsed, step, stamp
        elapsed += 110 if read(base + 48) > step else 2
        register = (read(address) >> 7) & 31
        machine.reg_write(UC_RISCV_REG_X0 + register, (elapsed * 800000) & 0xffffffff)
        machine.reg_write(UC_RISCV_REG_PC, address + 4)
        if read(base + 48) <= step:
            return
        step += 1
        if step == 1:
            forward, reverse = 43635 << 16 | 53635, 53635 << 16 | 43635
            write(entry(up), 0x61000001, client, server, forward, 1 << 5, wan, server, forward)
            write(entry(down), 0x61000001, server, wan, reverse, 9 << 5, server, client, reverse)
            write(uptime, 1000)
            policy(client, 7, 2)
            write(uptime, 301000)
        elif step == 2:
            check((7, 7), (False, False))
            write(uptime, 301001)
        elif step == 3:
            check((7, 7), (False, False))
            write(uptime, 901000)
        elif step == 4:
            check((7, 7), (False, False))
            assert read(stats + 12) == 2
            write(entry(up) + 40, 0x7f0300)
        elif step == 5:
            check((3, 7), (True, False))
            write(entry(down), 0)
        elif step == 6:
            write(entry(down), 0x61000001)
            assert read(entry(down) + 40) == 0x7f0700
        elif step == 7:
            check((3, 3), (True, True))
            policy(client, 7, 4)
        elif step == 8:
            check((7, 7), (False, False))
            write(uptime, read(uptime) + 300001)
        elif step == 9:
            check((3, 3), (True, True))
        elif step == 10:
            check((3, 3), (True, True))
            policy(client, 7, 6)
        elif step == 11:
            check((7, 7), (False, False))
            write(uptime, read(uptime) + 300001)
            policy(wan, 3, 2)
        elif step == 12:
            check((3, 3), (False, False))
            write(policy_address(wan) + 36, 2)
            policy(client, 7, 8)
        elif step == 13:
            check((7, 7), (False, False))
            write(uptime, read(uptime) + 300001)
            write(policy_address(client) + 36, 8)
        elif step == 14:
            check((3, 3), (True, True))
        elif step == 15:
            check((3, 3), (True, True))
            machine.emu_stop()
        stamp = 300 + step
        write(0x1fb50010, stamp + (2 if step == 8 else 0))

    write(config + 16, 7, 1, 100000, 20000)
    write(config + 64, 1)
    for port in (0x1fb54074, 0x1fb56074, ctrl):
        machine.hook_add(UC_HOOK_MEM_READ, complete, begin=port, end=port + 3)
    run_core4(machine, blob, cycle)
    assert step == 15, step
    print('Unicorn Core 4 PASS: long UDP Q7, NAT, IFC exclusion, reuse, idle, explicit Q3 and retirement')


def emulate_ifc_refresh(binary_path, changed=None, aged=False, game_dip=False, drain=False, wed_cap=0):
    machine, blob = core4_machine(binary_path)
    drain_direction = 2 if drain == 'down' else 1
    drain_channel = 0 if drain_direction == 2 else 2 << 11
    base = 0x44520000
    config, stats, box = base + 0xc6000, base + 0xc7000, base + 0xfd080
    slot = 4096
    entry, ctrl = 0x5a300000 + 80 * slot, 0x1fb50f1c
    source, destination, ports = 0x0a0a1402, 0x0a0a1401, 47776 << 16 | 47863
    policy_hash = (destination ^ (source * 2654435761) ^ (47863 << 16 | 47776) ^ (6 * 2246822519)) & 0xffffffff
    policy_hash = ((policy_hash ^ (policy_hash >> 16)) * 0x7feb352d) & 0xffffffff
    policy = base + 0xe1000 + ((policy_hash ^ (policy_hash >> 15)) & 2047) * 40
    elapsed = visits = 0
    queues = []
    injected = []

    def write(address, *values):
        machine.mem_write(address, struct.pack(f'<{len(values)}I', *values))

    def read(address):
        return struct.unpack('<I', machine.mem_read(address, 4))[0]

    def publish(sample):
        if drain:
            write(box + 88, drain_direction)
            machine.mem_write(box, struct.pack('<4IQQ', 2 * sample + 2, 0x49464354, 9,
                              sample * 500, 0xffffff00 + sample * 5760, 0xffffff80 + sample * 64))
            return
        machine.mem_write(box, struct.pack('<4IQQ', 2 * sample + 2, 0x49464354, 9,
                          sample * 500, sample * 1158000, sample * 1000))

    def complete_meter(_machine, _access, address, _size, _value, _data):
        write(address, read(address) | 0x40000000)

    def complete_sram(_machine, _access, address, _size, _value, _data):
        command = read(address)
        assert command >> 8 == slot, hex(command)
        if command & 2:
            queues.append((read(ctrl + 4 + 40) >> 8) & 7)
            if drain:
                assert read(ctrl + 4 + 40) in [drain_channel | value for value in (0x7f0300, 0x7f0400, 0x7f0700)]
        else:
            machine.mem_write(ctrl + 4, bytes(machine.mem_read(entry, 80)))
            if drain and visits == 4:
                write(ctrl + 4 + 40, drain_channel | 0x420300)
                injected.append('meter')
            if drain and visits == 5:
                write(box + 80, 0)
                injected.append('revoke')
            if drain and visits == 6:
                write(ctrl + 4 + 12, ports + 1)
                injected.append('ports')
            if drain and visits == 16:
                machine.mem_write(policy, struct.pack('<IIHHBBBB6I', destination, source, 47863, 47776,
                                  6, 4, 7, 1, 0, 2, 0, 65535, 0, 0))
                injected.append('policy')
            if changed and visits == 1:
                offset, mask = changed
                write(ctrl + 4 + offset, read(entry + offset) | mask)
                injected.append(changed)
        write(address, command | 0x80000000)

    def cycle(_machine, address, _size, _data):
        nonlocal elapsed
        elapsed += 1
        register = (read(address) >> 7) & 31
        machine.reg_write(UC_RISCV_REG_X0 + register, (elapsed * 800000) & 0xffffffff)
        machine.reg_write(UC_RISCV_REG_PC, address + 4)
        write(0x1fb5065c, min(elapsed, 145) * 2250 if game_dip else elapsed * 2250)
        if game_dip and elapsed == 130:
            write(stats + 16, read(base + 0xcfc00 + 16))
        if aged and elapsed == 110:
            write(config + 52, 1, 2)
            machine.mem_write(base + 0xf5000 + slot, b'\x20')
            machine.mem_write(base + 0xf5000 + 16384, b'\x20' * 7)
        if drain and elapsed == 110:
            assert not any(machine.mem_read(box + 80, 12))
        if not aged and elapsed in (110, 120, 130, 140):
            publish((elapsed - 110) // 10)

    def scan_drain():
        if visits <= 8:
            assert read(box + 84) == read(box + 68) == 8 and read(box + 76) == 1
        if visits <= 7:
            assert not queues and read(entry + 40) == (drain_channel | 0x7f0300), (visits, queues)
        if visits == 1:
            assert not read(box + 32)
            write(box + 80, 8)
        elif visits == 2:
            write(box + 80, 0)
            write(box + 32, drain_direction)
        elif visits == 3:
            write(box + 80, 6)
        elif visits in (4, 6):
            write(box + 80, 8)
        elif visits == 7:
            assert injected == ['meter', 'revoke', 'ports']
        elif visits == 8:
            assert queues == [4]
            write(box + 80, 0)
        elif visits == 9:
            assert queues == [4, 3]
            publish(4)
            write(box + 80, 10)
        elif visits == 10:
            assert read(box + 84) == 10 and queues == [4, 3]
        elif visits == 11:
            assert queues == [4, 3, 4]
            write(box + 52, 8)
        elif visits == 12:
            assert queues == [4, 3, 4, 3] and not read(box + 84)
            publish(5)
        elif visits == 13:
            assert not read(box + 84)
            publish(6)
            write(box + 80, 14)
        elif visits == 15:
            assert read(box + 84) == 14 and queues == [4, 3, 4, 3, 4]
            write(box + 32, 0)
        elif visits == 16:
            assert queues[-1] == 3 and read(box + 84) == 14
            write(box + 32, drain_direction)
        elif visits == 17:
            assert injected[-1] == 'policy' and queues[-1] == 3
        elif visits == 18:
            assert queues[-1] == 7
            machine.mem_write(policy, bytes(40))
            publish(7)
            write(box + 80, 16)
        elif visits == 20:
            assert queues[-3:] == [7, 3, 4]
        elif visits == 31:
            assert not read(box + 84) and not read(box + 68)
            assert queues == [4, 3, 4, 3, 4, 3, 7, 3, 4, 3], queues
            machine.emu_stop()

    def scan(_machine, _access, _address, _size, _value, _data):
        nonlocal visits
        if elapsed < 140:
            return
        visits += 1
        assert read(stats + 4) == 7
        if drain:
            return scan_drain()
        if game_dip and visits >= 2:
            if visits == 4:
                assert read(stats + 8) and not read(stats + 60)
                assert queues == [1] and read(base + 0xfe000 + 12) == 6
                write(box + 32, 0)
            elif visits == 6:
                assert queues == [1, 3] and read(base + 0xfe000 + 12) == 4
                machine.emu_stop()
            return
        assert read(stats + 60) >= 15000
        if aged:
            if visits == 2:
                assert queues == [1] and read(entry + 40) == 0x7f0100, (queues, hex(read(entry + 40)))
                values = [read(0x5a440000 + index * 80 + 40) for index in range(10)]
                expected = [0x7f1100, 0x421100, 0x400100, 0x400000, 0x474000 if wed_cap else 0x404000,
                            0x404800, 0x404000, 0x474000 if wed_cap else 0x444000, 0x464000, 0x7f4000]
                assert values == expected, list(map(hex, values))
                machine.emu_stop()
            return
        if visits == 1:
            assert read(box + 76) == 2
        elif visits == 2:
            if changed:
                assert injected == [changed] and not queues and read(entry + 40) == 0x7f0300, (changed, queues)
                machine.emu_stop()
                return
            assert queues == [1]
            write(box, 9)
        elif visits == 3:
            assert queues == [1], ('in-progress publication changed Q1', queues)
            publish(4)
        elif visits == 4:
            assert queues == [1], ('unobserved publication changed Q1', queues)
            assert read(box + 68) == 10
            write(box, 11)
            write(box + 32, 0)
        elif visits == 5:
            assert queues == [1, 3], ('revoked permit kept Q1', queues)
            write(box + 32, 2)
            publish(5)
        elif visits == 6:
            assert queues == [1, 3], ('unobserved sample promoted Q3', queues)
        elif visits == 7:
            assert queues == [1, 3, 1]
            write(box, 13)
        elif visits == 18:
            assert queues == [1, 3, 1, 3] and read(box + 68) == 0, queues
            machine.emu_stop()

    write(config + 16, 7, 1, 100000, 20000)
    write(config + 64, 1)
    write(config + 108, 1)
    write(entry, 0x21000000, source, destination, ports, 9 << 5)
    write(entry + 40, 0x7f0300)
    if drain:
        write(config + 92, 3, 0, 0, 2)
        write(entry + 16, (9 if drain_direction == 2 else 1) << 5)
        write(entry + 40, drain_channel | 0x7f0300)
        write(box + 32, 0, slot, source, destination, ports, 7, 0, 7)
        write(box + 80, 8, 8, drain_direction)
    elif aged:
        write(config + 92, 3, 0, 0, 2)
        write(config + 112, wed_cap)
        for index, (binding, pse) in enumerate(((0x21000000, 1), (0x61000000, 1),
                                                (0x21400000, 9), (0x21000000, 3))):
            write(0x5a440000 + index * 80, binding, source, destination, ports + index + 1, pse << 5)
        for index, (binding, channel) in enumerate(((0x21000000, 8), (0x21000000, 9),
                                                   (0x61000000, 8), (0x21000000, 8)), start=4):
            address = 0x5a440000 + index * 80
            write(address, binding, source, destination, ports + index + 1, 3 << 5)
            write(address + 40, 0x7f0000 | channel << 11)
        for index, queue in enumerate((3, 7), start=8):
            peer = 47863 + index + 1
            key = (destination ^ (source * 2654435761) ^ (peer << 16 | 47776) ^ (6 * 2246822519)) & 0xffffffff
            key = ((key ^ (key >> 16)) * 0x7feb352d) & 0xffffffff
            row = base + 0xe1000 + ((key ^ (key >> 15)) & 2047) * 40
            machine.mem_write(row, struct.pack('<IIHHBBBB6I', destination, source, peer, 47776,
                                               6, 4, queue, 1, 0, 2, 0, 65535, 0, 0))
            address = 0x5a440000 + index * 80
            write(address, 0x21000000, source, destination, ports + index + 1, 3 << 5)
            write(address + 40, 0x444000)
    else:
        write(box + 32, 2, slot, source, destination, ports, 7, 0, 7)
    for port in (0x1fb54074, 0x1fb56074):
        machine.hook_add(UC_HOOK_MEM_READ, complete_meter, begin=port, end=port + 3)
    machine.hook_add(UC_HOOK_MEM_READ, complete_sram, begin=ctrl, end=ctrl + 3)
    machine.hook_add(UC_HOOK_MEM_READ, scan, begin=entry, end=entry + 3)
    run_core4(machine, blob, cycle)
    if drain:
        assert visits == 31, (elapsed, visits, queues)
        print('Unicorn Core 4 PASS: deferred TCP Q3, requested Q4, SRAM checks, Q7, revocation, reuse and timeout')
        return
    if game_dip:
        assert visits == 6, (elapsed, visits, queues)
        print('Unicorn Core 4 PASS: game load dip retains confirmed IFC direction until revocation')
        return
    if aged:
        assert visits == 2, (elapsed, visits, queues)
        print('Unicorn Core 4 PASS: aged TCP, WAN remap, UDP, PPPoE, WED channels 8/9, Q3 and game policies, cap', wed_cap)
        return
    if changed:
        assert visits == 2, (elapsed, visits, queues)
        return
    assert visits == 18, (elapsed, visits, queues)
    print('Unicorn Core 4 PASS: IFC publication during a scan, revocation and timeout')


def emulate_core5(binary_path, quic=False, upgrade=False, ipv6=False, pppoe=False, tagged=False):
    mu = Uc(UC_ARCH_RISCV, UC_MODE_RISCV32)
    for base, size in [
        (0x84400000, 0x40000),
        (0x44400000, 0x320000),
        (0x1FB50000, 0x10000),
        (0x5A300000, 0x280000),
    ]:
        mu.mem_map(base, size)

    blob = Path(binary_path).read_bytes()
    mu.mem_write(0x84420000, blob)
    mu.mem_write(0x44420000, blob)

    def wr32(addr, val):
        mu.mem_write(addr, struct.pack('<I', val))

    def rd32(addr):
        return struct.unpack('<I', mu.mem_read(addr, 4))[0]

    # Setup QDMA0 RX16 (256 desc at 0x84620000, buf at 0x84628000)
    wr32(0x1FB54E00, 0x84620000)
    wr32(0x1FB54E04, (32 << 16) | 256)
    wr32(0x1FB54E08, 255)
    wr32(0x1FB54E0C, 2 if upgrade else 1)
    # Setup PPE1 TB_BASE (foe_dma = 0x9A300000, TB_BASE = 0x9A440000)
    wr32(0x1FB50E20, 0x9A440000)

    # Inject a bound FOE SRAM slot 0x100 with AIROHA_FOE_DPI set
    foe_sram = [0] * 20
    foe_sram[0] = (2 << 28) | (quic << 30) | (pppoe << 22) | (tagged << 17) | 0x100
    if ipv6:
        foe_sram[0] |= 5 << 25
        foe_sram[1:9] = [0x20010db8, 0, 0, 1, 0x20010db8, 0, 0, 2]
    else:
        foe_sram[1:3] = [0x0A0A0A0A, 0x01010101]
    foe_sram[9 if ipv6 else 3] = (54321 << 16) | 443
    foe_sram[10] = 0x007f1380
    expected = foe_sram.copy()
    expected[10] &= ~0x80
    shadow = 0x5a300000 + 80 * 0x100
    mu.mem_write(shadow, struct.pack('<20I', *foe_sram))

    # Inject completed TLS ClientHello packet at desc[0]
    pkt = build_rfc_quic_packet() if quic else build_tls_packet(b'audit.test.local')
    packets = [pkt]
    if upgrade:
        sample = bytearray(pkt[:54])
        sample[16:18] = (44).to_bytes(2, 'big')
        packets.insert(0, bytes(sample) + b'\x33\x66\x00\x0a')
    packets = [encapsulate(packet, ipv6, pppoe, tagged) for packet in packets]
    for index, packet in enumerate(packets):
        address = 0x84628000 + index * 2048
        mu.mem_write(address - 0x40000000, packet)
        descriptor = struct.pack('<8I', 0, 0x80000000 | len(packet), address, index + 1, 0,
                                 (24 << 21) | (0x1B << 16) | 0x100, 0, 0)
        mu.mem_write(0x44620000 + index * 32, descriptor)

    pending_ctrl = [None]
    def on_write(_uc, _access, addr, _size, val, _data):
        if addr == 0x44520000 + OFF_RINGS and val == len(packets):
            wr32(0x44401040 + 20, 2)
        if addr == 0x1FB50F1C:
            if (val & 3) == 1:
                for i, w in enumerate(foe_sram):
                    wr32(0x1FB50F20 + i * 4, w)
                pending_ctrl[0] = val | 0x80000000
            elif (val & 3) == 3:
                for i in range(20):
                    foe_sram[i] = rd32(0x1FB50F20 + i * 4)
                pending_ctrl[0] = val | 0x80000000

    minimum_sp = [0x84414000]
    def on_read(_uc, _access, _addr, _size, _value, _data):
        if pending_ctrl[0] is not None:
            wr32(0x1FB50F1C, pending_ctrl[0])
            pending_ctrl[0] = None

    def on_block(_uc, _addr, _size, _data):
        minimum_sp[0] = min(minimum_sp[0], mu.reg_read(UC_RISCV_REG_SP))

    mu.hook_add(UC_HOOK_MEM_WRITE, on_write, begin=0x1FB50F1C, end=0x1FB50F1F)
    mu.hook_add(UC_HOOK_MEM_WRITE, on_write, begin=0x44520000 + OFF_RINGS, end=0x44520000 + OFF_RINGS + 3)
    mu.hook_add(UC_HOOK_MEM_READ, on_read, begin=0x1FB50F1C, end=0x1FB50F1F)
    mu.hook_add(UC_HOOK_BLOCK, on_block)

    ret_pc = 0x84400000
    mu.reg_write(UC_RISCV_REG_SP, 0x84414000)
    mu.reg_write(UC_RISCV_REG_RA, ret_pc)
    mu.reg_write(UC_RISCV_REG_A0, 5)
    mu.reg_write(UC_RISCV_REG_A1, 1)
    mu.reg_write(UC_RISCV_REG_A2, 0x44401040)
    mu.emu_start(0x84420000, ret_pc, count=100000000)
    assert mu.reg_read(UC_RISCV_REG_PC) == ret_pc, 'Core 5 did not stop'
    assert minimum_sp[0] > 0x84414000 - 4096, 'Core 5 stack exceeds 4 KiB'

    shm = bytes(mu.mem_read(0x44520000, 0x58400))
    d = decode_shm(shm)
    assert d['hdr']['magic'] == NPU_AUDIT_MAGIC
    assert d['stats']['rx16_crsn_dpi'] == len(packets)
    assert d['stats']['l7_quic' if quic else 'l7_tls'] == 1
    assert d['stats']['dpi_clears_sram'] == 1
    assert foe_sram == expected
    assert mu.mem_read(shadow, 80) == struct.pack('<20I', *expected)
    event = d['events'][-1]
    assert event['foe_hash'] == 0x100 and event['dpi_cleared'] == 1
    assert event['pkt_len'] == len(packets[-1]) and event['ip_ver'] == (6 if ipv6 else 4)
    addresses = ('2001:db8::1', '2001:db8::2') if ipv6 else ('10.10.10.10', '1.1.1.1')
    assert (event['src_ip'], event['dst_ip']) == addresses
    assert (event['src_port'], event['dst_port']) == (54321, 443)
    assert event['proto'] == ('UDP' if quic else 'TCP')
    assert event['l7'] == ('QUIC_SNI' if quic else 'TLS_SNI')
    assert event['host'] == ('example.com' if quic else 'audit.test.local')
    if quic:
        assert event['flags'] & 1
    if upgrade:
        assert d['events'][0]['l7'] == 'SAMPLE'
        assert d['events'][0]['payload_head'] == '3366000a' and not d['events'][0]['dpi_cleared']
    assert event['payload_head_len'] == 16
    assert rd32(0x1FB54E08) == len(packets) - 1
    framing = 'DSA/QinQ/PPPoE' if tagged else 'PPPoE' if pppoe else 'Ethernet'
    print('Unicorn Core 5 PASS:', framing, f"IPv{event['ip_ver']}", event['l7'],
          'sample then upgrade' if upgrade else event['host'], 'stack bytes=', 0x84414000 - minimum_sp[0])


def emulate_core6(binary_path, overrun=False, missing_header=False, decay=False, hot_reload=False):
    machine = Uc(UC_ARCH_RISCV, UC_MODE_RISCV32)
    machine.mem_map(0x84400000, 0x40000)
    machine.mem_map(0x44400000, 0x200000)
    blob = Path(binary_path).read_bytes()
    machine.mem_write(0x84420000, blob)
    cycles = [0xffff0000]
    def on_cycle(_machine, address, _size, _data):
        instruction = struct.unpack('<I', machine.mem_read(address, 4))[0]
        destination = (instruction >> 7) & 31
        cycles[0] = (cycles[0] + 880000 * 100) & 0xffffffff
        machine.reg_write(UC_RISCV_REG_X0 + destination, cycles[0])
        machine.reg_write(UC_RISCV_REG_PC, address + 4)
    for offset in range(0, len(blob) - 3, 2):
        instruction = struct.unpack_from('<I', blob, offset)[0]
        if instruction & 0xfffff07f == 0xb0002073:
            address = 0x84420000 + offset
            machine.hook_add(UC_HOOK_CODE, on_cycle, begin=address, end=address)
    base = 0x44520000
    slot = 0x44401080
    stack_top = 0x8441C000
    def write32(address, value):
        machine.mem_write(address, struct.pack('<I', value))
    def read32(address):
        return struct.unpack('<I', machine.mem_read(address, 4))[0]
    write32(base, 0 if missing_header else NPU_AUDIT_MAGIC)
    write32(base + 4, NPU_AUDIT_ABI_VERSION)
    lock = bytes.fromhex('123456789abcdef00123456789abcdef')
    machine.mem_write(base + OFF_LOCK, lock)
    write32(base + OFF_RINGS + 32, 1)
    write32(base + OFF_CLIENTS, 0x0A0A0A0A)
    machine.mem_write(base + OFF_RULES, encode_rules([
        {'type': 'DOMAIN_SUFFIX', 'domain': '*.example.com', 'severity': 'MED'},
        {'type': 'DST_PORT', 'port': 443, 'severity': 'LOW'},
    ]))
    write32(base + OFF_CORE6 + 20, 2)
    producer = 515 if overrun else 1
    start = producer - 512 if overrun else 0
    event = struct.pack(L7_FMT, start + 1, 17, 0, 1, 0, 0, 17, 6, 1200, 4, 1, 1,
                        0x0A0A0A0A, 0, 0, 0, 0x01010101, 0, 0, 0, 54321, 443, 1,
                        len(b'api.example.com'), b'api.example.com', b'')
    machine.mem_write(base + OFF_L7 + (start % 512) * 160, event)
    pattern = b'example.com'
    rule = struct.pack('<HBB4HIHBB8B', 0, 6, 1, 0, 0, 0, 0, 0, len(pattern), 0, 0, *([0] * 8))
    image = (struct.pack('<16I', 0x4446414f, 1, 0, 0, 180 + len(pattern), 2, 1, 1, 1,
                         64, 104, 152, 180, len(pattern), 2, 0) + bytes(40 + 48) + rule + pattern)
    machine.mem_write(base + OFF_OAF_DB, image)
    if hot_reload:
        write32(base + OFF_OAF_DB + 20, 1)
    write32(base + OFF_RINGS, producer)
    alert_producer = 131 if overrun else 1
    alert_start = alert_producer - 128 if overrun else 0
    alert = struct.pack('<16I', alert_start + 1, 17, 1, 0, 0x0A0A0A0A, 22, 20, 0, 443, 1, *([0] * 6))
    machine.mem_write(base + OFF_ALERTS + (alert_start % 128) * 64, alert)
    write32(base + OFF_RINGS + 16, alert_producer)
    allowed = [
        (base + OFF_CORE6, base + OFF_CORE6 + 64),
        (base + OFF_RINGS + 44, base + OFF_RINGS + 64),
        (base + OFF_RULE_HITS, base + OFF_RULE_HITS + 128 * 112),
        (base + OFF_RISK, base + OFF_RISK + 832),
        (base + OFF_EVENT_CLASS, base + OFF_EVENT_CLASS + 512 * 8),
        (base + OFF_OAF_TELEM, base + OFF_OAF_TELEM + 3476),
        (base + 0xC3000, base + 0xC6000),
        (base + OFF_RULES + 24, base + OFF_RULES + 28),
        (base + OFF_RULES + 144, base + OFF_RULES + 148),
        (stack_top - 0x4000, stack_top),
    ]
    def on_write(_machine, _access, address, size, _value, _data):
        assert any(begin <= address and address + size <= end for begin, end in allowed), f'Core 6 unexpected write {address:#x}'
    def on_block(_machine, _address, _size, _data):
        if (read32(base + OFF_CORE6 + 28) == alert_producer and
                (not decay or read32(base + OFF_CORE6 + 4) >= 2100)):
            if hot_reload:
                generation = read32(base + OFF_OAF_DB + 20)
                event_seq = read32(base + OFF_EVENT_CLASS)
                counters = struct.unpack('<4I', machine.mem_read(base + OFF_OAF_TELEM, 16))
                seq = read32(base + OFF_OAF_TELEM + 3472)
                if generation == 1:
                    assert event_seq == 0 and counters == (0, 0, 0, 0)
                    write32(base + OFF_OAF_DB + 20, 2)
                    return
                if generation == 2:
                    if not seq & 1 and event_seq == 1 and counters == (1, 0, 2, 1):
                        empty = struct.pack('<16I', 0x4446414f, 1, 0, 0, 64, 4, 0, 0, 0, 64, 64, 64, 64, 0, 0, 0)
                        machine.mem_write(base + OFF_OAF_DB, empty)
                    return
                if seq & 1 or event_seq or counters != (0, 0, 4, 0):
                    return
            write32(slot + 20, 2)
    machine.hook_add(UC_HOOK_MEM_WRITE, on_write)
    machine.hook_add(UC_HOOK_BLOCK, on_block)
    machine.reg_write(UC_RISCV_REG_SP, stack_top)
    machine.reg_write(UC_RISCV_REG_RA, 0x84400000)
    machine.reg_write(UC_RISCV_REG_A0, 6)
    machine.reg_write(UC_RISCV_REG_A1, 0)
    machine.reg_write(UC_RISCV_REG_A2, slot)
    machine.emu_start(0x84420000, 0x84400000, count=3000000)
    assert machine.reg_read(UC_RISCV_REG_PC) == 0x84400000, 'Core 6 did not return'
    assert bytes(machine.mem_read(base + OFF_LOCK, 16)) == lock
    decoded = decode_shm(bytes(machine.mem_read(base, 0x58400)))
    if missing_header:
        assert decoded['core6']['core6_state'] == 4 and decoded['core6']['core6_error'] == 1
    else:
        assert decoded['core6']['core6_state'] == 3
        assert decoded['rings']['rule_hit_write_idx'] == 2
        assert decoded['rule_hits'][0]['host'] == 'api.example.com'
        assert decoded['rule_hits'][0]['client_ip'] == '10.10.10.10'
        assert decoded['rules'][0]['match_count'] == 1
        assert decoded['risk']['score'][0] == (63 if decay else 65)
        assert decoded['risk']['watch_hits'][0] == 2
        assert decoded['risk']['port_scan'][0] == 1
        assert decoded['core6']['l7_cursor'] == producer
        assert decoded['core6']['alert_cursor'] == alert_producer
        expected_class = (0, 65535, 65535) if hot_reload else (start + 1, 0, 0)
        expected_telem = (0, 0, 4, 0) if hot_reload else (1, 0, 2, 1)
        assert struct.unpack('<IHH', machine.mem_read(base + OFF_EVENT_CLASS + (start % 512) * 8, 8)) == expected_class
        assert struct.unpack('<4I', machine.mem_read(base + OFF_OAF_TELEM, 16)) == expected_telem
        if decay:
            assert decoded['core6']['core6_heartbeat'] >= 2100
            assert decoded['hdr']['core5_heartbeat'] == 0
    print('Unicorn Core 6 PASS:', 'missing header' if missing_header else
          ('independent clock/decay across cycle wrap' if decay else
           ('overrun recovery' if overrun else
            ('odd-generation deferral and hot clear' if hot_reload else 'rules/hits/risk/lock isolation'))))


if __name__ == '__main__':
    ap = argparse.ArgumentParser()
    ap.add_argument('binary', type=Path)
    binary = ap.parse_args().binary
    emulate_core4(binary)
    emulate_long_game(binary)
    emulate_ifc_refresh(binary, drain=True)
    emulate_ifc_refresh(binary, drain='down')
    emulate_ifc_refresh(binary, aged=True)
    emulate_ifc_refresh(binary, aged=True, wed_cap=10000)
    emulate_ifc_refresh(binary, game_dip=True)
    emulate_ifc_refresh(binary)
    for changed in ((0, 1 << 16), (0, 1 << 22), (16, 32 << 24), (40, 1 << 7)):
        emulate_ifc_refresh(binary, changed)
    print('Unicorn Core 4 PASS: no Q1 write after VLAN, PPPoE, DS or DPI changes in live SRAM')
    for ipv6 in (False, True):
        for quic in (False, True):
            emulate_core5(binary, quic=quic, ipv6=ipv6)
            emulate_core5(binary, quic=quic, ipv6=ipv6, pppoe=True)
            emulate_core5(binary, quic=quic, ipv6=ipv6, pppoe=True, tagged=True)
    emulate_core5(binary, upgrade=True)
    emulate_core6(binary)
    emulate_core6(binary, overrun=True)
    emulate_core6(binary, missing_header=True)
    emulate_core6(binary, decay=True)
    emulate_core6(binary, hot_reload=True)
