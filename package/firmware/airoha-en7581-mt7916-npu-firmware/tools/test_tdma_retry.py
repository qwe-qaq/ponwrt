"""Execute the CT lock trampoline and retry decision with stubbed firmware calls."""
import os
from pathlib import Path
import struct
import unittest

from unicorn import Uc, UC_ARCH_RISCV, UC_MODE_RISCV32, UC_HOOK_CODE, UC_HOOK_MEM_READ
from unicorn.riscv_const import (UC_RISCV_REG_A0, UC_RISCV_REG_A1, UC_RISCV_REG_A2,
                                 UC_RISCV_REG_A3, UC_RISCV_REG_RA, UC_RISCV_REG_SP)

from pipeline_order import fix_order
from tdma_enqueue_lock import serialize_enqueue, TRAMPOLINE_OFFSET
from tdma_length_guard import guard
from tdma_retry import ABI, GENERATIONS, MAGIC, build, candidate, COUNTERS, END, ENTRY


BASE = 0x84000000
STACK = 0x8401c000
RETURN = BASE + 0x1000
STATS = 0x44000000 + COUNTERS
ARGS = (UC_RISCV_REG_A0, UC_RISCV_REG_A1, UC_RISCV_REG_A2, UC_RISCV_REG_A3)


class EnqueueTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        source = Path(__file__).parent.parent / 'files' / 'en7581_MT7916_npu_rv32.bin'
        cls.locked = serialize_enqueue(fix_order(guard(source.read_bytes())))
        binary = os.environ.get('TDMA_RETRY_CODE')
        cls.code = Path(binary).read_bytes() if binary else build()
        cls.image = candidate(cls.locked, cls.code)

    def setUp(self):
        machine = self.machine = Uc(UC_ARCH_RISCV, UC_MODE_RISCV32)
        machine.mem_map(BASE, END)
        machine.mem_write(BASE + TRAMPOLINE_OFFSET, self.image[TRAMPOLINE_OFFSET:])
        machine.mem_map(0x4403f000, 4096)
        machine.mem_write(STATS, struct.pack('<II', 2, 10000))
        self.generation(3, 2)
        self.generation(67, 2)
        machine.mem_map(0x54000000, 3000 * 2048)
        for offset in (0x476e, 0x47d6, 0xa82e):
            machine.mem_write(BASE + offset, bytes.fromhex('67800000'))
            machine.hook_add(UC_HOOK_CODE, self.stub, begin=BASE + offset, end=BASE + offset)

    def generation(self, station, value):
        self.machine.mem_write(0x44000000 + GENERATIONS + 2 * station, struct.pack('<H', value))

    def stub(self, machine, address, size, data):
        args = tuple(machine.reg_read(reg) for reg in ARGS)
        if address == BASE + 0xa82e:
            self.assertEqual(args, self.args)
            self.events.append('enqueue')
            result = self.status
        else:
            self.assertEqual(machine.mem_read(args[0], 4), struct.pack('<I', 10))
            self.events.append('lock' if address == BASE + 0x476e else 'unlock')
            result = int(self.busy and self.events == ['lock'])
        for reg in ARGS[1:]:
            machine.reg_write(reg, 0xdeadbeef)
        machine.reg_write(UC_RISCV_REG_A0, result)

    def packet(self, stamp, fmt=0, retry=True, drop=False, status=0, slot=5, length=293,
               offset=74, ring=0, station=3, tid=0, sn=908, pn=0x10203040506,
               changes=None, busy=False, pool=0x94000000):
        machine = self.machine
        self.busy, self.events, self.status = busy, [], status
        self.args = (slot, length, pool + slot * 2048 + offset, ring)
        words = [0] * 29
        words[:5] = [0x10000000 | (length + offset), 0x80047800 | station,
                     0x6000 | (tid << 16), 0x410000 if fmt else 0x10000, fmt]
        words[6] = 0xc988 if retry else 0xc188
        words[8] = (sn << 4) | (tid << 16)
        words[10:12] = [pn & 0xffffffff, pn >> 32]
        words[14] = stamp
        words[21:25] = [0x80000, 0x45, 0x1234, 0x1140]
        words[27] = int.from_bytes(struct.pack('!HH', 47660, 48660), 'little')
        words[28] = 0xbeef0000
        for index, value in (changes or {}).items():
            words[index] = value
        if slot < 3000:
            machine.mem_write(0x54000000 + slot * 2048, struct.pack('<29I', *words))
        for reg, value in zip(ARGS, self.args):
            machine.reg_write(reg, value)
        machine.reg_write(UC_RISCV_REG_SP, STACK)
        machine.reg_write(UC_RISCV_REG_RA, RETURN)
        machine.emu_start(BASE + TRAMPOLINE_OFFSET, RETURN, count=600)
        self.assertEqual(machine.reg_read(UC_RISCV_REG_SP), STACK)
        expected = ['lock'] * (1 + busy) + ([] if drop else ['enqueue']) + ['unlock']
        if slot >= 3000 or not 0 < length <= 2047:
            expected = []
            status = 0 if slot >= 3000 else -1
        self.assertEqual(self.events, expected)
        self.assertEqual(machine.reg_read(UC_RISCV_REG_A0), 0xffffffff if drop else status & 0xffffffff)

    def test_image(self):
        self.assertEqual(len(self.image), END)
        self.assertEqual(struct.unpack('<II', self.image[COUNTERS:COUNTERS + 8]), (2, 0xffffffff))
        self.assertEqual(self.image[COUNTERS + 8:ABI], bytes(ABI - (COUNTERS + 8)))
        self.assertEqual(self.image[ABI:GENERATIONS], struct.pack('<I', MAGIC))
        self.assertEqual(self.image[GENERATIONS:], bytes(END - GENERATIONS))
        self.assertEqual(self.locked[:TRAMPOLINE_OFFSET], self.image[:TRAMPOLINE_OFFSET])
        for source, code in [(self.image, self.code), (self.locked, b''),
                             (self.locked, bytes(COUNTERS - ENTRY + 1))]:
            with self.assertRaises(ValueError):
                candidate(source, code)

    def test_production_and_budget_modes(self):
        # Unlimited production mode (remaining == 0xffffffff) never decrements.
        self.machine.mem_write(STATS, struct.pack('<II', 2, 0xffffffff))
        self.packet(1, retry=False)
        self.packet(2, drop=True)
        self.assertEqual(struct.unpack('<II', self.machine.mem_read(STATS, 8)), (2, 0xffffffff))
        # Finite budget & mode 0/1/2 compatibility preserved.
        self.machine.mem_write(STATS, struct.pack('<7I', 0, 5, 0, 0, 0, 0, 0))
        self.packet(10, sn=200)
        self.machine.mem_write(STATS, struct.pack('<I', 1))
        self.packet(11, sn=200)
        self.packet(12, sn=200)
        self.machine.mem_write(STATS, struct.pack('<I', 2))
        self.packet(13, sn=200, drop=True)
        self.packet(14, status=-1, sn=201)
        self.packet(15, sn=201)
        self.packet(16, sn=201)
        self.assertEqual(struct.unpack('<7I', self.machine.mem_read(STATS, 28)), (2, 0, 5, 5, 2, 1, 1))

    def test_general_protocols(self):
        # General IPv4 UDP (e.g. QUIC 443), IPv4 TCP (port 5201), and IPv6 traffic.
        quic = int.from_bytes(struct.pack('!HH', 51234, 443), 'little')
        self.packet(10, retry=False, sn=300, changes={27: quic})
        self.packet(11, drop=True, sn=300, changes={27: quic})
        tcp = int.from_bytes(struct.pack('!HH', 54321, 5201), 'little')
        self.packet(20, retry=False, sn=301, changes={24: 0x0640, 27: tcp})
        self.packet(21, drop=True, sn=301, changes={24: 0x0640, 27: tcp})
        # IPv6 (EtherType 0x86dd, version 6)
        self.packet(30, retry=False, sn=302, length=128, changes={21: 0xdd860000, 22: 0x60, 24: 0x1140, 27: tcp})
        self.packet(31, drop=True, sn=302, length=128, changes={21: 0xdd860000, 22: 0x60, 24: 0x1140, 27: tcp})
        # Short IPv6 (< 54 bytes) passes through safely.
        self.packet(32, retry=False, sn=303, length=48, changes={21: 0xdd860000, 22: 0x60})
        self.packet(33, sn=303, length=48, changes={21: 0xdd860000, 22: 0x60})

    def test_icmp_retries(self):
        for ring in (0, 1):
            echo = {1: 0x80047803 | ring << 28, 24: 0x0140, 27: 8, 28: 0x0100abcd}
            self.packet(10, ring=ring, length=90, retry=False, changes=echo)
            self.packet(11, ring=ring, length=90, changes=echo, drop=True)
            self.packet(12, ring=ring, length=90, changes={**echo, 28: 0x0200abcd})
            self.packet(13, ring=ring, length=90, changes={**echo, 23: 0x00201234})
            self.packet(14, ring=ring, length=90, changes={**echo, 23: 0x00201234})

    def test_guards(self):
        for slot in (0, 2999, 3000, 65535):
            for length in (0, 1, 41, 1975, 2047, 2048):
                self.packet(10, slot=slot, length=length)
        self.packet(11, ring=1)
        self.packet(12, offset=66)
        self.packet(13, busy=True)
        self.packet(14, drop=True, slot=2999)
        self.packet(15, drop=True, pool=0x54000000)

    def test_second_band_retries(self):
        band1 = dict(ring=1, changes={1: 0x90047803})
        self.packet(1, retry=False)
        self.packet(2, **band1)
        self.packet(3, drop=True)
        self.packet(4, drop=True, **band1)
        self.packet(5, ring=1)
        self.packet(6, changes={1: 0x90047803})
        self.packet(7, ring=2, changes={1: 0xa0047803})
        self.generation(3, 3)
        self.packet(8, **band1)
        self.generation(3, 4)
        self.packet(9, **band1)
        self.packet(10, drop=True, **band1)
        self.assertEqual(struct.unpack('<5I', self.machine.mem_read(STATS + 8, 20)), (10, 6, 3, 3, 0))

    def test_second_band_aggregate(self):
        for stamp in (1, 2, 3):
            for index, fmt in enumerate((3, 2, 2, 1)):
                self.packet(stamp, fmt, ring=1, changes={1: 0x90047803},
                            status=-1 if stamp == 1 and index == 1 else 0,
                            drop=stamp == 3 or (stamp == 2 and index != 1))

    def test_partial_enqueue(self):
        for stamp in (10, 20, 30):
            for index, fmt in enumerate((3, 2, 2, 1)):
                self.packet(stamp, fmt, status=-1 if stamp == 10 and index == 1 else 0,
                            drop=stamp == 30 or (stamp == 20 and index != 1))
        self.packet(40, 2)
        self.packet(40, 1)

    def test_bypass_failure_accounting(self):
        for i, change in enumerate((dict(changes={24: 0x2f40}), dict(ring=1), dict(offset=66),
                                    dict(changes={2: 0x806000}))):
            self.packet(i, status=-1, **change)
        self.assertEqual(struct.unpack('<5I', self.machine.mem_read(STATS + 8, 20)), (4, 0, 0, 0, 4))

    def test_missing_middle(self):
        # The next valid middle has identical header words. It must never
        # publish its success for a bypassed, failed subframe.
        for sn, change in enumerate((dict(offset=66), dict(ring=1), dict(changes={2: 0x806000})), 100):
            self.packet(10, 3, retry=False, sn=sn)
            self.packet(10, 2, retry=False, status=-1, sn=sn, **change)
            self.packet(10, 2, retry=False, sn=sn)
            self.packet(10, 1, retry=False, sn=sn)
            self.packet(20, 3, drop=True, sn=sn)
            self.packet(20, 2, sn=sn)
            self.packet(20, 2, sn=sn)
            self.packet(20, 1, sn=sn)
            for fmt in (3, 2, 2, 1):
                self.packet(30, fmt, drop=True, sn=sn)

    def test_interleaved_aggregates(self):
        self.packet(10, 3, retry=False)
        self.packet(10, 3, retry=False, station=67)
        self.packet(10, 2, retry=False)
        self.packet(10, 1, retry=False, station=67)
        for station in (3, 67):
            self.packet(20, 3, drop=True, station=station)
            self.packet(20, 2, station=station)
            self.packet(20, 1, station=station)

    def test_retry_gap_and_recovery(self):
        for fmt in (3, 2, 2, 1):
            self.packet(10, fmt, retry=False)
        self.packet(20, 3, drop=True)
        self.packet(20, 2, changes={2: 0x806000})
        self.packet(20, 2)
        self.packet(20, 1)
        for fmt in (3, 2, 2, 1):
            self.packet(30, fmt, drop=True)

    def test_history_collision(self):
        self.packet(10, sn=908, retry=False)
        self.packet(11, sn=964, retry=False)
        self.packet(12, sn=908, drop=True)
        self.packet(13, sn=964, drop=True)
        self.packet(14, sn=1020, retry=False)
        self.packet(15, sn=964, drop=True)
        self.packet(16, sn=908)

    def test_station_generation(self):
        self.packet(1, retry=False)
        self.packet(2, station=67, retry=False)
        self.generation(3, 3)
        self.packet(3)
        self.packet(4)
        self.generation(3, 4)
        self.packet(5)
        self.packet(6, drop=True)
        self.packet(7, station=67, drop=True)
        for generation in (0, 65535):
            self.generation(3, generation)
            self.packet(8)
            self.packet(9)
        self.generation(150, 65534)
        self.packet(10, station=150)
        self.packet(11, station=150, drop=True)
        self.packet(12, station=151)
        self.packet(13, station=151)

    def test_rekey_before_suppression(self):
        reads = []

        def change_key(machine, access, address, size, value, data):
            reads.append(address)
            if len(reads) == 2:
                self.generation(3, 3)

        word = 0x44000000 + GENERATIONS + 2 * 3
        self.machine.hook_add(UC_HOOK_MEM_READ, change_key, begin=word, end=word + 1)
        self.packet(1, retry=False)
        self.assertEqual(reads, [word])
        reads.clear()
        self.packet(2)
        self.assertEqual(reads, [word, word])
        self.generation(3, 4)
        self.packet(3)
        self.packet(4, drop=True)

    def test_rekey_inside_aggregate(self):
        self.packet(10, 3, retry=False)
        self.packet(10, 1, retry=False)
        self.packet(11, 3, drop=True)
        self.generation(3, 4)
        self.packet(11, 1)
        self.packet(12, 3)
        self.packet(12, 1)
        self.packet(13, 3, drop=True)
        self.packet(13, 1, drop=True)

    def test_aggregate_shape(self):
        self.packet(10, retry=False)
        self.packet(11, 3)
        self.packet(11, 1)
        self.packet(12, 3, drop=True)
        self.packet(12, 2)
        self.packet(12, 1)
        self.packet(13)

    def test_subframe_identity(self):
        ports = int.from_bytes(struct.pack('!HH', 47661, 48661), 'little')
        self.packet(10, retry=False)
        self.packet(11, changes={27: ports})
        self.packet(12, changes={27: ports}, drop=True)
        self.packet(13, changes={27: ports}, length=294)
        self.packet(14, changes={27: ports, 25: 1}, length=294)
        self.packet(15, changes={27: ports, 25: 1, 26: 1}, length=294)

    def test_slot_alias(self):
        self.packet(10, retry=False)
        self.packet(11, pool=0x54000800)
        self.packet(12, pool=0x14000000)
        self.packet(13, offset=78, changes={0: 0x1000016f})
        self.packet(14, pool=0x54000000, drop=True)

    def test_clock_and_identity(self):
        self.packet(0xfffffff0, retry=False)
        self.packet(2, drop=True)
        self.packet(2)
        self.packet(100002)
        self.packet(100001)
        self.packet(100003, retry=False)
        self.packet(100004, station=67)
        self.packet(100005, tid=5)
        self.packet(100006, sn=972)
        self.packet(100007, pn=0x20203040506)
        self.packet(100008, pn=0x20203040507)
        self.packet(100009, pn=0x20203040507, drop=True)

    def test_power_management_transition(self):
        for fmt in (3, 2, 2, 1):
            self.packet(10, fmt, changes={6: 0xd188})
        for fmt in (3, 2, 2, 1):
            self.packet(20, fmt, drop=True)
        self.packet(30, changes={6: 0xc188})
        self.packet(40, changes={6: 0xd988}, drop=True)
        self.packet(50, changes={6: 0xd188})
        self.packet(60, changes={6: 0xdd88})
        self.packet(70, changes={6: 0x9988})
        self.packet(80, changes={6: 0xd988}, pn=123)

    def test_bypass(self):
        for index, value in [(0, 367), (1, 0x80045803), (2, 0x80006000), (3, 0x20000),
                             (6, 0xcd88), (8, 1), (21, 0x06080000), (22, 0x46),
                             (23, 0x00201234), (24, 0x2f40)]:
            with self.subTest(index=index):
                self.packet(1, retry=False)
                self.packet(2, changes={index: value})
        self.packet(3, pn=0)
        self.packet(4, station=0)
        self.packet(5, changes={23: 0x1235})
        self.packet(6, changes={28: 0xabcd0000})

    def test_mixed_aggregate(self):
        for stamp in (1, 2):
            for fmt, proto in ((3, 0x0640), (2, 0x0140), (1, 0x1140)):
                self.packet(stamp, fmt, sn=777, ring=1, retry=stamp == 2,
                            changes={1: 0x90047803, 24: proto}, drop=stamp == 2)
        for stamp in (2602237658, 2602239096):
            self.packet(stamp, 3, changes={24: 0x2f40})
            for fmt in (2, 2, 1):
                self.packet(stamp, fmt, drop=stamp == 2602239096)
        for stamp in (100, 200):
            self.packet(stamp, 3, drop=stamp == 200)
            for index in range(7):
                self.packet(stamp, 2, drop=stamp == 200 and index < 5)
            self.packet(stamp, 1)


if __name__ == '__main__':
    unittest.main()
