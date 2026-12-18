"""Build the protected RX retry filter for the two CT TDMA rings."""
import argparse
import hashlib
import os
import struct
from pathlib import Path
import subprocess
import tempfile

from tdma_enqueue_lock import TRAMPOLINE, TRAMPOLINE_OFFSET, jump


LOCKED_SHA256 = 'c2ac0920cf8ba5cf9a3168335ab0557d04cf83afc5090b40afaff207c3140339'
ENTRY = TRAMPOLINE_OFFSET + len(TRAMPOLINE)
COUNTERS = 0x3f500
ABI = COUNTERS + 0x3c
MAGIC = 0x31595254  # TRY1
GENERATIONS = COUNTERS + 0x40
END = 0x40000


def build():
    prefix = os.environ.get('RV32_TOOLCHAIN')
    if not prefix:
        fallback = Path('/workdir/an7581-rv32-toolchain/root/usr/bin/riscv64-unknown-elf-gcc')
        prefix = str(fallback)[:-3] if fallback.is_file() else 'riscv64-unknown-elf-'
    with tempfile.TemporaryDirectory() as directory:
        elf = Path(directory) / 'retry.elf'
        binary = elf.with_suffix('.bin')
        subprocess.run([prefix + 'gcc', '-march=rv32imc', '-mabi=ilp32', '-Os', '-ffreestanding',
                        '-fno-builtin', '-fno-pic', '-fno-pie', '-fno-stack-protector', '-mno-relax',
                        '-msmall-data-limit=0', '-Wall', '-Wextra', '-Werror', '-nostdlib', '-nostartfiles',
                        f'-Wl,-Ttext={0x84000000 + ENTRY:#x},-e,retry_enqueue,--defsym,tdma_enqueue=0x8400a82e',
                        Path(__file__).with_suffix('.c'), '-o', elf], check=True)
        symbols = subprocess.check_output([prefix + 'nm', elf], text=True).splitlines()
        if f'{0x84000000 + ENTRY:08x} T retry_enqueue' not in symbols:
            raise ValueError('unexpected retry entry point')
        subprocess.run([prefix + 'objcopy', '-O', 'binary', elf, binary], check=True)
        return binary.read_bytes()


def candidate(image, code):
    if hashlib.sha256(image).hexdigest() != LOCKED_SHA256 or len(image) != ENTRY:
        raise ValueError('expected pinned firmware with the enqueue lock')
    if not code or ENTRY + len(code) > COUNTERS:
        raise ValueError('retry code outside reserved space')
    patched = bytearray(image + code).ljust(END, b'\0')
    struct.pack_into('<II', patched, COUNTERS, 2, 0xffffffff)
    struct.pack_into('<I', patched, ABI, MAGIC)
    call = TRAMPOLINE_OFFSET + 0x54
    patched[call:call + 4] = jump(call, ENTRY, 1)
    return bytes(patched)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('firmware', type=Path)
    parser.add_argument('output', type=Path)
    args = parser.parse_args()
    result = candidate(args.firmware.read_bytes(), build())
    args.output.write_bytes(result)
    print(hashlib.sha256(result).hexdigest(), args.output)
