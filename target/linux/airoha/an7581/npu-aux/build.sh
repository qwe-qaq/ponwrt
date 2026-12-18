#!/bin/sh
set -eu
toolchain=${RV32_TOOLCHAIN:-/workdir/an7581-rv32-toolchain/root/usr/bin/riscv64-unknown-elf-}
source_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
output_dir=${1:-/tmp/npu-aux}
mkdir -p "$output_dir"
flags='-march=rv32imc_zicsr_zifencei -mabi=ilp32 -Os -nostdlib -ffreestanding -fno-pic -fno-pie -fno-stack-protector -fno-asynchronous-unwind-tables -msmall-data-limit=0 -mno-relax -Wall -Wextra -Werror'
"${toolchain}gcc" $flags -Wl,--build-id=none -Wl,-T,"$source_dir/stub.ld" "$source_dir/npu_aux_stub.S" -o "$output_dir/npu_aux_stub.elf"
"${toolchain}gcc" $flags -I"$source_dir" -Wl,--build-id=none -Wl,-T,"$source_dir/experiments/payload.ld" "$source_dir/experiments/amp/audit_poc.c" -o "$output_dir/audit_poc.elf"
for name in npu_aux_stub audit_poc; do
    "${toolchain}objcopy" -O binary "$output_dir/$name.elf" "$output_dir/$name.bin"
    "${toolchain}objdump" -d "$output_dir/$name.elf" > "$output_dir/$name.dis"
    "${toolchain}size" "$output_dir/$name.elf"
done
cp "$output_dir/audit_poc.bin" /tmp/audit_poc.bin
python3 "$source_dir/tests/amp/verify.py" "$output_dir"
