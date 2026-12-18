#!/bin/sh
set -eu
source_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
output_dir=${1:-/tmp/pce-dpi-build}
toolchain=${RV32_TOOLCHAIN:-/workdir/an7581-rv32-toolchain/root/usr/bin/riscv64-unknown-elf-}
mkdir -p "$output_dir"
"${toolchain}gcc" -march=rv32imc_zicsr_zifencei -mabi=ilp32 -Os -nostdlib \
    -ffreestanding -fno-pic -fno-pie -fno-stack-protector \
    -fno-asynchronous-unwind-tables -msmall-data-limit=0 -mno-relax \
    -I"$source_dir/../.." -Wall -Wextra -Werror -Wl,--build-id=none -Wl,-T,"$source_dir/../payload.ld" \
    "$source_dir/pce_dpi_probe.c" -o "$output_dir/pce_dpi_probe.elf"
"${toolchain}objcopy" -O binary "$output_dir/pce_dpi_probe.elf" "$output_dir/pce_dpi_probe.bin"
"${toolchain}objdump" -d "$output_dir/pce_dpi_probe.elf" > "$output_dir/pce_dpi_probe.dis"
"${toolchain}size" "$output_dir/pce_dpi_probe.elf"
