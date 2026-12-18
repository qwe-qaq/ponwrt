#!/bin/sh
set -eu
source_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
output_dir=${1:-/tmp/npu-audit-build}
toolchain=${RV32_TOOLCHAIN:-/workdir/an7581-rv32-toolchain/root/usr/bin/riscv64-unknown-elf-}
mkdir -p "$output_dir"
"${toolchain}gcc" -march=rv32imc_zicsr_zifencei -mabi=ilp32 -Os -ffreestanding -fno-builtin -fno-pic -fno-pie -fno-stack-protector -fno-jump-tables -fno-tree-switch-conversion -mno-relax -msmall-data-limit=0 -fstack-usage -Wall -Wextra -Werror -nostdlib -nostartfiles -Wl,-T,"$source_dir/npu_audit.ld" -Wl,--gc-sections "$source_dir/npu_audit.c" -o "$output_dir/npu_audit.elf"
"${toolchain}objcopy" -O binary "$output_dir/npu_audit.elf" "$output_dir/npu_audit.bin"
"${toolchain}objdump" -d "$output_dir/npu_audit.elf" > "$output_dir/npu_audit.dis"
"${toolchain}size" "$output_dir/npu_audit.elf"
sections=$(${toolchain}readelf -SW "$output_dir/npu_audit.elf")
printf '%s\n' "$sections" | grep -E 'Name|\.text|\.rodata|\.srodata|\.data|\.sdata|\.bss|\.sbss' || true
for section in .rodata .srodata .data .sdata .bss .sbss; do
    if printf '%s\n' "$sections" | awk -v name="$section" '{ for (field=1; field<=NF; field++) if ($field == name && $(field+4) !~ /^0+$/) found=1 } END { exit !found }'; then
        echo "non-zero $section is forbidden" >&2
        exit 1
    fi
done
test_dir="$source_dir/../tests/audit"
${HOST_CC:-cc} -std=c11 -O2 -Wall -Wextra -Werror -I"$source_dir" "$test_dir/audit_selftest.c" -o "$output_dir/audit_selftest"
"$output_dir/audit_selftest"
python3 -B "$test_dir/audit_emulate.py" "$output_dir/npu_audit.bin"
