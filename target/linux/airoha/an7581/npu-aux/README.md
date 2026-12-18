# AN7581 auxiliary NPU cores

HG5585F-CT, HG5585F-CU, HM2004-DU and ZN515XG-D share the startup stub,
`npu_aux.h` and the [audit firmware and ABI](audit/README.md). The
`airoha-npu-audit` package builds its CLI against `audit/npu_audit_abi.h`
and installs `package/network/utils/airoha-npu-audit/files/npu_audit.bin`.
Run `sh audit/npu_audit_build.sh /tmp/npu-audit-build` from this directory
to rebuild and test that binary separately.

- `audit/elephant/` contains the flow classification and gating headers used by Core 4.
- `experiments/` holds the AMP payload, [PCE/DPI probe](experiments/pce-dpi/README.md),
  IFC and ACK trials, and [historical WED patches](experiments/wed-txs/README.md).
  These files are excluded from the package install.
- [Tests](tests/README.md) include emulators, fixtures and device scripts.
  See the [HG5585F-CT results](tests/sqm/README.md#ct-双频调窗回归) for the dual-band checks.

## Idle-core AMP experiment

The `999-01-net-airoha-npu-amp-idle-cores.patch` patch embeds the resident
trampoline built from this directory. The experiment uses the stock MT7916
98K RX-only firmware and assigns separate boot addresses to cores 4, 5 and 6.
The first 4 MiB of the reserved binary region retains its existing contents.

Enablement requires the MT7916 RX-only DT property, a reserved binary region
starting at `0x84000000` with at least `0x620000` bytes, and a nonzero
`airoha_npu.aux_cores_mask` (default `0x70`, clamped to bits 4–6). Set the
parameter to zero to boot all cores at the stock firmware entry.

### Build and verify

On `orb`:

```sh
sh target/linux/airoha/an7581/npu-aux/build.sh /tmp/npu-aux
```

The build pairs the stub with `experiments/amp/audit_poc.c`.
It uses RV32IMC/Zicsr/Zifencei, disables linker relaxation and small
data, treats compiler warnings as errors, and rejects a stub larger than
1024 bytes. `tests/amp/verify.py` checks entry addresses, the exact startup prefix,
absence of `gp` references and forbidden literal addresses, and generates
the little-endian `u32` initializer in `npu_aux_stub_words.h`. Update the
embedded array when changing the stub.

The optional instruction tests use Python's `unicorn` package:

```sh
python3 target/linux/airoha/an7581/npu-aux/tests/amp/emulate.py /tmp/npu-aux
```

These execute the compiled binaries with synthetic `mhartid`/`mcycle` and
register data. They check slot and stack addresses for every core, invalid
entry rejection, cycle wrap, trap recovery through `mret`, persistent FAULT,
STOP, return values, all telemetry counters, FOE decoding, and permitted
store addresses. Hardware boot and live MMIO behavior are a separate test
on a router running the experimental image.

### Live debugfs interface

The following commands are for a router already running the experimental
image. This build workflow performs no router flashing or live execution.

```sh
mount -t debugfs debugfs /sys/kernel/debug
cat /sys/kernel/debug/airoha_npu_aux/status
cat /tmp/audit_poc.bin > /sys/kernel/debug/airoha_npu_aux/payload
echo 'run 4' > /sys/kernel/debug/airoha_npu_aux/ctrl
echo 'run 5 84420000 0' > /sys/kernel/debug/airoha_npu_aux/ctrl
echo 'run 6' > /sys/kernel/debug/airoha_npu_aux/ctrl
dd if=/sys/kernel/debug/airoha_npu_aux/shm of=/tmp/npu-audit-shm.bin bs=512 count=3
echo 'stop 4' > /sys/kernel/debug/airoha_npu_aux/ctrl
echo 'stop 5' > /sys/kernel/debug/airoha_npu_aux/ctrl
echo 'stop 6' > /sys/kernel/debug/airoha_npu_aux/ctrl
cat /sys/kernel/debug/airoha_npu_aux/status
```

`status` shows all eight boot addresses and PCs, followed by all sixteen
slot words for each auxiliary core. States are BOOT=0, IDLE=1, RUN=2,
FAULT=3. `run` rejects a busy core. Faults preserve `mcause`, `mepc`, `mtval`
and remain visible through heartbeat updates until the next RUN or STOP.
Invalid entries produce `result=0xdead0001`. A successful payload return
increments `runs` and publishes its return value in `result`.

STOP is cooperative: this PoC polls it every approximately 1 ms and returns
its sample count. Wait for all enabled cores to show IDLE or FAULT with
`cmd=0` before replacing the payload; active or pending work makes writes
return `EBUSY`. Both `payload` and `shm` have bounded 1 MiB read/write windows
and support seeking. Write the complete image before issuing RUN.

### Telemetry ABI and register mapping

All fields are little-endian 32-bit words as declared in `npu_aux.h`.
Each core owns a 264-byte version-1 record at shared-memory offset
`(hart - 4) * 0x200`: core 4 at `0x000`, core 5 at `0x200`, core 6 at
`0x400`. Its NPU address is `0x44520000 + offset`.

The `sequence` field is odd while a sample is being written and even when
complete. To read a live record, read its sequence, the record, then the
sequence again; accept matching even values. Independent copies obtained
from a single `dd` can overlap an update. Each new RUN restarts ticks at 1.
GDM counters are stored as low/high word pairs. The four GDM records are
ordered LAN2–4 switch, PON, Wi-Fi WED TX, 2.5G LAN1. QDMA records are QDMA0
and QDMA1. PPE records are PPE1 and PPE2.

The offsets below come from the built kernel's `airoha_regs.h` and
`airoha_eth.h`:

| Block | Physical base | Read offsets |
|---|---|---|
| GDM1 | `0x1fb50500` | TX packets `0x104/0x280`, TX bytes `0x10c/0x284`, RX packets `0x148/0x290`, RX bytes `0x15c/0x294` (low/high) |
| GDM2 | `0x1fb51500` | Same GDM offsets |
| GDM3 | `0x1fb51100` | Same GDM offsets |
| GDM4 | `0x1fb52500` | Same GDM offsets |
| QDMA0 | `0x1fb54000` | LMGR total `0x1000` bits 16:0, free `0x10f0`, counter values `0x404/0x40c` |
| QDMA1 | `0x1fb56000` | Same QDMA offsets |
| PPE1 | `0x1fb50c00` | Global config `0x200`, DRAM FOE base `0x220` |
| PPE2 | `0x1fb51c00` | Global config `0x200`, DRAM FOE base `0x220` |

The actual FOE base registers are **`0x1fb50e20` and `0x1fb51e20`**.
Addresses `0x1fb50e04` and `0x1fb51e04` select PPE flow configuration.
QDMA counter values reflect the host driver's existing counter source
configuration; the PoC leaves that configuration intact.

The FOE scan reads only the first word of each of the first 256 80-byte
entries through the uncached alias. It checks alignment and that the full
scan fits within physical `0x80000000..0xbfffffff`. State bits 29:28 decode
INVALID/UNBIND/BIND/FIN; `valid` counts non-INVALID states, `bound` counts
BIND. Packet types 0/1/3 count as IPv4 and 4/5/7 as IPv6; bridge entries
contribute to total counts only. Counters are an observational sample
while the host and PPE continue updating the table.

The PoC performs MMIO reads only. Its writes target its own uncached slot,
its own uncached telemetry record, and its cached stack. The resident stub
and payload leave interrupts disabled and avoid stock SRAM, UART,
semaphores, PLIC priorities and watchdog enable registers.
