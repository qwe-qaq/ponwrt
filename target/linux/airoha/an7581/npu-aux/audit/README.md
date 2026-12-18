# AN7581 Pure-NPU Multi-Core Traffic Behavior Auditor

Unified RV32IMC bare-metal traffic behavior auditor running on idle NPU cores
4, 5 and 6 (`exp/npu-idle-cores`) with zero ARM64 CPU packet inspection.
ABI v3 retains the original 64-byte header and adds external OAF classification on Core 6.

## Architecture

- **Kernel exclusive QDMA RX16 (`999-02`)**: Reserves `QDMA0 RX16` (256
  descriptors at `0x84620000`, 512 KiB buffers at `0x84628000`) and
  `QDMA1 RX16` (128 descriptors at `0x846a8000`, 256 KiB buffers at
  `0x846b0000`) inside the 10 MiB `npu-binary@84000000` reserved slice.
  Skips Linux `page_pool` and NAPI attachment and masks all RX16 QDMA IRQ
  banks.
- **Kernel PPE FOE DPI auto-mark (`999-03`)**: Exposes
  `/sys/kernel/debug/ppe/audit_dpi_mode` (`0=off`, `1=L7 ports
  53/80/443/8080/8443`, `2=all bound L4 flows`). When enabled, routes
  `CRSN=0x1b` PCE copies to RX16 via `CDM1/2_CRSN_QSEL[6]` and serializes
  PPE SRAM MMIO against NPU Core 5 using a bounded Peterson lock in uncached
  SHM (`0x84520040`). Disabling restores `CDM1/2_CRSN_QSEL[6]` and sweeps any
  residual `AIROHA_FOE_DPI` bits.
- **NPU Core 5 (`run_core5` in `npu_audit.c`)**: Polls exclusive QDMA0/QDMA1
  RX16 descriptors via the `0x40000000` uncached alias, handles scatter-gather
  (`QDMA_DESC_MORE`) continuation fragments, parses Ethernet/MTK-DSA/VLAN/PPPoE
  + IPv4/IPv6 + TCP/UDP + TLS ClientHello SNI / HTTP Host / DNS QNAME / QUIC
  v1/v2 Initial SNI decryption (RFC 9001 / RFC 9369), writes L7 events to the
  SHM ring (`0x44524000`), and
  immediately clears `AIROHA_FOE_DPI` in PPE SRAM/DRAM once L7 is extracted or
  `max_sample_pkts` (default 8) is reached.
- **NPU Core 4 (`run_core4` in `npu_audit.c`)**: Incrementally scans all 32,768
  PPE FOE entries directly from coherent DRAM (`REG_PPE_TB_BASE(0) - 16384*80`,
  zero `REG_PPE_RAM_CTRL` contention), tracks per-client active flows and
  5-second sliding-window unique destination ports/IPs, emits `PORT_SCAN`,
  `HIGH_FANOUT`, and `FLOW_FLOOD` alerts to the SHM alert ring (`0x44521000`),
  and refreshes GDM1-4 hardware MIB counters every 200 ms.
- **NPU Core 6 (`run_core6`)**: Independently consumes L7 events and Core 4
  alerts, matches up to 64 enabled domain suffix/exact, destination CIDR and
  destination port rules, publishes a 128-record hit ring, and maintains
  per-client scores (0..100). LOW/MED/HIGH watchlist hits add 10/25/40 points;
  PORT_SCAN/HIGH_FANOUT/FLOW_FLOOD add 30/25/20. Scores decay one point per
  second using Core 6's own cycle counter. Counters saturate at 65535; reused
  client slots receive fresh risk state. Slow consumers fast-forward over
  overwritten events/alerts without writing producer read cursors.
- **D-Cache safety**: `npu_audit.elf` compiles to `.text`-only
  (`.rodata = 0`, `.data = 0`, `.bss = 0`); all mutable state lives on the core
  stack or in uncached SHM (`0x44520000`).

QUIC Initial parsing derives client secrets from the on-wire DCID, removes
AES header protection and decrypts with AES-CTR starting at GCM counter 2.
SHA-256 constants are immediate writes to a volatile stack array; AES computes
the S-box in GF(2^8). No firmware lookup tables or string literals are needed.
The parser examines at most 1152 plaintext bytes, skips PADDING/PING/ACK/ACK_ECN,
and assembles up to 1024 contiguous CRYPTO bytes starting at offset zero within
one packet. It does not reassemble across packets or reconstruct packet numbers
from connection history. Initial GCM tags are stripped, not authenticated;
SNI is observational metadata, not proof of endpoint identity. Unsupported,
malformed or incomplete Initial packets retain QUIC_INIT labels (`quic-v1`,
`quic-v2`, `quic-draft`). Successfully parsed names receive QUIC_SNI and
`NPU_AUDIT_L7_FLAG_SNI_DECRYPTED`.

## ABI v3 SHM Layout

All offsets are relative to physical `0x84520000` / uncached `0x44520000`.
The ABI header asserts every structure size and adjacent region boundary.

| Offset | Bytes | Region |
| --- | ---: | --- |
| `0x00000` | 64 | Original header, unchanged |
| `0x00040` | 16 | Kernel/Core 5 SRAM lock |
| `0x00050` | 176 | Statistics |
| `0x00100` | 64 | Ring metadata, including four rule-hit fields |
| `0x00200` | 3072 | 64 clients |
| `0x01000` | 8192 | 128 anomaly alerts |
| `0x04000` | 81920 | 512 L7 events |
| `0x18000` | 32768 | Core 5 FOE packet counts |
| `0x20000` | 65536 | Core 5 FOE signatures |
| `0x30000` | 65536 | Core 4 seen signatures |
| `0x40000` | 13312 | Core 4 client sets |
| `0x4f000` | 64 | Core 6 status/control |
| `0x50000` | 7680 | 64 watchlist rules, 120 bytes each |
| `0x54000` | 14336 | 128 rule hits, 112 bytes each |
| `0x58000` | 832 | Risk: 64 byte scores, four arrays of 64 uint16 counters, 64 uint32 decay timestamps |
| `0x60000` | 393216 | External OAFD database (Linux publishes odd/even generations) |
| `0xC0000` | 4096 | 512 event classification records (Core 6) |
| `0xC2000` | 3476 | Category, top app and client/app Sankey counters (Core 6) |
| `0xC3000` | 12288 | Full per-app counters for top-app ranking (Core 6) |
| `0xD0000` | 67584 | 512 bounded plaintext HTTP targets (Core 5) |

The L7 event stride is still 160 bytes: `host[80]` is followed by a 16-byte
payload prefix with its length in `flags[12:8]`. Core 5 can publish a SAMPLE
and later a hostname event for the same flow. The HTTP target uses the same
ring slot and publication sequence as the corresponding HTTP event.

OAFD v1 stores its 64-byte header, categories, apps, 28-byte rules and
string pool consecutively. Pattern offsets are relative to the string pool;
HTTP URL rules append the case-sensitive request-target substring directly
after the optional host pattern. Hostnames prefer exact matches, then the
longest dotted suffix, then wildcard matches. An HTTP rule that also checks
the request target outranks its host-only equivalent. Host-only TCP selectors
also apply to decrypted QUIC SNI. Core 6 retries an interrupted match after a
generation change and clears old labels and telemetry before using new app
indices. The rule database and watchlist are never embedded in the image.

Rule fields are eight uint32 words (`enabled`, `type`, `severity`, `port`,
`ip`, `mask`, `match_count`, `reserved`) followed by an 88-byte domain.
Hit fields are eight uint32 words (`seq`, `ts_ms`, `rule_idx`, `severity`,
`client_ip`, `event_seq`, `dst_ip`, `dst_port`) followed by an 80-byte host.
IPv4 words use host byte order matching PPE tuples. Suffix rules strip an
optional leading `.` or `*.` and match the apex or a complete dotted suffix,
case-insensitively. Exact rules compare the entire name case-insensitively.

## Build and Verification

```sh
# Cross-compile RV32IMC binary and run all checks on orb (Python needs unicorn)
sh npu_audit_build.sh /tmp/npu-audit-build

# Run native parser, fuzz, and unique-set selftests
cc -std=c11 -O2 -Wall -Wextra -Werror -I. ../tests/audit/audit_selftest.c -o /tmp/audit_selftest
/tmp/audit_selftest

# Re-run Unicorn RV32 emulation independently
python3 -B ../tests/audit/audit_emulate.py /tmp/npu-audit-build/npu_audit.bin
```

The build uses `/workdir/an7581-rv32-toolchain/root/usr/bin/riscv64-unknown-elf-gcc`
by default (`RV32_TOOLCHAIN` overrides the prefix). It disables jump tables and
small data, uses an audit-specific linker script asserting zero non-text
sections, and independently checks `readelf -SW` for nonzero `.rodata`,
`.srodata`, `.data`, `.sdata`, `.bss` and `.sbss`. Any compiler, section check,
native selftest or Unicorn failure fails the build. `.su` files record stack
frames; Unicorn also checks Core 5's stack high-water use stays below 4 KiB,
within the resident stub's available stack.

Native tests verify SHA-256, RFC 9001 A.1 secrets and A.2's complete 1162-byte
plaintext, RFC 9369 v2 keys/header protection, valid synthetic v1/v2 Initials
with packet numbers of 1..4 bytes, ACK/ECN skipping, split CRYPTO frames, gaps,
truncation, and Core 6 rule/risk behavior. Existing TLS/HTTP/DNS/unique-set tests
remain. Unicorn runs TLS and RFC QUIC through Core 5's actual RX16/PPE path,
then tests Core 6 rules/hits/risk, overwrite recovery, missing-SHM timeout and
independent decay across cycle wrap. Core 6 writes are constrained to its own
regions, rule match counters and stack; the SRAM lock is checked unchanged.

## Live CLI Usage

```sh
python3 npu_audit_cli.py --host 10.10.10.1 start npu_audit.bin --dpi-mode 1
python3 npu_audit_cli.py --host 10.10.10.1 status
python3 npu_audit_cli.py --host 10.10.10.1 watch
python3 npu_audit_cli.py --host 10.10.10.1 events
python3 npu_audit_cli.py --host 10.10.10.1 alerts
python3 npu_audit_cli.py --host 10.10.10.1 clients
python3 npu_audit_cli.py --host 10.10.10.1 rules watchlist.json
python3 npu_audit_cli.py --host 10.10.10.1 hits
python3 npu_audit_cli.py --host 10.10.10.1 stop
```

`start` stops all three cores, reloads the payload, starts Core 5 with a clean
SHM reset, then starts Core 4 and Core 6. A reset clears rules, hits and risk;
use `start npu_audit.bin --rules watchlist.json` to reload rules afterward.
Rules use JSON such as:

```json
[
  {"type": "DOMAIN_SUFFIX", "domain": "*.example.com", "severity": "HIGH"},
  {"type": "DOMAIN_EXACT", "domain": "login.audit.test", "severity": "MED"},
  {"type": "DST_IP", "cidr": "192.0.2.0/24", "severity": "LOW"},
  {"type": "DST_PORT", "port": 8443, "severity": "MED"}
]
```

The CLI writes an odd `rules_gen` while updating the table and publishes an
even generation afterward. Core 6 ignores unstable rule snapshots. Events
consumed during a rule update may not produce matches. Status/JSON exposes
Core 6 state, heartbeats, hit records and risk arrays; `clients` includes each
client's risk score and watchlist count. Rule-hit overflow counts overwritten
records when the producer is at least 128 entries ahead of its read index.

Stage A1 covers offline build/selftest/emulation only. Packaging, flashing,
ABI v2 live verification and pushing remain Stage A2 work.

## Previous ABI v1 Live Verification (HG5585F-CT, 2026-12-08)

- **Kernel gate**: `QDMA0 RX16` at `0x84620000` (256 desc) and `QDMA1 RX16` at
  `0x846a8000` (128 desc) reserved with all IRQ banks masked; Wi-Fi MT7916 NPU
  RX, PON (`pon0`), and AMP cores 4-6 operational with zero dmesg errors.
- **L7 extraction & auto-clear (`dpi_mode=1`)**: Extracted real routed
  `HTTP_HOST=npu.http.audit.test` (TCP/8080), `TLS_SNI=npu.tls.sni.test`
  (TCP/8443), and `QUIC_INIT=quic-v1` (UDP/8443) with immediate PPE SRAM
  `AIROHA_FOE_DPI` auto-clear (`3/3` cleared, `busy=0`).
- **Core 4 anomaly alerts**: Detected live 22-port routed scan and emitted
  `PORT_SCAN` alert (`metric=20>=20`) at ~180 full 32K FOE scans/sec.
- **Throughput & stability**: Routed TCP throughput measured `942.82 Mbps`
  (baseline, mode 0), `943.79 Mbps` (mode 1), and `942.78 Mbps` / `941.21 Mbps`
  (mode 2, both flow directions auto-cleared including 1514B scatter-gather
  frames); ARM64 CPU busy stayed ~0.64-0.69%; >3,500 RX16 ring wraparounds
  completed without drops or stalls; 5x start/stop cycles restored
  `CDM1/2_CRSN_QSEL[6]=0x00010106` with `fault_mcause=0` on cores 4-6.
