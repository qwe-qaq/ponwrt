# Live PCE DPI probe, 2026-12-07

The HG5585F-CT delivered real PCE copies to Core 5 through the existing QDMA0
RX16 ring with `CRSN=0x1b`. The working configuration used a bound PPE IPv4 UDP
flow with `AIROHA_FOE_DPI` set and IFC disabled. Two separate test flows each
returned all six original UDP echoes and produced all six NPU captures.

The IFC DPI action (ActionID 13, `w1[8]=0x100`, `w2[26]=0x04000000`, with
either `OWF=0` or `OWF=1`) matched the test packets on both unbound and bound
flows but produced no RX16 copies. Any matching IFC rule on a bound flow (even
MIB-only with `dpi_en=0`) suppressed `AIROHA_FOE_DPI` copies on that flow,
while `FE_IFC_EN=1` with a non-matching rule preserved 6/6 FOE DPI copies.

## Live configuration and results

The router remained on the running AMP firmware throughout. No image was
flashed, no core was reset, and no router reboot was performed. The host
repository remained on `exp/npu-idle-cores` at `2455a236cf`.

The Mac management interface was Wi-Fi `en0`, `10.10.10.11`. Actual GDM4
ingress tests used `IP_BOUND_IF` on `en6`, `10.10.10.10`, connected to `lan1`.
The WAN echo server used `en4`, `10.10.20.2:53535`. It observed NAT source
`10.10.20.1`, establishing the routed LAN-to-WAN path. Existing nftables
redirects UDP/53 to local dnsmasq, including queries addressed to an external
DNS server; UDP/53535 was used for the bound forwarding tests.

| Test | Original delivery | RX16 captures | Reason |
| --- | --- | --- | --- |
| IFC DPI, unbound UDP/53 to dnsmasq | DNS reply received, 104 bytes | 0 | — |
| IFC DPI, bound UDP/53535 | 6/6 echoes | 0 | — |
| IFC DPI plus FOE DPI, bound UDP/53535 | 6/6 echoes | 0 | — |
| FOE DPI, IFC disabled, bound UDP/53535 | 6/6 echoes | 6 | `0x1b` |
| IFC forceCPU(16), UDP/53535 control | 0/1 echoes | 1 | `0x1e` |
| IFC forceCPU(16), UDP/53 control | DNS timeout | 1 | `0x1e` |

The UDP/53535 matrix was reproduced with source ports 55305 and 55306. The
second working flow occupied PPE SRAM slot `0x0ad8`; the first used `0x0b58`.
IFC MIB group 31 increased by six packets in both the IFC-only and IFC-plus-FOE
tests. The FOE-only test kept the IFC counter unchanged and advanced QDMA0
RX16's DMA index by six. QDMA1 RX16 remained idle.

Example true-copy event from the second flow:

```text
QDMA0 RX16, CRSN=27 (0x1b), SPORT=24 (GDM4), length=66
IPv4 UDP 10.10.10.10:55306 -> 10.10.20.2:53535
payload prefix: npu-pce-dpi-bound-test
```

The copied header retained the ingress addresses before NAT. The separate DNS
forceCPU control decoded `npu-dpi-test.example.com` from the packet bytes into
SHM. Its loss of the original DNS reply distinguishes that redirect control
from the successful FOE hardware-copy experiment.

During the final FOE-only interval, IRQ counts for `airoha_eth.1` through
`airoha_eth.7`, the NPU mailbox, and NPU watchdogs stayed unchanged; `Err` stayed
zero. `airoha_eth.0` increased by 18 across the interval, which also included
SSH control and telemetry transfers. RX16 DONE, no-CPU-descriptor, and coherent
IRQ bits were masked in every bank in both QDMAs. The experiment establishes
the masked-ring copy path with original delivery; sustained throughput and
latency measurements remain a separate step.

## Register and descriptor facts

`struct airoha_qdma_desc` is eight little-endian words, 32 bytes:
`tcp_ts_reply`, `ctrl`, `addr`, `data`, `msg0`, `msg1`, `msg2`, `msg3`.
`DONE=BIT(31)`, length is bits 15:0, `msg1.CRSN` is bits 20:16, and
`msg1.SPORT` is bits 25:21.

The RX16 bases were `0x99957000` and `0x99b1d000`, size registers `0x00040020`,
CPU indices 31, and initial DMA indices 2. Filled descriptors had `ctrl=0x680`;
the first QDMA0 buffer addresses were `0x829d3040`, `0x829d3840`, `0x829d2040`.
NPU reads use `0x40000000 | (address & 0x3fffffff)`.

There are **31 populated descriptors and one empty sentinel**, descriptor 31.
This probe preserves that sentinel and the existing CPU index. It recycles
completed descriptor control words but deliberately does not release more
space to DMA by advancing CPU_IDX. Each run has a 24-event and 30-second limit;
hardware capacity is shared across runs until the ring reaches its sentinel.
This is a bounded hardware experiment. Continuous operation needs exclusive
ring ownership plus a buffer/sentinel rotation protocol coordinated with
Linux's page-pool bookkeeping. BASE, SIZE, DMA_IDX, CPU_IDX, IRQ masks and
buffer addresses are never written by this probe.

`REG_INT_ENABLE(bank, index)` offsets are:

```text
index 0: 0x028 + bank*8    index 1: 0x02c + bank*8
index 2: 0x740 + bank*32   index 3: 0x744 + bank*32
index 4: 0x750 + bank*32
```

RX12–RX14 and RX16–RX20 were masked across all four banks in both QDMAs.
RX16's DONE/no-CPU bits are index 2 bits 0/16; its coherent bit is index 3
bit 16. Queue 16 routing uses bits 28:24 of CDM reason-selector word 6.

## Stock IFC extraction

`pce_dpi_ifc.py` executes the original AArch64 setters in Unicorn, including
their relocations and emulated FE accesses. Stock `ifc.ko` SHA256:

```text
d10c1b67b2368a0f2a9255feb851621f8bd73ab16eb6d6a47c9992e4617e3bf7
```

For rule 50, IPv4-valid=1, UDP protocol=17, destination port=53, the nine
two-word TCAM pages are zero except:

```text
page 1: 00000011 00000011
page 6: 00000035 00000035
page 8: 00000042 000000c2
```

The DPI action in `ifc.ko` uses `ifc_set_act_funcs[13]` (`ifc_set_action_dpi`,
`ActionID=13`, `w1[8]=0x100`, `w2[26]=0x04000000`) and `ifc_set_act_funcs[18]`
(`ifc_set_action_owf`, `ActionID=18`, `w1[9]=0x200`). Phase 2A initially passed
selector `12` (`ifc_set_action_kpcp`, `w1[7]=0x80`); Stage 2B decoded all 20
entries of `ifc_set_act_funcs[0..19]` and `ifc_write_act` directly from
`ifc.ko`:

- `ifc_act[rule]` holds six 32-bit words (`w0..w5`): Page 0 writes `w5, w4`;
  Page 1 writes `w3, w2, w1`; Page 2 writes `w0`.
- `w1[8:0]` enables ActionID `5..13` (`dscp`, `traficlass`, `vlan0`, `vlan1`,
  `fqos`, `fast`, `multicast`, `kpcp`, `dpi`); `w1[9]` is `OWF`; `w1[14:10]`
  is `nbq`.
- `w2[26]` is the `dpi` bit value; `w2[31:27]` enables ActionID `0..4` (`chnl`,
  `forcePort`, `sptag`, `meterGrp`, `acntGrp`).
- `w0[31:25]` holds `rule_en`, `rule_end`, `reverse`, `forceCPU`, `mib_en`,
  `ratelimit`, `ratelimit_only`, and `w0[20:16]` is `mib_id`.
- There is no separate `mirror`, `copy`, or `snoop` action in `ifc.ko`.

Corrected ActionID=13 DPI words:

```text
action page 0: 00000000 00000000
action page 1: 00000000 04000000 00000100   (00000300 with OWF=1)
action page 2: c0000000
```

Adding MIB group 31 changes page 2 to `c81f0000`. Adding forceCPU(16) changes
page 1's final word to `00004100` (or `00004000` with DPI disabled) and sets
page 2 bit 28. Access commands require bit 0 set; completion is bit 31. TCAM
and action setters use rule index 50, while the optional accounting reads use
bank 3, index 31.

## Stage 2B: Stock DPI architecture and live IFC/OWF/FOE matrix

Static analysis of the remaining stock modules (`fe_core.ko`, `hw_nat.ko`,
`maxnetdpi.ko`, `app_filter_mgr.ko`, `app_route_mgr.ko`) confirms:

- `fe_core.ko` (`fe_reg_setup`) writes `REG_FE_PCE_CFG (0x1fb50070) = 0x7`
  (`PCE_DPI_EN | PCE_KA_EN | PCE_MC_EN`), matching the live OpenWrt register.
- `hw_nat.ko` (`hwnat_mirror_setting`, `PpeDpiHitInfo`) implements hardware DPI
  mirroring on bound flows by setting `AIROHA_FOE_DPI` (`word[10] BIT(7)`) in
  the PPE FOE entry and matching `CRSN=0x1b` on ingress. `PPE_CRSN_MASK`
  (`0x1fb50ff0` / `0x1fb51ff0`) is `0xffffffff` on the live router.
- `maxnetdpi.ko`, `app_filter_mgr.ko`, and `app_route_mgr.ko` inspect unbound
  and DNS packets via Linux Netfilter hooks (`nf_register_net_hook`); none call
  `ifc_set_action_dpi`.

Live tests on `HG5585F-CT` with the corrected `ActionID=13` (`w1=0x100`,
`w2=0x04000000`) and `OWF=0/1` (`w1|=0x200`) across unbound and bound flows
(evidence under `build/test-npu-amp/pce-dpi-2b/`):

| Test | Mode | Original delivery | IFC MIB + | RX16 captures | Reason |
| --- | --- | --- | --- | --- | --- |
| Unbound local DNS UDP/53, IFC DPI, `OWF=0` | `0x400` | DNS reply OK | +4 | 0 | — |
| Unbound local DNS UDP/53, IFC DPI, `OWF=1` | `0x402` | DNS reply OK | +3 | 0 | — |
| Unbound forwarded UDP/53535, IFC DPI, `OWF=0` | `0x500` | 3/3 echoes | +3 | 0 | — |
| Unbound forwarded UDP/53535, IFC DPI, `OWF=1` | `0x502` | 3/3 echoes | +3 | 0 | — |
| Bound UDP/53535, IFC DPI only, `OWF=0` | `0x500` | 6/6 echoes | +6 | 0 | — |
| Bound UDP/53535, IFC DPI only, `OWF=1` | `0x502` | 6/6 echoes | +6 | 0 | — |
| Bound UDP/53535, IFC DPI + FOE DPI, `OWF=0` | `(slot<<16)\|0x700` | 6/6 echoes | +6 | 0 | — |
| Bound UDP/53535, IFC DPI + FOE DPI, `OWF=1` | `(slot<<16)\|0x702` | 6/6 echoes | +6 | 0 | — |
| Bound UDP/53535, IFC MIB only (`dpi_en=0`) + FOE DPI, `OWF=0` | `(slot<<16)\|0x704` | 6/6 echoes | +6 | 0 | — |
| Bound UDP/53535, IFC MIB only (`dpi_en=0`) + FOE DPI, `OWF=1` | `(slot<<16)\|0x706` | 6/6 echoes | +6 | 0 | — |
| Bound UDP/53535, `FE_IFC_EN=1` non-matching rule (UDP/53) + FOE DPI | `(slot<<16)\|0x600` | 6/6 echoes | — | 6 | `0x1b` |
| Bound UDP/53535, `FE_IFC_EN=0` + FOE DPI (control) | `(slot<<16)\|0xf00` | 6/6 echoes | +0 | 6 | `0x1b` |

Hardware conclusion:

- On AN7581, PCE copy (`CRSN=0x1b`) is triggered by PPE FOE `AIROHA_FOE_DPI`
  (`word[10] BIT(7)`), not by IFC Action 13 (`dpi`) on either unbound or bound
  packets.
- Matching an IFC rule on a bound flow (even MIB-only with `dpi_en=0`, for both
  `OWF=0` and `OWF=1`) suppresses `AIROHA_FOE_DPI` copy on that flow. Enabling
  `FE_IFC_EN=1` globally does not suppress copies for non-matching flows.

## Build, validation, and modes

Compile `pce_dpi_probe.c` with `sh pce_dpi_build.sh OUTPUT` in this directory
on orb. The RV32 toolchain links `OUTPUT/pce_dpi_probe.bin` at `0x84420000`.
Keep the corresponding ELF file alongside the binary for emulation.

`python3 ../../tests/pce-dpi/pce_dpi_emulate.py OUTPUT/pce_dpi_probe.bin`
checks capture, DNS parsing, DSA/VLAN framing,
IRQ-mask rejection, stop/restore, targeted FOE update/restore, and stale cached
rodata. The latter is tested by poisoning the cached constant table while
retaining its uncached alias. `pce_dpi_decode.py SHM` decodes the binary SHM ABI.

The payload only runs on hart 5. `run 5` selects plain IFC DPI for UDP/53;
`run 5 84420000 ARG` accepts the following hexadecimal argument bits:

| Argument | Meaning |
| --- | --- |
| `ff` exactly | Snapshot and return without enabling any rule |
| bit 0 | Add forceCPU(16), a redirect control |
| bit 1 | Set IFC `OWF=1` (`w1[9]`, `0x200`) |
| bit 2 | Clear IFC DPI action (`dpi_en=0`, `dpi_val=0`) for MIB-only tests |
| bit 8 | Select destination port 53535 instead of 53 |
| bit 9 | Set FOE DPI on the verified bound test entry |
| bit 10 | Add IFC accounting in group 31 |
| bit 11 | Keep IFC at its original enable state |
| bits 31:16 | Existing PPE SRAM slot for the FOE experiment |

FOE modifications require a bound IPv4 UDP entry matching
`10.10.10.10:55302..55309 -> 10.10.20.2:53535`. The probe saves and verifies
the entry, sets word 10 bit 7, and restores that bit on stop while preserving
the current entry's other words. The final SHM records contain both snapshots.

`python3 ../../tests/pce-dpi/pce_dpi_bound_live.py OUTPUT --source-port 55306`
drives the two-interface Mac
echo setup and the test matrix, saves raw/decoded SHM and IRQ snapshots, and
stops Core 5 in `finally`. It includes host-side snapshot restoration for a
faulted payload. A fresh source port is needed if the previous offloaded
conntrack entry has aged out of PPE.

One intermediate hot-load fault exposed stale data-cache lines for cached
constant tables. Its saved trap was `mcause=5`, `mepc=0x844209ea`,
`mtval=0x1fb4c002`. The host restored the saved IFC tables and FE/CDM registers.
The final payload reads constant tables through the uncached alias, and all
subsequent live trials completed their normal restoration path. The AUX slot
retains that historical trap record.

The pre-test and restored values are:

```text
IFC_CFG          00ffbb1e
IFC_PORT         fffffe0e
CDM1_QSEL[6]     00010106
CDM2_QSEL[6]     00010106
PCE_CFG          00000007
```

Rule 50 TCAM banks 0/1, every saved action page, and the modified FOE DPI bit
were restored. Evidence is under `build/test-npu-amp/pce-dpi/` and
`build/test-npu-amp/pce-dpi-2b/`. IFC accounting counters retain their normal
monotonic increments.

## Stage 3 path decision

The Stage 3 auditor uses **PPE FOE `AIROHA_FOE_DPI`** with `FE_IFC_EN=0` and a
kernel-reserved exclusive `QDMA0 RX16` ring, with Core 5 clearing
`AIROHA_FOE_DPI` immediately after L7 extraction or `max_sample_pkts` packets.
Unbound local DNS (`dnsmasq`) stays outside IFC; forwarded bound flows use FOE
DPI and local `dnsmasq` queries can be correlated out-of-band if needed without
affecting hardware offload.
