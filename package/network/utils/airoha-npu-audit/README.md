# Airoha NPU audit service

`airoha-npu-audit` controls the ABI v4 auditor on auxiliary cores 4/5/6.
The native CLI and packaged RV32 firmware share the header in
`target/linux/airoha/an7581/npu-aux/audit/npu_audit_abi.h`.
The firmware requires the auxiliary NPU, reserved RX16 and PPE DPI kernel
patches. Status gracefully reports unavailable on kernels without them.

The service is disabled by default. Configure `/etc/config/airoha_npu_audit`,
set `global.enabled=1`, then enable/start `/etc/init.d/airoha-npu-audit`.
Reload hot-loads rules while cores keep running; changed thresholds or DPI
mode restart the session. Restart resets counters, events, rules and risk.
SQM can keep the shared engine running with audit disabled. In that mode
Core 6 classifies samples for QoS and skips watchlist processing. Core 4
skips client tracking. The CLI keeps classification samples private and
returns empty event, client, alert and rule-hit lists. LuCI history
collection pauses. Enabling audit again
starts a new session. Port scan and fanout thresholds accept 5 through 32
distinct values. Higher legacy settings are capped at 32 on service start.

On CT, set `option sqm_wed_ch8_kbps '60000'` in the `sqm` section or add
`--wed-ch8-kbps 60000` to the full CT `sqm-apply` profile to cap
ordinary IPv4 TCP downloads on 2.4 GHz GDM3 channel 8. A nonzero cap requires
WAN PSE port 1, bank 0 and a rate from 1000 through `dl_kbps` inclusive.
Zero (the default) or omitting the CLI option on the next apply clears the cap.
`sqm-status --json` and `snapshot --json` report it as `sqm.wed_ch8_kbps`.

Firmware shares Meter 71 between Q3 traffic without an explicit policy and
automatically demoted Bulk traffic on this channel. The meter uses the lower
of the configured cap and the dynamic downlink Bulk rate. Gaming traffic,
explicit policies, UDP and 5 GHz traffic keep their existing treatment.
The cap applies across stations even when no game is active. A 32 KiB
bucket limits bursts. At 60000 kbps on a CT with a 20 MHz channel,
four simultaneous TCP downloads delivered 51–52 Mbps in aggregate.

On CT kernels with the optional IFC observer, `sqm-stop`, `sqm-apply` and
service shutdown first cancel a pending or active measurement. Persistent
scheduling uses `ppe/ifc_auto`, including during overflow backoff. Timed
experiments use `ppe/ifc_test`. The kernel restores the saved hardware state before the CLI
changes the SQM policy or stops Core 4. A missing `ifc_status` is supported
on other kernels. Keep the test interface exclusive to the lab operator.

With 999-44 and audit 3-r33, CT can temporarily place a measured small
TCP peer in Q4 while draining Q1 on either wired channel. This requires
a matching direction, active generation, tuple, egress channel and
no explicit policy. QDMA0 counters 8 and 9 are borrowed only when free
and only for a channel outside the regular SQM counter selection.
`drainok` and `downdrain` count successful uplink and downlink drains.
`homeok` and `downhome` count verified-slot returns separately.
`drainpeak` reports the largest shared bank backlog seen at drain setup.
`drainhigh` counts setups above 240 descriptors. `drainbusy` counts
skips due to low backlog or unavailable counters. Q1 must be idle for
3 ms after observing Q3. The hold budget is capped at 260 ms plus a
single 20 ms grace period once the bulk binding reaches Q3.

To schedule IFC automatically on CT, set `@sqm[0].ifc_auto=1` and
`@sqm[0].auto_demote=0` with SQM enabled and WAN PSE port 1. The default
is off. The 999-24 kernel and audit 3-r21 together admit wired IPv4 TCP
and UDP flows. Earlier kernels or candidate maps restrict automatic
selection to UDP. TCP uses a payload rate lower bound on each assigned
counter. The CLI accepts the same
choice through `sqm-apply --ifc-auto 1` and waits for the new policy
generation before requesting both directions. Reload re-arms the scheduler
when configured. `sqm-status --json` exposes `sqm.ifc_auto_supported`.

Starting with 3-r31, switching between age demotion and automatic IFC on
CT keeps both QDMA0 shapers running when the active policy and hardware
settings match. This path requires LAN channel 0, WAN channel 2, override 3,
the standard queue weights and RTT probing off. The CLI cancels the previous
lease, updates the demotion flag and waits for Core 4 to acknowledge the
new generation before starting IFC. Changes to rates, buckets, WRED or
other policy settings still use the full configuration sequence.

Starting with 3-r28, a game can trigger IFC measurement below 75% WAN
utilization. Core 4 estimates potential payload in each direction by
subtracting the minimum Ethernet, IPv4 and UDP headers (42 bytes per
packet) from the WAN byte counters. A direction enters the game scan at
10 Mbps and stays eligible down to 5 Mbps. A confirmed bulk flow keeps
its direction eligible through brief dips while its IFC sample and
binding remain valid. Only the per-flow IFC counters qualify a flow for
Q1. Both directions still share the 15-second rotation when eligible.

IPv6 five-tuple flows use a separate 512-slot bidirectional policy cache.
Client accounting uses the resolved WAN PSE egress port to select outbound
IPv6 flows. The service skips IPv6 client accounting without a known WAN
port. Reapply the service after changing WAN topology.

Use `airoha-npu-audit sqm-status --json` to compare `config_gen` with
`active_gen`. While `meter_pending` is set, displayed rates and bulk bucket
sizes are from the last complete update. An SQM apply waits for Core 4
acknowledgement. Long-connection demotion is opt-in and uses connection age
during congestion or protection. With age demotion enabled, congestion starts
at 75% utilization or low descriptor headroom. It clears after three quiet
100 ms samples. Game protection and RTT events take precedence. The IFC
experiment checks directional pressure independently.

`bucket_kib` is the requested size. `dl_egress_bucket_kib` and
`ul_egress_bucket_kib` report the encoded sizes for the mapped QDMA0 LAN
and WAN shapers. A zero means there is no matching channel. These values
come from `sqm_qos` channel settings. The driver rounds down to a power
of two after the low-rate cap. At 20 Mbps a 256 KiB request is capped at
50 KiB and encoded as 32 KiB. `dl_bucket_kib` and `ul_bucket_kib` are the
independent bulk meter sizes programmed by Core 4.

WED downlink keeps QID 0 and its original channel. Starting with 3-r13,
policy-classified Q3 uses meter 70 so that new unclassified downloads on
meter 68 cannot consume its tokens during the age wait. Both buckets use
the configured download rate as separate ceilings. Their aggregate can
exceed that rate. Bulk and BT still use meters 64 and 65. Game uses 127
(no meter). Stopping SQM clears meters 64 through 70 on both banks.

AN7581 CPU initialization disables per-flow FOE byte counters. Active DSCP
marking remains unavailable.

On a warm reboot the reserved RAM can contain the previous session's
heartbeats and active meters. Check the auxiliary core states alongside
the shared header. A stopped Core 4 cannot acknowledge a meter reset.
With SQM active, disabling WRED clears the WAN bank's WRED bit. Stopping
SQM restores the bank's original settings, which may include active WRED.

### Routed UDP check on macOS

Connect separate interfaces to the LAN and WAN networks. From the
`target/linux/airoha/an7581/npu-aux/tests/sqm` directory, substitute the
interface names and addresses for the test network. Use the router's WAN
IPv4 address for `--nat`.

```sh
python3 sqm_path_probe.py --lan en6 --client 192.0.2.20 \
  --wan en4 --server 198.51.100.30 --nat 198.51.100.1 \
  --client-tos 32 --initial-tos 184 --tos 184 --count 300
```

The probe checks the NAT peer, warms the flow with 100 packets, then
reports round-trip percentiles, loss and the TOS byte received in each
direction. Set `--initial-tos 0` to change the reply TOS after warmup.
Check the matching bound entries in `/sys/kernel/debug/ppe/entries` during
the run. On the CT board the low 15 bits of bound IB1 advanced once per
second during traffic and froze at idle. Use those bits for last activity
only. Verify Wi-Fi queue selection independently with per-TID counters.

For an ECN comparison, keep the interface and address arguments above and
use a fresh server port for each run. Replace the TOS and count options with
one of the following sets.

* `--client-tos 32 --tos 32 --cold-ecn --count 40` reserves a separate
  client port for every request and skips warmup. Check for no matching
  bound entries before and after the run. Use a multiple of four from 4 to
  128. Omit both initial TOS options.
* `--client-tos 32 --tos 32 --initial-tos 32 --ecn-cycle --count 300`
  reuses a single tuple after warmup. Verify both bound slots and their
  generations stay stable during measurement.

Compare `uplink_pairs` and `downlink_pairs` independently. With ECN preserved,
each direction reports only `32->32` through `35->35`, ten times each for
fresh tuples and 75 times each for the warmed tuple. A `missing` value means
the receive socket did not supply TOS metadata.

The package ships no OAF or watchlist rules and installs an empty
`/etc/airoha-npu-audit/` directory.

```sh
airoha-npu-audit start --dpi-mode 1
airoha-npu-audit status --json
airoha-npu-audit snapshot --json --limit 100
airoha-npu-audit rules-load /tmp/watchlist.rules
airoha-npu-audit stop
```

Text rules contain `type severity value`, with blank lines and `#` comments:

```text
suffix high *.audit.test
exact med login.audit.test
ip med 192.0.2.17/24
port low 8443
```

Types are `suffix`, `exact`, `ip`, `port`; severities are `low`, `med`, `high`
or `1` through `3`. At most 64 rules fit; domains contain at most 87 ASCII
bytes. CIDRs normalize to their network address. Invalid files leave the
active rules unchanged. An empty file clears the watchlist. Odd/even SHM
generation publication allows updates without stopping Core 6. CLI mutations
are serialized by a file lock. SHM snapshots are observations of live producers,
not atomic transactions across cores.

UCI rules use `config rule` sections with `enabled`, `type`, `severity`, `value`.
For example:

```uci
config rule
    option enabled '1'
    option type 'suffix'
    option severity 'high'
    option value 'audit.test'
```

`snapshot` emits compact JSON, including IPv4/IPv6 events, per-client risk,
newest-first event/alert/hit rings, watchlist counters and auxiliary fault
words. `--limit` defaults to 100 and accepts 0..512. Non-ASCII bytes in observed
hostnames are escaped as JSON Unicode byte values. QUIC SNI is observational:
the firmware strips Initial tags without authenticating them.

## External OAF Database

```sh
airoha-npu-audit compile-db /tmp/custom_oaf.cfg /tmp/oaf.db
airoha-npu-audit oaf-load --db /tmp/oaf.db --cfg /etc/airoha-npu-audit/custom_oaf.cfg
airoha-npu-audit oaf-clear
```

`start` and service reload use `/etc/airoha-npu-audit/oaf.db` and
`/etc/airoha-npu-audit/custom_oaf.cfg` by default. Either can be absent. Text
rules extend the database, with text metadata taking priority for an app ID;
duplicate rules for the same app are merged. Missing or empty sources publish
an empty database. Invalid files leave the live database unchanged. `oaf-clear`
clears SHM only; it does not delete imported files. Add those files to
`/etc/sysupgrade.conf` if they should survive a sysupgrade.

The compiler reads `#class` sections and OAF 3.0 application records, including
continued app IDs, case-insensitive host suffixes and `*` wildcards, plaintext
HTTP request-target substrings, TCP/UDP port ranges, and up to four hex byte
checks within the first 16 payload bytes. It reports skipped empty rules and
rules beyond the capture limits. `oaf.db` is a little-endian, CRC-checked
OAFD v1 image with a 384 KiB cap.

Core 6 publishes per-event app/category labels and resets OAF counters at
each generation change. `categories`, `top_apps`, and `sankey_edges` count
captured events and their packet bytes, not whole-flow traffic. The top 64
apps are ranked by sample count and the first 128 IPv4 client/app pairs are
tracked, including unclassified traffic (`app_idx` and `cat_idx` are 65535).
Edge bytes saturate at 4 GiB minus one byte. Core 5 samples at most 63 packets
per flow; an early payload sample does not suppress a later hostname event.

Rebuild firmware with `npu_audit_build.sh` in the shared ABI directory and
replace `files/npu_audit.bin` only after its section checks, selftests and
emulation pass. Run host CLI regression tests from the repository root on Linux:

```sh
python3 package/network/utils/airoha-npu-audit/tests/test_cli.py
```
