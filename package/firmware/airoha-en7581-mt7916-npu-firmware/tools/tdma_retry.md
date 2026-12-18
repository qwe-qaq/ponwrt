# HG5585F CT protected RX retry filter

The firmware package builds the filter when `CONFIG_AIROHA_MT7916_TDMA_RETRY_DEDUP` is enabled. The production image starts with mode 2 and an unlimited budget (`0xffffffff`). The 98K firmware delivers 2.4 GHz through ring 0 and 5 GHz through ring 1. The RXD1 band bit must match the ring. Unknown rings and inconsistent descriptors bypass suppression. Including the ring in the hash selects different sets for identical identities on the two bands. With 28 sets, toggling the low bit before taking the remainder always changes the set.

The per-WCID generation, protected QoS, sequence, TID, PN, timestamp, subframe position and successful enqueue checks apply to both bands. Eligible IPv4 packets include ICMP, TCP and UDP. IPv4 fragments bypass suppression. Use `python3 -B -m unittest test_tdma_retry` to execute the compiled RV32 trampoline. The tests cover ring mismatches, cross-band isolation, key transitions, mixed protocols and partial A-MSDU delivery. The binary must fit between `ENTRY` and `COUNTERS`.

For a live check with the production filter running, use `test_tdma_delivery.py` in `target/linux/airoha/an7581/npu-aux/tests/sqm`. The historical experiments below used different packet filters and runtime controls.

## Original TDMA0 experiment

The 2.4 GHz HE20 AP delivered some protected QoS retries twice under a four-stream TCP upload. Both copies were present in completed TDMA0 descriptors before PPE forwarding. The host RX test alone misses hardware-bound traffic.

This standalone experiment runs inside the existing lock 10 trampoline. It uses the buffer ID to access uncached RX data. On CT the enqueue pointer uses the `0x54` alias and the completed descriptor uses the `0x94` physical address. A 293-byte probe started 74 bytes into a 2048-byte slot with RXD length 367 and groups `0x7800`.

Use `RV32_TOOLCHAIN` for the prefix of a GNU RV32-capable toolchain. Run `python3 -B -m unittest test_tdma_retry` with Unicorn installed. For a split build, save the bytes returned by `tdma_retry.build()` on the compiler host and set `TDMA_RETRY_CODE` to that file on the test host. The emulator executes the lock trampoline and candidate with stubbed lock, unlock and enqueue calls. `python3 -B tdma_retry.py LOCKED_IMAGE OUTPUT` expects the image after the length guard, pipeline ordering and enqueue lock passes. The package runs this step when retry suppression is enabled.

The lab image boots disabled. The software state at offset `0x3f500` in that image contains 32-bit words for mode, remaining calls, inspected calls, eligible probes, matches, drops, enqueue failures, 293-byte observations and the last observed ring, offset, address high byte, RX length and groups. Mode 1 observes and mode 2 suppresses matches until the call budget runs out. Restrict use to an isolated CT with the matching image. The accepted UDP source ports are 47600 through 47679 with destination equal to source plus 1000.

The candidate checks the address against both known aliases of the exact slot at offset 74. Each of 28 sets at offset `0x3f700` holds two receptions keyed by station, generation, TID, wireless sequence and PN. A third identity replaces an empty slot or the older reception. A repeated reception requires Retry and a different timestamp within 100000 ticks. Only a successful enqueue publishes a signature for a subframe. Its low two bits encode the exact aggregate position type. The remaining bits mix length and the aligned IPv4 and UDP words from IP ID through UDP checksum, including both addresses and ports. Zero is unpublished. The table tracks six positions per reception. Missing starts, further subframes and unsupported formats pass through. Eviction can admit duplicates and signatures can collide. Keep suppression limited to lab traffic.

## Station and key transitions

Pair this image with `144-mt7915-98k-tdma-retry-epoch.patch` in the `target/linux/airoha/an7581/npu-aux/experiments/wed-txs` directory, applied directly after mt76 patch 141. The driver checks the 98K mapping, band 0 and the TRY1 tag at offset `0x3f53c`. The driver owns one little-endian halfword at `0x3f540 + 2 * WCID` for each WCID from 1 to 150. Zero or an odd generation bypasses matching. The unmodified driver leaves the table zero. Do not edit the table from userspace.

The driver pauses matching on slot allocation, deauthorization, removal, NPU stop/start and before a pairwise key change. An authorized station with a successfully installed pairwise key gets a new positive even generation. Failed installation and key removal leave the slot paused. After 65534 the next pause saturates at 65535 until firmware reload. This preserves the existing 98K BA windows. RV32 reads the generation again on a matching Retry before deciding to drop. The second read limits races with the driver. Outstanding descriptors carry no generation, so test draining across key changes on hardware before expanding scope.

Both halves remain opt-in. The RV32 tests cover reuse, rekey between aggregate subframes, a change during lookup, other stations and the generation boundary. On CT, start with observe mode and check first authorization, rekey, disconnect, reassociation with reused WCID, and counts during a mixed A-MSDU upload. Verify the boot image, driver, profile and offload bindings again after rollback.

The earlier single-way CT r43 experiment returned 96888 distinct requests once across five loaded runs, suppressed six matches and recorded no enqueue failures. Twelve rounds of `test_sqm_bound_duplicate.py en0 47650` returned 17342 requests and replies exactly once with no additional matches. The default-service RTT p95 was 104.856 ms. The router was restored to r41 after testing.

## CT TRY1 board run, 2026-12-15

The test FIT used the CT r44 kernel, DTB and root filesystem. The only file changes were the four revision markers, RV32 and mt7915e. Rebuilding mt7915e without patch 144 reproduced the original module byte for byte. The trial revision was `r0-sqm-f271ed5-try1-6208099`. The following SHA256 digests identify the lab artifacts.

| Artifact | SHA256 |
| --- | --- |
| CT r44 FIT | `6803f6cca1a069df3cecdca0c2daa751f319eb291ce3b51634eef9c952fc3d1f` |
| CT TRY1 FIT | `2a3b86251c662f47c85ec6152151c16fa46fe0ca14b40ba2197d0d30cd76a2db` |
| TRY1 RV32 | `b7f01aec1633b89e4e5f9653684db9140cca522b3ac4079af4324cd6775790ff` |
| TRY1 mt7915e | `4872507b3b417df9e62fb547ea50f9c13e94e49f036122f14235aba6f2805ef1` |

The CT booted with TRY1 disabled, WED attached and the 98K direct fast pipeline enabled. WCID 3 started at generation 2. Use the `target/linux/airoha/an7581/npu-aux/tests/sqm` directory and the target OpenWrt cross compiler. Check the actual station slot before substituting the WCID. Run each command separately with one station on phy0, en6 management, en0 Wi-Fi and en4 WAN. The direct receiver runs from a temporary file on the CT. Omitting `--sink` selects the WAN path and checks the two hardware rows around the load.

```sh
"$CC" -O2 -Wall -Wextra -Werror tdma_rx_sink.c -o /tmp/tdma_rx_sink
python3 -B -m unittest test_tdma_retry_accounting
python3 -B test_tdma_retry_live.py 1 3 47630 --sink /tmp/tdma_rx_sink
python3 -B test_tdma_retry_live.py 1 3 47631
python3 -B test_tdma_retry_live.py 2 3 47632
python3 -B test_tdma_retry_live.py 2 3 47633 --sink /tmp/tdma_rx_sink
```

The 251-byte UDP payload carries a sequence number. Bursts of six every 3 ms overlap four TCP uploads for 8 seconds. The receiver checks each request and reports gaps and extra copies separately. Each run has a 300000-call budget. The totals below cover complete request traces. The WAN echo is sampled to maintain the binding. Reply uniqueness is tested separately by `test_sqm_bound_duplicate.py`.

| Mode | Receiver | Source ports | Unique requests | Missing | Extra | Matches | Suppressed |
| --- | --- | --- | ---: | ---: | ---: | ---: | ---: |
| Observe | CT | 47630, 47635 | 39990 | 0 | 6 | 6 | 0 |
| Observe | WAN | 47631, 47641 | 43980 | 0 | 4 | 4 | 0 |
| Suppress | CT | 47633, 47636, 47640, 47643 | 80004 | 0 | 0 | 2 | 2 |
| Suppress | WAN | 47632, 47637, 47642 | 66000 | 0 | 0 | 2 | 2 |

The first WAN observation completed its trace and timed out waiting for the game table to clear during the next run. Port 47634 lost game policy during load and port 47639 stopped on sender ENOBUFS. Both traces are incomplete and excluded. The final harness drains sampled echoes, counts ENOBUFS separately, advances the sequence only after successful submission and checks association time. At shutdown both mode and budget read zero, with 14 matches, 4 drops, zero counted enqueue failures and zero core errors.

### Station transitions and remaining work

Two disconnect and reassociation cycles reused WCID 3. The driver progressed through generations 2, 3, 4, 5 and 6. Unauthorized snapshots showed odd generations. TID 0 RX and TX BA were active after reassociation. The final four bursts at generation 16 delivered 83994 unique requests without gaps or extras.

With a temporary 12-second hostapd PTK interval and a BSS reload, port 47638 crossed the timer under load in observe mode. Of 19998 submissions, the receiver saw 11334 before its 1.5-second idle timeout. TRY1 counted 13782 eligible packets, zero matches and zero drops. The station reconnected and the BA dialog tokens changed. The other 8664 submissions lack receiver observations. This interrupted run is excluded from the table. With TRY1 disabled and no load, the station also disconnected around the timer. The cause remains open. A valid in-place rekey needs a generation increment of two with unchanged association time. The harness checks both with `--rekey`.

After rollback the six reference hashes for network, wireless, history, audit configuration, custom OAF and audit firmware matched, as did the original RV32 and mt7915e. On r44 two upload rounds at port 47670 returned all 3690 requests and replies exactly once with stable bindings. RTT p95 was 228.328 ms.

### PTK and BA controls, 2026-12-15

Run in the `target/linux/airoha/an7581/npu-aux/tests/sqm` directory. Except for `control` and `ba-stop`, each case reloads phy0 twice and disconnects its clients. The board script checks the original defaults, temporarily requests a 12-second PTK interval, filters hostapd events for en0 and restores the original interval and logging on exit. Use wired management. Check the current WCID before the TRY1 cases.

```sh
"$CC" -Os -Wall -Wextra -Werror ct_ptk_interval.c -o /tmp/ct_ptk_interval
python3 -B -m unittest test_ct_ptk_checks
python3 -B test_ct_ptk.py /tmp/ct_ptk_interval idle drain full pause 5M rx-stop
python3 -B test_ct_ptk.py /tmp/ct_ptk_interval --wcid 3 control observe suppress
python3 -B test_ct_ptk.py /tmp/ct_ptk_interval --wcid 3 ba-stop control ba-stop control
```

On r44 the idle and drained controls completed the handshake in place. Both full uploads, a 5 Mbps per stream run and a single TID 0 RX BA stop under load ended with four M3 timeouts and disconnection. The BA session restarted immediately after the stop. Pausing the sender across the timer allowed two in-place handshakes and about 20 MB of subsequent transmission per round, with 2866 and 1600 sender retransmissions. The drained run also had 3457 retransmissions. Keep the sender pause diagnostic only. A separate test reproduced the timeout with both WED and 98K RX disabled.

On TRY1 the split test sends two groups of 600 numbered UDP requests on the same tuple, with a 6.5-second gap. Each group records the first six requests separately from the next 594. In-place rekey requires a single PTK start and completion, stable association time, no disconnection and a generation increase of two between groups. Observe 40 to 42 and suppress 28 to 30 each delivered and accounted for all 1200 requests once with no matches. An interrupted suppress run at generation 46 submitted 606, received 600, timed out and disconnected at generation 47. It failed the rekey and accounting checks.

With no rekey, generation 50 stayed constant across four alternating runs. Both runs with an initial RX BA stop showed TID 0 changing from inactive to active during the first six requests. All 1200 arrived once, with zero 293-byte observations for the first six and 1194 eligible for the remainder. Both continuously active controls counted 1200 of 1200. The band 0 host ring includes unrelated traffic. Use the receiver for unique delivery and retain the strict accounting failure on BA transitions. A separate control counted 1200 observations but only 1122 eligible. Investigate the descriptor guards independently of BA startup.

The second rollback restored r44, all six reference hashes, RV32, mt7915e, WED and the 98K fast pipeline. Keep TRY1 out of the regular build pending continuous-load rekey, descriptor drain and eligibility checks.

### Phase 2 acceptance on TRY1P PTKFIX, 2026-12-16

`ctcheck` matched the entire expected M4 including MIC in modes 1 and 3 (four observations each), with no full matches in mode 2. Patch 145 limits pending PTK0 recovery to the AP control port. Patch 886 binds it to the M3 replay counter and expected M4 MIC. The timed matrix completed 21/21 in-place rekeys across idle, drain, medium, full, mixed, observe, suppress and loaded runs. Each advanced the generation by exactly two with stable association, zero M3 timeouts, zero M3 retries and zero disconnects.

Track data continuity separately. Loaded suppression saw one M1 timeout and 559 missing requests. With TRY1 disabled, `loaded-off` still lost 186 during a 122 ms BA teardown/restart gap with Q7 drops at zero. `loaded-default` retained BA tokens and delivered 21762/21762. Phase 2 review attributes the gap to single-slot Key ID 0 rekey on a client without Extended Key ID, independent of 145 and TRY1. Keep these results separate from the r44 ACK trials. See `ptk-fix/ctcheck-verdict.log` and `ptk-fix/matrix-2l/REPORT.md` in the CT lab.
