# MT7916 protected RX retry filtering

Build and deploy the AN7581 kernel, mt7915e and 98K firmware together.
`CONFIG_AIROHA_MT7916_TDMA_RETRY_DEDUP` defaults to `y` when the length
guard, pipeline ordering and enqueue lock are enabled. The build applies
these steps to a copy of the vendor image before adding the retry filter.

The NPU driver checks the 256 KiB image for `TRY1` at offset `0x3f53c`.
mt7915e updates the 16-bit generation at `0x3f540 + 2 * WCID` on station
and pairwise key changes. Zero and odd generations bypass filtering.
An authorized station with an installed key uses an even generation.

Ring 0 and ring 1 track protected QoS frames separately. A retry must
match the station generation, TID, sequence, PN, time window and subframe
signature of a successful enqueue. Missing aggregate starts, invalid
ring metadata and unsupported formats pass through. The history holds
56 receptions with up to six subframes each. Eviction can let retries
through, and the 32-bit subframe signatures can collide.

## Build and test

Install `gcc-riscv64-unknown-elf` and `binutils-riscv64-unknown-elf`.
For a different GNU toolchain, export `RV32_TOOLCHAIN` with the full
prefix including the trailing `-`. The compiler must support `rv32imc`
and `ilp32`. The tests also require the Python `unicorn` package.

Run `python3 -B -m unittest test_tdma_retry` from this directory.
The tests execute the compiled RV32 code with stubbed lock and enqueue
calls. To run them on a separate host, save the bytes returned by
`tdma_retry.build()` and point `TDMA_RETRY_CODE` at that file.
