"""Exercise the optional CT retry helper directly from its mt76 patch."""
from pathlib import Path
import subprocess
import tempfile
import unittest


PRELUDE = r'''
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
typedef uint8_t u8;
typedef uint16_t u16;
typedef uint64_t u64;
typedef u16 __le16;
struct mt7915_sta { u64 rx_history[256]; };
struct mt76_rx_status { u8 iv[6]; bool amsdu, last_amsdu; unsigned flag; };
#define ARRAY_SIZE(arr) (sizeof(arr) / sizeof((arr)[0]))
#define IEEE80211_SEQ_TO_SN(seq) ((seq) >> 4)
#define IEEE80211_QOS_CTL_TID_MASK 15
#define IEEE80211_SCTL_FRAG 15
#define RX_FLAG_DECRYPTED 1
#define RX_FLAG_ONLY_MONITOR 2
#define RX_FLAG_FAILED_FCS_CRC 4
#define RX_FLAG_MMIC_ERROR 8
#define ieee80211_has_retry(fc) ((fc) & 0x800)
#define ieee80211_has_protected(fc) ((fc) & 0x4000)
#define ieee80211_has_morefrags(fc) ((fc) & 0x400)
#define ieee80211_is_data_present(fc) (((fc) & 0x4c) == 8)
#define ieee80211_is_data_qos(fc) (((fc) & 0x8c) == 0x88)
#define atomic64_read(ptr) (*(ptr))
static u64 get_unaligned_be48(u8 *buf)
{
    u64 value = 0;
    for (int idx = 0; idx < 6; idx++)
        value = (value << 8) + buf[idx];
    return value;
}
static u64 atomic64_xchg(u64 *slot, u64 next)
{
    u64 prior = *slot;
    *slot = next;
    return prior;
}
'''

CASES = r'''
int main(void)
{
    struct mt7915_sta station = {0}, other = {0};
    struct mt76_rx_status status = {.iv = {0, 0, 0, 0, 0, 1}, .flag = RX_FLAG_DECRYPTED};
    const u16 retry = 0xc988;
    #define seen(fc, sn, tid) mt7915_rx_retry_seen(&station, &status, fc, (sn) << 4, tid)
    for (int seq = 0; seq < 4096; seq++) {
        status.amsdu = true;
        for (int copy = 0; copy < 2; copy++) {
            status.last_amsdu = false;
            assert(seen(retry, seq, 0) == copy);
            assert(seen(retry, seq, 0) == copy);
            status.last_amsdu = true;
            assert(seen(retry, seq, 0) == copy);
        }
        status.amsdu = status.last_amsdu = false;
        assert(!seen(0xc188, seq, 0));
        assert(seen(retry, seq, 0));
        assert(!seen(retry, seq, 1));
        assert(!seen(retry, seq + 256, 0));
        assert(!seen(retry, seq, 0));
        assert(seen(retry, seq, 0));
        assert(!mt7915_rx_retry_seen(&other, &status, retry, seq << 4, 0));
        status.iv[0]++;
        assert(!seen(retry, seq, 0));
        status.iv[0]--;
        assert(!seen(retry, seq, 0));
        assert(!seen(0xcd88, seq, 0));
        assert(!mt7915_rx_retry_seen(&station, &status, retry, (seq << 4) | 1, 0));
        assert(!seen(0x8988, seq, 0));
        assert(!seen(0xc908, seq, 0));
        status.flag = 0;
        assert(!seen(retry, seq, 0));
        status.flag = RX_FLAG_DECRYPTED;
        status.iv[5] = 0;
        assert(!seen(retry, seq, 0));
        status.iv[5] = 1;
    }
    return 0;
}
'''


class RetryTest(unittest.TestCase):
    def test_rx_retry(self):
        patches = Path(__file__).resolve().parents[2] / 'experiments/wed-txs'
        patch = (patches / '143-mt7915-98k-host-retry.patch').read_text()
        start = patch.index('+static bool mt7915_rx_retry_seen(')
        end = patch.index('\n+#endif', start)
        helper = '\n'.join(line[1:] for line in patch[start:end].splitlines() if line.startswith(('+', ' ')))
        with tempfile.TemporaryDirectory() as directory:
            binary = Path(directory) / 'test_retry'
            subprocess.run(['cc', '-Wall', '-Werror', '-x', 'c', '-', '-o', binary],
                           input=PRELUDE + helper + CASES, text=True, check=True)
            subprocess.run([binary], check=True)


if __name__ == '__main__':
    unittest.main()
