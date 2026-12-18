"""Exercise the MT7916 patch with synthetic keys and an independent CTR vector."""
import ctypes
import hashlib
import hmac
import os
from pathlib import Path
import subprocess
import tempfile
import unittest


PATCHES = Path(__file__).resolve().parents[2] / 'experiments/wed-txs'
SHIM = r'''
#include <stdbool.h>
#include <stdint.h>
#include <string.h>
#include <errno.h>
#include <openssl/aes.h>
#include <openssl/crypto.h>
#include <openssl/sha.h>
typedef uint8_t u8;
#define ETH_ALEN 6
#define SHA256_DIGEST_SIZE 32
#define min(left, right) ((left) < (right) ? (left) : (right))
#define memzero_explicit OPENSSL_cleanse
#define crypto_memneq CRYPTO_memcmp
#define sha256 SHA256
struct timer_list { unsigned long expires; };
struct mt7915_sta {
    struct timer_list m4_timer;
    unsigned long m4_deadline;
    u8 m4_pending[48];
};
static unsigned long jiffies;
#define spin_lock_bh(lock) ((void)0)
#define spin_unlock_bh(lock) ((void)0)
#define timer_container_of(sta, timer, field) ((struct mt7915_sta *)(timer))
#define time_after_eq(now, deadline) ((long)((now) - (deadline)) >= 0)
struct aes_enckey { AES_KEY key; };
#define aes_prepareenckey(ctx, keydata, len) AES_set_encrypt_key(keydata, len * 8, &(ctx)->key)
#define aes_encrypt(ctx, out, in) AES_encrypt(in, out, &(ctx)->key)
static void crypto_xor(u8 *dest, const u8 *src, size_t len)
{
    while (len--)
        *dest++ ^= *src++;
}
'''

EXPIRY = r'''
int check_window(unsigned long deadline, unsigned long now, int cancel)
{
    struct mt7915_sta sta = { .m4_deadline = deadline };
    u8 zero[48] = { 0 };
    memset(sta.m4_pending, 0xa5, sizeof(sta.m4_pending));
    jiffies = now;
    if (cancel)
        mt7915_m4_clear(&sta);
    else
        mt7915_m4_expire(&sta.m4_timer);
    return !sta.m4_deadline && !memcmp(sta.m4_pending, zero, sizeof(zero));
}
'''


class PendingM4(unittest.TestCase):
    peer = bytes.fromhex('021122334455')
    pn = bytes.fromhex('000000007cc2')
    active = bytes(range(16))
    pending = bytes(range(16, 32))

    @classmethod
    def setUpClass(cls):
        cls.directory = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.directory.cleanup)
        library = Path(cls.directory.name) / 'm4.so'
        patch = (PATCHES / '145-mt7916-ptk0-m4.patch').read_text()
        source = '\n'.join(line[1:] for line in patch.splitlines() if line.startswith('+'))
        lifecycle = source[source.index('static void mt7915_m4_wipe'):source.index(
            'void mt7915_m4_init', source.index('static void mt7915_m4_expire'))]
        functions = source[source.index('static int mt7915_m4_ctr'):source.index(
            'void mt7915_m4_rx', source.index('static bool mt7915_m4_match'))]
        prefix = Path(os.environ.get('OPENSSL_PREFIX', '/opt/homebrew/opt/openssl@3'))
        subprocess.run([os.environ.get('CC', 'cc'), '-shared', '-fPIC', '-Wall', '-Werror',
                        '-Wno-deprecated-declarations', '-I' + str(prefix / 'include'),
                        '-L' + str(prefix / 'lib'), '-o', str(library), '-x', 'c', '-', '-lcrypto'],
                       input=SHIM + lifecycle + EXPIRY + functions.replace('static int mt7915',
                             'int mt7915').replace('static bool mt7915', 'bool mt7915'),
                       text=True, check=True)
        cls.code = ctypes.CDLL(str(library))
        cls.code.mt7915_m4_match.restype = ctypes.c_bool
        pdu = bytearray(99)
        pdu[:7] = bytes.fromhex('0203005f02030a')
        pdu[9:17] = (128).to_bytes(8, 'big')
        pdu[81:97] = hmac.digest(bytes(range(32, 48)), pdu, 'sha1')[:16]
        cls.frame = bytes.fromhex('aaaa03000000888e') + pdu
        cls.digest = hashlib.sha256(pdu).digest()

    def transform(self, frame, key):
        counter = b'\x01\x06' + self.peer + self.pn + b'\x00\x01'
        return subprocess.run(['openssl', 'enc', '-aes-128-ctr', '-K', key.hex(),
                               '-iv', counter.hex()], input=frame, check=True,
                              stdout=subprocess.PIPE).stdout

    def recover(self, sample, pn=None):
        frame = ctypes.create_string_buffer(sample)
        for key in (self.active, self.pending):
            self.assertEqual(self.code.mt7915_m4_ctr(frame, key, self.peer, pn or self.pn), 0)
            if self.code.mt7915_m4_match(frame, self.digest):
                return frame.raw[:107]

    def test_both_observed_transforms(self):
        mode1 = self.transform(self.frame, self.active)
        mode3 = self.transform(mode1, self.pending)
        for sample in (mode1, mode3):
            self.assertEqual(self.recover(sample), self.frame)
            self.assertIsNone(self.recover(sample, bytes(6)))
        self.assertIsNone(self.recover(self.transform(self.frame, self.pending)))
        self.assertIsNone(self.recover(self.frame))

    def test_cancel_expire_and_rearm(self):
        self.assertTrue(self.code.check_window(120, 110, 1))
        self.assertTrue(self.code.check_window(120, 120, 0))
        self.assertTrue(self.code.check_window(120, 121, 0))
        self.assertFalse(self.code.check_window(140, 120, 0))

    def test_reject_modified_frame(self):
        sample = self.transform(self.transform(self.frame, self.pending), self.active)
        for index in range(107):
            altered = bytearray(sample)
            altered[index] ^= 1
            self.assertIsNone(self.recover(bytes(altered)), index)

    def test_reject_other_protocol_even_with_matching_digest(self):
        for offset in range(15):
            altered = bytearray(self.frame)
            altered[offset] ^= 1
            digest = hashlib.sha256(altered[8:]).digest()
            self.assertFalse(self.code.mt7915_m4_match(bytes(altered), digest))


if __name__ == '__main__':
    unittest.main()
