#!/usr/bin/env python3
import json
import os
from pathlib import Path
import struct
import subprocess
import tempfile
import time
import zlib


def main():
    package = Path(__file__).resolve().parents[1]
    abi = Path(os.environ['AUDIT_ABI_DIR']) if 'AUDIT_ABI_DIR' in os.environ else (
        package.parents[3] / 'target/linux/airoha/an7581/npu-aux/audit')
    with tempfile.TemporaryDirectory(prefix='audit-cli-') as directory:
        root = Path(directory)
        aux = root / 'airoha_npu_aux'
        aux.mkdir()
        (aux / 'ctrl').touch()
        (root / 'ppe').mkdir()
        binary = root / 'cli'
        subprocess.run([os.environ.get('CC', 'cc'), '-std=c11', '-Os', '-Wall', '-Wextra', '-Werror',
                        f'-DDEBUGFS_ROOT="{root}"', f'-DAUDIT_LOCK="{root}/lock"',
                        f'-I{abi}', str(package / 'src/airoha-npu-audit.c'), str(package / 'src/oaf.c'),
                        '-o', str(binary)], check=True)

        def run(*args, success=True):
            result = subprocess.run([str(binary), *args], capture_output=True, text=True)
            assert (result.returncode == 0) == success, (args, result)
            return result.stdout

        assert json.loads(run('status', '--json')) == {'available': False, 'running': False}
        memory = bytearray(0x100000)
        struct.pack_into('<16I', memory, 0, 0x4e505541, 4, 0, 8, 20, 30, 128, 5000,
                         2, 2, 10, 20, 30, 40, 0, 0)
        struct.pack_into('<16I', memory, 0x100, 2, 0, 512, 0, 1, 0, 128, 0, 1, 64, 0, 1, 0, 128, 0, 0)
        struct.pack_into('<12I', memory, 0x200, 0x0a0a0a0a, 22, 22, 22, 1, 10, 0, 1, 0, 0, 0, 0)
        struct.pack_into('<10I6I', memory, 0x1000, 1, 10, 1, 17, 0x0a0a0a0a, 22, 20, 0x0a0a1402, 8443, 22, *([0] * 6))
        special = b'quote" slash\\ control\x01\n\t\x7f\xff'
        event = [1, 10, 0, 123, 27, 4, 17, 6, 1200, 4, 1, 1,
                 0x0a0a0a0a, 0, 0, 0, 0x0a0a1402, 0, 0, 0, 45000, 8443, 0, len(special), special]
        struct.pack_into('<IIHHBBBBHBBI4I4IHHHH96s', memory, 0x4000, *event)
        event[0], event[9], event[12:16], event[16:20] = 2, 6, [0x20010db8, 0, 0, 1], [0x20010db8, 0, 0, 2]
        struct.pack_into('<IIHHBBBBHBBI4I4IHHHH96s', memory, 0x40a0, *event)
        struct.pack_into('<16I', memory, 0x4f000, 2, 10, 20, 0, 0, 0, 2, 1, 10, 0, *([0] * 6))
        struct.pack_into('<8I80s', memory, 0x54000, 1, 10, 0, 3, 0x0a0a0a0a, 1, 0x0a0a1402, 8443, special)
        memory[0x58000] = 70
        struct.pack_into('<H', memory, 0x58040, 1)
        (aux / 'shm').write_bytes(memory)
        (root / 'ppe/audit_dpi_mode').write_text('1\n')
        (aux / 'status').write_text(''.join(
            f'core={core} enabled=1 state=0x00000002 cmd=0x00000000 '
            'fault_mcause=0x00000000 fault_mepc=0x00000000 fault_mtval=0x00000000\n'
            for core in (4, 5, 6)))
        data = json.loads(run('snapshot', '--json'))
        assert data['running'] and data['available']
        classify_only = memory.copy()
        struct.pack_into('<I', classify_only, 8, 0x101)
        (aux / 'shm').write_bytes(classify_only)
        private = json.loads(run('snapshot', '--json', '--limit', '512'))
        assert private['running'] and private['rings']['l7_write_idx'] == 2
        assert all(private[key] == [] for key in ('clients', 'events', 'alerts', 'rule_hits'))
        (aux / 'shm').write_bytes(memory)
        sqm = json.loads(run('sqm-status', '--json'))['sqm']
        assert sqm['available'] and not sqm['active'] and not sqm['meter_pending']
        assert sqm['config_gen'] == sqm['active_gen'] == 0
        assert sqm['wed_ch8_kbps'] == 0
        qos = root / 'ppe/sqm_qos'
        qos.write_text("wred qdma=0 enabled=1\nwred qdma=1 enabled=0\n")
        assert json.loads(run('sqm-status', '--json'))['sqm']['wred'] == [True, False]
        tx = 'queue_tx qdma=0 ch=2 1 2 3 4 5 6 7 4294967295\n'
        drop = 'queue_drop qdma=0 ch=2 0 0 0 1 0 0 0 0\n'
        other = (drop + tx).replace('qdma=0 ch=2', 'qdma=1 ch=0')
        for lines in (tx+drop, drop+tx, tx, drop, tx+tx+drop, tx+drop+drop,
                      tx+drop.replace('ch=2', 'ch=0'), (tx+drop).replace('ch=2', 'ch=32'),
                      tx+drop[:-3]+'\n', tx+drop.rstrip()+' 0\n'):
            qos.write_text('wred qdma=0 enabled=1\n'+lines+other)
            for cmd in ('sqm-status', 'snapshot'):
                counters = json.loads(run(cmd, '--json'))['sqm']
                armed = lines in (tx+drop, drop+tx)
                assert counters['queue_armed'] == [armed, True], (lines, counters)
                assert counters['queue_chan'] == [2 if armed else 0, 0]
                assert counters['queue_tx'][0][7] == (0xffffffff if armed else 0)
                assert counters['queue_drop'][0][3] == int(armed)
                assert counters['queue_drop'][1][3] == 1
        # A warm reboot can leave a complete, apparently active ABI in reserved RAM.
        live = (aux / 'status').read_text()
        stale = memory.copy()
        struct.pack_into('<I', stale, 0xc7000, 1)
        (aux / 'shm').write_bytes(stale)
        for count in (1, 3):
            (aux / 'status').write_text(live.replace('state=0x00000002', 'state=0x00000001', count))
            status = json.loads(run('sqm-status', '--json'))
            assert not status['running'] and not status['sqm']['active']
            run('sqm-apply', success=False)
            assert qos.read_text().startswith('wred qdma=0')
        assert not json.loads(run('snapshot', '--json'))['events']
        run('sqm-stop')
        assert qos.read_text().startswith('reset')
        # Optional CT observer, including arming before the first sample.
        control, observer = root / 'ppe/ifc_test', root / 'ppe/ifc_status'
        for active, arming in [(0, 0), (0, 1), (1, 0)]:
            observer.write_text(f'ready=1 active={active} isolated=0 arming={arming} migrated=0\n')
            control.write_text('4\n')
            run('sqm-stop')
            assert control.read_text() == ('0\n' if active or arming else '4\n')
        automatic = root / 'ppe/ifc_auto'
        for active, arming, retry in [(0, 1, 0), (0, 1, 30000), (1, 0, 0)]:
            observer.write_text(f'ready=1 active={active} isolated=0 arming={arming} migrated=0 '
                                f'persistent=1 retryms={retry} scheduler=3 overflow=4\n')
            automatic.write_text('1\n')
            control.write_text('4\n')
            run('sqm-stop')
            assert automatic.read_text() == '0\n' and control.read_text() == '4\n'
        automatic.unlink()
        qos.write_text('untouched\n')
        run('sqm-stop', success=False)
        assert qos.read_text() == 'untouched\n' and control.read_text() == '4\n'
        observer.write_text('ready=1 active=1 isolated=0 arming=0 persistent=0 retryms=0 scheduler=1\n')
        control.unlink()
        qos.write_text('untouched\n')
        run('sqm-stop', success=False)
        assert qos.read_text() == 'untouched\n'
        observer.unlink()
        (aux / 'status').write_text(live)
        (aux / 'shm').write_bytes(memory)
        qos.write_text("wred qdma=0 enabled=1\nwred qdma=1 enabled=0\n")
        assert not json.loads(run('sqm-status', '--json'))['sqm']['ifc_auto_supported']
        run('sqm-apply', '--wan-pse-port', '1', '--ifc-auto', '1', success=False)
        automatic.write_text('0\n')
        assert json.loads(run('sqm-status', '--json'))['sqm']['ifc_auto_supported']
        for invalid in [('--bulk-game', '96'), ('--bt-game', '71'), ('--dscp-mark', '1'),
                        ('--ifc-auto', '2'), ('--ifc-auto', '1', '--wan-pse-port', '2'),
                        ('--ifc-auto', '1', '--wan-pse-port', '1', '--auto-demote', '1')]:
            run('sqm-apply', *invalid, success=False)
            assert qos.read_text().startswith('wred qdma=0')
        for cap, port, bank in [('999', '1', '0'), ('20001', '1', '0'),
                                ('1000', '2', '0'), ('1000', '1', '1')]:
            run('sqm-apply', '--wed-ch8-kbps', cap, '--dl-kbps', '20000',
                '--wan-pse-port', port, '--wan-bank', bank, success=False)
            assert (aux / 'shm').read_bytes() == memory and qos.read_text().startswith('wred qdma=0')
        for requested, cap in [('0', None), ('1', '1000'), ('1', '0'), ('1', '20000')]:
            automatic.write_text('0\n')
            initial = memory.copy()
            struct.pack_into('<4I', initial, 0xc6070, 15000, 7, 8, 9)
            (aux / 'shm').write_bytes(initial)
            cap_args = [] if cap is None else ['--wed-ch8-kbps', cap]
            bank = '0' if requested == '1' else '1'
            with subprocess.Popen([str(binary), 'sqm-apply', '--wan-pse-port', '1', '--ifc-auto', requested,
                                   '--wan-bank', bank, '--wan-chan', '2', '--lan-bank', '0', '--lan-chan', '0',
                                   '--dl-kbps', '20000', '--ul-kbps', '100000', '--bucket-kib', '256', *cap_args]) as proc:
                with (aux / 'shm').open('r+b', buffering=0) as shared:
                    deadline = time.monotonic() + 1
                    while time.monotonic() < deadline:
                        shared.seek(0xc6010)
                        if struct.unpack('<II', shared.read(8)) == (1, 1):
                            break
                        time.sleep(.005)
                    else:
                        raise AssertionError('SQM apply did not publish a new generation')
                    assert automatic.read_text() == '0\n'
                    shared.seek(0xc7000)
                    shared.write(struct.pack('<II', 1, 1))
                    assert proc.wait(timeout=2) == 0
            assert automatic.read_text() == requested + '\n'
            assert struct.unpack_from('<4I', (aux / 'shm').read_bytes(), 0xc6070) == (int(cap or 0), 7, 8, 9)
            down = 'chan qdma=0 ch=0 rate_kbps=20000 bucket_kib=50 mode=3\n'
            up = f'chan qdma={bank} ch=2 rate_kbps=100000 bucket_kib=256 mode=3\n'
            unrelated = f'chan qdma={1-int(bank)} ch=2 rate_kbps=100000 bucket_kib=64 mode=3\n'
            for lines, expected in [(down + up, (32, 256)), (up + down, (32, 256)),
                                    (down.replace('=50 ', '=32 '), (32, 0)),
                                    (down.replace('=20000 ', '=30000 '), (0, 0)),
                                    (up.replace('=256 ', '=127 '), (0, 64)), ('', (0, 0))]:
                qos.write_text(lines + unrelated)
                for command in ('snapshot', 'sqm-status'):
                    status = json.loads(run(command, '--json'))['sqm']
                    assert status['bucket_kib'] == 256
                    assert status['wed_ch8_kbps'] == int(cap or 0)
                    assert (status['dl_egress_bucket_kib'], status['ul_egress_bucket_kib']) == expected
        profile = ['sqm-apply', '--wan-bank', '0', '--wan-chan', '2', '--wan-pse-port', '1',
                   '--wan-chan-ov', '3', '--lan-bank', '0', '--lan-chan', '0']
        channels = ('wan_chan_override=3\nwred qdma=0 enabled=1\n'
                    'chan qdma=0 ch=0 rate_kbps=500000 bucket_kib=128 mode=3\n'
                    'weights qdma=0 ch=0 1 4 10 16 24 32 0 0\n'
                    'chan qdma=0 ch=2 rate_kbps=100000 bucket_kib=128 mode=3\n'
                    'weights qdma=0 ch=2 1 4 10 16 24 32 0 0\n')
        active = memory.copy()
        struct.pack_into('<4I', active, 0xc6000, 7, 8, 9, 10)
        struct.pack_into('<24I', active, 0xc6010, 41, 1, 100000, 500000, 95, 60, 70, 25, 128,
                         1, 3, 3000, 1, 1, 0, 0, 0, 15, 0, 3, 0, 0, 2, 1)
        struct.pack_into('<II', active, 0xc7000, 1, 41)
        shared = aux / 'shm'
        shared.write_bytes(active)
        automatic.write_text('0\n')
        qos.write_text(channels)
        observer.write_text('ready=1 active=1 isolated=0 arming=0 persistent=0 retryms=0\n')
        run(*profile, '--ifc-auto', '1', success=False)
        assert shared.read_bytes() == active and qos.read_text() == channels
        for generation, requested in [(42, 1), (43, 0)]:
            observer.write_text(f'ready=1 active=0 isolated=0 arming={1-requested} persistent=1 retryms=5000\n')
            with subprocess.Popen([str(binary), *profile, '--ifc-auto', str(requested),
                                   '--auto-demote', str(1-requested)]) as proc:
                deadline = time.monotonic() + 1
                while struct.unpack_from('<I', shared.read_bytes(), 0xc6010)[0] != generation:
                    assert time.monotonic() < deadline and proc.poll() is None
                    time.sleep(.005)
                struct.pack_into('<I', active, 0xc6010, generation)
                struct.pack_into('<I', active, 0xc6034, 1-requested)
                assert shared.read_bytes() == active and automatic.read_text() == '0\n'
                struct.pack_into('<I', active, 0xc7004, generation)
                with shared.open('r+b', buffering=0) as stream:
                    stream.seek(0xc7004)
                    stream.write(struct.pack('<I', generation))
                assert proc.wait(timeout=2) == 0
            assert automatic.read_text() == f'{requested}\n' and qos.read_text() == channels
        observer.unlink()
        for old, new in [('mode=3', 'mode=1'), ('1 4 10', '1 5 10'), ('enabled=1', 'enabled=0'),
                         ('bucket_kib=128', 'bucket_kib=64'), ('override=3', 'override=0'), ('ch=2', 'ch=0')]:
            shared.write_bytes(active)
            qos.write_text(channels.replace(old, new))
            with subprocess.Popen([str(binary), *profile, '--ifc-auto', '1']) as proc:
                deadline = time.monotonic() + 1
                while struct.unpack_from('<I', shared.read_bytes(), 0xc6014)[0]:
                    assert time.monotonic() < deadline and proc.poll() is None
                    time.sleep(.005)
                with shared.open('r+b', buffering=0) as stream:
                    stream.seek(0xc7000)
                    stream.write(struct.pack('<II', 0, 43))
                    while struct.unpack_from('<II', shared.read_bytes(), 0xc6010) != (44, 1):
                        assert time.monotonic() < deadline and proc.poll() is None
                        time.sleep(.005)
                    stream.seek(0xc7000)
                    stream.write(struct.pack('<II', 1, 44))
                assert proc.wait(timeout=2) == 0 and qos.read_text().startswith('wred 0 1')
        print('PASS: live CT mode switches, cancellation failure and six full reconfiguration paths')
        (aux / 'shm').write_bytes(memory)
        automatic.unlink()
        assert data['events'][0]['seq'] == 2 and data['events'][1]['seq'] == 1
        assert data['events'][0]['src_ip'] == '2001:db8::1'
        assert data['events'][1]['src_ip'] == '10.10.10.10'
        assert data['events'][0]['host'] == special.decode('latin1')
        assert data['events'][0]['dpi_cleared'] is True
        assert data['events'][0]['sni_decrypted'] is True
        assert data['rule_hits'][0]['host'] == special.decode('latin1')
        assert data['clients'][0]['risk_score'] == 70
        assert data['clients'][0]['port_scan_hits'] == 1
        assert data['alerts'][0]['type'] == 'PORT_SCAN'
        with (aux / 'shm').open('r+b') as file:
            file.seek(0x200 + 44)
            file.write(struct.pack('<I', 6))
            file.seek(0x58400)
            file.write(struct.pack('<4I', 0x20010db8, 0, 0, 1))
            file.seek(0x1000)
            file.write(struct.pack('<16I', 1, 10, 1, 0x80000000, 0x20010db8, 22, 20,
                                   0x20010db8, 8443, 22, 0, 0, 1, 0, 0, 2))
        ipv6 = json.loads(run('snapshot', '--json'))
        assert ipv6['clients'][0]['ip'] == ipv6['alerts'][0]['client_ip'] == '2001:db8::1'
        assert ipv6['alerts'][0]['sample_dst_ip'] == '2001:db8::2'
        (aux / 'shm').write_bytes(memory)
        assert len(json.loads(run('snapshot', '--limit', '1'))['events']) == 1
        assert not json.loads(run('snapshot', '--limit', '0'))['events']
        assert 'aux' in json.loads(run('status', '--json'))
        assert 'RUNNING' in run('status')
        rules = root / 'rules'
        rules.write_text('# watchlist\nsuffix high *.AuDiT.Test\nexact 1 login.audit.test\n'
                         'ip med 10.10.20.2/24\nport 3 8443\nip low 0.0.0.0/0\n')
        run('rules-load', str(rules))
        updated = (aux / 'shm').read_bytes()
        assert struct.unpack_from('<II', updated, 0x4f010) == (2, 5)
        assert struct.unpack_from('<8I88s', updated, 0x50000)[:4] == (1, 1, 3, 0)
        assert updated[0x50020:0x5002a] == b'audit.test'
        assert struct.unpack_from('<II', updated, 0x50000 + 240 + 16) == (0x0a0a1400, 0xffffff00)
        assert struct.unpack_from('<I', updated, 0x50000 + 360 + 12)[0] == 8443
        assert struct.unpack_from('<II', updated, 0x50000 + 480 + 16) == (0, 0)
        assert updated[0x50258:0x51e00] == bytes(0x51e00 - 0x50258)
        for invalid in ('port high 0', 'ip low 1.2.3.4/33', 'suffix high .', 'exact med ' + 'a' * 88,
                        'port 4 443', 'suffix high a extra', '\n'.join(['port low 80'] * 65)):
            rules.write_text(invalid)
            run('rules-load', str(rules), success=False)
            assert (aux / 'shm').read_bytes() == updated
        with (aux / 'shm').open('r+b') as file:
            file.seek(0x4f010)
            file.write(struct.pack('<I', 3))
        rules.write_text('')
        run('rules-load', str(rules))
        cleared = (aux / 'shm').read_bytes()
        assert struct.unpack_from('<II', cleared, 0x4f010) == (4, 0)
        assert cleared[0x50000:0x51e00] == bytes(7680)
        test_oaf(root, aux / 'shm', run)
        for args in [('snapshot', '--limit', '513'), ('start', '--dpi-mode', '3'),
                     ('start', '--port-scan', '256'), ('stop', '--json')]:
            run(*args, success=False)
        print('PASS: absent interface, JSON escaping/IPv6/rings/risk, rule encoding/generations/validation, options')


def test_oaf(root, shm, run):
    cfg, overlay, db, invalid = (root / path for path in ('custom.cfg', 'overlay.cfg', 'oaf.db', 'bad.db'))
    cfg.write_bytes(('#class 游戏 @game\r\n'
                     '7 示例:[tcp;;;a.test;;][tcp;;100-200;;;00:33|0f:ff][] @tag\r\n'
                     '7 示例:[tcp;;;a.test;;][udp;;200;;;10:ff][tcp;;;;/path;]\r\n').encode())
    result = json.loads(run('compile-db', str(cfg), str(db)))
    assert (result['cats'], result['apps'], result['rules'], result['skipped_rules']) == (1, 1, 3, 2)
    image = db.read_bytes()
    assert image[:4] == b'OAFD' and result['bytes'] == len(image)
    assert result['crc32'] == zlib.crc32(image[64:])
    overlay.write_text('#class 游戏\n7 示例:[tcp;;;a.test;;][tcp;;;*.b.test;;]\n'
                       '#class 其他\n8 新应用:[udp;100;200-201;;;]\n')
    loaded = json.loads(run('oaf-load', '--db', str(db), '--cfg', str(overlay)))
    assert (loaded['cats'], loaded['apps'], loaded['rules'], loaded['gen']) == (2, 2, 5, 2)
    assert loaded['has_db'] and loaded['has_cfg']
    with shm.open('r+b') as file:
        file.seek(0xC0000)
        file.write(struct.pack('<IHHIHH', 1, 0, 0, 1, 1, 1))
        file.seek(0xC2000)
        file.write(struct.pack('<4I', 1, 1, 2, 2))
        file.write(struct.pack('<I', 1))
        file.seek(0xC2090)
        file.write(struct.pack('<I', 1200))
        file.seek(0xC2190)
        file.write(struct.pack('<HHIII', 0, 0, 1, 1200, 0))
        file.seek(0xC2590)
        file.write(struct.pack('<IHHIIIHHII', 0x0a0a0a0a, 0, 0, 1, 1200, 0x0a0a0a0a, 65535, 65535, 1, 30))
    data = json.loads(run('snapshot'))
    assert data['events'][0]['app_id'] == 0
    assert data['events'][1]['app_name'] == '示例' and data['events'][1]['cat_name'] == '游戏'
    assert data['categories'][0]['bytes'] == 1200 and data['top_apps'][0]['name'] == '示例'
    assert data['sankey_edges'][0]['app_id'] == 7 and data['sankey_edges'][1]['app_idx'] == 65535
    original = shm.read_bytes()
    bad_bounds = bytearray(image)
    struct.pack_into('<I', bad_bounds, 48, 0xffffffff)
    bad_index = bytearray(image)
    struct.pack_into('<H', bad_index, 64 + 40 + 48, 1024)
    struct.pack_into('<I', bad_index, 12, zlib.crc32(bad_index[64:]))
    for bad in (image[:24], image[:-1] + bytes([image[-1] ^ 1]), bad_bounds, bad_index):
        invalid.write_bytes(bad)
        run('oaf-load', '--db', str(invalid), '--cfg', str(overlay), success=False)
        assert shm.read_bytes() == original
    cfg.write_text('broken config\n')
    run('compile-db', str(cfg), str(db), success=False)
    assert db.read_bytes() == image
    assert json.loads(run('oaf-clear'))['gen'] == 4
    stale = json.loads(run('snapshot'))
    assert not stale['oaf']['loaded'] and not stale['sankey_edges'] and stale['events'][1]['app_id'] == 0
    cfg.write_text('')
    empty = json.loads(run('oaf-load', '--db', str(root / 'missing.db'), '--cfg', str(cfg)))
    assert empty == dict(ok=True, has_db=False, has_cfg=False, cats=0, apps=0, rules=0, bytes=64, gen=6)
    print('PASS: OAF CRLF, continuation, overlay/dedup, CRC/bounds, UTF-8, stale generations and empty imports')


if __name__ == '__main__':
    main()
