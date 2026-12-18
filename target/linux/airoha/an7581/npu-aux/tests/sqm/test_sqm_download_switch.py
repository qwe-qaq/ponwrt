"""Measure one CT download before, during and after an identified game."""
import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import nullcontext
import json
import time

from test_ifc_live import check, remote
from test_ifc_udp_policy import classify
from test_sqm_datagrams import inspect, probes, snapshot, wait_for_idle_game_table
from test_sqm_load import WAN, client_address, iperf, latency, profile, result, streams


def sample(dest, load, generation, game):
    state = snapshot(dest, load)
    sqm = state[0]
    check(sqm['active_gen'] == sqm['config_gen'] == generation and sqm['active'] and
          not sqm['meter_pending'] and not sqm['meter_prog_fail'] and not sqm['foe_rewrite_fail'], sqm)
    modes = ('game',) if game else ('idle', 'congestion')
    check(sqm['game_active'] == game and sqm['mode_name'] in modes, sqm['mode_name'])
    air = int(remote('cat /sys/module/nf_flow_table/parameters/wifi_ack_last_down_air'))
    print(json.dumps(dict(mode=sqm['mode_name'], air=air, rx=sqm['wan_rx_kbps'])), flush=True)
    lower, upper = (0, 144) if game else (144, 240)
    check(lower * 1024 < air <= upper * 1024, ('unexpected air budget', air))
    return state


def run(port, download_only=False):
    lan = client_address('en0')
    load, dest = port - 42000, port + 1000
    before = profile()
    wait_for_idle_game_table(before[1])
    opts = ['-p', str(load)]
    policy = nullcontext() if download_only else classify(port, 2124, 1, server=dest, lan=lan)
    with policy as confirm, iperf('-s', '-1', '-B', WAN+'%en4', *opts) as server:
        time.sleep(.3)
        with iperf('-c', WAN, '-B', lan+'%en0', '-t', '24', '-P', '4',
                   '--connect-timeout', '2500', '-R', *opts) as client:
            start = time.monotonic()

            def at(offset):
                time.sleep(max(0, start + offset - time.monotonic()))
                check(client.poll() is None, 'download stopped')

            at(4)
            initial = sample(dest, load, before[1], False)
            if download_only:
                at(9)
                during = sample(dest, load, before[1], False)
            else:
                at(6)
                with probes('en0', lan, port, dest, 0, service='default', interactive=True) as readings:
                    sent, replies, _, peers = readings
                    at(9)
                    during = sample(dest, load, before[1], True)
                    check(peers and inspect(lan, port, dest, peers[0], before[1], True, during), 'game path')
                    confirm()
                    at(13)
            at(20)
            final = sample(dest, load, before[1], False)
            with ThreadPoolExecutor(1) as reader:
                sending = reader.submit(result, server)
                report = result(client)
                back = sending.result()
    identities = []
    for state, meter in ((initial, 68), (during, 68 if download_only else 64), (final, 68)):
        pairs = streams(state[2], report, back, lan, load, True, 4, download_only=True, down_meter=meter)
        identities.append({src: (row['down']['slot'], row['down']['gen']) for src, row in pairs.items()})
        check(all(row['down']['channel'] == 9 for row in pairs.values()), 'wrong band')
    check(identities[0] == identities[1] == identities[2], 'binding changed')
    rates = [interval['sum']['bits_per_second']/1e6 for interval in report['intervals']]
    check(len(rates) >= 24, 'incomplete intervals')
    if download_only:
        speed = report['end']['sum_received']['bits_per_second']/1e6
        print(json.dumps(dict(port=port, mbps=round(speed, 3),
                              retransmits=back['end']['sum_sent'].get('retransmits'))), flush=True)
        check(speed >= 250, 'throughput missed')
        return
    record = dict(port=port, mbps=[round(sum(rates[first:last])/(last-first), 3)
                                   for first, last in ((0, 6), (7, 13), (18, 24))])
    for kind in ('udp', 'icmp'):
        begin = sent[kind][0]
        ids = [seq for seq, stamp in sent[kind].items() if stamp < begin + 6.5]
        samples = [(sent[kind][seq], replies[kind][seq]) for seq in ids if seq in replies[kind]]
        record[kind] = dict(sent=len(ids), lost=len(ids)-len(samples), ms=latency(samples, begin, begin+6.5))
    print(json.dumps(record), flush=True)
    check(all(129 <= record[kind]['sent'] <= 131 and not record[kind]['lost'] and
              record[kind]['ms']['p95'] < 10 for kind in ('udp', 'icmp')), 'game threshold missed')
    check(all(rate >= limit for rate, limit in zip(record['mbps'], (250, 150, 250))), 'throughput missed')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('port', type=int, choices=range(47600, 47680), metavar='47600..47679')
    parser.add_argument('--download-only', action='store_true', help='keep all four flows in download mode')
    args = parser.parse_args()
    run(args.port, args.download_only)
