#!/usr/bin/env python3
"""Verify CT production RX delivery without changing the retry controls."""
import argparse
import json
from pathlib import Path

from test_ifc_live import check, remote
from test_sqm_datagrams import wait_for_idle_game_table
from test_sqm_load import client_address, profile
from test_sqm_reversals import association
from test_tdma_retry_live import FIELDS, bound, direct


def production_counters():
    data = remote('test "$(devmem 0x8403f53c 32)" = 0x31595254 || exit 1; '
                  'for offset in 500 504 508 50c 510 514 518 51c; do devmem 0x8403f$offset 32; done')
    values = [int(word, 16) for word in data.split()]
    check(len(values) == len(FIELDS) + 2 and values[:2] == [2, 0xffffffff],
          'expected unlimited production retry suppression')
    return dict(zip(FIELDS, values[2:]))


def verify_production(sent, seen, delta):
    check(sent > 0 and len(seen) == sent and all(seen.get(seq) == 1 for seq in range(sent)),
          'missing, unexpected or duplicate UDP sequence')
    check(delta['inspected'] >= delta['eligible'] >= sent and delta['probes'] >= sent,
          'insufficient RX coverage')
    check(not delta['failures'] and delta['matches'] == delta['drops'], 'RX retry accounting')


def run(band, port, sink):
    before = profile()
    station = association(band)
    lan = client_address('en0')
    check(remote('cat ifc_auto preserve_ecn').split() == ['0', '0'], 'unexpected CT settings')
    initial = production_counters()
    if sink:
        sent, seen, mbps = direct(lan, port, sink)
    else:
        sent, seen, mbps = bound(lan, port, before[1])
    after = production_counters()
    delta = {key: (after[key] - initial[key]) & 0xffffffff for key in FIELDS}
    print(json.dumps(dict(port=port, band=band, path='direct' if sink else 'bound', mbps=mbps,
                          sent=sent, unique=len(seen), missing=sorted(set(range(sent)) - seen.keys()),
                          unexpected=sorted(seen.keys() - set(range(sent))),
                          copies={seq: count - 1 for seq, count in seen.items() if count > 1},
                          delta=delta)), flush=True)
    check(association(band) == station and client_address('en0') == lan, 'test station changed')
    wait_for_idle_game_table(before[1])
    check(profile() == before and mbps > 0, 'CT profile or load')
    verify_production(sent, seen, delta)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('band', choices=('2.4', '5'))
    parser.add_argument('port', type=int, choices=range(47600, 47680), metavar='47600..47679')
    parser.add_argument('--sink', type=Path, help='CT tdma_rx_sink binary for direct LAN reception')
    run(**vars(parser.parse_args()))
