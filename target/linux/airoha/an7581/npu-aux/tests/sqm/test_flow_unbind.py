#!/usr/bin/env python3
"""Verify CT wired UDP hardware teardown or exercise fresh default-table flows."""
import argparse
import json
import re
import time

from test_ifc_limit import neighbours
from test_ifc_live import check, remote, status
from test_ifc_policy import LAN, NAT, WAN, bindings


TABLE = 'ct_ifc_lifecycle'
PORT = 47789


def create_table(ports):
    sources = ', '.join(map(str, ports))
    command = f"""nft -f - <<'END'
create table inet {TABLE} {{
    flowtable lab {{
        hook ingress priority -1;
        devices = {{ lan1, lan4 }};
        flags offload;
        counter;
    }}
    chain lab_forward {{
        type filter hook forward priority -1;
        ct state established ct original ip saddr {LAN} ct original ip daddr {WAN} meta l4proto udp ct original proto-src {{ {sources} }} ct original proto-dst {PORT} counter flow add @lab
    }}
}}
END"""
    remote(command.replace('nft -f', 'nft -c -f'))
    remote(command)


def snapshot():
    return remote(f"""awk '$3 == "udp" && index($0, "src={LAN} dst={WAN} ") && index($0, " dport={PORT} ")' /proc/net/nf_conntrack &&
        awk '/ BND / && index($0, "{WAN}:{PORT}")' entries""").splitlines()


def udp_state(lines):
    rows = [line for line in lines if ' BND ' in line and re.search(r'\bib1=[67][0-9a-fA-F]{7}\b', line)]
    hardware = set()
    software = set()
    for line in lines:
        if 'OFFLOAD]' not in line or not re.search(r'\budp\s+17\b', line):
            continue
        legs = re.findall(r'\bsrc=(\S+) dst=(\S+) sport=(\d+) dport=(\d+)\b', line)
        if len(legs) != 2 or legs[0][:2] != (LAN, WAN) or legs[0][3] != str(PORT):
            continue
        local = int(legs[0][2])
        if legs[1][:3] != (WAN, NAT, str(PORT)):
            continue
        target = hardware if '[HW_OFFLOAD]' in line else software
        target.add((local, int(legs[1][3])))
    return rows, hardware, software


def verify_dump(table, text, targets):
    previous = -1
    size = 0
    missing = targets.copy()
    rows = text.splitlines(keepends=True)
    for number, line in enumerate(rows, 1):
        match = re.fullmatch(r'([0-9a-fA-F]{5}) (UNB|BND|FIN) ([1-9][0-9]*) 1\n', line)
        check(match, f'{table} malformed row {number}')
        slot, state, length = match.groups()
        index = int(slot, 16)
        check(index > previous, f'{table} duplicate or reversed slot {slot}')
        previous = index
        check(table != 'bind' or state == 'BND', f'bind unexpected state at {slot}')
        if state == 'BND':
            missing.discard(index)
        size += int(length) + 1
    check(size > 4096, f'{table} only {size} bytes')
    check(not missing, f'{table} missing {len(missing)} bound slots')
    return dict(rows=len(rows), bytes=size, targets=len(targets))


def check_dumps(targets):
    summary = r"""awk '{
        if ($1 !~ /^[0-9a-fA-F]+$/ || length($1) != 5 || $2 !~ /^(UNB|BND|FIN)$/) exit 1
        complete = ($0 ~ / ib1=[0-9a-f]+ ib2=[0-9a-f]+ packets=[0-9]+ bytes=[0-9]+$/)
        print $1, $2, length($0), (complete && length($(NF-3)) == 12 && length($(NF-2)) == 12)
    }' """
    return {table: verify_dump(table, remote(summary + table), targets) for table in ('entries', 'bind')}


def observe(phase, ports, mapping, slots=None):
    rows, hardware, software = udp_state(snapshot())
    pairs = [bindings(rows, port, mapping[index], PORT) if index in mapping else {}
             for index, port in enumerate(ports)]
    bound = list(map(len, pairs))
    if slots is not None:
        slots.clear()
        slots.update(int(row['slot'], 16) for pair in pairs for row in pair.values())
    expected = {(port, mapping.get(index)) for index, port in enumerate(ports)}
    hardware &= expected
    software &= expected
    target = 0 if phase == 'removed' else 2
    print(json.dumps(dict(phase=phase, hardware=len(hardware), bindings=sum(bound),
                          software_only=sorted(port for port, _ in software - hardware),
                          missing_hw=sorted(port for port, _ in expected - hardware) if target else [],
                          unexpected=[port for port, count in zip(ports, bound) if count != target])), flush=True)
    return len(hardware), sum(bound)


def exercise(phase, ports, slots=None):
    with neighbours(ports) as (mapping, replies, errors):
        deadline = time.monotonic() + 8
        while time.monotonic() < deadline:
            time.sleep(.4)
            check(not errors, errors)
            if min(replies) >= 50 and observe(phase, ports, mapping, slots) == (len(ports), 2 * len(ports)):
                return mapping
        raise RuntimeError(f'{phase} failed to bind both directions')


def run(fresh_batches=0, verify_dumps=False):
    check(not verify_dumps or fresh_batches > 0, '--verify-dumps requires --fresh-batches')
    state = status()
    check(state['ready'] and not any(state[key] for key in ('active', 'arming', 'isolated')), state)
    check(TABLE not in remote('nft list tables'), 'lab table already present')
    lines = snapshot()
    used = set(map(int, re.findall(r'\bsport=(\d+)', '\n'.join(lines))))
    if fresh_batches:
        used.update(map(int, re.findall(rf'{re.escape(LAN)}:(\d+)', '\n'.join(lines))))
        count = 50 * fresh_batches
        ports = [port for port in range(48000, 49000) if port not in used][:count]
        check(len(ports) == count, 'wait for previous UDP sessions to expire')
        slots = set() if verify_dumps else None
        for offset in range(0, count, 50):
            exercise(f'fresh{offset}', ports[offset:offset + 50], slots if offset == count - 50 else None)
        result = dict(passed=True, connections=count)
        if verify_dumps:
            check(len(slots) == 100, 'expected 100 distinct final batch slots')
            result['dumps'] = check_dumps(slots)
        print(json.dumps(result))
        return
    check(not any(' BND ' in line or 'OFFLOAD]' in line for line in lines), 'lab endpoint busy')
    ports = [port for port in range(48000, 49000) if port not in used][:80]
    check(len(ports) == 80, 'need 80 fresh ports')
    create_table(ports[:16])
    try:
        mapping = exercise('isolated', ports[:16])
        rule = remote(f'nft list chain inet {TABLE} lab_forward')
        check(re.search(r'counter packets [1-9]', rule), 'isolated table unused')
    finally:
        remote(f'nft delete table inet {TABLE}')
    deadline = time.monotonic() + 3
    while observe('removed', ports[:16], mapping) != (0, 0):
        check(time.monotonic() < deadline, 'PPE bindings survived flowtable removal')
        time.sleep(.2)
    exercise('default', ports[16:])
    print(json.dumps(dict(passed=True, retired=16, fresh=64)))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--fresh-batches', type=int, choices=range(1, 17), default=0,
                        help='test batches of 50 new UDP flows without modifying the flowtable')
    parser.add_argument('--verify-dumps', action='store_true',
                        help='check entries and bind after all --fresh-batches')
    run(**vars(parser.parse_args()))
