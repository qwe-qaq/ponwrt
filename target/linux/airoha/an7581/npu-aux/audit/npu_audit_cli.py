#!/usr/bin/env python3
"""Zero-dependency CLI for the AN7581 pure-NPU multi-core traffic behavior auditor."""

import argparse
import ipaddress
import json
import struct
import subprocess
import sys
import time
from pathlib import Path

NPU_AUDIT_MAGIC = 0x4E505541
NPU_AUDIT_ABI_VERSION = 4

OFF_HDR = 0x00000
OFF_LOCK = 0x00040
OFF_STATS = 0x00050
OFF_RINGS = 0x00100
OFF_CLIENTS = 0x00200
OFF_ALERTS = 0x01000
OFF_L7 = 0x04000
OFF_CORE6 = 0x4F000
OFF_RULES = 0x50000
OFF_RULE_HITS = 0x54000
OFF_RISK = 0x58000
OFF_CLIENT_V6 = 0x58400
OFF_OAF_DB = 0x60000
OFF_EVENT_CLASS = 0xC0000
OFF_OAF_TELEM = 0xC2000

MAX_CLIENTS = 64
ALERT_CAP = 128
L7_CAP = 512
RULE_CAP = 64
RULE_HIT_CAP = 128

HDR_FMT = '<16I'
LOCK_FMT = '<4I'
STATS_FMT = '<24I4I4I4I4I4I'
RINGS_FMT = '<16I'
CLIENT_FMT = '<12I'
ALERT_FMT = '<10I6I'
L7_FMT_V2 = '<IIHHBBBBHBBI4I4IHHHH96s'
L7_FMT = '<IIHHBBBBHBBI4I4IHHHH80s16s'
CORE6_FMT = '<16I'
RULE_FMT = '<4I4I88s'
RULE_HIT_FMT = '<8I80s'

L7_NAMES = {
    0: 'NONE',
    1: 'TLS_SNI',
    2: 'HTTP_HOST',
    3: 'DNS_QUERY',
    4: 'QUIC_INIT',
    5: 'SAMPLE',
    6: 'QUIC_SNI',
}

ALERT_NAMES = {
    1: 'PORT_SCAN',
    2: 'HIGH_FANOUT',
    3: 'FLOW_FLOOD',
}

STATE_NAMES = {
    0: 'OFF',
    1: 'INIT',
    2: 'RUNNING',
    3: 'STOPPED',
    4: 'ERROR',
}

PROTO_NAMES = {6: 'TCP', 17: 'UDP', 1: 'ICMP', 58: 'ICMPv6'}


def ip_str(ip_ver, words):
    if ip_ver == 6:
        raw = struct.pack('>4I', *words)
        return str(ipaddress.IPv6Address(raw))
    return str(ipaddress.IPv4Address(words[0]))


def v4_str(word):
    return str(ipaddress.IPv4Address(word))


class Target:
    def __init__(self, host, local=False):
        self.host = host
        self.local = local

    def run(self, cmd, input_bytes=None):
        if self.local:
            return subprocess.run(
                ['sh', '-c', cmd], input=input_bytes, check=True, capture_output=True
            ).stdout
        return subprocess.run(
            ['ssh', f'root@{self.host}', cmd],
            input=input_bytes,
            check=True,
            capture_output=True,
        ).stdout

    def read_shm(self, size=0x58800):
        blocks = (size + 4095) // 4096
        return self.run(
            f'dd if=/sys/kernel/debug/airoha_npu_aux/shm bs=4096 count={blocks} 2>/dev/null'
        )

    def write_shm(self, offset, data):
        if offset % 4 or len(data) % 4:
            raise ValueError('SHM control writes must be aligned to 32-bit words')
        return self.run(
            f'dd of=/sys/kernel/debug/airoha_npu_aux/shm bs=4 seek={offset // 4} conv=notrunc 2>/dev/null',
            input_bytes=data,
        )


def encode_rules(entries):
    if not isinstance(entries, list) or len(entries) > RULE_CAP:
        raise ValueError('Watchlist must be a JSON array of at most 64 rules')
    kinds = {'DOMAIN_SUFFIX': 1, 'DOMAIN_EXACT': 2, 'DST_IP': 3, 'DST_PORT': 4}
    severities = {'LOW': 1, 'MED': 2, 'HIGH': 3}
    records = []
    for entry in entries:
        kind = kinds[entry['type'].upper()]
        severity = severities[entry.get('severity', 'MED').upper()]
        domain = entry.get('domain', '').encode('ascii')
        if len(domain) > 87 or b'\0' in domain:
            raise ValueError('Rule domain must contain at most 87 ASCII bytes without NUL')
        if kind in (1, 2) and not domain.lstrip(b'*.'):
            raise ValueError('Domain rules require a domain')
        port = int(entry.get('port', 0))
        if not 0 <= port <= 65535:
            raise ValueError('Port must be in 0..65535')
        network = ipaddress.IPv4Network(entry.get('cidr', '0.0.0.0/32'), strict=False)
        records.append(struct.pack(RULE_FMT, int(entry.get('enabled', True)), kind, severity,
                                   port, int(network.network_address), int(network.netmask), 0, 0, domain))
    return b''.join(records).ljust(RULE_CAP * 120, b'\0')


def load_rules(tgt, path):
    entries = json.loads(path.read_text())
    table = encode_rules(entries)
    current = decode_shm(tgt.read_shm())
    if current['hdr']['magic'] != NPU_AUDIT_MAGIC or current['hdr']['version'] not in (2, 3, NPU_AUDIT_ABI_VERSION):
        raise ValueError('Rule loading requires a running ABI v2/v3 auditor')
    generation = (current['core6']['rules_gen'] + 1) | 1
    tgt.write_shm(OFF_CORE6 + 16, struct.pack('<II', generation & 0xffffffff, 0))
    tgt.write_shm(OFF_RULES, table)
    tgt.write_shm(OFF_CORE6 + 20, struct.pack('<I', len(entries)))
    tgt.write_shm(OFF_CORE6 + 16, struct.pack('<I', (generation + 1) & 0xffffffff))


def cmd_rules(tgt, args):
    if args.file:
        load_rules(tgt, Path(args.file))
    print(json.dumps(decode_shm(tgt.read_shm())['rules'], indent=2))


def cmd_hits(tgt, _args):
    print(json.dumps(decode_shm(tgt.read_shm())['rule_hits'], indent=2))


def decode_shm(buf):
    hdr_fields = struct.unpack_from(HDR_FMT, buf, OFF_HDR)
    hdr = dict(
        zip(
            [
                'magic', 'version', 'ctrl_flags', 'max_sample_pkts',
                'port_scan_thresh', 'fanout_thresh', 'flow_flood_thresh', 'window_ms',
                'core4_state', 'core5_state', 'core4_heartbeat', 'core5_heartbeat',
                'core4_scans', 'core5_polls', 'core4_error', 'core5_error',
            ],
            hdr_fields,
        )
    )
    lock_fields = struct.unpack_from(LOCK_FMT, buf, OFF_LOCK)
    lock = dict(zip(['arm_want', 'npu_want', 'turn', 'npu_active'], lock_fields))

    st_raw = struct.unpack_from(STATS_FMT, buf, OFF_STATS)
    stats = dict(
        zip(
            [
                'rx16_pkts', 'rx16_crsn_dpi', 'rx16_other', 'rx16_drops',
                'dpi_clears_ok', 'dpi_clears_sram', 'dpi_clears_dram', 'dpi_clear_busy',
                'l7_tls', 'l7_http', 'l7_dns', 'l7_quic', 'l7_other',
                'rx16_q0_dma', 'rx16_q0_cpu', 'rx16_q1_dma', 'rx16_q1_cpu',
                'foe_bound_total', 'foe_v4_bound', 'foe_v6_bound', 'foe_dpi_marked',
                'active_clients', 'alerts_total', 'foe_tb_base',
            ],
            st_raw[:24],
        )
    )
    stats['gdm_rx_pkts'] = list(st_raw[24:28])
    stats['gdm_tx_pkts'] = list(st_raw[28:32])
    stats['gdm_rx_bytes'] = list(st_raw[32:36])
    stats['gdm_tx_bytes'] = list(st_raw[36:40])
    stats['uptime_ms'] = st_raw[40]

    r_raw = struct.unpack_from(RINGS_FMT, buf, OFF_RINGS)
    rings = dict(
        zip(
            [
                'l7_write_idx', 'l7_read_idx', 'l7_capacity', 'l7_overflow',
                'alert_write_idx', 'alert_read_idx', 'alert_capacity', 'alert_overflow',
                'client_count', 'client_capacity', 'client_generation',
                'rule_hit_write_idx', 'rule_hit_read_idx', 'rule_hit_capacity',
                'rule_hit_overflow', 'reserved0',
            ],
            r_raw,
        )
    )

    c6f = struct.unpack_from(CORE6_FMT, buf, OFF_CORE6) if len(buf) >= OFF_CORE6 + 64 else (0,) * 16
    c6 = dict(zip(['core6_state', 'core6_heartbeat', 'core6_loops', 'core6_error',
                   'rules_gen', 'rules_active', 'l7_cursor', 'alert_cursor',
                   'last_decay_ms', 'rule_hits_total'], c6f[:10]))
    risk = struct.unpack_from('<64B256H64I', buf, OFF_RISK) if len(buf) >= OFF_RISK + 832 else (0,) * 384

    clients = []
    ccount = min(rings['client_count'], MAX_CLIENTS)
    for i in range(ccount):
        cf = struct.unpack_from(CLIENT_FMT, buf, OFF_CLIENTS + i * 48)
        if cf[0] == 0:
            continue
        clients.append(
            {
                'ip': ip_str(6, struct.unpack_from('<4I', buf, OFF_CLIENT_V6 + i * 16))
                      if cf[11] == 6 and len(buf) >= OFF_CLIENT_V6 + (i + 1) * 16 else v4_str(cf[0]),
                'active_flows': cf[1],
                'new_flows_win': cf[2],
                'uniq_dports': cf[3],
                'uniq_dips': cf[4],
                'last_seen_ms': cf[5],
                'window_start_ms': cf[6],
                'alert_mask': cf[7],
                'risk_score': risk[i],
                'port_scan': risk[64 + i],
                'high_fanout': risk[128 + i],
                'flow_flood': risk[192 + i],
                'watch_hits': risk[256 + i],
            }
        )

    alerts = []
    if len(buf) >= OFF_ALERTS + ALERT_CAP * 64:
        aw = rings['alert_write_idx']
        start_a = max(0, aw - ALERT_CAP)
        for idx in range(start_a, aw):
            af = struct.unpack_from(ALERT_FMT, buf, OFF_ALERTS + (idx % ALERT_CAP) * 64)
            if af[0] == 0:
                continue
            alerts.append(
                {
                    'seq': af[0],
                    'ts_ms': af[1],
                    'type': ALERT_NAMES.get(af[2], f'UNKNOWN({af[2]})'),
                    'client_ip': ip_str(6, (af[4], *af[10:13])) if af[3] & 0x80000000 else v4_str(af[4]),
                    'metric': af[5],
                    'threshold': af[6],
                    'sample_dst': f'[{ip_str(6, (af[7], *af[13:16]))}]:{af[8]}'
                                  if af[3] & 0x80000000 else f'{v4_str(af[7])}:{af[8]}',
                    'active_flows': af[9],
                }
            )

    events = []
    if len(buf) >= OFF_L7 + L7_CAP * 160:
        lw = rings['l7_write_idx']
        start_l = max(0, lw - L7_CAP)
        for idx in range(start_l, lw):
            abi_v3 = hdr['version'] >= 3
            ef = struct.unpack_from(L7_FMT if abi_v3 else L7_FMT_V2, buf, OFF_L7 + (idx % L7_CAP) * 160)
            if ef[0] != idx + 1:
                continue
            ip_ver = ef[9]
            host_len = min(ef[23], len(ef[24]))
            payload_len = (ef[11] >> 8) & 31 if abi_v3 else 0
            if payload_len > 16:
                payload_len = 0
            host = ef[24][:host_len].split(b'\x00', 1)[0].decode('ascii', 'replace')
            events.append(
                {
                    'seq': ef[0],
                    'ts_ms': ef[1],
                    'qdma': ef[2],
                    'foe_hash': ef[3],
                    'crsn': ef[4],
                    'sport': ef[5],
                    'proto': PROTO_NAMES.get(ef[6], str(ef[6])),
                    'l7': L7_NAMES.get(ef[7], f'L7({ef[7]})'),
                    'pkt_len': ef[8],
                    'ip_ver': ip_ver,
                    'dpi_cleared': ef[10],
                    'flags': ef[11],
                    'src_ip': ip_str(ip_ver, ef[12:16]),
                    'dst_ip': ip_str(ip_ver, ef[16:20]),
                    'src_port': ef[20],
                    'dst_port': ef[21],
                    'aux': ef[22],
                    'host': host,
                    'payload_head_len': payload_len,
                    'payload_head': ef[25][:payload_len].hex() if abi_v3 else '',
                }
            )

    rules = []
    if len(buf) >= OFF_RULES + RULE_CAP * 120:
        for i in range(min(RULE_CAP, c6['rules_active'])):
            rf = struct.unpack_from(RULE_FMT, buf, OFF_RULES + i * 120)
            rules.append({'index': i, 'enabled': rf[0], 'type': rf[1], 'severity': rf[2],
                          'port': rf[3], 'ip': v4_str(rf[4]), 'mask': v4_str(rf[5]),
                          'match_count': rf[6], 'domain': rf[8].split(b'\0', 1)[0].decode('ascii', 'replace')})
    hits = []
    if len(buf) >= OFF_RULE_HITS + RULE_HIT_CAP * 112:
        hw = r_raw[11]
        for idx in range(max(0, hw - RULE_HIT_CAP), hw):
            hf = struct.unpack_from(RULE_HIT_FMT, buf, OFF_RULE_HITS + (idx % RULE_HIT_CAP) * 112)
            if hf[0]:
                hits.append({'seq': hf[0], 'ts_ms': hf[1], 'rule_idx': hf[2], 'severity': hf[3],
                             'client_ip': v4_str(hf[4]), 'event_seq': hf[5], 'dst_ip': v4_str(hf[6]),
                             'dst_port': hf[7], 'host': hf[8].split(b'\0', 1)[0].decode('ascii', 'replace')})
    return {
        'hdr': hdr,
        'lock': lock,
        'stats': stats,
        'rings': rings,
        'clients': clients,
        'alerts': alerts,
        'events': events,
        'core6': c6,
        'rules': rules,
        'rule_hits': hits,
        'risk': {'score': list(risk[:64]), 'port_scan': list(risk[64:128]), 'high_fanout': list(risk[128:192]),
                 'flow_flood': list(risk[192:256]), 'watch_hits': list(risk[256:320]), 'last_ms': list(risk[320:384])},
    }


def cmd_start(tgt, args):
    payload = Path(args.binary).read_bytes()
    # Ensure stopped before reloading payload
    tgt.run(
        'echo 0 > /sys/kernel/debug/ppe/audit_dpi_mode; '
        'echo "stop 4" > /sys/kernel/debug/airoha_npu_aux/ctrl; '
        'echo "stop 5" > /sys/kernel/debug/airoha_npu_aux/ctrl; '
        'echo "stop 6" > /sys/kernel/debug/airoha_npu_aux/ctrl'
    )
    time.sleep(0.1)
    tgt.run('cat > /sys/kernel/debug/airoha_npu_aux/payload', input_bytes=payload)
    # Start Core 5 first (with arg=1 to reset SHM cleanly), then Core 4/Core 6, then enable PPE DPI mode
    core4_arg = (args.port_scan_thresh & 0xFF) | ((args.fanout_thresh & 0xFF) << 8)
    tgt.run(f'echo "run 5 84420000 1" > /sys/kernel/debug/airoha_npu_aux/ctrl')
    time.sleep(0.15)
    tgt.run(f'echo "run 4 84420000 {core4_arg:x}" > /sys/kernel/debug/airoha_npu_aux/ctrl')
    tgt.run('echo "run 6 84420000 0" > /sys/kernel/debug/airoha_npu_aux/ctrl')
    time.sleep(0.1)
    tgt.run(f'echo {args.dpi_mode} > /sys/kernel/debug/ppe/audit_dpi_mode')
    time.sleep(0.15)
    if args.rules:
        load_rules(tgt, Path(args.rules))
    d = decode_shm(tgt.read_shm())
    print(
        f"Started: magic=0x{d['hdr']['magic']:08x} "
        f"core4={STATE_NAMES.get(d['hdr']['core4_state'])} "
        f"core5={STATE_NAMES.get(d['hdr']['core5_state'])} "
        f"core6={STATE_NAMES.get(d['core6']['core6_state'])} "
        f"dpi_mode={args.dpi_mode} foe_base=0x{d['stats']['foe_tb_base']:08x}"
    )


def cmd_stop(tgt, _args):
    tgt.run(
        'echo 0 > /sys/kernel/debug/ppe/audit_dpi_mode; '
        'echo "stop 5" > /sys/kernel/debug/airoha_npu_aux/ctrl; '
        'echo "stop 4" > /sys/kernel/debug/airoha_npu_aux/ctrl; '
        'echo "stop 6" > /sys/kernel/debug/airoha_npu_aux/ctrl'
    )
    time.sleep(0.15)
    d = decode_shm(tgt.read_shm())
    print(
        f"Stopped: core4={STATE_NAMES.get(d['hdr']['core4_state'])} "
        f"core5={STATE_NAMES.get(d['hdr']['core5_state'])} core6={STATE_NAMES.get(d['core6']['core6_state'])} "
        f"rx16_dpi={d['stats']['rx16_crsn_dpi']} dpi_clears={d['stats']['dpi_clears_ok']} "
        f"alerts={d['stats']['alerts_total']}"
    )


def cmd_status(tgt, args):
    d = decode_shm(tgt.read_shm())
    dpi_mode = tgt.run('cat /sys/kernel/debug/ppe/audit_dpi_mode').decode().strip()
    if args.json:
        d['dpi_mode'] = int(dpi_mode)
        print(json.dumps(d, indent=2))
        return
    h, s, r, lk = d['hdr'], d['stats'], d['rings'], d['lock']
    print(
        f"NPU Audit v{h['version']} (magic=0x{h['magic']:08x}) dpi_mode={dpi_mode} "
        f"sram_lock(active={lk['npu_active']} arm={lk['arm_want']} npu={lk['npu_want']})"
    )
    print(
        f"  Core 4: {STATE_NAMES.get(h['core4_state'], h['core4_state'])} "
        f"hb={h['core4_heartbeat']}ms scans={h['core4_scans']} err={h['core4_error']} "
        f"bound={s['foe_bound_total']} (v4={s['foe_v4_bound']} v6={s['foe_v6_bound']} dpi={s['foe_dpi_marked']}) "
        f"clients={s['active_clients']} alerts={s['alerts_total']}"
    )
    print(
        f"  Core 5: {STATE_NAMES.get(h['core5_state'], h['core5_state'])} "
        f"hb={h['core5_heartbeat']}ms polls={h['core5_polls']} err={h['core5_error']} "
        f"rx16_pkts={s['rx16_pkts']} crsn_dpi={s['rx16_crsn_dpi']} other={s['rx16_other']}"
    )
    c6 = d['core6']
    print(f"  Core 6: {STATE_NAMES.get(c6['core6_state'], c6['core6_state'])} "
          f"hb={c6['core6_heartbeat']}ms loops={c6['core6_loops']} err={c6['core6_error']} "
          f"rules={c6['rules_active']} hits={c6['rule_hits_total']}")
    print(
        f"  DPI Clears: ok={s['dpi_clears_ok']} (sram={s['dpi_clears_sram']} dram={s['dpi_clears_dram']} busy={s['dpi_clear_busy']}) "
        f"L7: tls={s['l7_tls']} http={s['l7_http']} dns={s['l7_dns']} quic={s['l7_quic']} other={s['l7_other']}"
    )
    print(
        f"  Rings: Q0(dma={s['rx16_q0_dma']} cpu={s['rx16_q0_cpu']}) "
        f"Q1(dma={s['rx16_q1_dma']} cpu={s['rx16_q1_cpu']}) "
        f"l7_w={r['l7_write_idx']} alert_w={r['alert_write_idx']}"
    )
    for g in range(4):
        if s['gdm_rx_pkts'][g] or s['gdm_tx_pkts'][g]:
            print(
                f"  GDM{g + 1}: rx={s['gdm_rx_pkts'][g]} pkts ({s['gdm_rx_bytes'][g]} B) "
                f"tx={s['gdm_tx_pkts'][g]} pkts ({s['gdm_tx_bytes'][g]} B)"
            )


def format_event(ev):
    host = ev['host'] or '-'
    return (
        f"[#{ev['seq']:4d} {ev['ts_ms']:7d}ms Q{ev['qdma']} foe=0x{ev['foe_hash']:04x} clr={ev['dpi_cleared']}] "
        f"{ev['l7']:9s} {ev['proto']:4s} {ev['src_ip']}:{ev['src_port']} -> "
        f"{ev['dst_ip']}:{ev['dst_port']} len={ev['pkt_len']} host={host}"
    )


def format_alert(al):
    return (
        f"[ALERT #{al['seq']:3d} {al['ts_ms']:7d}ms] {al['type']:11s} "
        f"client={al['client_ip']} metric={al['metric']}>={al['threshold']} "
        f"active_flows={al['active_flows']} sample={al['sample_dst']}"
    )


def cmd_watch(tgt, args):
    last_l7 = 0
    last_al = 0
    end_time = time.time() + args.duration if args.duration else None
    try:
        while True:
            d = decode_shm(tgt.read_shm())
            for al in d['alerts']:
                if al['seq'] > last_al:
                    print(format_alert(al), flush=True)
                    last_al = al['seq']
            for ev in d['events']:
                if ev['seq'] > last_l7:
                    print(format_event(ev), flush=True)
                    last_l7 = ev['seq']
            if end_time and time.time() >= end_time:
                break
            time.sleep(args.interval)
    except KeyboardInterrupt:
        pass


def cmd_alerts(tgt, args):
    d = decode_shm(tgt.read_shm())
    if args.json:
        print(json.dumps(d['alerts'], indent=2))
        return
    if not d['alerts']:
        print('No alerts recorded.')
        return
    for al in d['alerts']:
        print(format_alert(al))


def cmd_clients(tgt, args):
    d = decode_shm(tgt.read_shm())
    if args.json:
        print(json.dumps(d['clients'], indent=2))
        return
    print(f"{'Client IP':16s} {'Active':>6s} {'NewWin':>6s} {'Ports':>6s} {'DstIPs':>6s} {'Alerts':>8s} {'Risk':>4s} {'Watch':>5s}")
    for c in sorted(d['clients'], key=lambda x: (-x['active_flows'], x['ip'])):
        print(
            f"{c['ip']:16s} {c['active_flows']:6d} {c['new_flows_win']:6d} "
            f"{c['uniq_dports']:6d} {c['uniq_dips']:6d} {c['alert_mask']:#8x} {c['risk_score']:4d} {c['watch_hits']:5d}"
        )


def cmd_events(tgt, args):
    d = decode_shm(tgt.read_shm())
    if args.json:
        print(json.dumps(d['events'], indent=2))
        return
    for ev in d['events']:
        print(format_event(ev))


def main():
    p = argparse.ArgumentParser(description='AN7581 Pure-NPU Traffic Behavior Auditor CLI')
    p.add_argument('--host', default='10.10.10.1', help='Router SSH host')
    p.add_argument('--local', action='store_true', help='Run locally on the router')
    sub = p.add_subparsers(dest='cmd', required=True)

    ps = sub.add_parser('start', help='Load payload, start Core 4/5/6, enable PPE DPI')
    ps.add_argument('binary', help='Path to npu_audit.bin')
    ps.add_argument('--dpi-mode', type=int, default=1, choices=[1, 2],
                    help='PPE DPI mode: 1=L7 ports (53/80/443/8080/8443), 2=all bound L4 flows')
    ps.add_argument('--port-scan-thresh', type=int, default=20)
    ps.add_argument('--fanout-thresh', type=int, default=30)
    ps.add_argument('--rules', help='JSON watchlist loaded after cores start')

    sub.add_parser('stop', help='Disable PPE DPI and stop Core 4/5/6')

    pst = sub.add_parser('status', help='Show Core 4/5/6 status, counters, and GDM MIB')
    pst.add_argument('--json', action='store_true')

    pw = sub.add_parser('watch', help='Stream L7 events and anomaly alerts')
    pw.add_argument('--interval', type=float, default=0.5)
    pw.add_argument('--duration', type=float, default=0.0)

    pa = sub.add_parser('alerts', help='Show recorded anomaly alerts')
    pa.add_argument('--json', action='store_true')

    pc = sub.add_parser('clients', help='Show active LAN client behavior table')
    pc.add_argument('--json', action='store_true')

    pe = sub.add_parser('events', help='Dump current L7 event ring')
    pe.add_argument('--json', action='store_true')

    pr = sub.add_parser('rules', help='Show watchlist, or load a JSON watchlist')
    pr.add_argument('file', nargs='?')
    sub.add_parser('hits', help='Show watchlist rule hits')

    args = p.parse_args()
    tgt = Target(args.host, local=args.local)
    {
        'start': cmd_start,
        'stop': cmd_stop,
        'status': cmd_status,
        'watch': cmd_watch,
        'alerts': cmd_alerts,
        'clients': cmd_clients,
        'events': cmd_events,
        'rules': cmd_rules,
        'hits': cmd_hits,
    }[args.cmd](tgt, args)


if __name__ == '__main__':
    main()
