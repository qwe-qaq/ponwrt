#!/usr/bin/env python3
"""Exercise the prepared Airoha TCP handoff with a simulated mailbox and QDMA."""
import argparse
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile


def section(source, start, end):
    begin = source.index(start)
    return source[begin:source.index(end, begin)]


def replay(rpc, lines):
    observer = section(rpc.read_text(), 'get_ifc_observer() {', 'get_sqm_status() {')
    awk = observer.split("awk '", 1)[1].split("' \"$file\"", 1)[0]
    for groups, row in enumerate(lines, 1):
        fields = row.split()
        assert all(re.fullmatch(r'[a-z]+=[0-9]+', field) for field in fields[-5:])
        keys = dict(field.split('=') for field in row.split())
        assert list(keys)[-5:] == ['handoffok', 'handofffail', 'handoffabort',
                                   'handofftimeout', 'handoffms']
        assert keys['handoffok'] == '1' and keys['handoffabort'] == str(2 * (groups - 1))
        result = subprocess.run(['awk', awk], input=row + '\n', text=True,
                                stdout=subprocess.PIPE, check=True)
        data = json.loads(result.stdout)
        assert data['tcp'] == data['bounded'] == data['qid'] == 1
        assert data['decision'] == 2 and data['kbps'] == 18000
        if groups == 1:
            assert 'second' not in data
        else:
            assert data['persistent'] == 1 and data['measured'] == 2
            assert data['second'] == dict(tcp=0, bounded=0, decision=1, kbps=2048, migrated=1, qid=3)
        print(f'LuCI awk replay passed for groups={groups}')


def run(source, rpc):
    eth = source.read_text()
    ppe = source.with_name('airoha_ppe.c').read_text()
    header = source.with_name('airoha_eth.h').read_text()
    registers = source.with_name('airoha_regs.h').read_text()
    with tempfile.TemporaryDirectory() as folder:
        path = Path(folder)
        (path / 'handoff_modes.h').write_text(
            section(header, 'enum tx_sched_mode {', '};') + '};\n' +
            ''.join(line for line in registers.splitlines(keepends=True)
                    if line.startswith(('#define REG_CHAN_QOS_MODE(', '#define CHAN_QOS_MODE_MASK('))))
        (path / 'handoff_functions.h').write_text(''.join([
            section(eth, '#define AIROHA_SQM_CNTR_TX_BASE', 'static void airoha_npu_sqm_cntr_set('),
            section(eth, 'int airoha_npu_sqm_chan_mode_get(', 'static int airoha_npu_sqm_disable_meters('),
            section(ppe, '#define IFC_V3 ', 'static bool ifc_reverse('),
            section(ppe, 'static bool ifc_current(', 'static int ifc_page('),
            section(ppe, 'static bool ifc_observe_only(', 'static int ifc_stop('),
            section(ppe, 'static bool ifc_status_valid(', 'DEFINE_SHOW_ATTRIBUTE(ifc_status)'),
        ]))
        binary = path / 'handoff'
        subprocess.run([os.environ.get('CC', 'cc'), '-std=gnu11', '-O1', '-Wall', '-Werror',
                        '-fsanitize=address,undefined', '-fno-sanitize-recover=all', '-I', folder,
                        str(Path(__file__).with_suffix('.c')), '-o', str(binary)], check=True)
        output = subprocess.check_output([str(binary)], text=True)
        single, dual, summary = output.splitlines()
        print(summary)
        replay(rpc, [single, dual])


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('source', type=Path, help='prepared drivers/net/ethernet/airoha/airoha_eth.c')
    parser.add_argument('--rpc', type=Path, default=Path(__file__).resolve().parents[8] /
                        'luci-app-airoha-npu/root/usr/libexec/rpcd/luci.airoha_npu')
    run(**vars(parser.parse_args()))
