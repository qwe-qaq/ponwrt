#!/usr/bin/env python3
"""Run the prepared PPE bind path against synthetic Ethernet and WED frames."""
import argparse
import os
from pathlib import Path
import subprocess
import tempfile


def run(source):
    kernel = source.read_text()
    header = source.with_name('airoha_eth.h').read_text()
    offload = (source.parents[4] / 'include/linux/soc/airoha/airoha_offload.h').read_text()
    start = kernel.index('static bool airoha_ppe_skb_l4_key(')
    end = kernel.index('static int\nairoha_ppe_foe_l2_flow_commit_entry', start)
    debug = source.with_name('airoha_ppe_debugfs.c').read_text()
    eth = source.with_name('airoha_eth.c').read_text()
    reason = 'reason = FIELD_GET(AIROHA_RXD4_PPE_CPU_REASON, msg1);'
    rx = eth.index(reason) + len(reason)
    tcp_flags = header.index('#define AIROHA_RX_REASON_TCP_FLAGS')
    delivery = eth.index('if (bypass_gro)', rx)
    ipv4 = (source.parents[4] / 'net/netfilter/nf_flow_table_ip.c').read_text()
    priority = ipv4.index('if (flow->priority)')
    retire = kernel.index('static u32 *airoha_ppe_l4_data(')
    check = kernel.index('static void airoha_ppe_check_skb_internal(')
    with tempfile.TemporaryDirectory() as folder:
        path = Path(folder)
        reasons = offload.index('PPE_CPU_REASON_UN_HIT')
        types = header.index('PPE_PKT_TYPE_IPV4_HNAPT =')
        (path / 'layout.h').write_text(
            header[tcp_flags:header.index('\n', tcp_flags) + 1]
            + offload[offload.rindex('enum {', 0, reasons):offload.index('};', reasons) + 2]
            + header[header.rindex('enum {', 0, types):header.index('};', types) + 2]
            + header[header.index('struct airoha_foe_mac_info_common {'):
                     header.index('#define AIROHA_FOE_IB1_UNBIND_PREBIND')]
            + header[header.index('struct airoha_foe_bridge {'):header.index('static_assert(offsetof(struct airoha_foe_entry')])
        hash_start = kernel.index('static u32 airoha_ppe_foe_get_entry_hash(')
        compare = kernel.index('static bool airoha_ppe_foe_same_key(')
        (path / 'keys.h').write_text(kernel[hash_start:kernel.index('\n}', hash_start) + 2]
            + kernel[compare:kernel.index('static int airoha_ppe_foe_commit_sram_entry(', compare)])
        (path / 'rx.h').write_text(eth[rx:eth.index('done++;', rx)]
                                   + eth[delivery:eth.index('q->skb = NULL;', delivery)])
        (path / 'priority.h').write_text(ipv4[priority:ipv4.index('if (flow_table->flags', priority)])
        (path / 'bind.h').write_text(kernel[retire:kernel.index('static void airoha_ppe_verify_migration(', retire)]
            + kernel[start:end] + kernel[check:kernel.index('static void airoha_ppe_check_skb_reason(', check)] + debug[
            debug.index('static ssize_t preserve_ecn_write('):
            debug.index('static const struct file_operations preserve_ecn_fops')])
        binary = path / 'bind'
        subprocess.run([os.environ.get('CC', 'cc'), '-std=gnu11', '-O1', '-Wall', '-Werror',
                        '-fsanitize=address,undefined', '-fno-sanitize-recover=all', '-I', folder,
                        str(Path(__file__).with_suffix('.c')), '-o', str(binary)], check=True)
        subprocess.run([str(binary)], check=True)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('source', type=Path, help='prepared airoha_ppe.c')
    run(**vars(parser.parse_args()))
