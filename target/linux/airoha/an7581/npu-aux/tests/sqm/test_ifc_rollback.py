#!/usr/bin/env python3
"""Compile the prepared CT kernel's IFC functions against a faulting register bank."""
from pathlib import Path
import argparse
import os
import subprocess
import tempfile


def run(source):
    kernel = source.read_text()

    def section(start, end):
        begin = kernel.index(start)
        return kernel[begin:kernel.index(end, begin)]

    def function(signature):
        return section(signature, '\n}\n') + '\n}\n'

    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp)
        (path / 'ifc_types.h').write_text(section('#define IFC_V3 ', '/* A slot change revokes'))
        (path / 'ifc_functions.h').write_text(''.join([
            section('enum ifc_op {', 'static u32 __iomem *ifc_box'),
            function('static bool ifc_observe_only('),
            function('static bool ifc_status_valid('),
            function('static int ifc_status_show('),
            function('static bool ifc_needs_tcp_handoff('),
            function('static void ifc_publish('),
            function('static int ifc_stop('),
            function('static int ifc_disable_group('),
            section('static int ifc_install(struct airoha_ifc *ifc, bool down)\n{',
                    'DEFINE_DEBUGFS_ATTRIBUTE(ifc_control'),
            function('static int ifc_auto_set('),
            function('static int ifc_auto_get('),
            function('static bool ifc_reverse('),
            function('static bool ifc_same('),
            function('static bool ifc_same_key('),
            function('static bool ifc_nat_pair('),
            function('static int ifc_migration('),
            section('static bool ifc_tuple_pair(', 'static int ifc_disable_group('),
            section('static int ifc_replace(', 'static void ifc_tick('),
        ]))
        binary = path / 'rollback'
        subprocess.run([os.environ.get('CC', 'cc'), '-std=gnu11', '-O1', '-g', '-Wall', '-Werror',
                        '-fsanitize=address,undefined', '-fno-sanitize-recover=all', '-I', tmp,
                        str(Path(__file__).with_suffix('.c')), '-o', str(binary)], check=True)
        subprocess.run([str(binary)], check=True)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('source', type=Path, help='prepared drivers/net/ethernet/airoha/airoha_ppe.c')
    run(**vars(parser.parse_args()))
