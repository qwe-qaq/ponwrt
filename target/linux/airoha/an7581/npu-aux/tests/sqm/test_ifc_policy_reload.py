#!/usr/bin/env python3
"""Exercise the prepared IFC scheduler using the rollback suite's register bank."""
import argparse
import os
from pathlib import Path
import subprocess
import tempfile


def run(source):
    kernel = source.read_text()
    fixture = Path(__file__).with_name('test_ifc_rollback.c').read_text()

    def section(start, end):
        begin = kernel.index(start)
        return kernel[begin:kernel.index(end, begin)]

    def function(signature):
        return section(signature, '\n}\n') + '\n}\n'

    with tempfile.TemporaryDirectory() as folder:
        path = Path(folder)
        (path / 'ifc_types.h').write_text(section('#define IFC_V3 ', '/* A slot change revokes'))
        (path / 'bank.h').write_text(
            fixture[:fixture.index('static int candidate_result;')].replace(
                'bool hw_initialized;', 'bool hw_initialized; struct slot slots[5];').replace(
                'struct airoha_ppe {', 'struct slot { u32 owner, generation; };\nstruct airoha_ppe {') +
            fixture[fixture.index('static u32 *ifc_box('):fixture.index('struct seq_file {')])
        (path / 'reset.h').write_text(fixture[fixture.index('static void reset('):
                                             fixture.index('static void begin(')])
        (path / 'scheduler.h').write_text(''.join([
            section('enum ifc_op {', 'static u32 __iomem *ifc_box'),
            section('static bool ifc_reverse(', '/* Match a complete set'),
            function('static bool ifc_current('), function('static bool ifc_needs_tcp_handoff('),
            function('static void ifc_publish('),
            section('static int ifc_stop(', 'static void ifc_tick('),
            section('static int ifc_install(struct airoha_ifc *ifc, bool down)\n{',
                    'DEFINE_DEBUGFS_ATTRIBUTE(ifc_control'),
            function('static int ifc_auto_set('), function('static int ifc_auto_get('),
        ]))
        binary = path / 'policy_reload'
        subprocess.run([os.environ.get('CC', 'cc'), '-std=gnu11', '-O1', '-Wall', '-Werror',
                        '-fsanitize=address,undefined', '-fno-sanitize-recover=all', '-I', folder,
                        str(Path(__file__).with_suffix('.c')), '-o', str(binary)], check=True)
        subprocess.run([str(binary)], check=True)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('source', type=Path, help='prepared airoha_ppe.c')
    run(**vars(parser.parse_args()))
