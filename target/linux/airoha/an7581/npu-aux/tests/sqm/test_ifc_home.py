from pathlib import Path
import argparse
import os
import subprocess
import tempfile


def run(source):
    kernel = source.read_text()

    def function(signature):
        start = kernel.index(signature)
        return kernel[start:kernel.index('\n}\n', start) + 3]

    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp)
        start = kernel.index('#define IFC_V3 ')
        end = kernel.index('\n};', kernel.index('struct airoha_ifc {', start))
        (path / 'ifc_types.h').write_text(kernel[start:end + 3] + '\n')
        (path / 'ifc_home.h').write_text(''.join([
            function('static int airoha_ppe_foe_commit_entry('),
            function('static int airoha_ppe_retire_binding('),
            function('static bool ifc_current('),
            function('static bool ifc_first_target('),
            function('static struct airoha_foe_entry *ifc_read_slot('),
            function('static bool ifc_spare_home('),
            function('static struct airoha_flow_table_entry *\nifc_home_flow('),
            function('static int ifc_move_binding('),
            function('static int ifc_stage_hash('),
            function('static int ifc_switch_hash('),
        ]))
        binary = path / 'home'
        subprocess.run([os.environ.get('CC', 'cc'), '-std=gnu11', '-O1', '-g', '-Wall', '-Werror',
                        '-fsanitize=address,undefined', '-fno-sanitize-recover=all', '-I', tmp,
                        str(Path(__file__).with_suffix('.c')), '-o', str(binary)], check=True)
        subprocess.run([str(binary)], check=True)
        subprocess.run([str(binary), '--dual'], check=True)


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('source', type=Path, help='prepared drivers/net/ethernet/airoha/airoha_ppe.c')
    run(**vars(parser.parse_args()))
