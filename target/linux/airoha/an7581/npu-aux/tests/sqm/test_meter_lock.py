#!/usr/bin/env python3
"""Exercise RX policing and SQM reset against a simulated ingress meter bank."""
import argparse
import os
from pathlib import Path
import subprocess
import tempfile


def run(source):
    kernel = source.read_text()

    def section(start, end):
        begin = kernel.index(start)
        return kernel[begin:kernel.index(end, begin)]

    with tempfile.TemporaryDirectory() as folder:
        path = Path(folder)
        (path / 'meter_functions.h').write_text(''.join([
            section('struct airoha_npu_meter_lock {', 'static void airoha_npu_sqm_cntr_set('),
            section('static int airoha_npu_sqm_disable_meters(', 'static int airoha_npu_sqm_set_wred('),
        ]))
        binary = path / 'meter'
        subprocess.run([os.environ.get('CC', 'cc'), '-std=gnu11', '-O1', '-Wall', '-Werror',
                        '-fsanitize=address,undefined', '-fno-sanitize-recover=all', '-I', folder,
                        str(Path(__file__).with_suffix('.c')), '-o', str(binary)], check=True)
        subprocess.run([str(binary)], check=True)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('source', type=Path, help='prepared drivers/net/ethernet/airoha/airoha_eth.c')
    run(**vars(parser.parse_args()))
