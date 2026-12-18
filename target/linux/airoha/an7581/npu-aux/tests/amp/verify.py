import pathlib
import re
import struct
import sys

output = pathlib.Path(sys.argv[1])
stub = (output / 'npu_aux_stub.bin').read_bytes()
assert len(stub) <= 1024 and len(stub) % 4 == 0
assert stub[:16] == b'\x01\x00' * 8
assert stub[16:32] == bytes.fromhex('0f1000000f00f00f7370043073104030')
for name, address in [('npu_aux_stub', '84400000'), ('audit_poc', '84420000')]:
    disassembly = (output / f'{name}.dis').read_text()
    assert re.search(rf'^{address} <_start>:', disassembly, re.M)
    assert not re.search(r'\bgp\b', disassembly)
    assert not re.search(r'\b(?:3e90|3e80|1ec1)[0-9a-f]*\b', disassembly, re.I)
words = struct.unpack(f'<{len(stub) // 4}I', stub)
patch = pathlib.Path(__file__).resolve().parents[4] / 'patches-6.18/999-01-net-airoha-npu-amp-idle-cores.patch'
initializer = re.search(r'\+static const u32 npu_aux_stub\[\] = \{(.*?)\+\};',
                        patch.read_text(), re.S).group(1)
embedded = tuple(int(word, 16) for word in re.findall(r'0x[0-9a-f]{8}', initializer))
assert embedded == words, 'embedded kernel stub differs from the built stub'
(output / 'npu_aux_stub_words.h').write_text(
    'static const u32 npu_aux_stub[] = {\n' + ''.join(
        '\t' + ', '.join(f'0x{word:08x}' for word in words[index:index + 4]) + ',\n'
        for index in range(0, len(words), 4)) + '};\n')
print(f'verified stub: {len(stub)} bytes, {len(words)} words, entry 0x84400000')
