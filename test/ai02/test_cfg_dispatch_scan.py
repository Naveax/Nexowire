import unittest
from cfg_dispatch_scan import rip_guard_reference, parse_guard_reference


class DispatchTests(unittest.TestCase):
    def test_positive(self):
        for prefix in (b'', *[bytes([x]) for x in range(0x40, 0x50)]):
            for opcode in (b'\xff\x15', b'\xff\x25'):
                for displacement in (-123, 0, 123):
                    with self.subTest(prefix=prefix, opcode=opcode, displacement=displacement):
                        ins = prefix + opcode + displacement.to_bytes(4, 'little', signed=True)
                        self.assertEqual(rip_guard_reference(0x1000, ins), 0x1000 + len(ins) + displacement)

    def test_negative(self):
        for ins in (b'', b'\xff\x15', b'\xff\x25\x00\x00\x00', b'\x48\x48\xff\x25\x00\x00\x00\x00',
                    b'\x67\xff\x25\x00\x00\x00\x00', b'\xff\x24\x00\x00\x00\x00',
                    b'\xff\xd0\x00\x00\x00\x00', b'\xff\x35\x00\x00\x00\x00', b'\xff\x15\x00\x00\x00\x00\x00'):
            with self.subTest(ins=ins):
                self.assertIsNone(rip_guard_reference(0x1000, ins))
        self.assertIsNone(rip_guard_reference(-1, b'\xff\x15\x00\x00\x00\x00'))
        self.assertIsNone(rip_guard_reference(2**64-1, b'\xff\x15\x00\x00\x00\x00'))
        self.assertIsNone(rip_guard_reference(0, b'\xff\x15\x00\x00\x00\x80'))

    def test_dumpbin_and_non_target(self):
        line = '  00000001400030C7: 48 FF 25 22 A3 01 00  jmp qword ptr [000000014001D3F0h]'
        self.assertEqual(parse_guard_reference(line, {0x14001D3F0}), (0x1400030C7, bytes.fromhex('48 FF 25 22 A3 01 00')))
        wrapped = line.replace('A3 01 00', 'A3 01')
        self.assertEqual(parse_guard_reference(wrapped, {0x14001D3F0}, '                    00'), (0x1400030C7, bytes.fromhex('48 FF 25 22 A3 01 00')))
        for tail in (None, '00', '  00 01', '  FF', '  00000001400030CE: 00'):
            with self.subTest(tail=tail):
                self.assertIsNone(parse_guard_reference(wrapped, {0x14001D3F0}, tail))
        self.assertIsNone(parse_guard_reference(line, {0x14001D3F1}))
        self.assertIsNone(parse_guard_reference(line.replace('jmp', 'call'), {0x14001D3F0}))
        self.assertIsNone(parse_guard_reference(line.replace('jmp', 'db'), {0x14001D3F0}))
        self.assertIsNone(parse_guard_reference('not an instruction', {0x14001D3F0}))


if __name__ == '__main__':
    unittest.main()
