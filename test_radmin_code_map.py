import importlib.util
import struct
import unittest

from radmin_code_map import analyze_code


@unittest.skipUnless(importlib.util.find_spec("capstone"), "Optional Capstone dependency is not on sys.path")
class CodeMapTests(unittest.TestCase):
    def fixture(self):
        base = 0x1400000
        start = base + 0x1000
        # Direct call to function at RVA 0x1020, followed by a return.
        code = b"\xe8" + struct.pack("<i", 0x20 - 5) + b"\xc3" + b"\x90" * 26
        code += b"\x55\x8b\xec\xb8" + struct.pack("<I", 0x5A827999) + b"\x5d\xc3"
        metadata = {"va": hex(start), "machine": "0x14c", "executable": True}
        return base, [(metadata, code)]

    def test_maps_direct_call_to_candidate_not_proven_function(self):
        base, blocks = self.fixture()
        report = analyze_code(blocks, base)
        group = report["crypto_entry_candidates"][0]
        self.assertEqual(group["entry_candidate_rva"], "0x1020")
        self.assertEqual(group["direct_callers"][0]["site_rva"], "0x1000")
        self.assertIn("heuristic", group["basis"])

    def test_explicit_disassembly_and_inbound_call(self):
        base, blocks = self.fixture()
        report = analyze_code(blocks, base, 0x1020, 16)
        self.assertEqual(report["requested_disassembly"][0]["mnemonic"], "push")
        self.assertEqual(report["requested_direct_callers"][0]["site_rva"], "0x1000")

    def test_constants_in_nonexecutable_region_are_not_functions(self):
        base, blocks = self.fixture()
        blocks[0][0]["executable"] = False
        self.assertEqual(analyze_code(blocks, base)["crypto_entry_candidates"], [])
        with self.assertRaisesRegex(ValueError, "read-only executable"):
            analyze_code(blocks, base, 0x1020)

    def test_out_of_range_requests_and_other_architectures_are_rejected(self):
        base, blocks = self.fixture()
        for size in (0, -1, 4097, True):
            with self.subTest(size=size), self.assertRaises(ValueError):
                analyze_code(blocks, base, size=size)
        with self.assertRaises(ValueError):
            analyze_code(blocks, base, rva=-1)
        with self.assertRaises(ValueError):
            analyze_code(blocks, base, rva=0x5000)
        blocks[0][0]["machine"] = "0x8664"
        with self.assertRaisesRegex(ValueError, "x86"):
            analyze_code(blocks, base)


if __name__ == "__main__":
    unittest.main()
