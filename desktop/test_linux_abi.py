"""Build metadata must come from the shipped ELF set, without running it."""
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase, mock, main
import linux_abi as abi

def elf(*versions, extra=''):
    return ("  Class: ELF64\n  Data: 2's complement, little endian\n"
            "  Machine: Advanced Micro Devices X86-64\n"
            "  [Requesting program interpreter: /lib64/ld-linux-x86-64.so.2]\n"
            "  0x1 (NEEDED) Shared library: [libc.so.6]\n" +
            "".join("  0x18: Name: "+version+"  Flags: none  Version: 2\n" for version in versions) + extra)

class Floor(TestCase):
    def test_version_order_and_floor(self):
        self.assertEqual(abi.requirement(elf('GLIBC_2.9','GLIBC_2.34','GLIBCXX_3.4.21','CXXABI_1.3.11')), (2,34))
        self.assertEqual(abi.requirement(elf('GLIBC_2.34','GLIBC_2.39','GLIBC_2.2.5')), (2,39))
        self.assertEqual(abi.requirement(elf('GLIBC_2.28','GLIBC_ABI_DT_RELR')), (2,36))

    def test_unknown_readout_fails_closed(self):
        sample=elf('GLIBC_2.34')
        for data in ('',elf(),elf('GLIBC_PRIVATE'),elf('GLIBC_2.34','GLIBCXX_3.4.99'),
                     sample.replace('ELF64','ELF32'),sample.replace('X86-64','AArch64'),
                     sample.replace('ld-linux','ld-other'),sample.replace('libc.so.6','libextra.so'),
                     sample+'  0x1d (RUNPATH) Library runpath: [/tmp]\n'):
            with self.subTest(data=data), self.assertRaises(ValueError):
                abi.requirement(data)

    def test_every_elf_including_an_unexpected_path(self):
        with TemporaryDirectory() as d:
            root=Path(d)
            (root/'a').write_bytes(b'\x7fELF'+bytes(100))
            (root/'b').write_bytes(b'\x7fELF'+bytes(100))
            (root/'readme').write_bytes(b'ELF documentation')
            with mock.patch.object(abi,'inspect_elf',side_effect=[(2,34),(2,39)]) as probe:
                self.assertEqual(abi.minimum(root),'2.39')
                self.assertEqual(probe.call_count,2)

    def test_target_ceiling_refuses_newer_workers(self):
        with TemporaryDirectory() as d:
            root=Path(d)
            (root/'x').write_bytes(b'\x7fELF'+bytes(100))
            with mock.patch.object(abi,'inspect_elf',return_value=(2,39)):
                self.assertRaisesRegex(ValueError,'exceeds',abi.minimum,root,'2.34')
            with mock.patch.object(abi,'inspect_elf',return_value=(2,28)):
                self.assertEqual(abi.minimum(root,'2.34'),'2.34')
            for invalid in ('a','2.033','2.34 or 2.35','2.31'):
                with self.assertRaises(ValueError):
                    abi.minimum(root,invalid)

if __name__=='__main__':
    main()
