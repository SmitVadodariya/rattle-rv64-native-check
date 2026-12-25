"""Gate tests: synthetic mutations of the observed QEMU diagnostic; no hardware claim."""
import tempfile, unittest, subprocess
from pathlib import Path
from unittest.mock import patch
import run as gate

TRACE=b'2435 Unknown syscall 287\n--- SIGILL {si_signo=SIGILL, si_code=1, si_addr=0x00000000000101b8} ---\n'

class TestReportGates(unittest.TestCase):
    def setUp(self):
        self.t=tempfile.TemporaryDirectory()
        self.addCleanup(self.t.cleanup)
        self.p=Path(self.t.name)
        (self.p/'overflow-native.stderr').write_bytes(b'exact reference\n')

    def call(self,ret=-4,out=b'',err=b'',trace=TRACE,qemu=True):
        outcomes=[subprocess.CompletedProcess([],ret,out,err),
                  subprocess.CompletedProcess([],-4,b'',trace)]
        with patch.object(gate,'run',side_effect=outcomes):
            return gate.check_one(self.p,self.p,'overflow','overflow',['qemu','elf'],qemu)

    def test_exact_report(self):
        self.assertEqual(self.call(err=b'exact reference\n')['report_status'],'exact-oracle')
    def test_known_emulator_gap_only(self):
        a=self.call()
        self.assertEqual((a['report_status'],a['stderr_bytes']),('emulator-unsupported-pwritev2',0))
        self.assertEqual((self.p/'overflow.strace').read_bytes(),TRACE)
    def test_wrong_syscall(self):
        with self.assertRaises(RuntimeError): self.call(trace=TRACE.replace(b'287',b'288'))
    def test_extra_unknown(self):
        with self.assertRaises(RuntimeError): self.call(trace=b'123 Unknown syscall 290\n'+TRACE)
    def test_wrong_order(self):
        with self.assertRaises(RuntimeError): self.call(trace=b'\n'.join(reversed(TRACE.rstrip().split(b'\n')))+b'\n')
    def test_wrong_signal(self):
        with self.assertRaises(RuntimeError): self.call(ret=-11)
    def test_missing_signal_trace(self):
        with self.assertRaises(RuntimeError): self.call(trace=TRACE.splitlines()[0]+b'\n')
    def test_wrong_stderr(self):
        with self.assertRaises(RuntimeError): self.call(err=b'inexact')
    def test_native_missing_stderr_is_failure(self):
        with self.assertRaises(RuntimeError): self.call(qemu=False)
    def test_wrong_stdout(self):
        with self.assertRaises(RuntimeError): self.call(out=b'wrong')
    def test_missing_trace(self):
        with self.assertRaises(RuntimeError): self.call(trace=b'')

if __name__=='__main__': unittest.main(verbosity=2)
