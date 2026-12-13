import importlib.util
from pathlib import Path
import sys
import tempfile
import time
import unittest

spec = importlib.util.spec_from_file_location('runner', Path(__file__).with_name('windows-pg-command.py'))
runner = importlib.util.module_from_spec(spec)
spec.loader.exec_module(runner)


class ProcessTests(unittest.TestCase):
    def run_child(self, code, timeout=5):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            out, err = root / 'stdout', root / 'stderr'
            result = runner.run_command(sys.executable, ['-c', code], d, out, err, timeout)
            return result, out.read_bytes(), err.read_bytes()

    def test_exact_exit_and_separate_streams(self):
        result, out, err = self.run_child("import sys; print('out'); print('err',file=sys.stderr); sys.exit(7)")
        self.assertEqual((result['status'], result['exitCode']), ('EXITED', 7))
        self.assertEqual((out.strip(), err.strip()), (b'out', b'err'))

    def test_timeout(self):
        result, _, _ = self.run_child('import time; time.sleep(30)', 1)
        self.assertEqual(result['status'], 'TIMEOUT')
        self.assertIsNotNone(result['exitCode'])
        self.assertLess(result['elapsedMs'], 8000)

    def test_descendant_holds_output_without_blocking_parent(self):
        # A child exits while its descendant keeps both output files open.
        # This test is portable process-lifecycle evidence, not PG/Windows acceptance.
        code = "import subprocess,sys; subprocess.Popen([sys.executable,'-c','import time; time.sleep(4)']); print('server started')"
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            result = runner.run_command(sys.executable, ['-c', code], d, root/'o', root/'e', 2)
            self.assertEqual((result['status'], result['exitCode']), ('EXITED', 0))
            self.assertIn(b'server started', (root/'o').read_bytes())
            self.assertLess(result['elapsedMs'], 2000)
            # On Windows the descendant may retain the file handles until exit.
            time.sleep(4.2)

    def test_sqlstate_sanitization(self):
        with tempfile.TemporaryDirectory() as d:
            err = Path(d)/"stderr"
            err.write_bytes(b"psql:C:/private/fixture.sql:362: ERROR:  42883\r\n")
            self.assertEqual(runner.sanitized_sqlstate(err), "42883")
            err.write_bytes(b"ERROR:  42883 private details\n")
            self.assertIsNone(runner.sanitized_sqlstate(err))
            err.write_bytes(b"ERROR:  42883\nERROR:  22000\n")
            self.assertIsNone(runner.sanitized_sqlstate(err))
            err.unlink()
            self.assertIsNone(runner.sanitized_sqlstate(err))

    def test_missing_executable(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            result = runner.run_command(str(root / 'missing'), [], d, root/'o', root/'e', 1)
            self.assertEqual(result['status'], 'START_FAILED')
            self.assertIsNone(result['exitCode'])


if __name__ == '__main__':
    unittest.main(verbosity=2)
