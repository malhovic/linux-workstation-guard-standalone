# SPDX-License-Identifier: MPL-2.0
import dataclasses
import os
import pathlib
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / 'src'))
from lwg.core.runner import CommandOutcome as Outcome, run_command


class RunnerTests(unittest.TestCase):
    def python(self, script, *args, **kwargs):
        return run_command([sys.executable, '-I', '-c', script, *args], **kwargs)

    def test_success(self):
        r = self.python("import sys; print('out'); print('err', file=sys.stderr)")
        self.assertEqual((r.outcome, r.returncode, r.stdout, r.stderr),
                         (Outcome.SUCCESS, 0, 'out\n', 'err\n'))
        self.assertGreaterEqual(r.duration_ms, 0)
        with self.assertRaises(dataclasses.FrozenInstanceError):
            r.stdout = 'changed'
        self.assertNotIn('out\\n', repr(r))

    def test_nonzero(self):
        r = self.python('raise SystemExit(7)')
        self.assertEqual((r.outcome, r.returncode), (Outcome.NONZERO_EXIT, 7))

    def test_missing(self):
        with tempfile.TemporaryDirectory() as d:
            r = run_command([d + '/missing'])
        self.assertEqual((r.outcome, r.returncode), (Outcome.NOT_FOUND, None))

    def test_permission(self):
        with tempfile.TemporaryDirectory() as d:
            p = pathlib.Path(d) / 'not-executable'
            p.write_text('fixture')
            p.chmod(0o600)
            self.assertEqual(run_command([str(p)]).outcome, Outcome.PERMISSION_DENIED)

    def test_other_os_error(self):
        with patch('lwg.core.runner.subprocess.Popen', side_effect=OSError('fixture')):
            self.assertEqual(run_command(['/usr/bin/true']).outcome, Outcome.EXECUTION_ERROR)

    def test_literal_argument(self):
        arg = '$(echo unsafe); * | &'
        r = self.python('import sys; print(sys.argv[1])', arg)
        self.assertEqual(r.stdout, arg + '\n')

    def test_environment_and_stdin(self):
        with patch.dict(os.environ, {'LWG_SECRET_FIXTURE': 'secret', 'PATH': '/bad'}):
            r = self.python("import os,sys; print(os.getenv('LWG_SECRET_FIXTURE')); print(os.getcwd()); print(repr(sys.stdin.read())); print(os.environ['PATH'])")
        self.assertEqual(r.stdout, "None\n/\n''\n/usr/sbin:/usr/bin:/sbin:/bin\n")

    def test_encoding(self):
        self.assertEqual(self.python("import os; os.write(1, b'\\xff')").stdout, '\ufffd')

    def test_timeout(self):
        r = self.python("import time; print('partial', flush=True); time.sleep(30)", timeout=2.0)
        self.assertEqual(r.outcome, Outcome.TIMEOUT)
        self.assertEqual(r.stdout, 'partial\n')
        self.assertLess(r.duration_ms, 5000)

    def test_timeout_after_pipes_close(self):
        r = self.python('import os,time; os.close(1); os.close(2); time.sleep(30)', timeout=0.2)
        self.assertEqual(r.outcome, Outcome.TIMEOUT)

    def test_descendant_holds_pipes(self):
        r = self.python("import os,time; pid=os.fork(); time.sleep(30) if pid == 0 else None", timeout=0.3)
        self.assertEqual(r.outcome, Outcome.TIMEOUT)
        self.assertLess(r.duration_ms, 5000)

    def test_output_limit(self):
        r = self.python("import os; os.write(1,b'a'*40); os.write(2,b'b'*40)", max_output_bytes=50)
        self.assertEqual(r.outcome, Outcome.OUTPUT_LIMIT)
        self.assertEqual(len(r.stdout)+len(r.stderr), 50)

    def test_exact_output_budget(self):
        r = self.python("print('abc',end='')", max_output_bytes=3)
        self.assertEqual((r.outcome, r.stdout), (Outcome.SUCCESS, 'abc'))

    def test_completion_after_deadline(self):
        # Simulate an elapsed deadline at completion without a timing race.
        with patch('lwg.core.runner.time.monotonic', side_effect=[0, 0, 2, 2]):
            # A real subprocess is not needed to exercise the boundary.
            with patch('lwg.core.runner.subprocess.Popen') as launch, \
                 patch('lwg.core.runner.selectors.DefaultSelector') as selector:
                selector.return_value.__enter__.return_value.get_map.return_value = {}
                launch.return_value.wait.return_value = 0
                # start, wait budget, post-wait deadline, result duration
                self.assertEqual(run_command(['/usr/bin/true'], timeout=1).outcome, Outcome.TIMEOUT)

    def test_invalid_inputs(self):
        for argv in ('echo', [], ['echo'], ['/bin/echo', 1], ['/bin/echo', '\0']):
            with self.subTest(argv=argv), self.assertRaises(ValueError):
                run_command(argv)
        for timeout in (0, -1, True, float('nan'), float('inf'), 301):
            with self.subTest(timeout=timeout), self.assertRaises(ValueError):
                run_command(['/bin/echo'], timeout=timeout)
        for limit in (0, -1, True, 1.5, 17*1024*1024):
            with self.subTest(limit=limit), self.assertRaises(ValueError):
                run_command(['/bin/echo'], max_output_bytes=limit)
