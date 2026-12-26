"""Run unittest suites on Actions, with explicit counts and no empty green runs."""
import os
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[2]


def run(folder, names=()):
    directory = ROOT / folder
    loader = unittest.TestLoader()
    if names:
        sys.path.insert(0, str(directory))
        suite = unittest.TestSuite()
        for name in names:
            group = loader.loadTestsFromName(name)
            if not group.countTestCases():
                sys.exit(f'No tests found in {name}')
            suite.addTest(group)
    else:
        suite = loader.discover(str(directory), pattern='test_*.py')
    label = ', '.join(names) or folder
    count = suite.countTestCases()
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    skipped = len(result.skipped)
    ok = result.wasSuccessful() and result.testsRun == count and skipped < count
    if not ok:
        print(f'::error::{label} failed or was incomplete ({result.testsRun}/{count} run, {skipped} skipped)')
    if summary := os.environ.get('GITHUB_STEP_SUMMARY'):
        with open(summary, 'a') as report:
            print(f"### {label} — {'success' if ok else 'failure'}", file=report)
            print(f"\nDiscovered {count} · Ran {result.testsRun} · Skipped {skipped} · "
                  f"Failures {len(result.failures)} · Errors {len(result.errors)}\n", file=report)
            for case, _ in result.skipped:
                print(f"- Skipped `{case.id()}` (see log for reason)", file=report)
    return ok


if __name__ == '__main__':
    if os.geteuid() == 0:
        sys.exit('Run the regression suite as an ordinary user')
    sys.exit(0 if run(sys.argv[1], sys.argv[2:]) else 1)
