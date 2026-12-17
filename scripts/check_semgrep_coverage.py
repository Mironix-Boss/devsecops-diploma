#!/usr/bin/env python3
"""Verify tracked files are included in the Semgrep scan scope."""

import argparse
import json
import subprocess
from pathlib import Path


EXTENSIONS = ('.html', '.css', '.scss', '.pug', '.hbs', '.sol')
ROOT = Path(__file__).resolve().parents[1]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--report', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()

    report = json.loads(args.report.read_text(encoding='utf-8'))
    paths = report['paths']['scanned']
    if not isinstance(paths, list) or not all(isinstance(p, str) for p in paths):
        raise ValueError('Invalid Semgrep scanned paths')

    def relative(path):
        target = Path(path)
        if target.is_absolute():
            target = target.relative_to(ROOT)
        return target.as_posix().removeprefix('./')

    scanned = {relative(p) for p in paths}
    tracked = subprocess.check_output(
        ['git', 'ls-files', '-z', '--', *[f'*{ext}' for ext in EXTENSIONS]],
        cwd=ROOT, text=True, encoding='utf-8', timeout=30,
    )
    expected = {relative(p) for p in tracked.split('\0') if p}
    if not expected:
        raise ValueError('No tracked source files found')

    summary = {}
    for ext in EXTENSIONS:
        files = {p for p in expected if p.endswith(ext)}
        missing = sorted(files - scanned)
        summary[ext] = {
            'tracked': len(files),
            'scanned': len(files - set(missing)),
            'missing': missing,
        }
        print(f'{ext}: {len(files) - len(missing)}/{len(files)} scanned')
        for path in missing:
            print(f'MISSING: {path}')

    passed = all(not row['missing'] for row in summary.values())
    args.output.write_text(json.dumps({
        'semgrep_version': report['version'],
        'scope': summary,
        'decision': 'PASS' if passed else 'FAIL',
    }, indent=2) + '\n', encoding='utf-8')
    print(f'Total: {len(expected & scanned)}/{len(expected)}')
    print('Semgrep scan scope:', 'PASS' if passed else 'FAIL')
    return 0 if passed else 1


if __name__ == '__main__':
    raise SystemExit(main())
