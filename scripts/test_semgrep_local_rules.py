#!/usr/bin/env python3
"""Run positive and negative fixtures with the actual Semgrep binary."""

import json
import subprocess
from pathlib import Path
from tempfile import TemporaryDirectory

from security_gateway import normalize_sarif


ROOT = Path(__file__).resolve().parents[1]
RULES = ROOT / 'security/semgrep-local-rules.yml'
CASES = {
    'bad.html': ('<script src="http://example.invalid/a.js"></script>\n'
                 '<div [innerHTML]="value"></div>\n',
                 {'diploma-html-http-script', 'diploma-angular-html-binding'}),
    'good.html': ('<script src="https://example.invalid/a.js"></script>\n'
                  '<div>{{ value }}</div>\n', set()),
    'bad.css': ('body { background: url("http://example.invalid/a.png"); }\n',
                {'diploma-styles-http-resource'}),
    'good.css': ('body { background: url("/a.png"); }\n', set()),
    'bad.scss': ('@import "http://example.invalid/a.css";\n',
                 {'diploma-styles-http-resource'}),
    'good.scss': ('@import "https://example.invalid/a.css";\n', set()),
    'bad.pug': ('p!= value\n', {'diploma-pug-unescaped-output'}),
    'good.pug': ('p= value\n', set()),
    'bad.hbs': ('{{{value}}}\n', {'diploma-handlebars-unescaped-output'}),
    'good.hbs': ('{{value}}\n', set()),
    'bad.sol': ('require(tx.origin == owner);\n', {'diploma-solidity-tx-origin'}),
    'good.sol': ('require(msg.sender == owner);\n', set()),
}


def main():
    with TemporaryDirectory(prefix='semgrep-fixtures-') as name:
        folder = Path(name)
        for filename, (content, _) in CASES.items():
            (folder / filename).write_text(content, encoding='utf-8')

        subprocess.run([
            'semgrep', 'scan', '--config', str(RULES),
            '--metrics=off', '--strict', '--no-git-ignore',
            '--no-rewrite-rule-ids', '--sarif', '--output', 'test.sarif',
            '--json-output', 'test.json', *CASES,
        ], cwd=folder, check=True, timeout=180)

        report = json.loads((folder / 'test.sarif').read_text(encoding='utf-8'))
        scan = json.loads((folder / 'test.json').read_text(encoding='utf-8'))
        if set(CASES) - {Path(p).name for p in scan['paths']['scanned']}:
            raise ValueError('Some fixtures were not scanned')

        observed = {filename: set() for filename in CASES}
        findings = normalize_sarif('semgrep', report)
        for finding in findings:
            filename = Path(finding['location']).name
            if not finding['is_security'] or finding['severity'] != 'MEDIUM':
                raise ValueError('Unexpected Gateway classification')
            observed[filename].add(finding['rule_id'])

        for filename, (_, expected) in CASES.items():
            if observed[filename] != expected:
                raise ValueError(f'{filename}: expected {expected}, got {observed[filename]}')
            print(f'{filename}: PASS')
        if len(findings) != sum(len(expected) for _, expected in CASES.values()):
            raise ValueError('Unexpected duplicate findings')
        print(f'Local Semgrep rules: {len(CASES)}/{len(CASES)} fixtures PASS')
        print(f'Gateway classification: {len(findings)}/{len(findings)} findings PASS')


if __name__ == '__main__':
    main()
