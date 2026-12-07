from __future__ import annotations

import argparse
import json
import sys
from .loader import load_input
from .validator import validate_identifiers


class Parser(argparse.ArgumentParser):
    def error(self, message: str) -> None:
        self.exit(2, 'error: ' + message + '\n')


def main(argv: list[str] | None = None) -> int:
    parser = Parser(prog='caip-id-check')
    parser.add_argument('input', nargs='?')
    parser.add_argument('--id', dest='single_id')
    parser.add_argument('--format', choices=('auto', 'lines', 'json'))
    parser.add_argument('--core-only', action='store_true')
    parser.add_argument('--strict-eip55', action='store_true')
    parser.add_argument('--json', action='store_true')
    parser.add_argument('--version', action='version', version='caip-id-check 0.1.0')
    args = parser.parse_args(argv)
    if (args.input is None) == (args.single_id is None):
        parser.error('provide exactly one input path or --id')
    if args.single_id is not None and args.format is not None:
        parser.error('--format cannot be used with --id')
    if args.core_only and args.strict_eip55:
        parser.error('--strict-eip55 cannot be used with --core-only')
    try:
        if args.single_id is not None:
            identifiers, input_format, source = [args.single_id], 'id', '--id'
        else:
            source = args.input
            identifiers, input_format = load_input(source, args.format or 'auto')
    except (OSError, ValueError, RecursionError) as exc:
        print('error: ' + str(exc), file=sys.stderr)
        return 2
    entries = validate_identifiers(identifiers, args.core_only, args.strict_eip55)
    errors = sum(f.severity == 'error' for e in entries for f in e.findings)
    warnings = sum(f.severity == 'warning' for e in entries for f in e.findings)
    valid = sum(e.valid for e in entries)
    summary = {'total': len(entries), 'valid': valid, 'error_count': errors, 'warning_count': warnings}
    if args.json:
        print(json.dumps({'source': source, 'input_format': input_format, 'core_only': args.core_only, 'strict_eip55': args.strict_eip55, 'ok': errors == 0, 'summary': summary, 'entries': [e.to_dict() for e in entries]}, ensure_ascii=True))
    else:
        mode = 'core-only' if args.core_only else 'strict-eip55' if args.strict_eip55 else 'profiles'
        print('{} {} ({}, {}): {}/{} valid, {} error(s), {} warning(s)'.format('FAIL' if errors else 'PASS', source, input_format, mode, valid, len(entries), errors, warnings))
        for e in entries:
            print('  [{}] {} ({}) {}'.format(e.index, 'OK' if e.valid else 'FAIL', e.kind, e.raw))
            if e.migrated is not None:
                print('      migrated: ' + e.migrated)
            for finding in e.findings:
                prefix = finding.field + ': ' if finding.field else ''
                print('      - {} [{}] {}{}'.format(finding.severity.upper(), finding.code, prefix, finding.message))
    return 1 if errors else 0


if __name__ == '__main__':
    sys.exit(main())
