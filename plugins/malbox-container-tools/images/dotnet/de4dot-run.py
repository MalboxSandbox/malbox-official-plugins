#!/opt/venv/bin/python3
"""de4dot-run: detect a .NET obfuscator with de4dotEx and remove it, print one JSON document.

Usage: de4dot-run <sample> <out dir>

Runs `de4dot -d` to detect the obfuscator. When it names one (anything but
"Unknown Obfuscator"), runs de4dot again to clean the assembly: control flow,
renaming, and string decryption with the static decrypter only. The input's
code never runs: `--strtyp delegate`/`emulate` and `--unsafe-code-execution`,
which do, are never passed. The cleaned assembly is written to
<out dir>/deobfuscated/, which malbox re-analyses.

An assembly without a known obfuscator is left alone: de4dot's generic
cleaning would make a new file from every input, which would be analysed and
cleaned again.

Exits 0 when de4dot loaded the assembly; exits 1 otherwise.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
import sys

DE4DOT = '/opt/de4dot/de4dot'
TIMEOUT = 600
MAX_LOG_LINES = 200
DETECTED = re.compile(r'^Detected (.+) \((.*)\)\s*$')
VERSION = re.compile(r'de4dotEx v(\S+)')
UNKNOWN = 'Unknown Obfuscator'
# de4dot prints its whole usage text after an error; these lines start it.
USAGE = re.compile(r'^(de4dotEx v|Some of the advanced options|With great power|de4dot\.dll <options>)')


def run(args: list[str]) -> tuple[int | None, list[str], str | None]:
    """Exit code, log lines (without the banner and usage text) and de4dotEx version of one run."""
    try:
        proc = subprocess.run([DE4DOT, *args], capture_output=True, text=True, errors='replace', timeout=TIMEOUT,
                              check=False, env={**os.environ, 'HOME': '/tmp'}, cwd='/tmp')
    except subprocess.TimeoutExpired:
        return None, [f'de4dot did not finish within {TIMEOUT} s'], None
    output = proc.stdout + proc.stderr
    lines = []
    for line in output.splitlines():
        if line.startswith('Options:'):
            break  # the usage text follows an error; the error lines came before it
        if line.strip() and not USAGE.match(line):
            lines.append(line.rstrip())
    version = VERSION.search(output)
    return proc.returncode, lines[:MAX_LOG_LINES], version.group(1) if version else None


def main() -> int:
    if len(sys.argv) != 3:
        print('usage: de4dot-run <sample> <out dir>', file=sys.stderr)
        return 2
    sample, out_dir = sys.argv[1], sys.argv[2]
    code, detect_log, version = run(['-d', '-f', sample])
    detected = next((m.group(1) for line in detect_log if (m := DETECTED.match(line))), None)
    if detected is None:
        print(f'de4dot-run: de4dot could not load {sample}: {"; ".join(detect_log[-5:]) or f"exit {code}"}',
              file=sys.stderr)
        return 1

    doc = {
        'tool': 'de4dotex',
        'version': version,
        'file_name': os.path.basename(sample),
        'detected': detected,
        'known_obfuscator': detected != UNKNOWN,
        'deobfuscated': False,
        'output': None,
        'log': detect_log,
        'errors': [],
    }
    if doc['known_obfuscator']:
        stem, ext = os.path.splitext(os.path.basename(sample))
        os.makedirs(os.path.join(out_dir, 'deobfuscated'), exist_ok=True)
        name = f'{stem}-cleaned{ext or ".dll"}'
        target = os.path.join(out_dir, 'deobfuscated', name)
        code, log, _ = run(['-f', sample, '-o', target, '--strtyp', 'static'])
        doc['log'] = log
        doc['errors'] = [line for line in log if line.startswith('ERROR') or 'Exception' in line]
        if code == 0 and os.path.isfile(target):
            with open(target, 'rb') as fh:
                cleaned = fh.read()
            doc['deobfuscated'] = True
            doc['output'] = {'name': f'deobfuscated/{name}', 'size': len(cleaned),
                             'sha256': hashlib.sha256(cleaned).hexdigest()}
        elif os.path.exists(target):
            os.remove(target)
    json.dump(doc, sys.stdout)
    sys.stdout.write('\n')
    return 0


if __name__ == '__main__':
    sys.exit(main())
