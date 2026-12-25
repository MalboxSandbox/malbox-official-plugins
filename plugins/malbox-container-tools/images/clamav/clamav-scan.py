#!/usr/bin/env python3
"""clamav-scan: scan one file with the clamd of this container, print one JSON document.

Usage: clamav-scan <sample>
       clamav-scan --ping

Talks to clamd over its local socket (CLAMD_SOCKET): VERSION for the engine and
database versions, then ALLMATCHSCAN, which reports every signature that
matches the file and the files inside it, not only the first.

Heuristics.Limits.Exceeded.* results (clamd's AlertExceedsMax) mean clamd
stopped short of scanning everything; they are listed as limits, not
detections.

--ping exits 0 once clamd answers PONG (the readiness probe).

Exits 0 when clamd scanned the file, also when it found nothing; exits 1 when
clamd is unreachable or reports an error for the file.
"""

from __future__ import annotations

import hashlib
import json
import os
import socket
import sys
import time

CLAMD_SOCKET = '/tmp/clamd.sock'
SCAN_TIMEOUT = 900
LIMITS_PREFIX = 'Heuristics.Limits.Exceeded'


def command(cmd: str, timeout: float) -> list[str]:
    """Send `cmd` in clamd's null-terminated form and return the reply lines."""
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
        sock.settimeout(timeout)
        sock.connect(CLAMD_SOCKET)
        sock.sendall(b'z' + cmd.encode() + b'\0')
        chunks = []
        while chunk := sock.recv(65536):
            chunks.append(chunk)
    return [line.decode('utf-8', 'replace') for line in b''.join(chunks).split(b'\0') if line]


def main() -> int:
    if sys.argv[1:] == ['--ping']:
        try:
            return 0 if command('PING', 5) == ['PONG'] else 1
        except OSError:
            return 1
    if len(sys.argv) != 2:
        print('usage: clamav-scan <sample> | clamav-scan --ping', file=sys.stderr)
        return 2
    path = sys.argv[1]
    try:
        with open(path, 'rb') as fh:
            digest, size = hashlib.sha256(), 0
            while block := fh.read(1 << 20):
                digest.update(block)
                size += len(block)
    except OSError as e:
        print(f'clamav-scan: cannot read {path}: {e}', file=sys.stderr)
        return 1

    try:
        version = command('VERSION', 30)
        started = time.monotonic()
        reply = command(f'ALLMATCHSCAN {path}', SCAN_TIMEOUT)
        seconds = time.monotonic() - started
    except OSError as e:
        print(f'clamav-scan: clamd at {CLAMD_SOCKET}: {e}', file=sys.stderr)
        return 1

    # "ClamAV 1.5.5/27860/Mon Dec 22 08:24:01 2026"
    engine, _, rest = (version[0] if version else '').partition('/')
    db_version, _, db_date = rest.partition('/')

    detections, limits, errors, seen = [], [], [], set()
    for line in reply:
        result = line.removeprefix(f'{path}: ') if line.startswith(f'{path}: ') else line.partition(': ')[2]
        if result.endswith(' FOUND'):
            signature = result.removesuffix(' FOUND')
            if signature in seen:
                continue
            seen.add(signature)
            if signature.startswith(LIMITS_PREFIX):
                limits.append(signature)
                continue
            parts = signature.split('.')
            detections.append({
                'signature': signature,
                'platform': parts[0] if len(parts) > 2 else None,
                'category': parts[1] if len(parts) > 2 else None,
                'heuristic': signature.startswith(('Heuristics.', 'PUA.')),
            })
        elif result.endswith(' ERROR'):
            errors.append(result.removesuffix(' ERROR'))
        elif result != 'OK':
            errors.append(result)
    if errors and not detections and not limits:
        print(f'clamav-scan: clamd could not scan {path}: {"; ".join(errors)}', file=sys.stderr)
        return 1

    json.dump({
        'tool': 'clamav',
        'engine': engine.removeprefix('ClamAV ').strip(),
        'database_version': db_version or None,
        'database_date': db_date or None,
        'file_name': os.path.basename(path),
        'size': size,
        'sha256': digest.hexdigest(),
        'scan_seconds': round(seconds, 3),
        'detections': detections,
        'limits_exceeded': limits,
        'errors': errors,
    }, sys.stdout)
    sys.stdout.write('\n')
    return 0


if __name__ == '__main__':
    sys.exit(main())
