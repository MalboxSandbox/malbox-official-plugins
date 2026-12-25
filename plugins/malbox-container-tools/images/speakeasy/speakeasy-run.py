#!/usr/bin/env python3
"""speakeasy-run: emulate a Windows PE with Speakeasy, print one JSON document.

Usage: speakeasy-run <sample> <out dir>

Runs `speakeasy` (user-mode emulation of the entry point, TLS callbacks, DLL
exports and the threads the sample starts; no VM, nothing runs natively) and
condenses its report into one JSON document on stdout: the runs, the API calls,
the file, registry, network, process and memory events, URLs and user agents
seen in API arguments, and the strings the sample decoded in memory.

Files written below <out dir>/recovered/, which malbox re-analyses:
  dropped/<name>  files the sample wrote in the emulated file system
  carved/<name>   PE images found in memory the sample allocated or wrote into
                  another process; images in their mapped (loaded) layout are
                  realigned so that section file offsets equal their RVAs
  image/<name>    the sample's own image when its executable sections changed
                  while it ran (a self-unpacker), realigned the same way
  code/<name>     code the sample generated and then ran (shellcode stages)

Exits 0 when Speakeasy produced a report, also when runs ended with an
emulation error (they are listed). Exits 1 when it produced none: the file is
not a PE Speakeasy can load, or Speakeasy crashed or timed out.
"""

from __future__ import annotations

import base64
import collections
import hashlib
import json
import os
import re
import struct
import subprocess
import sys
import tempfile
import zlib

import pefile

SPEAKEASY = 'speakeasy'
PER_RUN_TIME = 60
TOTAL_TIME = 240
# Speakeasy's own limits end the emulation; this only catches a hung emulator.
WALL_TIMEOUT = TOTAL_TIME + 60
MAX_API_CALLS = 5000
MAX_EVENTS = 1000
MAX_STRINGS = 2000
MAX_STRING_LENGTH = 512
MAX_ARG_TEXT = 512
MAX_ARTIFACTS = 48
MIN_CODE_SIZE = 32
# Bytes that must differ in the sample's executable sections before its image is dumped.
MIN_IMAGE_CHANGE = 512
MAX_CARVE_INPUT = 64 * 1024 * 1024
MAX_NAME = 100
URL = re.compile(r'\bhttps?://[^\s"\'<>`{}|\\^]{3,2048}', re.IGNORECASE)
AUTORUN = re.compile(r'\\(Software\\(WOW6432Node\\)?Microsoft\\Windows\\CurrentVersion\\'
                     r'(Run|RunOnce|RunServices|RunServicesOnce|Policies\\Explorer\\Run)'
                     r'|Software\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon)(\\|$)', re.IGNORECASE)
SERVICES = re.compile(r'^HKEY_LOCAL_MACHINE\\SYSTEM\\(CurrentControlSet|ControlSet\d{3})\\Services\\[^\\]+', re.IGNORECASE)
USER_AGENT_APIS = {'wininet.InternetOpenA', 'wininet.InternetOpenW', 'winhttp.WinHttpOpen'}
SERVICE_APIS = {'advapi32.CreateServiceA', 'advapi32.CreateServiceW'}
# Environment variables the emulator adds beyond its configured environment.
EXTRA_ENV_NAMES = {'processor_architecture', 'programfiles(x86)', 'commonprogramfiles(x86)', 'programw6432',
                   'commonprogramw6432', 'number_of_processors', 'os', 'processor_identifier', 'processor_level',
                   'processor_revision', 'psmodulepath', 'sessionname', 'logonserver', 'userdomain'}
ENV_STRING = re.compile(r'^([A-Za-z_][A-Za-z0-9_()]*)=')
FILE_EVENTS = {'file_create', 'file_open', 'file_read', 'file_write', 'file_delete', 'directory_create', 'directory_delete'}
REG_EVENTS = {'reg_open_key', 'reg_create_key', 'reg_read_value', 'reg_write_value', 'reg_list_subkeys',
              'reg_delete_key', 'reg_delete_value'}
NET_EVENTS = {'net_dns', 'net_traffic', 'net_http'}
PROC_EVENTS = {'process_create', 'thread_create', 'thread_inject', 'module_load'}
MEM_EVENTS = {'mem_alloc', 'mem_protect', 'mem_write'}


def sanitise(name: str) -> str:
    base = re.sub(r'[^A-Za-z0-9._-]', '_', name.replace('\\', '/').rsplit('/', 1)[-1]).strip('._') or 'file'
    return base[:MAX_NAME]


def clip(text: str | None, limit: int) -> str | None:
    if text is None or len(text) <= limit:
        return text
    return text[:limit] + f'… ({len(text)} chars)'


def hexint(value) -> int:
    return value if isinstance(value, int) else int(str(value), 16)


class Blobs:
    """The report's `data` payloads, decoded on demand."""

    def __init__(self, data: dict):
        self.data = data

    def get(self, ref: str | None) -> bytes | None:
        entry = self.data.get(ref) if ref else None
        if entry is None:
            return None
        raw = base64.b64decode(entry['data']) if entry.get('encoding') == 'base64' else entry['data'].encode()
        return zlib.decompress(raw) if entry.get('compression') == 'zlib' else raw


# --------------------------------------------------------------------------
# PE carving


def is_mapped(pe: pefile.PE, buf: memoryview) -> bool:
    """Whether the PE at the start of `buf` is in its loaded layout: section data
    sits at its RVA rather than at its file offset."""
    mapped = filed = 0
    for s in pe.sections:
        raw, rva, size = s.PointerToRawData, s.VirtualAddress, min(s.SizeOfRawData, 0x400)
        if not size or raw == rva:
            continue
        at_raw = bytes(buf[raw:raw + size])
        at_rva = bytes(buf[rva:rva + size])
        raw_empty = not at_raw.strip(b'\0')
        rva_empty = not at_rva.strip(b'\0')
        if raw_empty and not rva_empty:
            mapped += 1
        elif rva_empty and not raw_empty:
            filed += 1
    return mapped > filed


def realign(pe: pefile.PE, image: bytearray) -> bytearray:
    """`image` (a PE in its loaded layout) with every section's file offset set to
    its RVA, so that file-based tools read the loaded section data."""
    alignment = max(pe.OPTIONAL_HEADER.SectionAlignment, 1)
    for s in pe.sections:
        header = s.get_file_offset()
        span = max(s.Misc_VirtualSize, s.SizeOfRawData)
        span = (span + alignment - 1) // alignment * alignment
        size = max(0, min(span, len(image) - s.VirtualAddress))
        struct.pack_into('<II', image, header + 16, size, s.VirtualAddress if size else 0)
    return image


def pe_at(buf: memoryview, off: int) -> pefile.PE | None:
    if off + 0x40 > len(buf):
        return None
    lfanew = struct.unpack_from('<I', buf, off + 0x3C)[0]
    if not 0x40 <= lfanew <= 0x1000 or bytes(buf[off + lfanew:off + lfanew + 4]) != b'PE\0\0':
        return None
    try:
        return pefile.PE(data=bytes(buf[off:off + 0x1000 + lfanew]), fast_load=True)
    except pefile.PEFormatError:
        return None


def carve_pes(data: bytes) -> list[dict]:
    """Every PE image found in `data`, cut to its size."""
    found = []
    buf = memoryview(data)[:MAX_CARVE_INPUT]
    next_off = 0
    for match in re.finditer(b'MZ', buf):
        off = match.start()
        if off < next_off:
            continue
        pe = pe_at(buf, off)
        if pe is None or not pe.sections:
            continue
        rest = buf[off:]
        oh = pe.OPTIONAL_HEADER
        if is_mapped(pe, rest):
            size = min(oh.SizeOfImage, len(rest))
            image = bytes(realign(pe, bytearray(rest[:size])))
            layout, truncated = 'mapped', size < oh.SizeOfImage
        else:
            end = max([oh.SizeOfHeaders] + [s.PointerToRawData + s.SizeOfRawData for s in pe.sections if s.SizeOfRawData])
            image = bytes(rest[:min(end, len(rest))])
            layout, truncated = 'file', end > len(rest)
        found.append({'offset': off, 'image': image, 'layout': layout, 'truncated': truncated,
                      'dll': bool(pe.FILE_HEADER.Characteristics & 0x2000),
                      'machine': pefile.MACHINE_TYPE.get(pe.FILE_HEADER.Machine, hex(pe.FILE_HEADER.Machine))})
        next_off = off + len(image)
    return found


# --------------------------------------------------------------------------
# artifacts


class Recovered:
    """Files written below <out>/recovered, deduplicated by content."""

    def __init__(self, out_dir: str, sample_sha256: str, warnings: list[str]):
        self.root = os.path.join(out_dir, 'recovered')
        self.seen = {sample_sha256}
        self.names: set[str] = set()
        self.items: list[dict] = []
        self.skipped = 0
        self.warnings = warnings

    def add(self, kind: str, name: str, data: bytes, source: str, **extra) -> None:
        digest = hashlib.sha256(data).hexdigest()
        if digest in self.seen:
            return
        self.seen.add(digest)
        if len(self.items) >= MAX_ARTIFACTS:
            self.skipped += 1
            return
        name = sanitise(name)
        stem, ext = os.path.splitext(name)
        unique, n = name, 1
        while f'{kind}/{unique}' in self.names:
            n += 1
            unique = f'{stem}-{n}{ext}'
        rel = f'{kind}/{unique}'
        self.names.add(rel)
        os.makedirs(os.path.join(self.root, kind), exist_ok=True)
        with open(os.path.join(self.root, rel), 'wb') as fh:
            fh.write(data)
        self.items.append({'kind': kind, 'name': rel, 'source': source, 'size': len(data), 'sha256': digest, **extra})

    def finish(self) -> None:
        if self.skipped:
            self.warnings.append(f'{self.skipped} further recovered files were not kept (limit {MAX_ARTIFACTS})')


def recover_pes(rec: Recovered, data: bytes, label: str, source: str) -> None:
    for pe in carve_pes(data):
        ext = '.dll' if pe['dll'] else '.exe'
        name = f'{label}+0x{pe["offset"]:x}{ext}' if pe['offset'] else f'{label}{ext}'
        rec.add('carved', name, pe['image'], source, layout=pe['layout'], truncated=pe['truncated'],
                machine=pe['machine'])


def dump_own_image(rec: Recovered, sample: bytes, report: dict, run: dict, blobs: Blobs, module: str) -> dict | None:
    """Dump the sample's image from `run`'s final memory when its executable
    sections changed; returns what changed."""
    try:
        pe = pefile.PE(data=sample, fast_load=True)
    except pefile.PEFormatError:
        return None
    base = hexint(report['image_base'])
    size = pe.OPTIONAL_HEADER.SizeOfImage
    image = bytearray(size)
    regions = {}
    for region in (run.get('memory') or {}).get('layout') or []:
        if region.get('tag') != 'emu.module' or (region.get('module') or '').lower() != module.lower():
            continue
        data = blobs.get(region.get('data_ref'))
        start = hexint(region['base']) - base
        if data is None or not 0 <= start < size:
            continue
        image[start:start + len(data)] = data[:size - start]
        regions[start] = region
    if not regions:
        return None
    changed = {}
    for s in pe.sections:
        region = regions.get(s.VirtualAddress)
        executable = bool(s.Characteristics & 0x20000000) or 'x' in ((region or {}).get('permissions') or '')
        if not executable:
            continue
        span = max(s.Misc_VirtualSize, s.SizeOfRawData)
        mem = image[s.VirtualAddress:s.VirtualAddress + span]
        disk = sample[s.PointerToRawData:s.PointerToRawData + min(s.SizeOfRawData, span)].ljust(len(mem), b'\0')
        diff = sum(a != b for a, b in zip(mem, disk, strict=True))
        if diff:
            changed[s.Name.rstrip(b'\0').decode('latin-1')] = diff
    if sum(changed.values()) < MIN_IMAGE_CHANGE:
        return None
    ext = '.dll' if pe.FILE_HEADER.Characteristics & 0x2000 else '.exe'
    rec.add('image', f'{os.path.splitext(module)[0]}.unpacked{ext}', bytes(realign(pe, image)), 'sample image after emulation',
            layout='mapped', truncated=False, changed_sections=changed)
    return changed


# --------------------------------------------------------------------------
# report condensing


def api_args(event: dict) -> str:
    parts = []
    for arg in event.get('args') or []:
        shown = arg.get('display', '')
        parts.append(f'{arg["name"]}={shown}' if arg.get('name') else shown)
    return clip(', '.join(parts), MAX_ARG_TEXT) or ''


def text_of(data: bytes | None) -> str | None:
    """Registry or buffer data as text when it reads as text."""
    if not data:
        return None
    for codec in ('utf-16-le', 'latin-1') if data[1:2] == b'\0' else ('utf-8', 'latin-1'):
        try:
            text = data.decode(codec).rstrip('\0')
        except UnicodeDecodeError:
            continue
        if text and all(c.isprintable() or c in '\r\n\t' for c in text):
            return clip(text, MAX_ARG_TEXT)
    return None


def is_noise(s: str, env_names: set[str], emulator_strings: set[str]) -> bool:
    """Strings the emulator itself puts in memory, and table bytes that happen to be printable."""
    if len(s) < 6 or s in emulator_strings:
        return True
    env = ENV_STRING.match(s)
    if env and env.group(1).lower() in env_names:
        return True
    return sum(c.isalnum() for c in s) < max(4, len(s) * 0.4)


def condense(report: dict, blobs: Blobs, env_names: set[str]) -> dict:
    runs, calls, api_counts = [], [], collections.Counter()
    events = {k: [] for k in ('files', 'registry', 'network', 'processes', 'memory', 'exceptions')}
    totals = collections.Counter()
    urls: dict[str, str] = {}
    user_agents: set[str] = set()
    service_apis: list[dict] = []
    pids = {}

    def keep(kind: str, row: dict) -> None:
        totals[kind] += 1
        if len(events[kind]) < MAX_EVENTS:
            events[kind].append(row)

    for index, run in enumerate(report.get('runs') or []):
        error = run.get('error') or None
        runs.append({
            'index': index, 'type': run.get('type'), 'name': run.get('name'),
            'start_address': run.get('start_address'), 'pid': run.get('pid'), 'tid': run.get('tid'),
            'api_calls': run.get('api_call_count'), 'return_value': run.get('return_value'),
            'error': None if error is None else {
                'type': error.get('type'), 'message': clip(error.get('message') or error.get('context_summary'), MAX_ARG_TEXT),
                'api': error.get('api_name') or error.get('last_api'), 'pc': error.get('pc'),
            },
        })
        pids.setdefault(run.get('pid'), index)
        for event in run.get('events') or []:
            kind = event.get('event')
            pos = event.get('pos') or {}
            base = {'run': index, 'seq': pos.get('seq'), 'pid': pos.get('pid'), 'pc': pos.get('pc')}
            if kind == 'api':
                name = event.get('api_name', '')
                api_counts[name] += event.get('calls', 1)
                totals['api'] += 1
                if len(calls) < MAX_API_CALLS:
                    calls.append({**base, 'api': name, 'args': api_args(event), 'return_value': event.get('return_value'),
                                  'calls': event.get('calls', 1)})
                for arg in event.get('args') or []:
                    if arg.get('type') in ('str', 'text'):
                        for url in URL.findall(arg.get('display', '')):
                            urls.setdefault(url.rstrip('.,;)'), f'{name} argument')
                if name in USER_AGENT_APIS and event.get('args'):
                    agent = event['args'][0].get('display', '')
                    if event['args'][0].get('type') == 'str' and agent:
                        user_agents.add(agent)
                if name in SERVICE_APIS:
                    service_apis.append({**base, 'api': name, 'args': api_args(event)})
            elif kind in FILE_EVENTS:
                keep('files', {**base, 'op': kind.split('_', 1)[1] if kind.startswith('file_') else kind,
                               'path': event.get('path'), 'size': event.get('size'),
                               'sha256': event.get('data_ref'),
                               'flags': ', '.join((event.get('open_flags') or []) + (event.get('access_flags') or []))})
            elif kind in REG_EVENTS:
                data = blobs.get(event.get('data_ref')) if kind == 'reg_write_value' else None
                keep('registry', {**base, 'op': kind.removeprefix('reg_'), 'key': event.get('path'),
                                  'value_name': event.get('value_name'), 'size': event.get('size'),
                                  'data': text_of(data)})
            elif kind in NET_EVENTS:
                keep('network', {**base, 'kind': kind.removeprefix('net_'),
                                 'server': event.get('server') or event.get('query'),
                                 'port': event.get('port'), 'proto': event.get('proto'),
                                 'operation': event.get('type') or event.get('method'),
                                 'response': event.get('response'), 'headers': clip(event.get('headers'), MAX_ARG_TEXT)})
            elif kind in PROC_EVENTS:
                keep('processes', {**base, 'op': kind, 'path': event.get('path'),
                                   'command_line': event.get('command_line'), 'name': event.get('name'),
                                   'target_pid': event.get('pid'), 'start_address': event.get('start_address'),
                                   'base': event.get('base')})
            elif kind in MEM_EVENTS:
                perms = event.get('permissions') or ''
                remote = event.get('pid') is not None and event.get('pid') != pos.get('pid')
                # Plain allocations are noise; executable memory and writes into other processes are not.
                if kind == 'mem_write' or 'x' in perms or remote:
                    keep('memory', {**base, 'op': kind.removeprefix('mem_'), 'path': event.get('path'),
                                    'target_pid': event.get('pid'), 'remote': remote, 'base': event.get('base'),
                                    'size': event.get('size'), 'permissions': perms or None,
                                    'sha256': event.get('data_ref')})
            elif kind == 'exception':
                keep('exceptions', {**base, 'code': event.get('exception_code'),
                                    'instruction': event.get('instruction'), 'module': event.get('pc_module'),
                                    'handler': event.get('handler_address')})

    emulator_strings = set()
    for coll in ((report.get('strings') or {}).get('static') or {}).values():
        emulator_strings.update(coll)
    for process in report.get('processes') or []:
        emulator_strings.update(v for v in (process.get('path'), process.get('command_line')) if v)
    decoded, seen = [], set()
    for encoding, coll in ((report.get('strings') or {}).get('in_memory') or {}).items():
        for s in coll:
            if s in seen or is_noise(s, env_names, emulator_strings):
                continue
            seen.add(s)
            for url in URL.findall(s):
                urls.setdefault(url.rstrip('.,;)'), 'decoded string')
            if len(decoded) < MAX_STRINGS:
                decoded.append({'string': clip(s, MAX_STRING_LENGTH), 'encoding': encoding})

    return {
        'runs': runs,
        'processes': report.get('processes') or [],
        'api_calls': calls,
        'api_counts': [{'api': a, 'calls': c} for a, c in sorted(api_counts.items(), key=lambda x: (-x[1], x[0]))],
        'events': events,
        'totals': dict(totals),
        'urls': [{'url': u, 'source': s} for u, s in urls.items()],
        'user_agents': sorted(user_agents),
        'service_apis': service_apis,
        'decoded_strings': decoded,
        'decoded_strings_total': len(seen),
    }


def behaviours(doc: dict) -> dict:
    """Flags the report filter turns into callouts, TTPs and the verdict."""
    ev = doc['events']
    injected = [e for e in ev['processes'] if e['op'] == 'thread_inject']
    remote_writes = [e for e in ev['memory'] if e['op'] == 'write' and e['remote']]
    autoruns = sorted({e['key'] + (f' ({e["value_name"]})' if e.get('value_name') else '')
                       for e in ev['registry'] if e['op'] == 'write_value' and AUTORUN.search(e['key'] or '')})
    services = sorted({m.group(0) for e in ev['registry'] if e['op'] == 'write_value'
                       for m in [SERVICES.match(e['key'] or '')] if m})
    return {
        'injection': bool(injected or remote_writes),
        'injected_into': sorted({e.get('path') or str(e.get('target_pid')) for e in injected + remote_writes}),
        'autoruns': autoruns,
        'services': services + [e['args'] for e in doc['service_apis']],
        'executable_memory': sum(1 for e in ev['memory'] if e['op'] in ('alloc', 'protect') and 'x' in (e['permissions'] or '')),
    }


def env_names() -> set[str]:
    """Names of the emulated environment variables, whose `name=value` strings every run decodes."""
    try:
        proc = subprocess.run([SPEAKEASY, '--dump-default-config'], capture_output=True, text=True, timeout=60, check=True)
        env = (json.loads(proc.stdout).get('process') or {}).get('env') or {}
    except (OSError, subprocess.SubprocessError, ValueError):
        env = {}
    return {k.lower() for k in env} | EXTRA_ENV_NAMES


def version() -> str:
    try:
        proc = subprocess.run([SPEAKEASY, '--version'], capture_output=True, text=True, timeout=60, check=False)
    except (OSError, subprocess.SubprocessError):
        return ''
    return (proc.stdout.split() + [''])[1] if proc.stdout.startswith('speakeasy') else proc.stdout.strip()


def main() -> int:
    if len(sys.argv) != 3:
        print('usage: speakeasy-run <sample> <out dir>', file=sys.stderr)
        return 2
    sample_path, out_dir = sys.argv[1], sys.argv[2]
    try:
        with open(sample_path, 'rb') as fh:
            sample = fh.read()
    except OSError as e:
        print(f'speakeasy-run: cannot read {sample_path}: {e}', file=sys.stderr)
        return 1
    sample_sha256 = hashlib.sha256(sample).hexdigest()

    with tempfile.TemporaryDirectory(prefix='speakeasy-') as work:
        report_path = os.path.join(work, 'report.json')
        argv = [SPEAKEASY, '-t', sample_path, '-o', report_path, '--no-auto-mount',
                # Coverage and per-instruction access counts slow emulation down and are not reported.
                '--no-code-coverage', '--no-memory-accesses',
                '--limits-per-run-time', str(PER_RUN_TIME), '--limits-total-time', str(TOTAL_TIME)]
        try:
            proc = subprocess.run(argv, capture_output=True, text=True, errors='replace', timeout=WALL_TIMEOUT, check=False)
        except subprocess.TimeoutExpired:
            print(f'speakeasy-run: speakeasy did not finish within {WALL_TIMEOUT} s', file=sys.stderr)
            return 1
        if not os.path.isfile(report_path):
            tail = '\n'.join((proc.stdout + proc.stderr).strip().splitlines()[-20:])
            print(f'speakeasy-run: speakeasy produced no report (exit {proc.returncode}):\n{tail}', file=sys.stderr)
            return 1
        with open(report_path, encoding='utf-8') as fh:
            report = json.load(fh)

    blobs = Blobs(report.get('data') or {})
    warnings: list[str] = []
    doc = {
        'tool': 'speakeasy',
        'version': version(),
        'report_version': report.get('report_version'),
        'file_name': os.path.basename(sample_path),
        'size': len(sample),
        'sha256': sample_sha256,
        'arch': report.get('arch'),
        'file_type': report.get('file_type'),
        'image_base': report.get('image_base'),
        'emulation_seconds': round(report.get('emulation_total_runtime') or 0, 3),
        'limits': {'per_run_seconds': PER_RUN_TIME, 'total_seconds': TOTAL_TIME},
        'errors': [clip(json.dumps(e) if not isinstance(e, str) else e, MAX_ARG_TEXT) for e in report.get('errors') or []],
        **condense(report, blobs, env_names()),
        'warnings': warnings,
    }
    for kind, total in doc['totals'].items():
        shown = len(doc['api_calls']) if kind == 'api' else len(doc['events'].get(kind, []))
        if total > shown:
            warnings.append(f'{total} {kind} events; only the first {shown} are listed')

    rec = Recovered(out_dir, sample_sha256, warnings)
    module = os.path.basename(sample_path)
    input_pid = (doc['processes'][0] if doc['processes'] else {}).get('pid')
    runs = report.get('runs') or []
    own_runs = [r for r in runs if r.get('pid') == input_pid]
    image_changes = None
    if own_runs and report.get('image_base'):
        image_changes = dump_own_image(rec, sample, report, own_runs[-1], blobs, module)
    for index, run in enumerate(runs):
        for dropped in run.get('dropped_files') or []:
            data = blobs.get(dropped.get('data_ref'))
            if data:
                rec.add('dropped', dropped['path'], data, f'run {index}: written to {dropped["path"]}')
        for event in run.get('events') or []:
            if event.get('event') == 'mem_write' and event.get('data_ref'):
                data = blobs.get(event['data_ref'])
                if data:
                    recover_pes(rec, data, f'write-{event.get("pid")}-{event.get("base")}',
                                f'run {index}: written into {event.get("path")} at {event.get("base")}')
        for region in run.get('dynamic_code') or []:
            for n, contents in enumerate(region.get('contents') or []):
                data = blobs.get(contents.get('data_ref'))
                if not data or len(data.rstrip(b'\0')) < MIN_CODE_SIZE:
                    continue
                recover_pes(rec, data, f'code-{region["region"]}', f'run {index}: code run at {region["region"]}')
                rec.add('code', f'run{index}-{region["region"]}-{n}.bin', data.rstrip(b'\0'),
                        f'run {index}: code run at {region["region"]} ({region.get("tag") or "untagged"})')
        for region in (run.get('memory') or {}).get('layout') or []:
            tag = region.get('tag') or ''
            if tag.startswith('emu.') or not region.get('data_ref'):
                continue
            data = blobs.get(region['data_ref'])
            if data:
                recover_pes(rec, data, f'{tag or "region"}-{region["base"]}',
                            f'run {index}: {tag or "memory"} at {region["base"]}')
    rec.finish()
    doc['recovered'] = rec.items
    doc['image_changes'] = image_changes
    doc['behaviours'] = behaviours(doc)
    json.dump(doc, sys.stdout)
    sys.stdout.write('\n')
    return 0


if __name__ == '__main__':
    sys.exit(main())
