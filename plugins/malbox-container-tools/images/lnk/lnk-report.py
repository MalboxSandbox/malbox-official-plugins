#!/usr/bin/env python3
"""lnk-report: parse a Windows shortcut (.lnk) with LnkParse3, print one JSON document.

Usage: lnk-report <sample> <out dir>

Reports what the shortcut runs (target, arguments, working directory, window
style), how it presents itself (description, icon), where it was made (the
distributed link tracker's NetBIOS machine name and the MAC addresses in its
version-1 object ids, volume serial and label, network share) and the target's
timestamps. Flags the shortcut tricks malware uses: a system binary that runs
code (LOLBin) with arguments, arguments padded or longer than the 260
characters Explorer shows, a minimised window, an icon borrowed from another
file, and data appended after the shortcut.

Files written below <out dir>/extracted/, which malbox re-analyses:
  command-line.cmd   target and arguments, when the shortcut has arguments, so
                     that the script tools deobfuscate them
  appended.<ext>     data appended after the shortcut's terminal block

Exits 0 when the file parses as a shortcut; exits 1 otherwise.
"""

from __future__ import annotations

import datetime
import hashlib
import importlib.metadata
import json
import ntpath
import os
import re
import sys
import uuid

import LnkParse3

# HeaderSize 0x4C and the ShellLink CLSID {00021401-0000-0000-C000-000000000046}.
SIGNATURE = b'L\x00\x00\x00\x01\x14\x02\x00\x00\x00\x00\x00\xc0\x00\x00\x00\x00\x00\x00F'
EXPLORER_LIMIT = 260
PADDING = re.compile(r'\s{32,}')
URL = re.compile(r'\bhttps?://[^\s"\'<>`]{3,2048}', re.IGNORECASE)
# Programs a shortcut can use to run code it carries in its arguments.
LOLBINS = {
    'powershell.exe': ('T1059.001', 'PowerShell'), 'pwsh.exe': ('T1059.001', 'PowerShell'),
    'cmd.exe': ('T1059.003', 'Windows Command Shell'),
    'wscript.exe': ('T1059.005', 'Visual Basic'), 'cscript.exe': ('T1059.005', 'Visual Basic'),
    'mshta.exe': ('T1218.005', 'Mshta'), 'rundll32.exe': ('T1218.011', 'Rundll32'),
    'regsvr32.exe': ('T1218.010', 'Regsvr32'), 'msiexec.exe': ('T1218.007', 'Msiexec'),
    'certutil.exe': ('T1140', 'Deobfuscate/Decode Files or Information'),
    'bitsadmin.exe': ('T1197', 'BITS Jobs'),
    'forfiles.exe': ('T1202', 'Indirect Command Execution'), 'conhost.exe': ('T1202', 'Indirect Command Execution'),
    'explorer.exe': ('T1202', 'Indirect Command Execution'), 'pcalua.exe': ('T1202', 'Indirect Command Execution'),
    'curl.exe': ('T1105', 'Ingress Tool Transfer'), 'wmic.exe': ('T1047', 'Windows Management Instrumentation'),
    'schtasks.exe': ('T1053.005', 'Scheduled Task'), 'regasm.exe': ('T1218.009', 'Regsvcs/Regasm'),
    'regsvcs.exe': ('T1218.009', 'Regsvcs/Regasm'), 'installutil.exe': ('T1218.004', 'InstallUtil'),
    'odbcconf.exe': ('T1218.008', 'Odbcconf'), 'cmstp.exe': ('T1218.003', 'CMSTP'),
}
MAGIC = [(b'MZ', 'exe'), (b'PK\x03\x04', 'zip'), (b'\xd0\xcf\x11\xe0', 'ole'), (b'%PDF', 'pdf'),
         (b'MSCF', 'cab'), (b'Rar!', 'rar'), (b"7z\xbc\xaf'\x1c", '7z'), (b'\x1f\x8b', 'gz')]


def plain(value):
    """`value` with datetimes as ISO 8601 text, recursively."""
    if isinstance(value, datetime.datetime):
        return value.replace(microsecond=0).isoformat()
    if isinstance(value, dict):
        return {k: plain(v) for k, v in value.items()}
    if isinstance(value, list):
        return [plain(v) for v in value]
    if isinstance(value, bytes):
        return value.hex()
    return value


def id_list_path(items: list[dict]) -> str | None:
    """The target path the shell item id list spells out, when it is a file system path."""
    parts = []
    for item in items:
        if item.get('class') == 'Volume Item' and item.get('volume_name'):
            parts = [item['volume_name'].rstrip('\\')]
        elif item.get('class') in ('File entry', 'Network location') and parts:
            long_names = [e.get('long_name') for e in item.get('extension_blocks') or [] if e.get('long_name')]
            name = long_names[0] if long_names else item.get('primary_name') or item.get('location')
            if name:
                parts.append(name)
    return '\\'.join(parts) if len(parts) > 1 else None


def target_of(doc: dict) -> tuple[str | None, str | None]:
    """The shortcut's target and where it was read from."""
    info = doc.get('link_info') or {}
    base = info.get('local_base_path_unicode') or info.get('local_base_path')
    suffix = info.get('common_path_suffix_unicode') or info.get('common_path_suffix') or ''
    if base:
        return base + suffix, 'link info'
    location = info.get('location_info') or {}
    share = location.get('net_name_unicode') or location.get('net_name')
    if share:
        return share.rstrip('\\') + ('\\' + suffix if suffix else ''), 'network share'
    env = (doc.get('extra') or {}).get('ENVIRONMENTAL_VARIABLES_LOCATION_BLOCK') or {}
    if env.get('target_unicode') or env.get('target_ansi'):
        return env.get('target_unicode') or env.get('target_ansi'), 'environment variables block'
    path = id_list_path((doc.get('target') or {}).get('items') or [])
    if path:
        return path, 'item id list'
    relative = (doc.get('data') or {}).get('relative_path')
    return (relative, 'relative path') if relative else (None, None)


def mac_of(droid: str | None) -> str | None:
    """The MAC address in a version-1 (time-based) UUID, as Windows link tracking makes them."""
    try:
        value = uuid.UUID(droid)
    except (TypeError, ValueError):
        return None
    if value.version != 1:
        return None
    return ':'.join(f'{(value.node >> s) & 0xFF:02x}' for s in range(40, -8, -8))


def main() -> int:
    if len(sys.argv) != 3:
        print('usage: lnk-report <sample> <out dir>', file=sys.stderr)
        return 2
    sample, out_dir = sys.argv[1], sys.argv[2]
    try:
        with open(sample, 'rb') as fh:
            data = fh.read()
    except OSError as e:
        print(f'lnk-report: cannot read {sample}: {e}', file=sys.stderr)
        return 1
    if not data.startswith(SIGNATURE):
        print('lnk-report: not a Windows shortcut (no shell link header)', file=sys.stderr)
        return 1
    try:
        with open(sample, 'rb') as fh:
            parsed = LnkParse3.lnk_file(fh)
            doc = plain(parsed.get_json())
    except Exception as e:  # noqa: BLE001 - LnkParse3 raises anything on a file that is not a shortcut
        print(f'lnk-report: not a Windows shortcut: {type(e).__name__}: {e}', file=sys.stderr)
        return 1

    strings = doc.get('data') or {}
    extra = doc.get('extra') or {}
    header = doc.get('header') or {}
    arguments = strings.get('command_line_arguments') or ''
    target, target_source = target_of(doc)
    program = ntpath.basename(target or '').lower()
    icon_block = extra.get('ICON_LOCATION_BLOCK') or {}
    icon = strings.get('icon_location') or icon_block.get('target_unicode') or icon_block.get('target_ansi')
    tracker = extra.get('DISTRIBUTED_LINK_TRACKER_BLOCK') or {}
    droids = [tracker.get(k) for k in ('droid_file_identifier', 'birth_droid_file_identifier') if tracker.get(k)]
    macs = sorted({m for m in map(mac_of, droids) if m})
    location = (doc.get('link_info') or {}).get('location_info') or {}

    os.makedirs(os.path.join(out_dir, 'extracted'), exist_ok=True)
    extracted = []
    command_line = f'{target or ""} {arguments}'.strip() if arguments else None
    if command_line:
        with open(os.path.join(out_dir, 'extracted', 'command-line.cmd'), 'w', encoding='utf-8') as fh:
            fh.write(command_line + '\r\n')
        extracted.append({'name': 'command-line.cmd', 'content': 'target and arguments',
                          'size': len(command_line.encode('utf-8')) + 2})

    appended = None
    terminal = extra.get('TERMINAL_BLOCK') or {}
    if terminal.get('appended_data_sha256') and terminal.get('size', 0) > 4:
        blob = data[len(data) - (terminal['size'] - 4):]
        if hashlib.sha256(blob).hexdigest() == terminal['appended_data_sha256']:
            ext = next((e for magic, e in MAGIC if blob.startswith(magic)), 'bin')
            name = f'appended.{ext}'
            with open(os.path.join(out_dir, 'extracted', name), 'wb') as fh:
                fh.write(blob)
            appended = {'offset': len(data) - len(blob), 'size': len(blob), 'sha256': terminal['appended_data_sha256'],
                        'format': ext}
            extracted.append({'name': name, 'content': 'data appended after the shortcut', 'size': len(blob)})

    lolbin = LOLBINS.get(program)
    signals = {
        'lolbin': bool(lolbin and arguments),
        'technique': {'id': lolbin[0], 'name': lolbin[1]} if lolbin and arguments else None,
        'padded_arguments': bool(PADDING.search(arguments)),
        'long_command_line': len(command_line or '') > EXPLORER_LIMIT,
        'minimised': header.get('windowstyle') == 'SW_SHOWMINNOACTIVE',
        'borrowed_icon': bool(icon and target and ntpath.basename(icon).lower() != program),
        'appended_executable': bool(appended and appended['format'] == 'exe'),
    }

    json.dump({
        'tool': 'lnkparse3',
        'version': importlib.metadata.version('LnkParse3'),
        'file_name': os.path.basename(sample),
        'size': len(data),
        'sha256': hashlib.sha256(data).hexdigest(),
        'target': target,
        'target_source': target_source,
        'arguments': arguments,
        'command_line': command_line,
        'working_directory': strings.get('working_directory'),
        'relative_path': strings.get('relative_path'),
        'description': strings.get('description'),
        'icon_location': icon,
        'icon_index': header.get('icon_index'),
        'window_style': header.get('windowstyle'),
        'hotkey': header.get('hotkey'),
        'link_flags': header.get('link_flags') or [],
        'file_flags': header.get('file_flags') or [],
        'target_times': {'created': header.get('creation_time'), 'accessed': header.get('accessed_time'),
                         'modified': header.get('modified_time')},
        'target_size': header.get('file_size'),
        'machine_id': tracker.get('machine_identifier') or None,
        'droids': droids,
        'mac_addresses': macs,
        'volume': {'drive_type': location.get('drive_type'), 'serial': location.get('drive_serial_number'),
                   'label': location.get('volume_label_unicode') or location.get('volume_label')},
        'network_share': location.get('net_name_unicode') or location.get('net_name'),
        'urls': sorted({u.rstrip('.,;)\'"') for u in URL.findall(command_line or '')}),
        'appended': appended,
        'extracted': extracted,
        'signals': signals,
        'extra_blocks': {k: v for k, v in extra.items() if k != 'TERMINAL_BLOCK'},
        'id_list': (doc.get('target') or {}).get('items') or [],
    }, sys.stdout, default=str)
    sys.stdout.write('\n')
    return 0


if __name__ == '__main__':
    sys.exit(main())
