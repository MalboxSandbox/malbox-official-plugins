#!/opt/venv/bin/python3
"""dotnet-report: .NET assembly metadata (dnfile) and C# decompilation (ilspycmd), one JSON document.

Usage: dotnet-report <sample> <out dir>

Reports the CLR header, the assembly and its references, the module MVID and
type library id (the GuidAttribute, which a builder keeps across builds), the
types and methods, P/Invoke imports, the framework members the code uses that
loaders, injectors and stealers rely on, user strings and URLs in them, the
manifest resources, and how many names look obfuscated. Nothing is executed.

Files written below <out dir>/extracted/, which malbox re-analyses:
  resources/<name>        each embedded manifest resource (payloads often hide here)
  decompiled/<name>.cs    the assembly decompiled to C# by ILSpy

Exits 0 when the file is a .NET assembly; exits 1 otherwise.
"""

from __future__ import annotations

import hashlib
import importlib.metadata
import json
import os
import re
import subprocess
import sys
import uuid

import dnfile

ILSPYCMD = '/opt/ilspycmd/ilspycmd'
ILSPY_TIMEOUT = 300
MAX_DECOMPILED = 32 * 1024 * 1024
MAX_PREVIEW = 64 * 1024
MAX_ROWS = 2000
MAX_NAME = 100
URL = re.compile(r'\bhttps?://[^\s"\'<>`]{3,2048}', re.IGNORECASE)
# A name obfuscators produce: non-ASCII or unprintable characters, or one or two characters.
OBFUSCATED_NAME = re.compile(r'[^\x21-\x7e]|^.{1,2}$')
# Framework members by what they let code do: `Namespace.Type::Member` patterns.
NOTABLE_MEMBERS = [
    ('code loading', re.compile(r'^System\.Reflection\.Assembly::(Load|LoadFile|LoadFrom|UnsafeLoadFrom)$'
                                r'|^System\.AppDomain::Load$|^System\.Reflection\.(MethodBase|MethodInfo)::Invoke$'
                                r'|^System\.Activator::CreateInstance$|^System\.Reflection\.Emit\.')),
    ('decoding', re.compile(r'^System\.Convert::FromBase64String$'
                            r'|^System\.Security\.Cryptography\..*::(CreateDecryptor|TransformFinalBlock)$'
                            r'|^System\.IO\.Compression\.(GZipStream|DeflateStream|BrotliStream)::\.ctor$')),
    ('resources', re.compile(r'^System\.Reflection\.Assembly::GetManifestResource(Stream|Names)$'
                             r'|^System\.Resources\.ResourceManager::')),
    ('network', re.compile(r'^System\.Net\.(WebClient|WebRequest|HttpWebRequest|Http\.HttpClient|Sockets\.(TcpClient|Socket))::'
                           r'|^System\.Net\.Mail\.SmtpClient::|^System\.Net\.Dns::')),
    ('processes', re.compile(r'^System\.Diagnostics\.Process::(Start|GetProcesses|GetProcessesByName|Kill)$')),
    ('registry', re.compile(r'^Microsoft\.Win32\.(Registry|RegistryKey)::(SetValue|CreateSubKey|OpenSubKey|DeleteValue)$')),
    ('native memory', re.compile(r'^System\.Runtime\.InteropServices\.Marshal::'
                                 r'(Copy|GetDelegateForFunctionPointer|AllocHGlobal|WriteByte|WriteInt32)$')),
    ('system information', re.compile(r'^System\.Management\.(ManagementObjectSearcher|ManagementClass)::'
                                      r'|^System\.Environment::(get_MachineName|get_UserName|GetFolderPath)$')),
    ('screen and input', re.compile(r'^System\.Drawing\.Graphics::CopyFromScreen$|^System\.Windows\.Forms\.Clipboard::')),
    ('crypto wallets and browsers', re.compile(r'^System\.Security\.Cryptography\.ProtectedData::Unprotect$')),
]
# P/Invoke imports that move code into memory and run it there.
INJECTION_IMPORTS = {'virtualallocex', 'writeprocessmemory', 'createremotethread', 'ntunmapviewofsection',
                     'zwunmapviewofsection', 'setthreadcontext', 'wow64setthreadcontext', 'queueuserapc',
                     'ntwritevirtualmemory', 'rtlcreateuserthread'}
NATIVE_EXEC_IMPORTS = {'virtualalloc', 'virtualprotect', 'createthread', 'loadlibrarya', 'loadlibraryw', 'getprocaddress'}
# Assembly attributes whose constructor takes one string.
STRING_ATTRIBUTES = {'Guid', 'TargetFramework', 'AssemblyTitle', 'AssemblyDescription', 'AssemblyCompany',
                     'AssemblyProduct', 'AssemblyCopyright', 'AssemblyTrademark', 'AssemblyFileVersion',
                     'AssemblyInformationalVersion', 'AssemblyConfiguration'}


def text(value) -> str | None:
    if value is None:
        return None
    value = getattr(value, 'value', value)
    if isinstance(value, bytes):
        return value.decode('utf-8', 'replace')
    return str(value)


def guid(value) -> str | None:
    """A #GUID heap item as text (stored little-endian, like System.Guid)."""
    raw = getattr(value, 'value', value)
    if isinstance(raw, (bytes, bytearray)) and len(raw) == 16:
        return str(uuid.UUID(bytes_le=bytes(raw)))
    return text(raw)


def sanitise(name: str) -> str:
    return (re.sub(r'[^A-Za-z0-9._-]', '_', name).strip('._') or 'resource')[:MAX_NAME]


def ser_string(blob: bytes, pos: int) -> str | None:
    """The SerString at `pos` of a custom attribute blob (ECMA-335 II.23.3)."""
    if pos >= len(blob) or blob[pos] == 0xFF:
        return None
    first = blob[pos]
    if first < 0x80:
        size, pos = first, pos + 1
    elif first < 0xC0:
        size, pos = ((first & 0x3F) << 8) | blob[pos + 1], pos + 2
    else:
        size, pos = ((first & 0x1F) << 24) | (blob[pos + 1] << 16) | (blob[pos + 2] << 8) | blob[pos + 3], pos + 4
    return blob[pos:pos + size].decode('utf-8', 'replace')


def rows(table) -> list:
    return list(getattr(table, 'rows', None) or []) if table is not None else []


def type_name(row) -> str:
    namespace, name = text(getattr(row, 'TypeNamespace', None)), text(getattr(row, 'TypeName', None))
    return f'{namespace}.{name}' if namespace else (name or '?')


def assembly_attributes(md) -> dict[str, str]:
    """The string argument of each STRING_ATTRIBUTES attribute of the assembly, keyed without `Attribute`."""
    found = {}
    for row in rows(md.CustomAttribute):
        if row.Parent.table is None or row.Parent.table.name != 'Assembly':
            continue
        ctor = row.Type.row
        cls = ctor.Class.row if ctor is not None and hasattr(ctor, 'Class') else None
        name = (text(getattr(cls, 'TypeName', None)) or '').removesuffix('Attribute')
        blob = row.Value.value if row.Value is not None else b''
        if name in STRING_ATTRIBUTES and blob[:2] == b'\x01\x00':
            value = ser_string(blob, 2)
            if value is not None:
                found[name] = value
    return found


def user_strings(net) -> list[str]:
    heap = net.user_strings
    if heap is None:
        return []
    found, offset, size = [], 1, heap.sizeof()
    while offset < size and len(found) < MAX_ROWS:
        try:
            item = heap.get(offset, errors='replace')
        except Exception:  # noqa: BLE001 - a corrupt heap ends the walk, not the report
            break
        if item is None or not item.raw_size:
            break
        if item.value:
            found.append(item.value)
        offset += item.raw_size
    return found


def resources(net, out_dir: str, warnings: list[str]) -> list[dict]:
    rows = []
    for res in net.resources or []:
        name = text(res.name) or 'resource'
        row = {'name': name, 'public': bool(res.public), 'size': None, 'sha256': None, 'artifact': None, 'entries': []}
        data = res.data
        if isinstance(data, (bytes, bytearray)):
            row['size'], row['sha256'] = len(data), hashlib.sha256(data).hexdigest()
            rel = f'resources/{sanitise(name)}'
            path = os.path.join(out_dir, 'extracted', rel)
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, 'wb') as fh:
                fh.write(data)
            row['artifact'] = rel
        else:
            # A parsed .resources set: list its entries.
            for entry in getattr(data, 'entries', None) or []:
                value = getattr(entry, 'data', None)
                row['entries'].append({'name': text(getattr(entry, 'name', None)),
                                       'type': text(getattr(entry, 'type_name', None)),
                                       'size': len(value) if isinstance(value, (bytes, bytearray)) else None})
            raw = getattr(data, 'data', None) or getattr(res, 'raw_data', None)
            if isinstance(raw, (bytes, bytearray)):
                row['size'], row['sha256'] = len(raw), hashlib.sha256(raw).hexdigest()
        rows.append(row)
    if not rows and net.resources is None:
        warnings.append('the manifest resources could not be read')
    return rows


def decompile(sample: str, out_dir: str, name: str, warnings: list[str]) -> dict:
    rel = f'decompiled/{sanitise(os.path.splitext(name)[0])}.cs'
    path = os.path.join(out_dir, 'extracted', rel)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    try:
        with open(path, 'wb') as fh:
            proc = subprocess.run([ILSPYCMD, sample], stdout=fh, stderr=subprocess.PIPE, timeout=ILSPY_TIMEOUT,
                                  check=False, env={**os.environ, 'HOME': '/tmp'})
    except subprocess.TimeoutExpired:
        os.remove(path)
        warnings.append(f'ILSpy did not finish within {ILSPY_TIMEOUT} s; no decompiled source')
        return {'ok': False, 'artifact': None, 'size': 0, 'preview': None, 'truncated': False}
    size = os.path.getsize(path)
    if proc.returncode != 0 or size == 0:
        os.remove(path)
        message = proc.stderr.decode('utf-8', 'replace').strip().splitlines()
        warnings.append(f'ILSpy failed (exit {proc.returncode}): {message[-1] if message else "no output"}')
        return {'ok': False, 'artifact': None, 'size': 0, 'preview': None, 'truncated': False}
    truncated = size > MAX_DECOMPILED
    if truncated:
        os.truncate(path, MAX_DECOMPILED)
        warnings.append(f'the decompiled source ({size} bytes) was cut to {MAX_DECOMPILED} bytes')
    with open(path, 'rb') as fh:
        preview = fh.read(MAX_PREVIEW).decode('utf-8', 'replace')
    return {'ok': True, 'artifact': rel, 'size': size, 'preview': preview, 'truncated': truncated,
            'preview_truncated': size > MAX_PREVIEW}


def main() -> int:
    if len(sys.argv) != 3:
        print('usage: dotnet-report <sample> <out dir>', file=sys.stderr)
        return 2
    sample, out_dir = sys.argv[1], sys.argv[2]
    try:
        with open(sample, 'rb') as fh:
            data = fh.read()
        pe = dnfile.dnPE(data=data)
    except Exception as e:  # noqa: BLE001 - dnfile/pefile raise many kinds of errors on non-PE input
        print(f'dotnet-report: cannot parse {sample}: {type(e).__name__}: {e}', file=sys.stderr)
        return 1
    net = pe.net
    if net is None or net.mdtables is None:
        print('dotnet-report: not a .NET assembly (no CLR metadata)', file=sys.stderr)
        return 1
    md = net.mdtables
    warnings: list[str] = []

    assembly = None
    if rows(md.Assembly):
        a = md.Assembly.rows[0]
        assembly = {'name': text(a.Name), 'version': f'{a.MajorVersion}.{a.MinorVersion}.{a.BuildNumber}.{a.RevisionNumber}',
                    'culture': text(a.Culture) or None,
                    'public_key_token': (hashlib.sha1(a.PublicKey.value).digest()[-8:][::-1].hex()
                                         if a.PublicKey is not None and a.PublicKey.value else None)}
    module = rows(md.Module)[0] if rows(md.Module) else None
    attributes = assembly_attributes(md)

    member_refs = []
    for r in rows(md.MemberRef):
        parent = r.Class.row if r.Class is not None else None
        owner = type_name(parent) if parent is not None and hasattr(parent, 'TypeName') else '?'
        member_refs.append(f'{owner}::{text(r.Name)}')
    notable = []
    for member in sorted(set(member_refs)):
        for category, pattern in NOTABLE_MEMBERS:
            if pattern.search(member):
                notable.append({'member': member, 'category': category})
                break

    imports = []
    for r in rows(md.ImplMap):
        scope = r.ImportScope.row if r.ImportScope is not None else None
        forwarded = r.MemberForwarded.row if r.MemberForwarded is not None else None
        imports.append({'dll': text(getattr(scope, 'Name', None)), 'function': text(r.ImportName),
                        'method': text(getattr(forwarded, 'Name', None))})
    import_names = {(i['function'] or '').lower() for i in imports}

    types = [{'namespace': text(t.TypeNamespace) or '', 'name': text(t.TypeName)} for t in rows(md.TypeDef)]
    methods = [text(m.Name) for m in rows(md.MethodDef)]
    names = [t['name'] for t in types if t['name'] != '<Module>'] + [m for m in methods if m not in ('.ctor', '.cctor')]
    obfuscated = sum(1 for n in names if n and OBFUSCATED_NAME.search(n))

    strings = user_strings(net)
    urls = sorted({u.rstrip('.,;)\'"') for s in strings for u in URL.findall(s)})
    os.makedirs(os.path.join(out_dir, 'extracted'), exist_ok=True)
    resource_rows = resources(net, out_dir, warnings)
    decompiled = decompile(sample, out_dir, os.path.basename(sample), warnings)

    categories = {n['category'] for n in notable}
    signals = {
        'injection_imports': sorted(import_names & INJECTION_IMPORTS),
        'native_exec_imports': sorted(import_names & NATIVE_EXEC_IMPORTS),
        # Loads an assembly from bytes it decoded or read from its resources.
        'reflective_loading': 'code loading' in categories and bool(categories & {'decoding', 'resources'}),
        'obfuscated_names': len(names) >= 10 and obfuscated >= 0.5 * len(names),
    }
    flags = net.Flags
    json.dump({
        'tool': 'dnfile',
        'dnfile_version': importlib.metadata.version('dnfile'),
        'file_name': os.path.basename(sample),
        'size': len(data),
        'sha256': hashlib.sha256(data).hexdigest(),
        'runtime_version': f'{net.struct.MajorRuntimeVersion}.{net.struct.MinorRuntimeVersion}',
        'metadata_version': text(net.metadata.struct.Version).rstrip('\0') if net.metadata is not None else None,
        'clr_flags': [f.removeprefix('CLR_') for f in ('CLR_ILONLY', 'CLR_32BITREQUIRED', 'CLR_PREFER_32BIT',
                      'CLR_STRONGNAMESIGNED', 'CLR_NATIVE_ENTRYPOINT', 'CLR_TRACKDEBUGDATA') if getattr(flags, f, False)],
        'entry_point_token': f'0x{net.struct.EntryPointTokenOrRva:08x}',
        'assembly': assembly,
        'module': {'name': text(module.Name), 'mvid': guid(module.Mvid)} if module is not None else None,
        'typelib_id': attributes.get('Guid'),
        'target_framework': attributes.get('TargetFramework'),
        'attributes': attributes,
        'references': [{'name': text(r.Name), 'version': f'{r.MajorVersion}.{r.MinorVersion}.{r.BuildNumber}.{r.RevisionNumber}'}
                       for r in rows(md.AssemblyRef)],
        'counts': {'types': len(types), 'methods': len(methods), 'member_refs': len(member_refs),
                   'user_strings': len(strings), 'resources': len(resource_rows)},
        'types': types[:MAX_ROWS],
        'imports': imports,
        'notable_members': notable,
        'user_strings': strings,
        'urls': urls,
        'resources': resource_rows,
        'obfuscated_names': {'obfuscated': obfuscated, 'total': len(names)},
        'decompiled': decompiled,
        'signals': signals,
        'warnings': warnings,
    }, sys.stdout)
    sys.stdout.write('\n')
    return 0


if __name__ == '__main__':
    sys.exit(main())
