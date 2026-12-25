#!/usr/bin/env python3
"""script-deob: peel and deobfuscate a script with Binary Refinery, print one JSON document.

Usage: script-deob <artifact type> <sample> <out dir>

Nothing is executed. The script (PowerShell, JScript/JavaScript, VBScript,
batch, or the scripts of an HTML/HTA/WSF/WSC file) is deobfuscated with
Binary Refinery's AST deobfuscators (dps1, djs, dvba) or its batch emulator
(bat), and both the original and the deobfuscated text are searched for
encoded layers: PowerShell -EncodedCommand arguments, base64 and hex strings,
byte and character-code arrays, and Windows Script Encoder blocks. Decoded
layers are decompressed when they are gzip or zlib data. A layer that reads as
text is treated as a script again, up to MAX_DEPTH levels; anything else is a
payload.

Files written below <out dir>/layers/, which malbox re-analyses:
  <n>-<language>.<ext>   each script layer, deobfuscated when that changed it
  <n>-payload.<ext>      each decoded binary: executables and known formats,
                         and other data of at least MIN_DATA bytes (shellcode)

Indicators (URLs, domains, IPv4 addresses, email addresses) are extracted
from every script layer with Binary Refinery's xtp.

Exits 0 whenever the sample could be read.
"""

from __future__ import annotations

import base64
import binascii
import collections
import gzip
import hashlib
import json
import math
import os
import re
import signal
import sys
import zlib

import refinery
from refinery.lib.loader import get_entry_point

MAX_DEPTH = 8
MAX_LAYERS = 64
MAX_DEOB_INPUT = 4 * 1024 * 1024
MAX_PEEL_INPUT = 16 * 1024 * 1024
UNIT_TIMEOUT = 60
MAX_PREVIEW = 32 * 1024
MAX_INDICATORS = 500
MIN_DATA = 512
MIN_B64 = 64
MIN_HEX = 64
MIN_ARRAY = 16

# Artifact type (malbox identification) -> script language.
TYPE_LANGUAGE = {
    'code/powershell': 'powershell',
    'code/javascript': 'javascript', 'code/js': 'javascript',
    'code/vbs': 'vbscript', 'code/vba': 'vbscript', 'code/vbe': 'vbscript',
    'code/batch': 'batch',
    'code/html': 'html', 'code/hta': 'html', 'code/html/component': 'html', 'code/wsf': 'html', 'code/wsc': 'html',
}
EXTENSION = {'powershell': 'ps1', 'javascript': 'js', 'vbscript': 'vbs', 'batch': 'bat', 'html': 'html', 'text': 'txt'}
# Formats worth handing to the other tools even when they are small.
MAGIC = [
    (b'MZ', 'pe', 'exe'), (b'\x7fELF', 'elf', 'elf'), (b'PK\x03\x04', 'zip', 'zip'),
    (b'\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1', 'ole', 'ole'), (b'%PDF', 'pdf', 'pdf'), (b'Rar!\x1a\x07', 'rar', 'rar'),
    (b"7z\xbc\xaf'\x1c", '7z', '7z'), (b'MSCF', 'cab', 'cab'), (b'L\x00\x00\x00\x01\x14\x02\x00', 'lnk', 'lnk'),
    (b'{\\rtf', 'rtf', 'rtf'), (b'\xca\xfe\xba\xbe', 'macho', 'bin'), (b'\xcf\xfa\xed\xfe', 'macho', 'bin'),
]
EXECUTABLE = {'pe', 'elf', 'macho'}
# Media that web pages embed as data: URIs; neither scripts nor payloads.
MEDIA = (b'\x89PNG', b'\xff\xd8\xff', b'GIF8', b'wOFF', b'wOF2', b'\x00\x00\x01\x00', b'OTTO', b'\x00\x01\x00\x00\x00')

ENCODED_COMMAND = re.compile(
    rb'(?i)(?<![\w-])-(?:e|ec|en|enc|enco|encod|encode|encoded|encodedc\w*)\s+["\']?([A-Za-z0-9+/]{16,}={0,2})')
BASE64 = re.compile(rb'(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{%d,}={0,2}(?![A-Za-z0-9+/=])' % MIN_B64)
# A standalone token: hex runs inside base64 strings ("AAAA…") are not hex data.
HEX = re.compile(rb'(?<![A-Za-z0-9+/])(?:[0-9A-Fa-f]{2}){%d,}(?![A-Za-z0-9+/=])' % (MIN_HEX // 2))
HEX_ONLY = re.compile(rb'[0-9A-Fa-f]+')
NUMBER = rb'(?:0[xX][0-9A-Fa-f]{1,4}|\d{1,5})'
ARRAY = re.compile(rb'(?<![\w.])%s(?:\s*[,;]\s*%s){%d,}' % (NUMBER, NUMBER, MIN_ARRAY - 1))
WSH_ENCODED = re.compile(rb'#@~\^[A-Za-z0-9+/]{6}==.*?[A-Za-z0-9+/]{6}==\^#~@', re.DOTALL)
SCRIPT_TAG = re.compile(rb'<script\b([^>]*)>(.*?)</script\s*>', re.IGNORECASE | re.DOTALL)
LANGUAGE_ATTR = re.compile(rb'''\b(?:language|type)\s*=\s*["']?([\w/.+-]+)''', re.IGNORECASE)

LANGUAGE_HINTS = {
    'powershell': re.compile(r'(?i)\$[a-z_{][\w:}]*|\biex\b|invoke-\w+|new-object\b|\[convert\]|-join\b|frombase64string'
                             r'|\[system\.|\bwrite-host\b|-bxor\b'),
    'javascript': re.compile(r'\bvar\s+\w|\bfunction\s*\w*\s*\(|new\s+ActiveXObject|\beval\s*\(|\bWScript\.|\bdocument\.'
                             r'|\bString\.fromCharCode\b|=>|\bconst\s+\w|\blet\s+\w'),
    'vbscript': re.compile(r'(?i)^\s*dim\s+\w|\bcreateobject\s*\(|\bchrw?\s*\(|\bend\s+(sub|function)\b|^\s*set\s+\w+\s*=\s*\w'
                           r'|\bexecute(global)?\b|\bwscript\.shell\b', re.MULTILINE),
    'batch': re.compile(r'(?i)^\s*@?echo\s+(off|on)\b|^\s*set\s+/?\w*\s*\w+=|%~?\w+%|\bcmd(\.exe)?\s+/[ck]\b|^\s*goto\s+\w'
                        r'|^\s*:\w+\s*$', re.MULTILINE),
    'html': re.compile(r'(?i)<(html|script|body|iframe|div|hta:application|job|component|head)\b'),
}


class Timeout(Exception):
    pass


def _alarm(signum, frame):
    raise Timeout()


def unit(name: str, *args, **kwargs):
    return get_entry_point(name)(*args, **kwargs)


def run_unit(name: str, data: bytes, warnings: list[str], *args, chunks: bool = False, **kwargs) -> bytes | list[bytes] | None:
    """Output of refinery unit `name` on `data`, or None when it fails or times out."""
    signal.signal(signal.SIGALRM, _alarm)
    signal.alarm(UNIT_TIMEOUT)
    try:
        pipeline = data | unit(name, *args, **kwargs)
        return [bytes(c) for c in pipeline] if chunks else bytes(pipeline)
    except Timeout:
        warnings.append(f'{name} did not finish within {UNIT_TIMEOUT} s; its output was skipped')
    except Exception as e:  # noqa: BLE001 - a unit failing on hostile input is a result, not a crash
        warnings.append(f'{name} failed: {type(e).__name__}: {str(e)[:200]}')
    finally:
        signal.alarm(0)
    return None


def entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = collections.Counter(data)
    return round(-sum(c / len(data) * math.log2(c / len(data)) for c in counts.values()), 3)


def as_text(data: bytes) -> str | None:
    """`data` as text when it reads as text (UTF-16LE, UTF-8 or Latin-1, with a BOM or not)."""
    if not data:
        return None
    if data.startswith((b'\xff\xfe', b'\xfe\xff')) or (len(data) >= 4 and data[1::2].count(0) > len(data) // 4):
        try:
            text = data.decode('utf-16')
        except UnicodeDecodeError:
            text = None
        if text is not None:
            return text if printable(text) else None
    try:
        text = data.decode('utf-8-sig')
    except UnicodeDecodeError:
        # Not UTF-8: text only when it is (nearly) all ASCII, since any byte decodes as Latin-1.
        text = data.decode('latin-1')
        return text if printable(text, ascii_only=True) else None
    return text if printable(text) else None


def printable(text: str, ascii_only: bool = False) -> bool:
    if not text.strip():
        return False
    good = sum((c.isprintable() and (not ascii_only or c < '\x7f')) or c in '\r\n\t' for c in text)
    return good >= 0.95 * len(text)


def guess_language(text: str, fallback: str) -> str:
    sample = text[:50000]
    scores = {lang: len(pattern.findall(sample)) for lang, pattern in LANGUAGE_HINTS.items()}
    best = max(scores, key=lambda k: scores[k])
    return best if scores[best] > 0 else fallback


def format_of(data: bytes) -> tuple[str, str] | None:
    for magic, kind, ext in MAGIC:
        if data.startswith(magic):
            if kind == 'pe':
                if len(data) < 0x40:
                    return None
                lfanew = int.from_bytes(data[0x3C:0x40], 'little')
                if data[lfanew:lfanew + 4] != b'PE\0\0':
                    return None
                dll = len(data) > lfanew + 0x18 and int.from_bytes(data[lfanew + 0x16:lfanew + 0x18], 'little') & 0x2000
                return 'pe', 'dll' if dll else 'exe'
            return kind, ext
    return None


def decompress(data: bytes, hint_deflate: bool) -> tuple[bytes, str | None]:
    """`data` decompressed when it is gzip or zlib (raw deflate when the script mentions it)."""
    try:
        if data.startswith(b'\x1f\x8b'):
            return gzip.decompress(data), 'gzip'
        if len(data) > 2 and data[0] == 0x78 and (data[0] << 8 | data[1]) % 31 == 0:
            return zlib.decompress(data), 'zlib'
        if hint_deflate:
            return zlib.decompress(data, -15), 'deflate'
    except (OSError, zlib.error, EOFError):
        pass
    return data, None


def number_array(match: bytes) -> bytes | str | None:
    """A comma list of numbers as bytes (all values < 256) or as text (character codes)."""
    try:
        values = [int(v, 0) for v in re.split(rb'\s*[,;]\s*', match.strip())]
    except ValueError:
        return None
    if all(v < 256 for v in values):
        return bytes(values)
    if all(v < 0x110000 for v in values):
        return ''.join(map(chr, values))
    return None


class Peeler:
    def __init__(self, out_dir: str, sample_sha256: str):
        self.dir = os.path.join(out_dir, 'layers')
        self.layers: list[dict] = []
        self.seen = {sample_sha256}
        self.queue: collections.deque = collections.deque()
        self.warnings: list[str] = []
        self.indicators: dict[tuple[str, str], dict] = {}
        self.written: set[str] = set()
        self.limited = False

    # -- layers ------------------------------------------------------------

    def add(self, data: bytes, kind: str, parent: int | None, depth: int, how: str, **extra) -> dict | None:
        digest = hashlib.sha256(data).hexdigest()
        if digest in self.seen and parent is not None:
            return None
        self.seen.add(digest)
        if len(self.layers) >= MAX_LAYERS:
            if not self.limited:
                self.warnings.append(f'stopped after {MAX_LAYERS} layers')
                self.limited = True
            return None
        layer = {'id': len(self.layers), 'parent': parent, 'depth': depth, 'kind': kind, 'how': how,
                 'size': len(data), 'sha256': digest, 'entropy': entropy(data), 'artifact': None, **extra}
        self.layers.append(layer)
        return layer

    def write(self, layer: dict, name: str, data: bytes) -> None:
        digest = hashlib.sha256(data).hexdigest()
        if digest in self.written:
            return
        self.written.add(digest)
        os.makedirs(self.dir, exist_ok=True)
        with open(os.path.join(self.dir, name), 'wb') as fh:
            fh.write(data)
        layer['artifact'] = f'layers/{name}'

    def decoded(self, data: bytes, parent: dict, how: str, language: str | None, deflate: bool) -> None:
        """Classify one decoded blob: a script layer (queued), a payload, or ignored noise.
        `language` is set when the encoding says what the blob is (an -EncodedCommand)."""
        data, compression = decompress(data, deflate)
        if compression:
            how = f'{how}, {compression}'
        depth = parent['depth'] + 1
        if data.startswith(MEDIA):
            return
        fmt = format_of(data)
        if fmt is None:
            text = as_text(data)
            if text is not None:
                if depth > MAX_DEPTH:
                    self.warnings.append(f'layer {parent["id"]}: a decoded script below depth {MAX_DEPTH} was not followed')
                    return
                language = language or guess_language(text, 'text')
                layer = self.add(text.encode('utf-8'), 'script', parent['id'], depth, how, language=language)
                if layer is not None:
                    self.queue.append((layer, text))
                return
            if len(data) < MIN_DATA:
                return
        kind, ext = fmt or ('data', 'bin')
        layer = self.add(data, 'payload', parent['id'], depth, how, format=kind)
        if layer is not None:
            self.write(layer, f'{layer["id"]}-payload.{ext}', data)

    # -- one script layer --------------------------------------------------

    def deobfuscate(self, text: str, language: str) -> str | None:
        data = text.encode('utf-8')
        if len(data) > MAX_DEOB_INPUT:
            self.warnings.append(f'{len(data)} bytes of {language} exceed {MAX_DEOB_INPUT}; not deobfuscated')
            return None
        if language == 'powershell':
            out = run_unit('dps1', data, self.warnings)
        elif language == 'javascript':
            # '*' keeps every top-level function: a host (an HTA event handler, WSH) may call it.
            out = run_unit('djs', data, self.warnings, '*')
        elif language == 'vbscript':
            out = run_unit('dvba', data, self.warnings)
        elif language == 'batch':
            lines = run_unit('bat', data, self.warnings, chunks=True)
            out = b'\r\n'.join(lines) if lines else None
        else:
            return None
        if not out:
            return None
        result = out.decode('utf-8', 'replace')
        return None if result.strip() == text.strip() else result

    def scripts_of_markup(self, layer: dict, raw: bytes) -> None:
        for n, match in enumerate(SCRIPT_TAG.finditer(raw)):
            body = match.group(2)
            if not body.strip():
                continue
            attr = LANGUAGE_ATTR.search(match.group(1))
            declared = (attr.group(1).decode('latin-1').lower() if attr else '')
            # VBScript, VBScript.Encode, text/vbscript; everything else runs as JScript/JavaScript.
            language = 'vbscript' if 'vb' in declared else 'javascript'
            text = as_text(body)
            if text is None:
                continue
            child = self.add(body, 'script', layer['id'], layer['depth'] + 1, f'<script> block {n + 1}', language=language)
            if child is not None:
                self.queue.append((child, text))

    def peel(self, layer: dict, text: str) -> None:
        raw = text.encode('utf-8', 'surrogatepass')[:MAX_PEEL_INPUT]
        if layer['language'] == 'html':
            # Script blocks are layers of their own and are peeled as such.
            raw = SCRIPT_TAG.sub(b'', raw)
        deflate = b'deflate' in raw.lower()
        for match in ENCODED_COMMAND.finditer(raw):
            try:
                decoded = base64.b64decode(match.group(1) + b'=' * (-len(match.group(1)) % 4))
            except binascii.Error:
                continue
            self.decoded(decoded, layer, 'PowerShell -EncodedCommand', 'powershell', deflate)
        for block in WSH_ENCODED.finditer(raw):
            out = run_unit('wshenc', block.group(0), self.warnings)
            if out:
                self.decoded(out, layer, 'Windows Script Encoder', None, deflate)
        for match in BASE64.finditer(raw):
            blob = match.group(0)
            if HEX_ONLY.fullmatch(blob) or blob.isalpha() and (blob.islower() or blob.isupper()):
                continue  # hex strings are decoded as hex; one-case words are identifiers
            try:
                decoded = base64.b64decode(blob + b'=' * (-len(blob) % 4), validate=True)
            except binascii.Error:
                continue
            self.decoded(decoded, layer, 'base64', None, deflate)
        for match in HEX.finditer(raw):
            blob = match.group(0)
            if blob.isdigit():
                continue
            self.decoded(bytes.fromhex(blob.decode()), layer, 'hex', None, deflate)
        for match in ARRAY.finditer(raw):
            value = number_array(match.group(0))
            if isinstance(value, str):
                self.decoded(value.encode('utf-8'), layer, 'character codes', None, deflate)
            elif value is not None:
                self.decoded(value, layer, 'byte array', None, deflate)

    def indicators_of(self, layer: dict, text: str) -> None:
        if len(self.indicators) >= MAX_INDICATORS:
            return
        signal.signal(signal.SIGALRM, _alarm)
        signal.alarm(UNIT_TIMEOUT)
        try:
            data = text.encode('utf-8', 'surrogatepass')[:MAX_PEEL_INPUT]
            chunks = list(data | unit('xtp', 'url', 'domain', 'ipv4', 'email', filter=1))
        except Timeout:
            self.warnings.append(f'xtp did not finish on layer {layer["id"]} within {UNIT_TIMEOUT} s')
            return
        except Exception as e:  # noqa: BLE001 - see run_unit
            self.warnings.append(f'xtp failed on layer {layer["id"]}: {type(e).__name__}: {str(e)[:200]}')
            return
        finally:
            signal.alarm(0)
        for chunk in chunks:
            kind = str(chunk.meta.get('pattern'))
            value = bytes(chunk).decode('utf-8', 'replace')
            key = (kind, value)
            if key not in self.indicators and len(self.indicators) < MAX_INDICATORS:
                self.indicators[key] = {'kind': kind, 'value': value, 'layer': layer['id']}

    def process(self, layer: dict, text: str) -> None:
        language = layer['language']
        if language == 'html':
            self.scripts_of_markup(layer, text.encode('utf-8', 'surrogatepass'))
            self.peel(layer, text)
            self.indicators_of(layer, text)
            layer['preview'] = text[:MAX_PREVIEW]
            layer['preview_truncated'] = len(text) > MAX_PREVIEW
            return
        deob = self.deobfuscate(text, language)
        layer['deobfuscated'] = deob is not None
        shown = deob if deob is not None else text
        layer['preview'] = shown[:MAX_PREVIEW]
        layer['preview_truncated'] = len(shown) > MAX_PREVIEW
        self.peel(layer, text)
        if deob is not None:
            self.peel(layer, deob)
        self.indicators_of(layer, shown)
        if deob is not None:
            self.indicators_of(layer, text)
        # The submitted script is analysed already; only its deobfuscated form is new.
        if layer['parent'] is not None or deob is not None:
            self.write(layer, f'{layer["id"]}-{language}.{EXTENSION.get(language, "txt")}',
                       shown.encode('utf-8', 'surrogatepass'))

    def run(self) -> None:
        while self.queue:
            layer, text = self.queue.popleft()
            self.process(layer, text)


def main() -> int:
    if len(sys.argv) != 4:
        print('usage: script-deob <artifact type> <sample> <out dir>', file=sys.stderr)
        return 2
    artifact_type, sample_path, out_dir = sys.argv[1:]
    try:
        with open(sample_path, 'rb') as fh:
            data = fh.read()
    except OSError as e:
        print(f'script-deob: cannot read {sample_path}: {e}', file=sys.stderr)
        return 1
    sha256 = hashlib.sha256(data).hexdigest()
    peeler = Peeler(out_dir, sha256)
    declared = TYPE_LANGUAGE.get(artifact_type)
    text = as_text(data)
    if declared == 'vbscript' and WSH_ENCODED.search(data):
        decoded = run_unit('wshenc', data, peeler.warnings)
        text = as_text(decoded) if decoded else text
    if text is None:
        text = data.decode('latin-1')
        peeler.warnings.append('the sample does not read as text; it was decoded as Latin-1')
    language = declared or guess_language(text, 'text')
    root = peeler.add(data, 'script', None, 0, 'submitted', language=language)
    peeler.queue.append((root, text))
    peeler.run()

    layers = peeler.layers
    doc = {
        'tool': 'refinery',
        'version': refinery.__version__,
        'file_name': os.path.basename(sample_path),
        'size': len(data),
        'sha256': sha256,
        'artifact_type': artifact_type,
        'language': language,
        'layers': layers,
        'indicators': list(peeler.indicators.values()),
        'summary': {
            'deobfuscated': bool(layers[0].get('deobfuscated')),
            'script_layers': sum(1 for x in layers[1:] if x['kind'] == 'script'),
            'payloads': sum(1 for x in layers if x['kind'] == 'payload'),
            'executables': sorted({x['format'] for x in layers if x.get('format') in EXECUTABLE}),
            'max_depth': max(x['depth'] for x in layers),
            'artifacts': sum(1 for x in layers if x['artifact']),
        },
        'limits': {'max_depth': MAX_DEPTH, 'max_layers': MAX_LAYERS},
        'warnings': peeler.warnings,
    }
    json.dump(doc, sys.stdout)
    sys.stdout.write('\n')
    return 0


if __name__ == '__main__':
    sys.exit(main())
