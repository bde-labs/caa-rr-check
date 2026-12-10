"""Check saved CAA presentation records without network access."""
import ipaddress
import json
import re
import sys
from pathlib import Path
from typing import List, Optional, Tuple

MESSAGES = {
    'bad-line': 'the line is not a CAA presentation record',
    'bad-flags': 'flags are not an integer from 0 to 255',
    'bad-tag': 'the property tag is empty or not only letters and digits',
    'bad-value': 'the value is missing or not a character-string',
    'bad-escape': 'the value has an unknown escape',
    'too-long': 'a field exceeds its size cap',
    'bad-issue': 'the issue value does not match the grammar and counts as an empty issuer',
    'iodef-scheme': 'the iodef scheme is not mailto, http, or https',
    'bad-iodef': 'the iodef URL is not in the accepted form',
    'tag-case': 'the property tag is not lowercase',
    'reserved-flag': 'a reserved flag bit is set',
    'critical': 'the issuer critical flag is set',
    'critical-unknown': 'a critical property tag is not understood',
    'ignored-issue': 'issue is ignored because a wildcard name has issuewild',
    'ignored-issuewild': 'issuewild is ignored because the name is not a wildcard',
}

def escaped(text: str) -> str:
    return json.dumps(text)[1:-1]

def domain(text: str, dotted: bool = False) -> bool:
    if not text or len(text) > 253:
        return False
    labels = text.split('.')
    if len(labels) > 127 or (dotted and len(labels) < 2):
        return False
    return all(1 <= len(label) <= 63 and re.fullmatch(r'[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?', label) for label in labels)

def valid_name(name: str) -> bool:
    if not name.isascii() or len(name) > 253:
        return False
    return domain(name[2:]) if name.startswith('*.') else domain(name)

def issue(value: str) -> Optional[Tuple[str, List[Tuple[str, int]]]]:
    parts = value.split(';')
    issuer = parts[0].strip(' \t')
    if issuer and not domain(issuer):
        return None
    if len(parts) > 33:
        return None
    params = []
    for part in parts[1:]:
        # A single semicolon may be followed by zero parameters.
        if len(parts) == 2 and not part.strip(' \t'):
            continue
        # RFC 8659 section 4.2: tag = (ALPHA / DIGIT) *( *("-") (ALPHA / DIGIT))
        # value = *(%x21-3A / %x3C-7E). Space and tab are only surrounding WSP.
        match = re.fullmatch(r'[ \t]*([A-Za-z0-9](?:-*[A-Za-z0-9])*)[ \t]*=[ \t]*([\x21-\x3a\x3c-\x7e]*)[ \t]*', part)
        if not match:
            return None
        tag, val = match.groups()
        if len(tag) > 255 or len(val) > 512:
            return None
        params.append((tag, len(val)))
    return issuer.lower(), params

def iodef(value: str) -> Tuple[Optional[str], Optional[str]]:
    scheme, sep, rest = value.partition(':')
    scheme = scheme.lower()
    if not sep or not re.fullmatch('[a-z]+', scheme) or scheme not in ('mailto', 'http', 'https'):
        return 'iodef-scheme', None
    if scheme == 'mailto':
        if rest.count('@') != 1:
            return 'bad-iodef', None
        local, host = rest.split('@')
        if not re.fullmatch(r"[A-Za-z0-9.!#$&'*+=^_`{|}~-]+", local) or not domain(host, True):
            return 'bad-iodef', None
        return None, 'scheme mailto'
    if not rest.startswith('//') or '@' in rest:
        return 'bad-iodef', None
    match = re.fullmatch(r'//([^/?#]*)([/?#][\x20-\x7e]*)?', rest)
    if not match:
        return 'bad-iodef', None
    authority = match.group(1)
    if authority.startswith('['):
        end = authority.find(']')
        if end < 0:
            return 'bad-iodef', None
        host, suffix = authority[:end + 1], authority[end + 1:]
        try:
            # Reject IPv4 embedded forms and zone identifiers.
            if not re.fullmatch(r'[0-9A-Fa-f:]+', host[1:-1]):
                raise ValueError()
            ipaddress.IPv6Address(host[1:-1])
        except ValueError:
            return 'bad-iodef', None
    else:
        host, sep, port = authority.partition(':')
        suffix = ':' + port if sep else ''
        if not domain(host):
            return 'bad-iodef', None
    if suffix and (not re.fullmatch(r':[0-9]{1,5}', suffix) or not 1 <= int(suffix[1:]) <= 65535):
        return 'bad-iodef', None
    return None, 'scheme {} host {}'.format(scheme, escaped(host.lower()))

def character_string(text: str) -> Tuple[Optional[str], Optional[str]]:
    if not text:
        return None, 'bad-value'
    quoted = text.startswith('"')
    pos = 1 if quoted else 0
    out = bytearray()
    closed = False
    while pos < len(text):
        char = text[pos]
        if quoted and char == '"':
            pos += 1
            closed = True
            break
        if not quoted and char in ' \t':
            break
        if char == '\\':
            pos += 1
            if pos >= len(text):
                return None, 'bad-escape'
            char = text[pos]
            if char.isdigit():
                digits = text[pos:pos + 3]
                if len(digits) != 3 or not digits.isdigit() or int(digits) > 255:
                    return None, 'bad-escape'
                out.append(int(digits))
                pos += 3
                continue
            out.append(ord(char))
        else:
            code = ord(char)
            if quoted:
                if code != 9 and not 32 <= code <= 126:
                    return None, 'bad-value'
            elif not (code == 33 or 35 <= code <= 39 or 42 <= code <= 58 or 60 <= code <= 91 or 93 <= code <= 126):
                return None, 'bad-value'
            out.append(code)
        pos += 1
    if (quoted and not closed) or text[pos:].strip(' \t') or (not quoted and not out):
        return None, 'bad-value'
    if len(out) > 2048:
        return None, 'too-long'
    return out.decode('latin1'), None

def check_text(data: bytes, name: Optional[str] = None) -> Tuple[List[str], int]:
    if len(data) > 65536:
        raise ValueError('file is too large')
    try:
        text = data.decode('utf-8')
    except UnicodeDecodeError:
        raise ValueError('file is not UTF-8')
    lines = text.split('\n')
    if lines[-1] == '':
        lines.pop()
    if len(lines) > 200:
        raise ValueError('too many lines')
    output: List[str] = []
    records: List[Tuple[int, str, str]] = []
    blocked = False
    def emit(n: int, code: str, detail: Optional[str] = None) -> None:
        level = 'ERROR' if code in ('bad-line', 'bad-flags', 'bad-tag', 'bad-value', 'bad-escape', 'too-long', 'bad-issue', 'iodef-scheme', 'bad-iodef') else 'WARNING' if code in ('tag-case', 'reserved-flag') else 'INFO'
        output.append('L{} {} {}: {}'.format(n, level, code, detail if detail is not None else MESSAGES[code]))
    for n, line in enumerate(lines, 1):
        if len(line.encode('utf-8')) > 4096:
            emit(n, 'too-long'); continue
        if not line.isascii() or '\r' in line:
            emit(n, 'bad-line'); continue
        if not line.strip(' \t') or line.lstrip(' \t').startswith(';'):
            continue
        first = re.match(r'[^ \t]+', line.lstrip(' \t'))
        if not first or first.group() != 'CAA':
            emit(n, 'bad-line'); continue
        rest = line.lstrip(' \t')[3:]
        # Scan comments while respecting quoting and escaped characters.
        quoted = False
        pos = 0
        while pos < len(rest):
            if rest[pos] == '\\':
                pos += 2; continue
            if rest[pos] == '"':
                quoted = not quoted
            elif rest[pos] == ';' and not quoted:
                emit(n, 'trailing-comment', 'a semicolon comment was ignored length {}'.format(len(rest) - pos - 1))
                rest = rest[:pos]; break
            pos += 1
        fields = re.split(r'[ \t]+', rest.strip(' \t'), maxsplit=2) if rest.strip(' \t') else []
        if not fields or not re.fullmatch(r'[0-9]{1,3}', fields[0]) or int(fields[0]) > 255:
            emit(n, 'bad-flags'); continue
        flags = int(fields[0])
        tag = fields[1] if len(fields) > 1 else ''
        legal = bool(re.fullmatch(r'[A-Za-z0-9]{1,255}', tag))
        if legal and tag != tag.lower():
            emit(n, 'tag-case')
        if flags & 127:
            emit(n, 'reserved-flag')
        if flags & 128:
            emit(n, 'critical')
        if not legal:
            emit(n, 'bad-tag'); continue
        value, error = character_string(fields[2] if len(fields) > 2 else '')
        if error:
            emit(n, error); continue
        tag = tag.lower()
        if tag in ('issue', 'issuewild'):
            parsed = issue(value)
            records.append((n, tag, parsed[0] if parsed else ''))
            if parsed is None:
                emit(n, 'bad-issue'); continue
            issuer, params = parsed
            emit(n, tag, 'issuer {} params {}'.format(escaped(issuer) if issuer else '-', len(params)))
            for param, length in params:
                emit(n, 'issue-param', 'tag {} len {}'.format(escaped(param), length))
        elif tag == 'iodef':
            error, detail = iodef(value)
            emit(n, error or 'iodef', detail)
        else:
            emit(n, 'unknown-tag', 'the property tag is not issue, issuewild, or iodef tag {}'.format(escaped(fields[1])))
            if flags & 128:
                emit(n, 'critical-unknown'); blocked = True
    if name is not None:
        wildcard = name.startswith('*.')
        has_wild = any(tag == 'issuewild' for _, tag, _ in records)
        counted = []
        for n, tag, issuer in records:
            if tag == 'issuewild' and not wildcard:
                emit(n, 'ignored-issuewild')
            elif tag == 'issue' and wildcard and has_wild:
                emit(n, 'ignored-issue')
            else:
                counted.append(issuer)
        issuers = list(dict.fromkeys(x for x in counted if x))
        verdict = 'blocked-critical-unknown' if blocked else 'issuers ' + ' '.join(escaped(x) for x in issuers) if issuers else 'no-issuer' if counted else 'no-issue-property'
        output.append('VERDICT ' + verdict)
    return output, int(any(' ERROR ' in line for line in output))

def main(argv: Optional[List[str]] = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    def fail(message: str) -> int:
        print('caa-rr-check: ' + escaped(message), file=sys.stderr)
        return 2
    if any('\n' in arg or '\r' in arg for arg in args):
        return fail('usage error')
    if any(arg.startswith('-') and arg not in ('-h', '--help', '--name') for arg in args):
        return fail('usage error')
    if '-h' in args or '--help' in args:
        print('usage: caa-rr-check [--name NAME] FILE')
        return 0
    name = None
    if '--name' in args:
        index = args.index('--name')
        if index + 1 >= len(args):
            return fail('usage error')
        name = args[index + 1]
        del args[index:index + 2]
    if len(args) != 1 or args[0].startswith('-') or (name is not None and not valid_name(name)):
        return fail('usage error')
    try:
        data = Path(args[0]).read_bytes()
        output, status = check_text(data, name)
    except (OSError, ValueError) as exc:
        return fail(str(exc))
    for line in output:
        print(line)
    return status

if __name__ == '__main__':
    sys.exit(main())
