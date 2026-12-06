from __future__ import annotations

import json
import sys
from typing import BinaryIO

_LIMIT = 1048576


def _pairs(pairs: list[tuple[str, object]]) -> dict:
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError('duplicate JSON key')
        result[key] = value
    return result


def _constant(value: str) -> None:
    raise ValueError('non-finite JSON number')


def _surrogates(value: object) -> bool:
    stack: list[object] = [value]
    while stack:
        current = stack.pop()
        if isinstance(current, str):
            if any(0xD800 <= ord(ch) <= 0xDFFF for ch in current):
                return True
        elif isinstance(current, list):
            stack.extend(current)
        elif isinstance(current, dict):
            for k, v in current.items():
                stack.append(k)
                stack.append(v)
    return False


def load_stream(stream: BinaryIO, input_format: str = 'auto') -> tuple[list[str], str]:
    data = stream.read(_LIMIT + 1)
    if len(data) > _LIMIT:
        raise ValueError('input exceeds size limit')
    if b'\0' in data:
        raise ValueError('input contains NUL byte')
    try:
        text = data.decode('utf-8')
    except UnicodeDecodeError as exc:
        raise ValueError('input is not UTF-8') from exc
    if input_format == 'auto':
        input_format = 'json' if text.lstrip().startswith(('[', '{')) else 'lines'
    if input_format == 'json':
        try:
            value = json.loads(text, object_pairs_hook=_pairs, parse_constant=_constant)
        except (ValueError, RecursionError) as exc:
            raise ValueError('invalid JSON: ' + str(exc)) from exc
        if _surrogates(value):
            raise ValueError('JSON contains a lone surrogate')
        if isinstance(value, dict):
            if set(value) - {'identifiers', 'name', 'description'} or any(not isinstance(value[k], str) for k in ('name', 'description') if k in value):
                raise ValueError('invalid manifest fields')
            value = value.get('identifiers')
        if not isinstance(value, list) or not value or not all(isinstance(item, str) for item in value):
            raise ValueError('manifest must contain a nonempty list of strings')
        return value, input_format
    if input_format != 'lines':
        raise ValueError('unknown input format')
    lines = [line[:-1] if line.endswith('\r') else line for line in text.split('\n')]
    lines = [line for line in lines if line.strip() and not line.lstrip().startswith('#')]
    if not lines:
        raise ValueError('input contains no identifiers')
    return lines, input_format


def load_input(path: str, input_format: str = 'auto') -> tuple[list[str], str]:
    if path == '-':
        return load_stream(sys.stdin.buffer, input_format)
    with open(path, 'rb') as stream:
        return load_stream(stream, input_format)
