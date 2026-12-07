from __future__ import annotations

import re

_MASK = (1 << 64) - 1
_ROT = ((0, 36, 3, 41, 18), (1, 44, 10, 45, 2), (62, 6, 43, 15, 61), (28, 55, 25, 21, 56), (27, 20, 39, 8, 14))
_RC = (0x1, 0x8082, 0x800000000000808a, 0x8000000080008000, 0x808b, 0x80000001, 0x8000000080008081, 0x8000000000008009, 0x8a, 0x88, 0x80008009, 0x8000000a, 0x8000808b, 0x800000000000008b, 0x8000000000008089, 0x8000000000008003, 0x8000000000008002, 0x8000000000000080, 0x800a, 0x800000008000000a, 0x8000000080008081, 0x8000000000008080, 0x80000001, 0x8000000080008008)


def _rol(value: int, amount: int) -> int:
    return ((value << amount) | (value >> (64 - amount))) & _MASK


def _permute(state: list[int]) -> None:
    for rc in _RC:
        c = [state[x] ^ state[x + 5] ^ state[x + 10] ^ state[x + 15] ^ state[x + 20] for x in range(5)]
        d = [c[(x - 1) % 5] ^ _rol(c[(x + 1) % 5], 1) for x in range(5)]
        for x in range(5):
            for y in range(5):
                state[x + 5 * y] ^= d[x]
        b = [0] * 25
        for x in range(5):
            for y in range(5):
                b[y + 5 * ((2 * x + 3 * y) % 5)] = _rol(state[x + 5 * y], _ROT[x][y])
        for x in range(5):
            for y in range(5):
                state[x + 5 * y] = b[x + 5 * y] ^ ((~b[(x + 1) % 5 + 5 * y]) & b[(x + 2) % 5 + 5 * y])
        state[0] ^= rc


def keccak256(data: bytes) -> bytes:
    padded = bytearray(data)
    padded.append(1)
    padded.extend(b'\0' * ((136 - len(padded) % 136) % 136))
    padded[-1] |= 0x80
    state = [0] * 25
    for offset in range(0, len(padded), 136):
        block = padded[offset:offset + 136]
        for i in range(17):
            state[i] ^= int.from_bytes(block[i * 8:i * 8 + 8], 'little')
        _permute(state)
    return b''.join(v.to_bytes(8, 'little') for v in state)[:32]


def eip55_checksum(address: str) -> str:
    if not re.fullmatch(r'0x[0-9a-fA-F]{40}', address):
        raise ValueError('invalid address')
    lower = address[2:].lower()
    digest = keccak256(lower.encode('ascii')).hex()
    return '0x' + ''.join(c.upper() if int(d, 16) >= 8 else c for c, d in zip(lower, digest))
