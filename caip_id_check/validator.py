from __future__ import annotations

import re
from .keccak import eip55_checksum
from .model import Entry

_RULES = {'namespace': (r'[-a-z0-9]{3,8}', 'invalid_namespace'), 'reference': (r'[-_a-zA-Z0-9]{1,32}', 'invalid_chain_reference'), 'account_address': (r'[-.%a-zA-Z0-9]{1,128}', 'invalid_account_address'), 'asset_namespace': (r'[-a-z0-9]{3,8}', 'invalid_asset_namespace'), 'asset_reference': (r'[-.%a-zA-Z0-9]{1,128}', 'invalid_asset_reference'), 'token_id': (r'[-.%a-zA-Z0-9]{1,78}', 'invalid_token_id')}
_ADDRESS = r'0x[0-9a-fA-F]{40}'
_BASE58 = r'[1-9A-HJ-NP-Za-km-z]'
_DECIMAL = r'(?:0|[1-9][0-9]*)'


def _percent(entry: Entry, name: str, value: str) -> None:
    invalid = lower = False
    i = 0
    while i < len(value):
        if value[i] != '%':
            i += 1
        elif i + 2 >= len(value) or not re.fullmatch(r'[0-9a-fA-F]{2}', value[i + 1:i + 3]):
            invalid = True
            i += 1
        else:
            lower |= bool(re.search(r'[a-f]', value[i + 1:i + 3]))
            i += 3
    if invalid:
        entry.add('error', 'invalid_percent_encoding', name + ' contains a malformed RFC 3986 percent-escape', name)
    if lower:
        entry.add('warning', 'lowercase_percent_encoding', name + ' contains a lowercase percent-escape', name)


def _checksum(entry: Entry, name: str, value: str, strict: bool) -> None:
    expected = eip55_checksum(value)
    body = value[2:]
    mixed = bool(re.search('[a-f]', body) and re.search('[A-F]', body))
    if value != expected and (mixed or strict):
        entry.expected_checksum = expected
        if mixed:
            entry.add('error', 'eip155_invalid_checksum', name + ' fails EIP-55 checksum; expected ' + expected, name)
        else:
            entry.add('warning', 'eip155_non_checksum_address', name + ' is not EIP-55 checksummed; expected ' + expected, name)


def _profiles(e: Entry, strict: bool) -> None:
    c = e.components
    ns, ref = c['namespace'], c['reference']
    asset = e.kind.startswith('caip19')
    def error(code: str, name: str, message: str) -> None:
        e.add('error', code, message, name)
    if ns == 'eip155':
        if not re.fullmatch(_DECIMAL, ref):
            error('eip155_invalid_chain_reference', 'reference', 'eip155 chain reference must be a canonical base-10 non-negative integer without leading zeros')
        else:
            number = int(ref)
            if number == 0 and e.kind != 'caip10':
                error('eip155_zero_chain_disallowed', 'reference', 'eip155 chain reference 0 is only permitted for CAIP-10 off-chain EOA accounts')
            if number >= 1 << 55:
                e.add('warning', 'eip155_chain_id_exceeds_55_bits', 'eip155 chain reference exceeds 55 bits', 'reference')
        if e.kind == 'caip10':
            addr = c['account_address']
            if not re.fullmatch(_ADDRESS, addr):
                error('eip155_invalid_address', 'account_address', 'account_address must be a 20-byte hexadecimal address')
            else:
                _checksum(e, 'account_address', addr, strict)
        if asset:
            an = c['asset_namespace']
            if an != 'slip44' and not re.fullmatch(r'erc[a-z0-9]{2,5}', an):
                error('eip155_unsupported_asset_namespace', 'asset_namespace', 'unsupported eip155 asset namespace')
                return
            if an != 'slip44':
                addr = c['asset_reference']
                if not re.fullmatch(_ADDRESS, addr):
                    error('eip155_invalid_contract_address', 'asset_reference', 'asset_reference must be a 20-byte hexadecimal contract address')
                else:
                    _checksum(e, 'asset_reference', addr, strict)
                tid = c['token_id']
                if tid is not None:
                    if an == 'erc20':
                        error('eip155_erc20_token_id_forbidden', 'token_id', 'fungible erc20 assets must not include a token_id')
                    elif not re.fullmatch(_DECIMAL, tid) or int(tid) >= 1 << 256:
                        error('eip155_invalid_token_id', 'token_id', 'token_id must be a canonical uint256 decimal integer')
    elif ns == 'bip122':
        if not re.fullmatch(r'[0-9a-f]{32}', ref):
            error('bip122_invalid_chain_reference', 'reference', 'bip122 chain reference must be a 32-character lowercase hex genesis block hash prefix')
    elif ns == 'solana':
        if not re.fullmatch(_BASE58 + '{32}', ref):
            error('solana_invalid_chain_reference', 'reference', 'solana chain reference must be a 32-character Base58btc genesis hash prefix')
        if e.kind == 'caip10' and not re.fullmatch(_BASE58 + '{32,44}', c['account_address']):
            error('solana_invalid_address', 'account_address', 'account_address must be a Base58btc address')
        if asset:
            an = c['asset_namespace']
            if an not in ('token', 'nft', 'slip44'):
                error('solana_unsupported_asset_namespace', 'asset_namespace', 'unsupported solana asset namespace')
                return
            if an != 'slip44':
                if not re.fullmatch(_BASE58 + '{32,44}', c['asset_reference']):
                    error('solana_invalid_mint_address', 'asset_reference', 'asset_reference must be a Base58btc mint address')
                if c['token_id'] is not None:
                    error('solana_token_id_forbidden', 'token_id', 'solana assets must not include a token_id')
    if asset and c['asset_namespace'] == 'slip44':
        value = c['asset_reference']
        if not re.fullmatch(_DECIMAL, value) or len(value) > 10 or int(value) > (1 << 31) - 1:
            error('slip44_invalid_coin_type', 'asset_reference', 'slip44 coin type must be a canonical integer at most 2147483647')
        if c['token_id'] is not None:
            error('slip44_token_id_forbidden', 'token_id', 'slip44 assets must not include a token_id')


def validate_identifier(raw: str, core_only: bool = False, strict_eip55: bool = False, index: int = 1) -> Entry:
    e = Entry(index, raw)
    if not raw:
        e.add('error', 'empty_identifier', 'identifier is empty')
        return e
    if not re.fullmatch(r'[a-zA-Z0-9_.:/%@-]+', raw):
        e.add('error', 'invalid_characters', 'identifier contains invalid characters')
        return e
    if '@' in raw:
        parts = raw.split('@')
        if len(parts) == 2 and re.fullmatch(_RULES['account_address'][0], parts[0]):
            chain = parts[1].split(':')
            if len(chain) == 2 and re.fullmatch(_RULES['namespace'][0], chain[0]) and re.fullmatch(_RULES['reference'][0], chain[1]):
                e.kind = 'legacy_caip10'
                e.migrated = parts[1] + ':' + parts[0]
                e.components = {'chain_id': parts[1], 'namespace': chain[0], 'reference': chain[1], 'account_address': parts[0]}
                e.add('error', 'legacy_caip10_format', 'legacy pre-2021 CAIP-10 format detected; migrate to ' + e.migrated)
                _percent(e, 'account_address', parts[0])
                return e
        e.add('error', 'invalid_structure', 'identifier has invalid delimiter structure')
        return e
    parts = raw.split('/')
    chain = parts[0].split(':')
    if len(parts) == 1 and len(chain) in (2, 3):
        e.kind = 'caip2' if len(chain) == 2 else 'caip10'
    elif len(parts) in (2, 3) and len(chain) == 2 and len(parts[1].split(':')) == 2 and (len(parts) == 2 or ':' not in parts[2]):
        e.kind = 'caip19_asset_type' if len(parts) == 2 else 'caip19_asset_id'
    else:
        e.add('error', 'invalid_structure', 'identifier has invalid delimiter structure')
        return e
    c = {'chain_id': ':'.join(chain[:2]), 'namespace': chain[0], 'reference': chain[1]}
    if e.kind == 'caip10':
        c['account_address'] = chain[2]
    if e.kind.startswith('caip19'):
        c['asset_namespace'], c['asset_reference'] = parts[1].split(':')
        c['token_id'] = parts[2] if len(parts) == 3 else None
    e.components = c
    for name, (pattern, code) in _RULES.items():
        value = c.get(name)
        if value is None:
            continue
        if not re.fullmatch(pattern, value):
            e.add('error', code, name + ' has invalid syntax or length', name)
        elif name in ('account_address', 'asset_reference', 'token_id'):
            _percent(e, name, value)
    if e.valid and not core_only:
        _profiles(e, strict_eip55)
    return e


def validate_identifiers(identifiers: list[str], core_only: bool = False, strict_eip55: bool = False) -> list[Entry]:
    entries = []
    seen: dict[str, int] = {}
    canonical: dict[tuple, int] = {}
    for index, raw in enumerate(identifiers, 1):
        e = validate_identifier(raw, core_only, strict_eip55, index)
        c = e.components
        key = None
        # Profiles can fail, but core-valid entries still participate.
        core_codes = {code for _, code in _RULES.values()} | {'invalid_percent_encoding'}
        core_valid = not any(f.code in core_codes for f in e.findings)
        if core_valid and c.get('namespace') == 'eip155':
            if e.kind == 'caip10' and re.fullmatch(_ADDRESS, c['account_address']):
                key = (e.kind, c['chain_id'], c['account_address'].lower())
            elif e.kind.startswith('caip19') and re.fullmatch(_ADDRESS, c['asset_reference']):
                key = (e.kind, c['chain_id'], c['asset_namespace'], c['asset_reference'].lower(), c['token_id'])
        if raw in seen:
            e.first_index = seen[raw]
            e.add('error', 'duplicate_identifier', 'duplicate of entry ' + str(e.first_index))
        elif key is not None and key in canonical:
            e.first_index = canonical[key]
            e.add('error', 'eip155_case_duplicate', 'case-only eip155 duplicate of entry ' + str(e.first_index))
        seen.setdefault(raw, index)
        if key is not None:
            canonical.setdefault(key, index)
        entries.append(e)
    return entries
