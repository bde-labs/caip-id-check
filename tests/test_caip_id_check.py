from __future__ import annotations

import contextlib
import hashlib
import io
import json
import subprocess
import sys
import unittest
from pathlib import Path

from caip_id_check import eip55_checksum, keccak256, validate_identifier, validate_identifiers
from caip_id_check.cli import main
from caip_id_check.loader import load_stream


class Tests(unittest.TestCase):
    def codes(self, raw, **kwargs):
        return [f.code for f in validate_identifier(raw, **kwargs).findings]

    def run_cli(self, *args):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            try:
                status = main(list(args))
            except SystemExit as exc:
                status = exc.code
        return status, out.getvalue(), err.getvalue()

    def test_keccak256_domain_pad_and_eip55_official_vectors(self):
        self.assertEqual(keccak256(b'').hex(), 'c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470')
        self.assertNotEqual(keccak256(b''), hashlib.sha3_256(b'').digest())
        self.assertEqual(keccak256(b'abc').hex(), '4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45')
        for address in ('0x52908400098527886E0F7030069857D2E4169EE7', '0x8617E340B3D01FA5F11F306F4090FD50E238070D', '0xde709f2102306220921060314715629080e2fb77', '0x27b1fdb04752bbc536007a920d24acb045561c26', '0x5AEDA56215b167893e80B4fE645BA6d5Bab767DE', '0xfB6916095ca1df60bB79Ce92cE3Ea74c37c5d359', '0xdbF03B407c01E7cD3CBea99509d93f8DDDC8C6FB', '0xD1220A0cf47c7B9Be7A2E6BA89F429762e7b9aDb'):
            for body in (address[2:].lower(), address[2:].upper()):
                self.assertEqual(eip55_checksum('0x' + body), address)
        for bad in ('0X' + '0' * 40, '0x123'):
            with self.assertRaises(ValueError): eip55_checksum(bad)

    def test_core_caip2_caip10_caip19_valid_examples(self):
        cases = [
            ('eip155:1', 'caip2', {'chain_id': 'eip155:1', 'namespace': 'eip155', 'reference': '1'}),
            (
                'chainstd:8c3444cf8970a9e41a706fab93e7a6c4',
                'caip2',
                {'chain_id': 'chainstd:8c3444cf8970a9e41a706fab93e7a6c4', 'namespace': 'chainstd', 'reference': '8c3444cf8970a9e41a706fab93e7a6c4'},
            ),
            ('starknet:SN_GOERLI', 'caip2', {'chain_id': 'starknet:SN_GOERLI', 'namespace': 'starknet', 'reference': 'SN_GOERLI'}),
            ('cosmos:hub:addr', 'caip10', {'chain_id': 'cosmos:hub', 'namespace': 'cosmos', 'reference': 'hub', 'account_address': 'addr'}),
            (
                'lip9:chain/coin:abc',
                'caip19_asset_type',
                {'chain_id': 'lip9:chain', 'namespace': 'lip9', 'reference': 'chain', 'asset_namespace': 'coin', 'asset_reference': 'abc', 'token_id': None},
            ),
            (
                'hedera:mainnet/nft:0.0.55492/12',
                'caip19_asset_id',
                {'chain_id': 'hedera:mainnet', 'namespace': 'hedera', 'reference': 'mainnet', 'asset_namespace': 'nft', 'asset_reference': '0.0.55492', 'token_id': '12'},
            ),
        ]
        for raw, kind, expected_components in cases:
            e = validate_identifier(raw)
            self.assertTrue(e.valid, raw)
            self.assertEqual(e.kind, kind)
            self.assertEqual(e.components, expected_components)
            self.assertEqual(e.findings, [])

    def test_core_length_bounds_and_segment_regex_errors(self):
        for n in (3, 8):
            self.assertTrue(validate_identifier('a' * n + ':x', True).valid)
            self.assertTrue(validate_identifier('abc:x/' + 'a' * n + ':x', True).valid)
        for n in (2, 9):
            self.assertEqual(self.codes('a' * n + ':x', core_only=True), ['invalid_namespace'])
            self.assertEqual(self.codes('abc:x/' + 'a' * n + ':x', core_only=True), ['invalid_asset_namespace'])
        self.assertEqual(self.codes('ABC:x', core_only=True), ['invalid_namespace'])
        self.assertEqual(self.codes('abc:x/DEF:y', core_only=True), ['invalid_asset_namespace'])
        for n in (1, 32):
            self.assertTrue(validate_identifier('abc:' + 'a' * n, True).valid)
        for n in (0, 33):
            self.assertEqual(self.codes('abc:' + 'a' * n, core_only=True), ['invalid_chain_reference'])
        for n in (1, 128):
            self.assertTrue(validate_identifier('abc:x:' + 'a' * n, True).valid)
            self.assertTrue(validate_identifier('abc:x/def:' + 'a' * n, True).valid)
        for n in (0, 129):
            self.assertEqual(self.codes('abc:x:' + 'a' * n, core_only=True), ['invalid_account_address'])
            self.assertEqual(self.codes('abc:x/def:' + 'a' * n, core_only=True), ['invalid_asset_reference'])
        for n in (1, 78):
            self.assertTrue(validate_identifier('abc:x/def:a/' + 'a' * n, True).valid)
        for n in (0, 79):
            self.assertEqual(self.codes('abc:x/def:a/' + 'a' * n, core_only=True), ['invalid_token_id'])

    def test_fail_closed_allowlist_and_delimiter_structure_errors(self):
        self.assertIn('empty_identifier', self.codes(''))
        for ch in [' ', '\t', '\n', '\0', '\\', 'é', '\u200b', '!', '?', '$', '+', '=']:
            self.assertIn('invalid_characters', self.codes('abc:x' + ch))
        for raw in ('abc', 'a:b:c:d', 'abc:x/def:y/a/b', 'abc:x/no', 'abc:x/def:y/a:b', 'a@@abc:x', 'a@abc:x:y'):
            self.assertIn('invalid_structure', self.codes(raw))

    def test_percent_encoding_valid_invalid_and_lowercase_warning(self):
        for prefix in ('abc:x:', 'abc:x/def:', 'abc:x/def:y/'):
            for value in ('%20', '%25', '%2F'): self.assertEqual(self.codes(prefix + value, core_only=True), [])
            self.assertEqual(self.codes(prefix + '%2f%3a', core_only=True), ['lowercase_percent_encoding'])
            for value in ('%', '%2', '%2G', '%aG', '%%20'):
                self.assertEqual(self.codes(prefix + value, core_only=True).count('invalid_percent_encoding'), 1)

    def test_legacy_caip10_detection_and_migration(self):
        for raw in ('0xab16a96d359ec26a11e2c2b3d8f8b8942d5bfcdb@eip155:1', '35PBEaofpUeH8VnnNSorM1QZsadrZoQp4N@bip122:000000000019d6689c085ae165831e93'):
            e = validate_identifier(raw)
            left, right = raw.split('@')
            self.assertEqual((e.kind, e.migrated, e.valid), ('legacy_caip10', right + ':' + left, False))
        self.assertEqual(self.codes('bad%2G@abc:x'), ['legacy_caip10_format', 'invalid_percent_encoding'])

    def test_eip155_chain_reference_zero_and_eip2294_55bit_boundary(self):
        for ref in ('0x1', '01'): self.assertIn('eip155_invalid_chain_reference', self.codes('eip155:' + ref))
        for raw in ('eip155:0', 'eip155:0/slip44:60'): self.assertIn('eip155_zero_chain_disallowed', self.codes(raw))
        self.assertTrue(validate_identifier('eip155:0:0x839395e20bbB182fa440d08F850E6c7A8f6F0780').valid)
        self.assertEqual(self.codes('eip155:36028797018963967'), [])
        self.assertEqual(self.codes('eip155:36028797018963968'), ['eip155_chain_id_exceeds_55_bits'])

    def test_eip155_eip55_mixed_all_lower_all_upper_digit_only_and_strict(self):
        addr = '0x22227A31dd842196A246d8f3b775998560eAa61d'
        self.assertEqual(self.codes('eip155:1:' + addr), [])
        self.assertIn('eip155_invalid_checksum', self.codes('eip155:1:' + addr[:-1] + 'D'))
        for body in (addr[2:].lower(), addr[2:].upper()):
            self.assertEqual(self.codes('eip155:1:0x' + body), [])
            self.assertEqual(self.codes('eip155:1:0x' + body, strict_eip55=True), ['eip155_non_checksum_address'])
        self.assertEqual(self.codes('eip155:1:0x' + '0' * 40, strict_eip55=True), [])
        self.assertIn('eip155_invalid_address', self.codes('eip155:1:0X' + '0' * 40))

    def test_eip155_caip19_erc_slip44_and_uint256_token_id(self):
        addr = '0x' + '0' * 40
        self.assertTrue(validate_identifier('eip155:1/slip44:60').valid)
        for asset in ('erc721', 'erc1155'):
            for value in ('0', str((1 << 256) - 1)):
                self.assertTrue(validate_identifier('eip155:1/' + asset + ':' + addr + '/' + value).valid)
            for value in (str(1 << 256), '01', '0x1'):
                self.assertIn('eip155_invalid_token_id', self.codes('eip155:1/' + asset + ':' + addr + '/' + value))
        self.assertEqual(self.codes('eip155:1/erc20:' + addr + '/bad'), ['eip155_erc20_token_id_forbidden'])
        self.assertIn('eip155_invalid_contract_address', self.codes('eip155:1/erc20:bad'))
        bad_checksum = '0x0495766cD136138Fc492Dd499B8DC87A92D6685B'
        contract = validate_identifier('eip155:1/erc20:' + bad_checksum)
        self.assertFalse(contract.valid)
        self.assertIn('eip155_invalid_checksum', [f.code for f in contract.findings])
        self.assertEqual(contract.expected_checksum, '0x0495766cD136138Fc492Dd499B8DC87A92D6685b')
        self.assertEqual(self.codes('eip155:1/foo:bad'), ['eip155_unsupported_asset_namespace'])

    def test_bip122_profile_rules(self):
        ref = '000000000019d6689c085ae165831e93'
        for suffix in ('', ':addr', '/slip44:0'): self.assertTrue(validate_identifier('bip122:' + ref + suffix).valid)
        for bad in (ref.upper(), ref[:-1], '0x' + ref[:-2]): self.assertIn('bip122_invalid_chain_reference', self.codes('bip122:' + bad))
        for bad in (ref + '0', '0x' + ref): self.assertIn('invalid_chain_reference', self.codes('bip122:' + bad))

    def test_solana_profile_rules(self):
        ref = '5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp'
        addr = 'A' * 32
        for suffix in ('', ':' + addr, '/slip44:501'):
            self.assertTrue(validate_identifier('solana:' + ref + suffix).valid)
        for asset_ns in ('token', 'nft'):
            self.assertTrue(validate_identifier('solana:' + ref + '/' + asset_ns + ':' + addr).valid)
        for ch in '0OIl':
            self.assertIn('solana_invalid_chain_reference', self.codes('solana:' + ref[:-1] + ch))
            self.assertIn('solana_invalid_address', self.codes('solana:' + ref + ':' + addr[:-1] + ch))
            self.assertIn('solana_invalid_mint_address', self.codes('solana:' + ref + '/' + 'token' + ':' + addr[:-1] + ch))
        self.assertIn('solana_invalid_chain_reference', self.codes('solana:' + 'A' * 31))
        self.assertIn('invalid_chain_reference', self.codes('solana:' + 'A' * 33))
        for length in (32, 44):
            self.assertTrue(validate_identifier('solana:' + ref + ':' + 'A' * length).valid)
            for namespace in ('token', 'nft'):
                self.assertTrue(validate_identifier('solana:' + ref + '/' + namespace + ':' + 'A' * length).valid)
        for length in (31, 45):
            self.assertIn('solana_invalid_address', self.codes('solana:' + ref + ':' + 'A' * length))
            for namespace in ('token', 'nft'):
                self.assertIn('solana_invalid_mint_address', self.codes('solana:' + ref + '/' + namespace + ':' + 'A' * length))
        self.assertIn('solana_token_id_forbidden', self.codes('solana:' + ref + '/nft:' + addr + '/1'))
        self.assertEqual(self.codes('solana:' + ref + '/foo:x'), ['solana_unsupported_asset_namespace'])

    def test_shared_slip44_and_core_only_mode(self):
        for chain in ('eip155:1', 'bip122:' + 'a' * 32, 'solana:' + 'A' * 32, 'cosmos:hub'):
            for value in ('bad', '01', '2147483648'): self.assertIn('slip44_invalid_coin_type', self.codes(chain + '/slip44:' + value))
            self.assertIn('slip44_token_id_forbidden', self.codes(chain + '/slip44:1/2'))
        for raw in ('eip155:0x1', 'eip155:0', 'bip122:ABCDEF', 'solana:bad'): self.assertTrue(validate_identifier(raw, True).valid)

    def test_manifest_deduplication_exact_and_eip155_case_only(self):
        for raw in ('bad', 'a@abc:x'):
            e = validate_identifiers([raw, raw])[1]
            self.assertEqual(e.first_index, 1)
            self.assertEqual(e.findings[-1].code, 'duplicate_identifier')
        addr = '0x22227A31dd842196A246d8f3b775998560eAa61d'
        lower = addr.lower()
        for prefix, suffix in [('eip155:1:', ''), ('eip155:1/erc20:', ''), ('eip155:1/erc721:', '/1')]:
            for core in (True, False):
                entries = validate_identifiers([prefix + addr + suffix, prefix + lower + suffix], core)
                self.assertEqual(entries[1].findings[-1].code, 'eip155_case_duplicate')
        self.assertTrue(validate_identifiers(['eip155:1/erc721:' + addr + '/1', 'eip155:1/erc721:' + lower + '/2'])[1].valid)
        for core in (True, False):
            entries = validate_identifiers(['eip155:1:' + addr, 'eip155:1/erc20:' + lower], core)
            self.assertTrue(all(entry.valid for entry in entries))
            self.assertEqual(entries[1].findings, [])

    def test_loader_lines_json_array_json_object_and_stdin(self):
        self.assertEqual(load_stream(io.BytesIO(b' # comment\n\n abc:x \r\n'))[0], [' abc:x '])
        self.assertEqual(load_stream(io.BytesIO('abc:x\u2028abc:y'.encode()))[0], ['abc:x\u2028abc:y'])
        for raw in (b'["abc:x"]', b'{"name":"x","description":"y","identifiers":["abc:x"]}'):
            self.assertEqual(load_stream(io.BytesIO(raw)), (['abc:x'], 'json'))
        result = subprocess.run([sys.executable, '-B', '-m', 'caip_id_check', '-'], input=b'abc:x\n', capture_output=True)
        self.assertEqual(result.returncode, 0)

    def test_loader_malformed_json_surrogates_oversized_and_invalid_utf8_exit_2(self):
        for raw in (b'[', b'[NaN]', b'[Infinity]', b'[-Infinity]', b'{"identifiers":[],"identifiers":[]}', b'["\\uD800"]', b'{"identifiers":["abc:x"],"extra":1}', b'[1]', b'[]', b'\n', b'a' * 1048577, b'\x00', b'\xff'):
            with self.assertRaises(ValueError): load_stream(io.BytesIO(raw))
            result = subprocess.run([sys.executable, '-B', '-m', 'caip_id_check', '-'], input=raw, capture_output=True)
            self.assertEqual(result.returncode, 2)
            self.assertTrue(result.stderr.startswith(b'error: '))
            self.assertNotIn(b'Traceback', result.stderr)

    def test_cli_missing_conflicting_and_invalid_options_exit_2(self):
        for args in ((), ('x', '--id', 'x'), ('--id', 'x', '--format', 'json'), ('x', '--strict-eip55', '--core-only'), ('--bogus',), ('--format', 'xml', '-'), ('no-such-file',)):
            self.assertEqual(self.run_cli(*args)[0], 2)
        self.assertEqual(self.run_cli('--id', '')[0], 1)

    def test_cli_json_output_contract_and_warnings_exit_0(self):
        status, output, _ = self.run_cli('--json', '--id', 'a@abc:x')
        obj = json.loads(output)
        self.assertEqual(status, 1)
        self.assertTrue({'source', 'input_format', 'core_only', 'strict_eip55', 'ok', 'summary', 'entries'} <= obj.keys())
        self.assertTrue({'index', 'raw', 'kind', 'valid', 'components', 'migrated', 'expected_checksum', 'first_index', 'findings'} <= obj['entries'][0].keys())
        for raw in ('abc:x:a%2f', 'eip155:36028797018963968'):
            status, output, _ = self.run_cli('--json', '--id', raw)
            self.assertEqual(status, 0)
            self.assertTrue(json.loads(output)['ok'])
        status, output, _ = self.run_cli('--json', '--strict-eip55', '--id', 'eip155:1/erc20:0x6b175474e89094c44da98b954eedeac495271d0f')
        obj = json.loads(output)
        self.assertEqual(status, 0)
        self.assertTrue(obj['ok'])
        self.assertTrue(obj['strict_eip55'])
        self.assertEqual(obj['summary']['warning_count'], 1)
        self.assertEqual(obj['entries'][0]['findings'][0]['code'], 'eip155_non_checksum_address')
        self.assertEqual(obj['entries'][0]['findings'][0]['severity'], 'warning')

    def test_bundled_samples_exact_outputs(self):
        for path, status, summary in [('samples/valid_manifest.json', 0, '13/13 valid, 0 error(s), 0 warning(s)'), ('samples/valid_ids.txt', 0, '5/5 valid, 0 error(s), 0 warning(s)'), ('samples/broken_manifest.json', 1, '1/10 valid, 9 error(s), 0 warning(s)')]:
            code, output, _ = self.run_cli(path)
            self.assertEqual(code, status)
            self.assertIn(summary, output.splitlines()[0])
        self.assertEqual(self.run_cli('samples/valid_manifest.json')[1], 'PASS samples/valid_manifest.json (json, profiles): 13/13 valid, 0 error(s), 0 warning(s)\n  [1] OK (caip2) eip155:1\n  [2] OK (caip10) eip155:0:0x839395e20bbB182fa440d08F850E6c7A8f6F0780\n  [3] OK (caip10) eip155:1:0x22227A31dd842196A246d8f3b775998560eAa61d\n  [4] OK (caip19_asset_type) eip155:1/slip44:60\n  [5] OK (caip19_asset_type) eip155:1/erc20:0x6b175474e89094c44da98b954eedeac495271d0f\n  [6] OK (caip19_asset_id) eip155:1/erc721:0x06012c8cf97BEaD5deAe237070F9587f8E7A266d/771769\n  [7] OK (caip2) bip122:000000000019d6689c085ae165831e93\n  [8] OK (caip10) bip122:000000000019d6689c085ae165831e93:bc1qwz2lhc40s8ty3l5jg3plpve3y3l82x9l42q7fk\n  [9] OK (caip2) solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp\n  [10] OK (caip10) solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp:7S3P4HxJpyyigGzodYwHtCxZyUQe9JiBMHyRWXArAaKv\n  [11] OK (caip19_asset_type) solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp/token:EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v\n  [12] OK (caip19_asset_type) cosmos:cosmoshub-3/slip44:118\n  [13] OK (caip19_asset_id) hedera:mainnet/nft:0.0.55492/12\n')
        self.assertEqual(self.run_cli('samples/broken_manifest.json')[1], 'FAIL samples/broken_manifest.json (json, profiles): 1/10 valid, 9 error(s), 0 warning(s)\n  [1] FAIL (legacy_caip10) 0xab16a96d359ec26a11e2c2b3d8f8b8942d5bfcdb@eip155:1\n      migrated: eip155:1:0xab16a96d359ec26a11e2c2b3d8f8b8942d5bfcdb\n      - ERROR [legacy_caip10_format] legacy pre-2021 CAIP-10 format detected; migrate to eip155:1:0xab16a96d359ec26a11e2c2b3d8f8b8942d5bfcdb\n  [2] FAIL (caip2) eip155:0x1\n      - ERROR [eip155_invalid_chain_reference] reference: eip155 chain reference must be a canonical base-10 non-negative integer without leading zeros\n  [3] FAIL (caip2) eip155:0\n      - ERROR [eip155_zero_chain_disallowed] reference: eip155 chain reference 0 is only permitted for CAIP-10 off-chain EOA accounts\n  [4] FAIL (caip10) eip155:137:0x0495766cD136138Fc492Dd499B8DC87A92D6685B\n      - ERROR [eip155_invalid_checksum] account_address: account_address fails EIP-55 checksum; expected 0x0495766cD136138Fc492Dd499B8DC87A92D6685b\n  [5] FAIL (caip19_asset_id) eip155:1/erc20:0x6b175474e89094c44da98b954eedeac495271d0f/42\n      - ERROR [eip155_erc20_token_id_forbidden] token_id: fungible erc20 assets must not include a token_id\n  [6] FAIL (caip2) bip122:000000000019D6689C085AE165831E93\n      - ERROR [bip122_invalid_chain_reference] reference: bip122 chain reference must be a 32-character lowercase hex genesis block hash prefix\n  [7] FAIL (caip2) solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvd0\n      - ERROR [solana_invalid_chain_reference] reference: solana chain reference must be a 32-character Base58btc genesis hash prefix\n  [8] FAIL (caip10) cosmos:cosmoshub-3:bad%2Gaddr\n      - ERROR [invalid_percent_encoding] account_address: account_address contains a malformed RFC 3986 percent-escape\n  [9] OK (caip10) eip155:1:0x22227A31dd842196A246d8f3b775998560eAa61d\n  [10] FAIL (caip10) eip155:1:0x22227a31dd842196a246d8f3b775998560eaa61d\n      - ERROR [eip155_case_duplicate] case-only eip155 duplicate of entry 9\n')
        status, output, _ = self.run_cli('--strict-eip55', 'samples/valid_manifest.json')
        self.assertEqual(status, 0)
        expected = self.run_cli('samples/valid_manifest.json')[1].replace(
            '(json, profiles): 13/13 valid, 0 error(s), 0 warning(s)',
            '(json, strict-eip55): 13/13 valid, 0 error(s), 1 warning(s)',
        ).replace(
            '  [5] OK (caip19_asset_type) eip155:1/erc20:0x6b175474e89094c44da98b954eedeac495271d0f\n',
            '  [5] OK (caip19_asset_type) eip155:1/erc20:0x6b175474e89094c44da98b954eedeac495271d0f\n'
            '      - WARNING [eip155_non_checksum_address] asset_reference: asset_reference is not EIP-55 checksummed; expected 0x6B175474E89094C44Da98b954EedeAC495271d0F\n',
        )
        self.assertEqual(output, expected)


if __name__ == '__main__':
    unittest.main()
