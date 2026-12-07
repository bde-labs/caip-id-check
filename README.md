# caip-id-check

CAIP ID Check validates chain, account, and asset identifiers before they enter a manifest.

[![Checks](https://github.com/bde-labs/caip-id-check/actions/workflows/checks.yml/badge.svg)](https://github.com/bde-labs/caip-id-check/actions/workflows/checks.yml) ![Python 3.9+](https://img.shields.io/badge/python-3.9%2B-blue) ![Zero dependencies](https://img.shields.io/badge/dependencies-zero-brightgreen) ![MIT](https://img.shields.io/badge/license-MIT-blue)

## Quickstart

```sh
uvx --from git+https://github.com/bde-labs/caip-id-check caip-id-check samples/valid_manifest.json
pipx install git+https://github.com/bde-labs/caip-id-check
python3 -B -m caip_id_check samples/valid_manifest.json
```

Run these commands from a checkout containing the bundled samples. For an installed command, provide your own file path or use `--id`.

```sh
python3 -B -m caip_id_check samples/valid_manifest.json
```

```text
PASS samples/valid_manifest.json (json, profiles): 13/13 valid, 0 error(s), 0 warning(s)
  [1] OK (caip2) eip155:1
  [2] OK (caip10) eip155:0:0x839395e20bbB182fa440d08F850E6c7A8f6F0780
  [3] OK (caip10) eip155:1:0x22227A31dd842196A246d8f3b775998560eAa61d
  [4] OK (caip19_asset_type) eip155:1/slip44:60
  [5] OK (caip19_asset_type) eip155:1/erc20:0x6b175474e89094c44da98b954eedeac495271d0f
  [6] OK (caip19_asset_id) eip155:1/erc721:0x06012c8cf97BEaD5deAe237070F9587f8E7A266d/771769
  [7] OK (caip2) bip122:000000000019d6689c085ae165831e93
  [8] OK (caip10) bip122:000000000019d6689c085ae165831e93:bc1qwz2lhc40s8ty3l5jg3plpve3y3l82x9l42q7fk
  [9] OK (caip2) solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp
  [10] OK (caip10) solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp:7S3P4HxJpyyigGzodYwHtCxZyUQe9JiBMHyRWXArAaKv
  [11] OK (caip19_asset_type) solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp/token:EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v
  [12] OK (caip19_asset_type) cosmos:cosmoshub-3/slip44:118
  [13] OK (caip19_asset_id) hedera:mainnet/nft:0.0.55492/12
```

```sh
python3 -B -m caip_id_check samples/broken_manifest.json
```

```text
FAIL samples/broken_manifest.json (json, profiles): 1/10 valid, 9 error(s), 0 warning(s)
  [1] FAIL (legacy_caip10) 0xab16a96d359ec26a11e2c2b3d8f8b8942d5bfcdb@eip155:1
      migrated: eip155:1:0xab16a96d359ec26a11e2c2b3d8f8b8942d5bfcdb
      - ERROR [legacy_caip10_format] legacy pre-2021 CAIP-10 format detected; migrate to eip155:1:0xab16a96d359ec26a11e2c2b3d8f8b8942d5bfcdb
  [2] FAIL (caip2) eip155:0x1
      - ERROR [eip155_invalid_chain_reference] reference: eip155 chain reference must be a canonical base-10 non-negative integer without leading zeros
  [3] FAIL (caip2) eip155:0
      - ERROR [eip155_zero_chain_disallowed] reference: eip155 chain reference 0 is only permitted for CAIP-10 off-chain EOA accounts
  [4] FAIL (caip10) eip155:137:0x0495766cD136138Fc492Dd499B8DC87A92D6685B
      - ERROR [eip155_invalid_checksum] account_address: account_address fails EIP-55 checksum; expected 0x0495766cD136138Fc492Dd499B8DC87A92D6685b
  [5] FAIL (caip19_asset_id) eip155:1/erc20:0x6b175474e89094c44da98b954eedeac495271d0f/42
      - ERROR [eip155_erc20_token_id_forbidden] token_id: fungible erc20 assets must not include a token_id
  [6] FAIL (caip2) bip122:000000000019D6689C085AE165831E93
      - ERROR [bip122_invalid_chain_reference] reference: bip122 chain reference must be a 32-character lowercase hex genesis block hash prefix
  [7] FAIL (caip2) solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvd0
      - ERROR [solana_invalid_chain_reference] reference: solana chain reference must be a 32-character Base58btc genesis hash prefix
  [8] FAIL (caip10) cosmos:cosmoshub-3:bad%2Gaddr
      - ERROR [invalid_percent_encoding] account_address: account_address contains a malformed RFC 3986 percent-escape
  [9] OK (caip10) eip155:1:0x22227A31dd842196A246d8f3b775998560eAa61d
  [10] FAIL (caip10) eip155:1:0x22227a31dd842196a246d8f3b775998560eaa61d
      - ERROR [eip155_case_duplicate] case-only eip155 duplicate of entry 9
```

Both commands also print a result and any findings for each entry. Use `--json` for machine-readable output, `--id` for one identifier, or `-` for stdin. Files may be newline-delimited identifiers or JSON arrays or manifest objects with an `identifiers` array. Use `--format` to select the input format explicitly. Exit status is 0 for success (including warnings), 1 for validation errors, and 2 for input or usage errors.

## What it checks

The parser checks CAIP-2, CAIP-10 and CAIP-19 syntax, percent escapes, and legacy CAIP-10 migration. Profiles validate eip155 addresses and EIP-55 checksums, bip122 and solana references, and slip44 coin types. Manifests report exact and eip155 case-only duplicates. `--strict-eip55` warns about non-checksummed addresses; `--core-only` skips namespace profiles.

The Python library exports `validate_identifier`, `validate_identifiers`, `keccak256`, and `eip55_checksum` from `caip_id_check`.

## Scope and non-goals

Checks are offline and syntactic. They do not prove a chain, account, contract, or asset exists, verify ownership, or perform network lookups. Profiles are limited to the namespaces described above. A valid identifier is not an endorsement of its contents.

## Contributing

Issues, synthetic fixtures, and pull requests are welcome. Run `bash check` from the project directory before submitting changes.

Report bugs and request features at https://github.com/bde-labs/caip-id-check/issues. Ask questions and share ideas at https://github.com/bde-labs/caip-id-check/discussions.
