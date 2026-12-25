# Qanary

Qanary is a small Go CLI that finds quantum-vulnerable asymmetric cryptography in Go and Solidity source code. It uses only the Go standard library, and its detection logic lives in `internal/scanner` so it can later be compiled to WebAssembly.

## Build and run

```sh
go build ./...
go run . scan <path>
go run . scan <path> --json
```

`<path>` may be a file or a directory. Directories named `.git`, `vendor`, and `node_modules` are skipped.

Example human-readable output:

```text
contracts/Vault.sol:42: [high] ECDSA (secp256k1)
  reason: ecrecover verifies ECDSA signatures on secp256k1, which relies on ...
  next: There is no drop-in on-chain post-quantum replacement for ECDSA/ecrecover ...
```

With `--json`, stdout contains a JSON object:

```json
{
  "findings": [
    {
      "file": "main.go",
      "line": 5,
      "algorithm": "RSA",
      "severity": "high",
      "reason": "...",
      "suggested_next_step": "..."
    }
  ],
  "errors": []
}
```

Files that cannot be parsed are listed in `errors` (or printed to stderr in text mode); scanning continues for the remaining files.

### Exit codes

| Code | Meaning |
| ---- | ------- |
| `0` | No findings |
| `1` | One or more findings |
| `2` | Error (usage, I/O, or parse error) |

A parse/read error takes precedence over findings, so a scan with both exits with `2`.

## Detection

### Go

Go files are parsed with `go/parser` and inspected with `go/ast`. Qanary reports imports and selector uses of:

- `crypto/rsa`
- `crypto/ecdsa`
- `crypto/ecdh`
- `crypto/ed25519`
- `crypto/elliptic`
- `golang.org/x/crypto/curve25519`
- `golang.org/x/crypto/secp256k1` and common `secp256k1`/`btcec` packages (`github.com/decred/dcrd/dcrec/secp256k1` variants, `github.com/btcsuite/btcd/btcec` variants)

Import aliases are resolved. Suggestions are tailored to the detected use where possible: signature operations point to ML-DSA/SLH-DSA (or hybrids), key-exchange operations point to ML-KEM (or hybrids), and RSA encryption/key transport points to ML-KEM with an AEAD.

### Solidity

Solidity files are lexed after removing comments and string literals, so occurrences in comments or strings are ignored. Qanary reports:

- `ecrecover(...)`
- `ECDSA.recover(...)`
- Calls to the BN254/alt_bn128 precompiles `0x06` (ECADD), `0x07` (ECMUL), and `0x08` (ECPAIRING), including `address(0x06).call/staticcall/delegatecall(...)`, inline-assembly `call`/`staticcall`/`delegatecall` arguments, and named address constants initialized to those precompile addresses.

Suggestions describe protocol-level migration options and explicitly note that no drop-in on-chain post-quantum replacement exists on EVM chains; they do not claim a drop-in replacement is available.

## Limitations

- Only `.go` and `.sol` files are scanned.
- Solidity is handled with a lightweight lexer, not a full parser. It does not validate Solidity syntax, perform type/alias resolution, or follow imported libraries.
- Solidity detection covers direct precompile addresses, inline-assembly call arguments, and `address constant`/`address immutable` declarations. Precompile addresses stored in ordinary local variables or computed at runtime are not tracked, and wrapper libraries that hide `ecrecover`/`ECDSA.recover` behind other names are not detected.
- Go analysis is syntactic. It detects imports/uses of the listed packages and does not track values through wrappers, interfaces, reflection, or build tags.
- The listed packages are flagged because they implement RSA, finite-field/elliptic-curve, or specific curve cryptography. Qanary does not attempt to detect every possible post-quantum concern (such as symmetric key sizes or protocol-level risks), and a clean scan does not prove quantum resistance.
- Severity is reported as `high` for all findings.
