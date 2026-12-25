package scanner

import (
	"strings"
	"testing"
)

func TestScanGoVulnerable(t *testing.T) {
	src := `package main

import (
	"crypto/rsa"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/ecdh"
	"crypto/elliptic"
	"golang.org/x/crypto/curve25519"
	"golang.org/x/crypto/secp256k1"
)

func main() {
	_ = rsa.SignPSS
	_ = ecdsa.SignASN1
	_ = ed25519.Sign
	_ = ecdh.X25519
	_ = elliptic.P256
	_ = curve25519.X25519
	_ = secp256k1.Sign
}
`
	findings, err := Scan("vuln.go", []byte(src))
	if err != nil {
		t.Fatalf("Scan returned error: %v", err)
	}
	wantAlgorithms := []string{"RSA", "ECDSA", "Ed25519", "ECDH", "Elliptic Curve (crypto/elliptic)", "Curve25519 (X25519)", "secp256k1"}
	for _, want := range wantAlgorithms {
		if !hasAlgorithm(findings, want) {
			t.Errorf("missing finding for %q; got %+v", want, findings)
		}
	}
	for _, f := range findings {
		if f.File != "vuln.go" || f.Line <= 0 || f.Algorithm == "" || f.Severity == "" || f.Reason == "" || f.SuggestedNextStep == "" {
			t.Errorf("incomplete finding: %+v", f)
		}
	}
	// Suggestions must fit the use.
	rsaSign := firstAlgorithm(findings, "RSA", "sign")
	if rsaSign == nil || !strings.Contains(rsaSign.SuggestedNextStep, "signature") {
		t.Errorf("RSA signature suggestion should mention signatures: %+v", rsaSign)
	}
	ecdh := firstAlgorithm(findings, "ECDH", "")
	if ecdh == nil || !strings.Contains(ecdh.SuggestedNextStep, "key exchange") {
		t.Errorf("ECDH suggestion should mention key exchange: %+v", ecdh)
	}
	curve := firstAlgorithm(findings, "Curve25519 (X25519)", "")
	if curve == nil || !strings.Contains(curve.SuggestedNextStep, "key exchange") {
		t.Errorf("Curve25519 suggestion should mention key exchange: %+v", curve)
	}
}

func TestScanGoAliasedAndBlankImports(t *testing.T) {
	src := `package p

import (
	r "crypto/rsa"
	_ "crypto/ecdsa"
)

var _ = r.SignPKCS1v15
`
	findings, err := Scan("alias.go", []byte(src))
	if err != nil {
		t.Fatalf("Scan returned error: %v", err)
	}
	if !hasAlgorithm(findings, "RSA") || !hasAlgorithm(findings, "ECDSA") {
		t.Fatalf("expected RSA and ECDSA findings, got %+v", findings)
	}
}

func TestScanGoSafe(t *testing.T) {
	src := `package main

import (
	"crypto/sha256"
	"crypto/hmac"
	"crypto/aes"
)

// crypto/rsa and crypto/ecdsa in comments must not be reported.
var text = "crypto/ed25519 crypto/elliptic"

func main() {
	_ = sha256.Sum256
	_ = hmac.New
	_ = aes.NewCipher
}
`
	findings, err := Scan("safe.go", []byte(src))
	if err != nil {
		t.Fatalf("Scan returned error: %v", err)
	}
	if len(findings) != 0 {
		t.Fatalf("expected no findings, got %+v", findings)
	}
}

func TestScanGoParseError(t *testing.T) {
	_, err := Scan("broken.go", []byte("package main\nfunc broken("))
	if err == nil {
		t.Fatal("expected parse error")
	}
}

func TestScanSolidityVulnerable(t *testing.T) {
	src := `// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

interface ECDSA {
    function recover(bytes32 hash, bytes memory signature) external pure returns (address);
}

contract Vulnerable {
    address constant BN254_ADD = address(0x06);

    function recover(bytes32 h, uint8 v, bytes32 r, bytes32 s) public pure returns (address) {
        return ecrecover(h, v, r, s);
    }

    function recoverLib(bytes32 h, bytes memory sig) public pure returns (address) {
        return ECDSA.recover(h, sig);
    }

    function add() public view returns (bool) {
        (bool ok,) = address(0x06).staticcall("");
        return ok;
    }

    function mul() public view returns (bool) {
        (bool ok,) = address(0x07).staticcall("");
        return ok;
    }

    function pairing() public view returns (bool) {
        (bool ok,) = address(0x08).staticcall("");
        return ok;
    }

    function viaConstant() public view returns (bool) {
        (bool ok,) = BN254_ADD.staticcall("");
        return ok;
    }

    function viaAssembly() public view returns (uint256 out) {
        assembly {
            let ok := staticcall(gas(), 0x08, 0, 0, out, 32)
        }
    }
}
`
	findings, err := Scan("Vulnerable.sol", []byte(src))
	if err != nil {
		t.Fatalf("Scan returned error: %v", err)
	}
	var ecdsaCount, bn254Count int
	for _, f := range findings {
		if f.File != "Vulnerable.sol" || f.Line <= 0 || f.Severity == "" || f.Reason == "" || f.SuggestedNextStep == "" {
			t.Errorf("incomplete finding: %+v", f)
		}
		switch f.Algorithm {
		case "ECDSA (secp256k1)":
			ecdsaCount++
		case "BN254 (alt_bn128)":
			bn254Count++
		default:
			t.Errorf("unexpected algorithm: %+v", f)
		}
		if strings.Contains(strings.ToLower(f.SuggestedNextStep), "drop-in") && !strings.Contains(f.SuggestedNextStep, "no drop-in") {
			t.Errorf("suggestion must not promise a drop-in replacement: %+v", f)
		}
	}
	if ecdsaCount != 2 {
		t.Errorf("expected 2 ECDSA findings, got %d: %+v", ecdsaCount, findings)
	}
	if bn254Count < 5 {
		t.Errorf("expected at least 5 BN254 findings, got %d: %+v", bn254Count, findings)
	}
}

func TestScanSolidityFalsePositives(t *testing.T) {
	src := `// ecrecover(h, v, r, s) ECDSA.recover(h, sig) address(0x06).call()
/* address(0x07).staticcall("") 0x08 */
pragma solidity ^0.8.0;

contract Safe {
    uint256 constant SIX = 0x06;
    string constant TEXT = "ecrecover ECDSA.recover address(0x08).staticcall() staticcall(gas(), 0x06, 0, 0, 0, 0)";
    bytes constant RAW = hex"060708";

    function f(uint256 x) public pure returns (uint256) {
        require(x != 0x06, "ECDSA.recover");
        return x + SIX;
    }

    function safeCall(address target, uint256 x) public returns (bool) {
        (bool ok,) = target.call(abi.encode(0x06, x));
        address a = address(0x06);
        return ok && a != address(0);
    }

    function safeTarget(address a) internal {}
}
`
	findings, err := Scan("Safe.sol", []byte(src))
	if err != nil {
		t.Fatalf("Scan returned error: %v", err)
	}
	if len(findings) != 0 {
		t.Fatalf("expected no findings, got %+v", findings)
	}
}

func TestScanUnsupportedExtension(t *testing.T) {
	findings, err := Scan("notes.txt", []byte("crypto/rsa ecrecover"))
	if err != nil || len(findings) != 0 {
		t.Fatalf("expected nil, nil; got %v, %v", findings, err)
	}
}

func hasAlgorithm(findings []Finding, algorithm string) bool {
	for _, f := range findings {
		if f.Algorithm == algorithm {
			return true
		}
	}
	return false
}

func firstAlgorithm(findings []Finding, algorithm, suggestionContains string) *Finding {
	for i := range findings {
		f := &findings[i]
		if f.Algorithm != algorithm {
			continue
		}
		if suggestionContains == "" || strings.Contains(f.SuggestedNextStep, suggestionContains) {
			return f
		}
	}
	return nil
}
