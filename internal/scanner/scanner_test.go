package scanner

import (
	"strings"
	"testing"
)

func TestScanGoGroupedByAlgorithm(t *testing.T) {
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
	_ = rsa.VerifyPSS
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
	if len(findings) != 7 {
		t.Fatalf("expected 7 grouped algorithm findings, got %d: %+v", len(findings), findings)
	}
	wantLines := map[string][]int{
		"RSA":                              {4, 14, 15},
		"ECDSA":                            {5, 16},
		"Ed25519":                          {6, 17},
		"ECDH":                             {7, 18},
		"Elliptic Curve (crypto/elliptic)": {8, 19},
		"Curve25519 (X25519)":              {9, 20},
		"secp256k1":                        {10, 21},
	}
	for algorithm, want := range wantLines {
		f := firstAlgorithm(findings, algorithm)
		if f == nil {
			t.Errorf("missing finding for %q; got %+v", algorithm, findings)
			continue
		}
		if !sameLines(f.Lines, want) {
			t.Errorf("%s lines = %v, want %v", algorithm, f.Lines, want)
		}
		if f.File != "vuln.go" || f.Severity == "" || f.Reason == "" || f.SuggestedNextStep == "" {
			t.Errorf("incomplete finding: %+v", f)
		}
	}
}

func TestScanGoSuggestionsMatchUse(t *testing.T) {
	mixed := `package p

import "crypto/rsa"

var _ = rsa.SignPSS
var _ = rsa.EncryptOAEP
`
	findings, err := Scan("mixed.go", []byte(mixed))
	if err != nil {
		t.Fatalf("Scan returned error: %v", err)
	}
	if len(findings) != 1 {
		t.Fatalf("expected one grouped RSA finding, got %+v", findings)
	}
	s := findings[0].SuggestedNextStep
	for _, want := range []string{"ML-DSA", "SLH-DSA", "ML-KEM", "hybrid"} {
		if !strings.Contains(s, want) {
			t.Errorf("mixed RSA suggestion missing %q: %s", want, s)
		}
	}

	blank := `package p

import (
	_ "crypto/rsa"
	_ "crypto/ecdsa"
)
`
	findings, err = Scan("blank.go", []byte(blank))
	if err != nil {
		t.Fatalf("Scan returned error: %v", err)
	}
	if len(findings) != 2 {
		t.Fatalf("expected blank imports to be reported as 2 findings, got %+v", findings)
	}
	for _, f := range findings {
		if !strings.Contains(strings.ToLower(f.SuggestedNextStep), "unclear") {
			t.Errorf("blank import suggestion should say use is unclear: %+v", f)
		}
	}

	ecdsa := `package p

import "crypto/ecdsa"

var _ = ecdsa.SignASN1
`
	findings, err = Scan("ecdsa.go", []byte(ecdsa))
	if err != nil {
		t.Fatalf("Scan returned error: %v", err)
	}
	if len(findings) != 1 || !strings.Contains(findings[0].SuggestedNextStep, "ML-DSA") ||
		!strings.Contains(findings[0].SuggestedNextStep, "SLH-DSA") {
		t.Errorf("ECDSA signature suggestion should suggest ML-DSA or SLH-DSA: %+v", findings)
	}

	ecdh := `package p

import (
	"crypto/ecdh"
	"golang.org/x/crypto/curve25519"
)

var _ = ecdh.X25519
var _ = curve25519.X25519
`
	findings, err = Scan("ecdh.go", []byte(ecdh))
	if err != nil {
		t.Fatalf("Scan returned error: %v", err)
	}
	if len(findings) != 2 {
		t.Fatalf("expected ECDH and Curve25519 findings, got %+v", findings)
	}
	for _, f := range findings {
		if !strings.Contains(f.SuggestedNextStep, "ML-KEM") || !strings.Contains(f.SuggestedNextStep, "hybrid") {
			t.Errorf("key-exchange suggestion should mention ML-KEM (hybrid): %+v", f)
		}
		if strings.Contains(f.SuggestedNextStep, "ML-DSA") {
			t.Errorf("key-exchange suggestion should not suggest ML-DSA: %+v", f)
		}
	}

	elliptic := `package p

import "crypto/elliptic"

var _ = elliptic.P256
`
	findings, err = Scan("elliptic.go", []byte(elliptic))
	if err != nil {
		t.Fatalf("Scan returned error: %v", err)
	}
	if len(findings) != 1 || !strings.Contains(strings.ToLower(findings[0].SuggestedNextStep), "unclear") {
		t.Errorf("unclear elliptic use should say so: %+v", findings)
	}
}

func TestScanGoAliasedImports(t *testing.T) {
	src := `package p

import (
	r "crypto/rsa"
	_ "crypto/ed25519"
)

var _ = r.SignPKCS1v15
var _ = r.VerifyPKCS1v15
`
	findings, err := Scan("alias.go", []byte(src))
	if err != nil {
		t.Fatalf("Scan returned error: %v", err)
	}
	if len(findings) != 2 {
		t.Fatalf("expected RSA and Ed25519 findings, got %+v", findings)
	}
	rsa := firstAlgorithm(findings, "RSA")
	if rsa == nil || !sameLines(rsa.Lines, []int{4, 8, 9}) {
		t.Errorf("unexpected RSA grouped finding: %+v", rsa)
	}
	ed := firstAlgorithm(findings, "Ed25519")
	if ed == nil || !sameLines(ed.Lines, []int{5}) {
		t.Errorf("unexpected Ed25519 blank import finding: %+v", ed)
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

func TestScanGoIgnoreComments(t *testing.T) {
	src := `package p

import (
	"crypto/rsa" // qanary:ignore
	// qanary:ignore
	"crypto/ecdsa"
	"crypto/ed25519"
)

func f() {
	// qanary:ignore
	_ = ecdsa.SignASN1
	_ = ed25519.Sign
}
`
	result, err := ScanFile("ignore.go", []byte(src))
	if err != nil {
		t.Fatalf("ScanFile returned error: %v", err)
	}
	if result.IgnoredFindings != 2 {
		t.Errorf("IgnoredFindings = %d, want 2", result.IgnoredFindings)
	}
	if len(result.Findings) != 1 {
		t.Fatalf("expected only the Ed25519 finding, got %+v", result.Findings)
	}
	ed := firstAlgorithm(result.Findings, "Ed25519")
	if ed == nil || !sameLines(ed.Lines, []int{7, 13}) {
		t.Errorf("unexpected Ed25519 finding: %+v", result.Findings)
	}
}

func TestScanGoGroupedFindingStaysWithUnignoredLine(t *testing.T) {
	src := `package p

import "crypto/rsa"

var _ = rsa.SignPSS // qanary:ignore
var _ = rsa.VerifyPSS
`
	result, err := ScanFile("grouped.go", []byte(src))
	if err != nil {
		t.Fatalf("ScanFile returned error: %v", err)
	}
	if result.IgnoredFindings != 0 {
		t.Errorf("IgnoredFindings = %d, want 0", result.IgnoredFindings)
	}
	if len(result.Findings) != 1 {
		t.Fatalf("expected the grouped RSA finding to stay, got %+v", result.Findings)
	}
	if !sameLines(result.Findings[0].Lines, []int{3, 6}) {
		t.Errorf("RSA lines = %v, want [3 6]", result.Findings[0].Lines)
	}

	fullyIgnored := `package p

import "crypto/rsa" // qanary:ignore

// qanary:ignore
var _ = rsa.SignPSS
`
	result, err = ScanFile("ignored.go", []byte(fullyIgnored))
	if err != nil {
		t.Fatalf("ScanFile returned error: %v", err)
	}
	if len(result.Findings) != 0 || result.IgnoredFindings != 1 {
		t.Errorf("expected one ignored finding and none reported, got %+v", result)
	}
}

func TestScanGoIgnoreMarkerInStringDoesNotCount(t *testing.T) {
	src := `package p

import "crypto/rsa"

var marker = "// qanary:ignore"; var _ = rsa.SignPSS
`
	result, err := ScanFile("string.go", []byte(src))
	if err != nil {
		t.Fatalf("ScanFile returned error: %v", err)
	}
	if len(result.Findings) != 1 || result.IgnoredFindings != 0 {
		t.Errorf("string marker should not ignore the finding: %+v", result)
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
		if f.File != "Vulnerable.sol" || len(f.Lines) != 1 || f.Lines[0] <= 0 || f.Severity == "" || f.Reason == "" || f.SuggestedNextStep == "" {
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

func TestScanSolidityIgnoreComments(t *testing.T) {
	src := `contract C {
    function above() public pure returns (address) {
        // qanary:ignore
        return ecrecover(bytes32(0), 0, bytes32(0), bytes32(0));
    }

    function sameLine() public pure returns (address) {
        return ecrecover(bytes32(0), 0, bytes32(0), bytes32(0)); /* qanary:ignore */
    }

    function inString() public pure returns (address) {
        string memory marker = "// qanary:ignore"; return ecrecover(bytes32(0), 0, bytes32(0), bytes32(0));
    }
}
`
	result, err := ScanFile("Ignore.sol", []byte(src))
	if err != nil {
		t.Fatalf("ScanFile returned error: %v", err)
	}
	if result.IgnoredFindings != 2 {
		t.Errorf("IgnoredFindings = %d, want 2", result.IgnoredFindings)
	}
	if len(result.Findings) != 1 || !sameLines(result.Findings[0].Lines, []int{12}) {
		t.Errorf("expected only the unignored ecrecover on line 12, got %+v", result.Findings)
	}
}

func TestScanUnsupportedExtension(t *testing.T) {
	findings, err := Scan("notes.txt", []byte("crypto/rsa ecrecover"))
	if err != nil || len(findings) != 0 {
		t.Fatalf("expected nil, nil; got %v, %v", findings, err)
	}
}

func hasAlgorithm(findings []Finding, algorithm string) bool {
	return firstAlgorithm(findings, algorithm) != nil
}

func firstAlgorithm(findings []Finding, algorithm string) *Finding {
	for i := range findings {
		if findings[i].Algorithm == algorithm {
			return &findings[i]
		}
	}
	return nil
}
