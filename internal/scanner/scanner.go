// Package scanner detects quantum-vulnerable cryptography in Go and Solidity
// source code. It operates on byte slices so it can be compiled to WebAssembly.
package scanner

import (
	"fmt"
	"path/filepath"
	"sort"
	"strings"
)

// SeverityHigh marks asymmetric cryptography broken by Shor's algorithm.
const SeverityHigh = "high"

// Finding is a single quantum-vulnerable cryptographic usage.
type Finding struct {
	File              string `json:"file"`
	Line              int    `json:"line"`
	Algorithm         string `json:"algorithm"`
	Severity          string `json:"severity"`
	Reason            string `json:"reason"`
	SuggestedNextStep string `json:"suggested_next_step"`
}

// SupportedFile reports whether filename has a supported source extension.
func SupportedFile(filename string) bool {
	switch strings.ToLower(filepath.Ext(filename)) {
	case ".go", ".sol":
		return true
	default:
		return false
	}
}

// Scan scans one source file from bytes. filename is used for language
// selection and for populating Finding.File. A returned error indicates that the
// file could not be parsed; partial findings are discarded.
func Scan(filename string, src []byte) ([]Finding, error) {
	var (
		findings []Finding
		err      error
	)
	switch strings.ToLower(filepath.Ext(filename)) {
	case ".go":
		findings, err = scanGo(filename, src)
	case ".sol":
		findings, err = scanSolidity(filename, src)
	default:
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("%s: %w", filename, err)
	}
	sortFindings(findings)
	return dedupeFindings(findings), nil
}

func sortFindings(findings []Finding) {
	sort.Slice(findings, func(i, j int) bool {
		if findings[i].File != findings[j].File {
			return findings[i].File < findings[j].File
		}
		if findings[i].Line != findings[j].Line {
			return findings[i].Line < findings[j].Line
		}
		return findings[i].Algorithm < findings[j].Algorithm
	})
}

func dedupeFindings(findings []Finding) []Finding {
	if len(findings) < 2 {
		return findings
	}
	out := findings[:1]
	for _, f := range findings[1:] {
		prev := out[len(out)-1]
		if prev.File == f.File && prev.Line == f.Line && prev.Algorithm == f.Algorithm {
			continue
		}
		out = append(out, f)
	}
	return out
}

func suggestionForUse(use string) string {
	switch use {
	case "signature":
		return "Plan a migration to a post-quantum signature scheme such as ML-DSA (FIPS 204) or SLH-DSA (FIPS 205), or a hybrid scheme, and validate interoperability and key/identifier formats before rollout."
	case "key_exchange":
		return "Plan a migration to a post-quantum key exchange such as ML-KEM (FIPS 203), or a hybrid key-exchange construction, and validate interoperability and protocol transcript formats before rollout."
	case "encryption":
		return "Plan a migration from RSA encryption/key transport to a post-quantum KEM such as ML-KEM (FIPS 203) paired with an AEAD, or a hybrid construction, and validate interoperability before rollout."
	case "ecc":
		return "Determine whether this elliptic-curve dependency is used for signatures or key exchange, then plan migration to a post-quantum signature scheme such as ML-DSA (or a hybrid) or a post-quantum KEM such as ML-KEM (or a hybrid) respectively."
	default:
		return "Inventory this dependency and plan a migration to post-quantum cryptography (ML-KEM for key exchange, ML-DSA or SLH-DSA for signatures), including hybrid options where appropriate."
	}
}
