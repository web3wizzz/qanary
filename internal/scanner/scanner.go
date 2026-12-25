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

// Finding is a single quantum-vulnerable cryptographic usage. Lines lists every
// source line where the algorithm is imported or used (for Go, all occurrences
// of one algorithm in a file are grouped into one finding).
type Finding struct {
	File              string `json:"file"`
	Lines             []int  `json:"lines"`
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

func firstLine(f Finding) int {
	if len(f.Lines) == 0 {
		return 0
	}
	return f.Lines[0]
}

func sortFindings(findings []Finding) {
	sort.Slice(findings, func(i, j int) bool {
		if findings[i].File != findings[j].File {
			return findings[i].File < findings[j].File
		}
		if firstLine(findings[i]) != firstLine(findings[j]) {
			return firstLine(findings[i]) < firstLine(findings[j])
		}
		return findings[i].Algorithm < findings[j].Algorithm
	})
}

func sameLines(a, b []int) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func dedupeFindings(findings []Finding) []Finding {
	if len(findings) < 2 {
		return findings
	}
	out := findings[:1]
	for _, f := range findings[1:] {
		prev := out[len(out)-1]
		if prev.File == f.File && prev.Algorithm == f.Algorithm && sameLines(prev.Lines, f.Lines) {
			continue
		}
		out = append(out, f)
	}
	return out
}
