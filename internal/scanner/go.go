package scanner

import (
	"go/ast"
	"go/parser"
	"go/token"
	"sort"
	"strings"
)

type goPkgMeta struct {
	algorithm string
	reason    string
}

var goPackages = map[string]goPkgMeta{
	"crypto/rsa": {
		algorithm: "RSA",
		reason:    "RSA relies on the integer-factorization problem, which Shor's algorithm can solve on a sufficiently large quantum computer, enabling key recovery, decryption, or signature forgery.",
	},
	"crypto/ecdsa": {
		algorithm: "ECDSA",
		reason:    "ECDSA relies on the elliptic-curve discrete-logarithm problem, which Shor's algorithm can solve on a sufficiently large quantum computer, enabling signature forgery.",
	},
	"crypto/ecdh": {
		algorithm: "ECDH",
		reason:    "ECDH relies on the elliptic-curve discrete-logarithm problem, which Shor's algorithm can solve on a sufficiently large quantum computer; recorded key exchanges can be decrypted later.",
	},
	"crypto/ed25519": {
		algorithm: "Ed25519",
		reason:    "Ed25519 relies on the elliptic-curve discrete-logarithm problem, which Shor's algorithm can solve on a sufficiently large quantum computer, enabling signature forgery.",
	},
	"crypto/elliptic": {
		algorithm: "Elliptic Curve (crypto/elliptic)",
		reason:    "Go's crypto/elliptic implements elliptic-curve cryptography, whose discrete logarithms Shor's algorithm can solve on a sufficiently large quantum computer.",
	},
	"golang.org/x/crypto/curve25519": {
		algorithm: "Curve25519 (X25519)",
		reason:    "Curve25519/X25519 is an elliptic-curve key-exchange primitive vulnerable to Shor's algorithm on a sufficiently large quantum computer; recorded sessions can be decrypted later.",
	},
	"golang.org/x/crypto/secp256k1": {
		algorithm: "secp256k1",
		reason:    "secp256k1 relies on the elliptic-curve discrete-logarithm problem, which Shor's algorithm can solve on a sufficiently large quantum computer, enabling signature forgery or key recovery.",
	},
	"github.com/decred/dcrd/dcrec/secp256k1": {
		algorithm: "secp256k1",
		reason:    "secp256k1 relies on the elliptic-curve discrete-logarithm problem, which Shor's algorithm can solve on a sufficiently large quantum computer, enabling signature forgery or key recovery.",
	},
	"github.com/decred/dcrd/dcrec/secp256k1/v2": {
		algorithm: "secp256k1",
		reason:    "secp256k1 relies on the elliptic-curve discrete-logarithm problem, which Shor's algorithm can solve on a sufficiently large quantum computer, enabling signature forgery or key recovery.",
	},
	"github.com/decred/dcrd/dcrec/secp256k1/v3": {
		algorithm: "secp256k1",
		reason:    "secp256k1 relies on the elliptic-curve discrete-logarithm problem, which Shor's algorithm can solve on a sufficiently large quantum computer, enabling signature forgery or key recovery.",
	},
	"github.com/decred/dcrd/dcrec/secp256k1/v4": {
		algorithm: "secp256k1",
		reason:    "secp256k1 relies on the elliptic-curve discrete-logarithm problem, which Shor's algorithm can solve on a sufficiently large quantum computer, enabling signature forgery or key recovery.",
	},
	"github.com/btcsuite/btcd/btcec": {
		algorithm: "secp256k1",
		reason:    "secp256k1 relies on the elliptic-curve discrete-logarithm problem, which Shor's algorithm can solve on a sufficiently large quantum computer, enabling signature forgery or key recovery.",
	},
	"github.com/btcsuite/btcd/btcec/v2": {
		algorithm: "secp256k1",
		reason:    "secp256k1 relies on the elliptic-curve discrete-logarithm problem, which Shor's algorithm can solve on a sufficiently large quantum computer, enabling signature forgery or key recovery.",
	},
}

type goImportInfo struct {
	path  string
	alias string
	meta  goPkgMeta
	line  int
}

type goGroup struct {
	meta  goPkgMeta
	lines map[int]bool
	uses  map[string]bool
}

func scanGo(filename string, src []byte) ([]Finding, map[int]bool, error) {
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, filename, src, parser.ParseComments)
	if err != nil {
		return nil, nil, err
	}

	var (
		byAlias = make(map[string]goImportInfo)
		groups  = make(map[string]*goGroup)
	)
	getGroup := func(meta goPkgMeta) *goGroup {
		g, ok := groups[meta.algorithm]
		if !ok {
			g = &goGroup{
				meta:  meta,
				lines: make(map[int]bool),
				uses:  make(map[string]bool),
			}
			groups[meta.algorithm] = g
		}
		return g
	}

	for _, spec := range file.Imports {
		importPath := strings.Trim(spec.Path.Value, `"`)
		meta, ok := goPackages[importPath]
		if !ok {
			continue
		}
		alias := ""
		if spec.Name != nil {
			alias = spec.Name.Name
		} else {
			alias = defaultGoPackageName(importPath)
		}
		line := fset.Position(spec.Pos()).Line
		info := goImportInfo{
			path:  importPath,
			alias: alias,
			meta:  meta,
			line:  line,
		}
		g := getGroup(meta)
		g.lines[line] = true
		if alias != "_" && alias != "." {
			byAlias[alias] = info
		}
	}
	if len(groups) == 0 {
		return nil, nil, nil
	}

	ast.Inspect(file, func(n ast.Node) bool {
		sel, ok := n.(*ast.SelectorExpr)
		if !ok {
			return true
		}
		ident, ok := sel.X.(*ast.Ident)
		if !ok {
			return true
		}
		info, ok := byAlias[ident.Name]
		if !ok {
			return true
		}
		g := getGroup(info.meta)
		g.lines[fset.Position(sel.Pos()).Line] = true
		g.uses[goUseCategory(info.path, sel.Sel.Name)] = true
		return true
	})

	algorithms := make([]string, 0, len(groups))
	for algorithm := range groups {
		algorithms = append(algorithms, algorithm)
	}
	sort.Strings(algorithms)

	findings := make([]Finding, 0, len(groups))
	for _, algorithm := range algorithms {
		g := groups[algorithm]
		lines := make([]int, 0, len(g.lines))
		for line := range g.lines {
			lines = append(lines, line)
		}
		sort.Ints(lines)
		findings = append(findings, Finding{
			File:              filename,
			Lines:             lines,
			Algorithm:         g.meta.algorithm,
			Severity:          SeverityHigh,
			Reason:            g.meta.reason,
			SuggestedNextStep: goSuggestion(g.uses),
		})
	}
	return findings, goIgnoreLines(src, file, fset), nil
}

func goIgnoreLines(src []byte, file *ast.File, fset *token.FileSet) map[int]bool {
	lines := make(map[int]bool)
	for _, group := range file.Comments {
		for _, comment := range group.List {
			if !strings.Contains(comment.Text, "qanary:ignore") {
				continue
			}
			start := fset.Position(comment.Pos())
			end := fset.Position(comment.End())
			if commentIsStandalone(src, start.Offset, end.Offset) {
				lines[end.Line+1] = true
				continue
			}
			for line := start.Line; line <= end.Line; line++ {
				lines[line] = true
			}
		}
	}
	return lines
}

func commentIsStandalone(src []byte, start, end int) bool {
	if start < 0 {
		start = 0
	}
	if end > len(src) {
		end = len(src)
	}
	for i := start - 1; i >= 0 && src[i] != '\n'; i-- {
		if !isSpaceByte(src[i]) {
			return false
		}
	}
	for i := end; i < len(src) && src[i] != '\n'; i++ {
		if !isSpaceByte(src[i]) {
			return false
		}
	}
	return true
}

func isSpaceByte(c byte) bool {
	switch c {
	case ' ', '\t', '\r', '\f', '\v':
		return true
	default:
		return false
	}
}

func defaultGoPackageName(importPath string) string {
	parts := strings.Split(importPath, "/")
	last := parts[len(parts)-1]
	if len(last) > 1 && last[0] == 'v' && isDigits(last[1:]) && len(parts) > 1 {
		return parts[len(parts)-2]
	}
	return last
}

func isDigits(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

// goUseCategory classifies how a package function is used. It returns
// "signature", "kem" (encryption/key exchange), or "unclear".
func goUseCategory(importPath, sel string) string {
	lower := strings.ToLower(sel)
	switch importPath {
	case "crypto/rsa":
		switch {
		case strings.HasPrefix(lower, "sign") || strings.HasPrefix(lower, "verify"):
			return "signature"
		case strings.HasPrefix(lower, "encrypt") || strings.HasPrefix(lower, "decrypt"):
			return "kem"
		default:
			return "unclear"
		}
	case "crypto/ecdsa", "crypto/ed25519":
		return "signature"
	case "crypto/ecdh", "golang.org/x/crypto/curve25519":
		return "kem"
	case "crypto/elliptic":
		return "unclear"
	default:
		switch {
		case strings.Contains(lower, "ecdh"), strings.Contains(lower, "shared"),
			strings.Contains(lower, "scalarmult"), strings.Contains(lower, "scalarbase"):
			return "kem"
		case strings.Contains(lower, "sign"), strings.Contains(lower, "verify"),
			strings.Contains(lower, "recover"):
			return "signature"
		default:
			return "unclear"
		}
	}
}

func goSuggestion(uses map[string]bool) string {
	sig := uses["signature"]
	kem := uses["kem"]
	unclear := uses["unclear"] || (!sig && !kem)

	var parts []string
	if sig {
		parts = append(parts, "Signing or verification usage detected: migrate to ML-DSA or SLH-DSA (or a hybrid combination with a classical signature scheme), then validate interoperability.")
	}
	if kem {
		parts = append(parts, "Encryption or key exchange usage detected: migrate to ML-KEM (hybrid construction), then validate interoperability and protocol formats.")
	}
	if unclear {
		if sig || kem {
			parts = append(parts, "Some uses in this file could not be classified, so review them manually.")
		} else {
			parts = append(parts, "The detected use is unclear (for example, an unused or blank import, or an unclassified call); inventory whether it is used for signing/verification or encryption/key exchange before migrating to ML-DSA or SLH-DSA for signatures and ML-KEM (hybrid) for encryption or key exchange.")
		}
	}
	return strings.Join(parts, " ")
}
