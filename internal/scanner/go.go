package scanner

import (
	"go/ast"
	"go/parser"
	"go/token"
	"strings"
)

type goPkgMeta struct {
	algorithm  string
	reason     string
	defaultUse string
}

var goPackages = map[string]goPkgMeta{
	"crypto/rsa": {
		algorithm:  "RSA",
		reason:     "RSA relies on the integer-factorization problem, which Shor's algorithm can solve on a sufficiently large quantum computer, enabling key recovery, decryption, or signature forgery.",
		defaultUse: "generic",
	},
	"crypto/ecdsa": {
		algorithm:  "ECDSA",
		reason:     "ECDSA relies on the elliptic-curve discrete-logarithm problem, which Shor's algorithm can solve on a sufficiently large quantum computer, enabling signature forgery.",
		defaultUse: "signature",
	},
	"crypto/ecdh": {
		algorithm:  "ECDH",
		reason:     "ECDH relies on the elliptic-curve discrete-logarithm problem, which Shor's algorithm can solve on a sufficiently large quantum computer; recorded key exchanges can be decrypted later.",
		defaultUse: "key_exchange",
	},
	"crypto/ed25519": {
		algorithm:  "Ed25519",
		reason:     "Ed25519 relies on the elliptic-curve discrete-logarithm problem, which Shor's algorithm can solve on a sufficiently large quantum computer, enabling signature forgery.",
		defaultUse: "signature",
	},
	"crypto/elliptic": {
		algorithm:  "Elliptic Curve (crypto/elliptic)",
		reason:     "Go's crypto/elliptic implements elliptic-curve cryptography, whose discrete logarithms Shor's algorithm can solve on a sufficiently large quantum computer.",
		defaultUse: "ecc",
	},
	"golang.org/x/crypto/curve25519": {
		algorithm:  "Curve25519 (X25519)",
		reason:     "Curve25519/X25519 is an elliptic-curve key-exchange primitive vulnerable to Shor's algorithm on a sufficiently large quantum computer; recorded sessions can be decrypted later.",
		defaultUse: "key_exchange",
	},
	"golang.org/x/crypto/secp256k1": {
		algorithm:  "secp256k1",
		reason:     "secp256k1 relies on the elliptic-curve discrete-logarithm problem, which Shor's algorithm can solve on a sufficiently large quantum computer, enabling signature forgery or key recovery.",
		defaultUse: "signature",
	},
	"github.com/decred/dcrd/dcrec/secp256k1": {
		algorithm:  "secp256k1",
		reason:     "secp256k1 relies on the elliptic-curve discrete-logarithm problem, which Shor's algorithm can solve on a sufficiently large quantum computer, enabling signature forgery or key recovery.",
		defaultUse: "signature",
	},
	"github.com/decred/dcrd/dcrec/secp256k1/v2": {
		algorithm:  "secp256k1",
		reason:     "secp256k1 relies on the elliptic-curve discrete-logarithm problem, which Shor's algorithm can solve on a sufficiently large quantum computer, enabling signature forgery or key recovery.",
		defaultUse: "signature",
	},
	"github.com/decred/dcrd/dcrec/secp256k1/v3": {
		algorithm:  "secp256k1",
		reason:     "secp256k1 relies on the elliptic-curve discrete-logarithm problem, which Shor's algorithm can solve on a sufficiently large quantum computer, enabling signature forgery or key recovery.",
		defaultUse: "signature",
	},
	"github.com/decred/dcrd/dcrec/secp256k1/v4": {
		algorithm:  "secp256k1",
		reason:     "secp256k1 relies on the elliptic-curve discrete-logarithm problem, which Shor's algorithm can solve on a sufficiently large quantum computer, enabling signature forgery or key recovery.",
		defaultUse: "signature",
	},
	"github.com/btcsuite/btcd/btcec": {
		algorithm:  "secp256k1",
		reason:     "secp256k1 relies on the elliptic-curve discrete-logarithm problem, which Shor's algorithm can solve on a sufficiently large quantum computer, enabling signature forgery or key recovery.",
		defaultUse: "signature",
	},
	"github.com/btcsuite/btcd/btcec/v2": {
		algorithm:  "secp256k1",
		reason:     "secp256k1 relies on the elliptic-curve discrete-logarithm problem, which Shor's algorithm can solve on a sufficiently large quantum computer, enabling signature forgery or key recovery.",
		defaultUse: "signature",
	},
}

type goImportInfo struct {
	path  string
	alias string
	meta  goPkgMeta
	line  int
}

type goUse struct {
	line int
	sel  string
	use  string
}

func scanGo(filename string, src []byte) ([]Finding, error) {
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, filename, src, parser.ParseComments)
	if err != nil {
		return nil, err
	}

	var (
		imports []goImportInfo
		byAlias = make(map[string]goImportInfo)
	)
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
		info := goImportInfo{
			path:  importPath,
			alias: alias,
			meta:  meta,
			line:  fset.Position(spec.Pos()).Line,
		}
		imports = append(imports, info)
		if alias != "_" && alias != "." {
			byAlias[alias] = info
		}
	}
	if len(imports) == 0 {
		return nil, nil
	}

	usesByAlias := make(map[string][]goUse)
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
		usesByAlias[ident.Name] = append(usesByAlias[ident.Name], goUse{
			line: fset.Position(sel.Pos()).Line,
			sel:  sel.Sel.Name,
			use:  goUseCategory(info.path, sel.Sel.Name),
		})
		return true
	})

	var findings []Finding
	for _, info := range imports {
		use := info.meta.defaultUse
		uses := usesByAlias[info.alias]
		for _, u := range uses {
			if u.use != "generic" && u.use != "ecc" && u.use != "" {
				use = u.use
				break
			}
		}
		findings = append(findings, Finding{
			File:              filename,
			Line:              info.line,
			Algorithm:         info.meta.algorithm,
			Severity:          SeverityHigh,
			Reason:            info.meta.reason,
			SuggestedNextStep: suggestionForUse(use),
		})
		for _, u := range uses {
			findings = append(findings, Finding{
				File:              filename,
				Line:              u.line,
				Algorithm:         info.meta.algorithm,
				Severity:          SeverityHigh,
				Reason:            info.meta.reason,
				SuggestedNextStep: suggestionForUse(u.use),
			})
		}
	}
	return findings, nil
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

func goUseCategory(importPath, sel string) string {
	lower := strings.ToLower(sel)
	switch importPath {
	case "crypto/rsa":
		switch {
		case strings.HasPrefix(lower, "encrypt") || strings.HasPrefix(lower, "decrypt"):
			return "encryption"
		case strings.HasPrefix(lower, "sign") || strings.HasPrefix(lower, "verify"):
			return "signature"
		default:
			return "generic"
		}
	case "crypto/ecdsa", "crypto/ed25519":
		return "signature"
	case "crypto/ecdh":
		return "key_exchange"
	case "crypto/elliptic":
		return "ecc"
	case "golang.org/x/crypto/curve25519":
		return "key_exchange"
	default:
		if strings.Contains(lower, "ecdh") || strings.Contains(lower, "shared") {
			return "key_exchange"
		}
		if strings.Contains(lower, "sign") || strings.Contains(lower, "verify") || strings.Contains(lower, "recover") {
			return "signature"
		}
		return "signature"
	}
}
