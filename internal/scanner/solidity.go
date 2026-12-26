package scanner

import (
	"strconv"
	"strings"
)

const soliditySignatureSuggestion = "There is no drop-in on-chain post-quantum replacement for ECDSA/ecrecover on EVM chains; plan a protocol-level migration (for example, off-chain post-quantum signatures with an explicit on-chain verification and trust design, or deployment to a post-quantum-capable chain) and review gas and data-availability constraints."

const solidityPrecompileSuggestion = "There is no drop-in on-chain post-quantum replacement for BN254 precompiles on EVM chains; review whether this pairing/curve operation is security-critical and plan a protocol-level migration (or deployment to a post-quantum-capable chain), accounting for gas and data-availability constraints."

type solTokenKind int

const (
	solIdent solTokenKind = iota
	solNumber
	solSymbol
)

type solToken struct {
	text string
	line int
	kind solTokenKind
}

type solPrecompile struct {
	number int
	line   int
}

func scanSolidity(filename string, src []byte) ([]Finding, map[int]bool, error) {
	tokens := lexSolidity(src)
	findings := make([]Finding, 0)
	consts := collectPrecompileConsts(tokens)
	usedConsts := make(map[string]bool)

	addFinding := func(line int, algorithm, reason, suggestion string) {
		findings = append(findings, Finding{
			File:              filename,
			Lines:             []int{line},
			Algorithm:         algorithm,
			Severity:          SeverityHigh,
			Reason:            reason,
			SuggestedNextStep: suggestion,
		})
	}

	for i := 0; i < len(tokens); i++ {
		tok := tokens[i]

		// Built-in ecrecover(...)
		if tok.kind == solIdent && tok.text == "ecrecover" && nextIs(tokens, i, "(") {
			addFinding(tok.line, "ECDSA (secp256k1)", "ecrecover verifies ECDSA signatures on secp256k1, which relies on the elliptic-curve discrete-logarithm problem that Shor's algorithm can solve, enabling signature forgery or key recovery.", soliditySignatureSuggestion)
			continue
		}

		// ECDSA.recover(...)
		if tok.kind == solIdent && tok.text == "ECDSA" &&
			i+3 < len(tokens) &&
			tokens[i+1].text == "." &&
			tokens[i+2].kind == solIdent && tokens[i+2].text == "recover" &&
			tokens[i+3].text == "(" {
			addFinding(tok.line, "ECDSA (secp256k1)", "ECDSA.recover verifies ECDSA signatures on secp256k1, which relies on the elliptic-curve discrete-logarithm problem that Shor's algorithm can solve, enabling signature forgery or key recovery.", soliditySignatureSuggestion)
			i += 2
			continue
		}

		// address(0x06).call/staticcall/delegatecall(...) and address(0x06).foo()
		if tok.kind == solIdent && tok.text == "address" &&
			i+5 < len(tokens) &&
			tokens[i+1].text == "(" &&
			precompileNumber(tokens[i+2]) > 0 &&
			tokens[i+3].text == ")" &&
			tokens[i+4].text == "." &&
			tokens[i+5].kind == solIdent &&
			isCallMethod(tokens[i+5].text) {
			num := precompileNumber(tokens[i+2])
			addFinding(tokens[i+2].line, "BN254 (alt_bn128)", precompileReason(num), solidityPrecompileSuggestion)
			continue
		}

		// Bare precompile address followed by a call member, e.g. 0x06.staticcall.
		if num := precompileNumber(tok); num > 0 &&
			i+2 < len(tokens) &&
			tokens[i+1].text == "." &&
			tokens[i+2].kind == solIdent &&
			isCallMethod(tokens[i+2].text) {
			addFinding(tok.line, "BN254 (alt_bn128)", precompileReason(num), solidityPrecompileSuggestion)
			continue
		}

		// Named address constant pointing at a precompile.
		if tok.kind == solIdent {
			if ref, ok := consts[tok.text]; ok && i+2 < len(tokens) &&
				tokens[i+1].text == "." &&
				tokens[i+2].kind == solIdent &&
				isCallMethod(tokens[i+2].text) {
				usedConsts[tok.text] = true
				addFinding(tok.line, "BN254 (alt_bn128)", precompileReason(ref.number), solidityPrecompileSuggestion)
				continue
			}
		}

		// Inline-assembly call/staticcall/delegatecall(gas, 0x06, ...).
		if tok.kind == solIdent && isCallMethod(tok.text) && !prevIs(tokens, i, ".") && nextIs(tokens, i, "(") {
			end := matchingParen(tokens, i+1)
			if end < 0 {
				continue
			}
			args := topLevelArgs(tokens, i+2, end)
			for _, arg := range args {
				if len(arg) != 1 {
					continue
				}
				a := arg[0]
				if num := precompileNumber(a); num > 0 {
					addFinding(a.line, "BN254 (alt_bn128)", precompileReason(num), solidityPrecompileSuggestion)
				} else if a.kind == solIdent {
					if ref, ok := consts[a.text]; ok {
						usedConsts[a.text] = true
						addFinding(a.line, "BN254 (alt_bn128)", precompileReason(ref.number), solidityPrecompileSuggestion)
					}
				}
			}
		}
	}

	// Flag precompile constants that were never called but still embed the address.
	for name, ref := range consts {
		if usedConsts[name] {
			continue
		}
		addFinding(ref.line, "BN254 (alt_bn128)", precompileReason(ref.number), solidityPrecompileSuggestion)
	}

	return findings, solidityIgnoreLines(src), nil
}

func solidityIgnoreLines(src []byte) map[int]bool {
	lines := make(map[int]bool)
	line := 1
	for i := 0; i < len(src); {
		c := src[i]
		if c == '\n' {
			line++
			i++
			continue
		}
		if c == '"' || c == '\'' {
			quote := c
			i++
			for i < len(src) {
				if src[i] == '\\' && i+1 < len(src) {
					if src[i+1] == '\n' {
						line++
					}
					i += 2
					continue
				}
				if src[i] == '\n' {
					line++
				}
				if src[i] == quote {
					i++
					break
				}
				i++
			}
			continue
		}
		if c == '/' && i+1 < len(src) && src[i+1] == '/' {
			start := i
			startLine := line
			i += 2
			for i < len(src) && src[i] != '\n' {
				i++
			}
			end := i
			if strings.Contains(string(src[start:end]), "qanary:ignore") {
				if commentIsStandalone(src, start, end) {
					lines[startLine+1] = true
				} else {
					lines[startLine] = true
				}
			}
			continue
		}
		if c == '/' && i+1 < len(src) && src[i+1] == '*' {
			start := i
			startLine := line
			i += 2
			for i < len(src) {
				if src[i] == '\n' {
					line++
				}
				if src[i] == '*' && i+1 < len(src) && src[i+1] == '/' {
					i += 2
					break
				}
				i++
			}
			end := i
			if strings.Contains(string(src[start:end]), "qanary:ignore") {
				if commentIsStandalone(src, start, end) {
					lines[line+1] = true
				} else {
					for l := startLine; l <= line; l++ {
						lines[l] = true
					}
				}
			}
			continue
		}
		i++
	}
	return lines
}

func precompileReason(num int) string {
	name := map[int]string{
		6: "ECADD",
		7: "ECMUL",
		8: "ECPAIRING",
	}[num]
	return "The BN254 (alt_bn128) precompile 0x0" + strconv.Itoa(num) + " (" + name + ") relies on elliptic-curve cryptography, which Shor's algorithm can break on a sufficiently large quantum computer."
}

func isCallMethod(s string) bool {
	switch s {
	case "call", "staticcall", "delegatecall":
		return true
	default:
		return false
	}
}

func nextIs(tokens []solToken, i int, text string) bool {
	return i+1 < len(tokens) && tokens[i+1].text == text
}

func prevIs(tokens []solToken, i int, text string) bool {
	return i > 0 && tokens[i-1].text == text
}

// collectPrecompileConsts finds declarations such as:
//
//	address constant BN254_ADD = address(0x06);
//	address constant BN254_MUL = 0x07;
func collectPrecompileConsts(tokens []solToken) map[string]solPrecompile {
	consts := make(map[string]solPrecompile)
	for i, tok := range tokens {
		if tok.kind != solIdent || tok.text != "address" {
			continue
		}
		// Require constant/immutable modifiers before the name.
		j := i + 1
		sawConst := false
		for j < len(tokens) && tokens[j].kind == solIdent &&
			(tokens[j].text == "constant" || tokens[j].text == "immutable" || tokens[j].text == "payable") {
			if tokens[j].text == "constant" || tokens[j].text == "immutable" {
				sawConst = true
			}
			j++
		}
		if !sawConst || j+2 >= len(tokens) || tokens[j].kind != solIdent || tokens[j+1].text != "=" {
			continue
		}
		name := tokens[j].text
		rhs := j + 2
		var (
			ref solPrecompile
			ok  bool
		)
		if rhs+3 < len(tokens) && tokens[rhs].kind == solIdent && tokens[rhs].text == "address" &&
			tokens[rhs+1].text == "(" && precompileNumber(tokens[rhs+2]) > 0 && tokens[rhs+3].text == ")" {
			ref = solPrecompile{number: precompileNumber(tokens[rhs+2]), line: tokens[rhs+2].line}
			ok = true
		} else if num := precompileNumber(tokens[rhs]); num > 0 {
			ref = solPrecompile{number: num, line: tokens[rhs].line}
			ok = true
		}
		if ok {
			consts[name] = ref
		}
	}
	return consts
}

func matchingParen(tokens []solToken, open int) int {
	depth := 0
	for i := open; i < len(tokens); i++ {
		switch tokens[i].text {
		case "(":
			depth++
		case ")":
			depth--
			if depth == 0 {
				return i
			}
		}
	}
	return -1
}

func topLevelArgs(tokens []solToken, start, end int) [][]solToken {
	var (
		args  [][]solToken
		cur   []solToken
		depth int
	)
	for i := start; i < end; i++ {
		t := tokens[i]
		switch t.text {
		case "(", "[", "{":
			depth++
		case ")", "]", "}":
			if depth > 0 {
				depth--
			}
		}
		if depth == 0 && t.text == "," {
			args = append(args, cur)
			cur = nil
			continue
		}
		cur = append(cur, t)
	}
	if len(cur) > 0 {
		args = append(args, cur)
	}
	return args
}

func precompileNumber(tok solToken) int {
	if tok.kind != solNumber {
		return 0
	}
	text := tok.text
	if len(text) < 3 || (text[0] != '0' || (text[1] != 'x' && text[1] != 'X')) {
		return 0
	}
	digits := strings.ReplaceAll(text[2:], "_", "")
	if digits == "" {
		return 0
	}
	n, err := strconv.ParseUint(digits, 16, 64)
	if err != nil {
		return 0
	}
	switch n {
	case 6, 7, 8:
		return int(n)
	default:
		return 0
	}
}

// lexSolidity strips comments and string literals while preserving line
// numbers, then tokenizes the remaining source.
func lexSolidity(src []byte) []solToken {
	masked := maskSolidity(src)
	var tokens []solToken
	line := 1
	for i := 0; i < len(masked); {
		c := masked[i]
		if c == '\n' {
			line++
			i++
			continue
		}
		if c == ' ' || c == '\t' || c == '\r' || c == '\f' || c == '\v' {
			i++
			continue
		}
		if isIdentStart(c) {
			start := i
			i++
			for i < len(masked) && isIdentPart(masked[i]) {
				i++
			}
			tokens = append(tokens, solToken{text: string(masked[start:i]), line: line, kind: solIdent})
			continue
		}
		if c >= '0' && c <= '9' {
			start := i
			i++
			if c == '0' && i < len(masked) && (masked[i] == 'x' || masked[i] == 'X') {
				i++
				for i < len(masked) && (isHexDigit(masked[i]) || masked[i] == '_') {
					i++
				}
			} else {
				for i < len(masked) && (isIdentPart(masked[i])) {
					i++
				}
			}
			tokens = append(tokens, solToken{text: string(masked[start:i]), line: line, kind: solNumber})
			continue
		}
		tokens = append(tokens, solToken{text: string([]byte{c}), line: line, kind: solSymbol})
		i++
	}
	return tokens
}

func maskSolidity(src []byte) []byte {
	out := make([]byte, len(src))
	copy(out, src)
	for i := 0; i < len(src); {
		if src[i] == '/' && i+1 < len(src) && src[i+1] == '/' {
			out[i], out[i+1] = ' ', ' '
			i += 2
			for i < len(src) && src[i] != '\n' {
				out[i] = ' '
				i++
			}
			continue
		}
		if src[i] == '/' && i+1 < len(src) && src[i+1] == '*' {
			out[i], out[i+1] = ' ', ' '
			i += 2
			for i < len(src) {
				if src[i] == '*' && i+1 < len(src) && src[i+1] == '/' {
					out[i], out[i+1] = ' ', ' '
					i += 2
					break
				}
				if src[i] != '\n' {
					out[i] = ' '
				}
				i++
			}
			continue
		}
		if src[i] == '"' || src[i] == '\'' {
			quote := src[i]
			out[i] = ' '
			i++
			for i < len(src) {
				if src[i] == '\\' && i+1 < len(src) {
					out[i] = ' '
					if src[i+1] != '\n' {
						out[i+1] = ' '
					}
					i += 2
					continue
				}
				if src[i] == quote {
					out[i] = ' '
					i++
					break
				}
				if src[i] != '\n' {
					out[i] = ' '
				}
				i++
			}
			continue
		}
		i++
	}
	return out
}

func isIdentStart(c byte) bool {
	return c == '_' || c == '$' || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
}

func isIdentPart(c byte) bool {
	return isIdentStart(c) || (c >= '0' && c <= '9')
}

func isHexDigit(c byte) bool {
	return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')
}
