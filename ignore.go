package main

import (
	"bufio"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

type ignoreRule struct {
	re       *regexp.Regexp
	negated  bool
	dirOnly  bool
	anchored bool
}

type ignoreMatcher struct {
	rules []ignoreRule
}

func loadIgnoreFile(root string) (*ignoreMatcher, error) {
	f, err := os.Open(filepath.Join(root, ".qanaryignore"))
	if err != nil {
		if os.IsNotExist(err) {
			return &ignoreMatcher{}, nil
		}
		return nil, err
	}
	defer f.Close()

	matcher := &ignoreMatcher{}
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}

		negated := false
		if strings.HasPrefix(line, "!") {
			negated = true
			line = line[1:]
			if line == "" {
				continue
			}
		}

		anchored := false
		if strings.HasPrefix(line, "/") {
			anchored = true
			line = strings.TrimLeft(line, "/")
		}

		dirOnly := false
		if strings.HasSuffix(line, "/") {
			dirOnly = true
			line = strings.TrimRight(line, "/")
		}
		if line == "" {
			continue
		}
		if strings.Contains(line, "/") {
			anchored = true
		}

		matcher.rules = append(matcher.rules, ignoreRule{
			re:       regexp.MustCompile(globToRegexp(line)),
			negated:  negated,
			dirOnly:  dirOnly,
			anchored: anchored,
		})
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	return matcher, nil
}

func globToRegexp(pattern string) string {
	var b strings.Builder
	b.WriteString("^")
	runes := []rune(pattern)
	for i := 0; i < len(runes); {
		switch runes[i] {
		case '*':
			if i+1 < len(runes) && runes[i+1] == '*' {
				i += 2
				if i < len(runes) && runes[i] == '/' {
					b.WriteString("(?:.*/)?")
					i++
				} else {
					b.WriteString(".*")
				}
			} else {
				b.WriteString("[^/]*")
				i++
			}
		case '?':
			b.WriteString("[^/]")
			i++
		default:
			b.WriteString(regexp.QuoteMeta(string(runes[i])))
			i++
		}
	}
	b.WriteString("$")
	return b.String()
}

func (m *ignoreMatcher) ignored(relPath string, isDir bool) bool {
	if m == nil || len(m.rules) == 0 {
		return false
	}
	relPath = filepath.ToSlash(relPath)
	relPath = strings.TrimPrefix(relPath, "./")
	relPath = strings.TrimPrefix(relPath, "/")
	if relPath == "" || relPath == "." {
		return false
	}

	parts := strings.Split(relPath, "/")
	ignored := false
	for _, rule := range m.rules {
		if rule.matches(relPath, parts, isDir) {
			ignored = !rule.negated
		}
	}
	return ignored
}

func (r ignoreRule) matches(rel string, parts []string, isDir bool) bool {
	if !r.anchored {
		for i, part := range parts {
			last := i == len(parts)-1
			if last && !isDir && r.dirOnly {
				continue
			}
			if r.re.MatchString(part) {
				return true
			}
		}
		return false
	}

	if !r.dirOnly || isDir {
		if r.re.MatchString(rel) {
			return true
		}
	}
	for i := 1; i < len(parts); i++ {
		if r.re.MatchString(strings.Join(parts[:i], "/")) {
			return true
		}
	}
	return false
}
