// Package quality is the Go agent's deterministic code-quality pass.
package quality

import (
	"bytes"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"unicode/utf8"
)

const (
	longLineRunes    = 140
	largeFileLines   = 400
	longFunctionSpan = 45
	deepIndentLevels = 5
	deepBraceDepth   = 6
	maxPerRule       = 5
)

type Finding struct {
	Rule     string `json:"rule"`
	File     string `json:"file"`
	Line     int    `json:"line"`
	Severity string `json:"severity"`
	Message  string `json:"message"`
	Snippet  string `json:"snippet"`
}

type Result struct {
	FilesScanned int
	FilesSkipped int
	Bytes        int64
	Findings     []Finding
}

func ScanTree(root string, maxFiles int, maxFileBytes int64) (Result, error) {
	var out Result
	if maxFiles <= 0 {
		maxFiles = 1500
	}
	if maxFileBytes <= 0 {
		maxFileBytes = 512 << 10
	}
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			out.FilesSkipped++
			return nil
		}
		name := d.Name()
		if d.IsDir() {
			if path != root && skipDir(name) {
				out.FilesSkipped++
				return fs.SkipDir
			}
			return nil
		}
		if d.Type()&os.ModeSymlink != 0 || skipFile(name) {
			out.FilesSkipped++
			return nil
		}
		if out.FilesScanned >= maxFiles {
			out.FilesSkipped++
			return nil
		}
		info, err := d.Info()
		if err != nil || info.Size() == 0 || info.Size() > maxFileBytes {
			out.FilesSkipped++
			return nil
		}
		data, err := os.ReadFile(path)
		if err != nil || bytes.IndexByte(data, 0) >= 0 || !utf8.Valid(data) {
			out.FilesSkipped++
			return nil
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			rel = name
		}
		rel = filepath.ToSlash(rel)
		out.Findings = append(out.Findings, ScanSource(rel, string(data))...)
		out.FilesScanned++
		out.Bytes += info.Size()
		return nil
	})
	if len(out.Findings) > 80 {
		out.Findings = out.Findings[:80]
	}
	return out, err
}

func ScanSource(filename, src string) []Finding {
	if !isCodeFile(filename) {
		return nil
	}
	var found []Finding
	found = append(found, longLines(filename, src)...)
	found = append(found, largeFile(filename, src)...)
	found = append(found, todos(filename, src)...)
	found = append(found, emptyHandlers(filename, src)...)
	if strings.HasSuffix(strings.ToLower(filename), ".go") {
		found = append(found, ignoredErrors(filename, src)...)
	}
	if isPython(filename) {
		found = append(found, pythonNesting(filename, src)...)
		found = append(found, pythonFunctions(filename, src)...)
	} else if isBraceLang(filename) {
		found = append(found, braceScan(filename, src)...)
	}
	return capRules(found)
}

func capRules(in []Finding) []Finding {
	counts := map[string]int{}
	var out []Finding
	for _, f := range in {
		if counts[f.Rule] >= maxPerRule {
			continue
		}
		counts[f.Rule]++
		out = append(out, f)
	}
	return out
}

func longLines(filename, src string) []Finding {
	var out []Finding
	for i, line := range strings.Split(src, "\n") {
		n := utf8.RuneCountInString(strings.TrimRight(line, "\r"))
		if n > longLineRunes && n < 2000 {
			out = append(out, finding(filename, i+1, "long_line", "low",
				fmt.Sprintf("Line is %d characters; the cap is %d.", n, longLineRunes), clip(line)))
		}
	}
	return out
}

func largeFile(filename, src string) []Finding {
	n := strings.Count(src, "\n") + 1
	if strings.HasSuffix(src, "\n") {
		n--
	}
	if n >= largeFileLines {
		return []Finding{finding(filename, 1, "large_file", "low",
			fmt.Sprintf("File has %d lines.", n), filename)}
	}
	return nil
}

var todoRE = regexp.MustCompile(`\b(TODO|FIXME|HACK|XXX)\b`)

func todos(filename, src string) []Finding {
	var out []Finding
	for i, line := range strings.Split(src, "\n") {
		if m := todoRE.FindString(line); m != "" {
			out = append(out, finding(filename, i+1, "todo_marker", "info",
				"Leftover marker: "+m+".", clip(line)))
		}
	}
	return out
}

var (
	pyPassRE     = regexp.MustCompile(`(?m)^[ \t]*except\b[^\n]*:\n(?:[ \t]*\n)*[ \t]*(?:pass|\.\.\.)[ \t]*$`)
	emptyCatchRE = regexp.MustCompile(`catch\s*(\([^)]*\))?\s*\{\s*\}`)
)

func emptyHandlers(filename, src string) []Finding {
	var out []Finding
	if isPython(filename) {
		for _, loc := range pyPassRE.FindAllStringIndex(src, -1) {
			line := lineAt(src, loc[0])
			out = append(out, finding(filename, line, "empty_error_handler", "medium",
				"except handler does nothing.", clip(snippetAt(src, loc[0]))))
		}
	}
	if isBraceLang(filename) {
		// Collapse whitespace so a catch body that is only a newline still matches,
		// while the line number is taken from the original source.
		for _, loc := range emptyCatchRE.FindAllStringIndex(src, -1) {
			line := lineAt(src, loc[0])
			out = append(out, finding(filename, line, "empty_error_handler", "medium",
				"catch handler is empty.", clip(snippetAt(src, loc[0]))))
		}
	}
	return out
}

func ignoredErrors(filename, src string) []Finding {
	var out []Finding
	for i, line := range strings.Split(src, "\n") {
		trim := strings.TrimSpace(line)
		if strings.HasPrefix(trim, "_") && strings.Contains(trim, "=") && !strings.Contains(trim, "==") {
			out = append(out, finding(filename, i+1, "ignored_error", "low",
				"A value is discarded with a blank identifier.", clip(line)))
		}
	}
	return out
}

func pythonNesting(filename, src string) []Finding {
	lines := strings.Split(src, "\n")
	for i, line := range lines {
		if strings.TrimSpace(line) == "" {
			continue
		}
		level := indentLevel(line)
		if level >= deepIndentLevels {
			return []Finding{finding(filename, i+1, "deep_nesting", "medium",
				fmt.Sprintf("Indent reaches level %d.", level), clip(line))}
		}
	}
	return nil
}

func indentLevel(line string) int {
	n := 0
	for _, r := range line {
		switch r {
		case ' ':
			n++
		case '\t':
			n += 4
		default:
			return n / 4
		}
	}
	return n / 4
}

func pythonFunctions(filename, src string) []Finding {
	lines := strings.Split(src, "\n")
	type start struct {
		line   int
		indent int
	}
	var starts []start
	for i, line := range lines {
		trim := strings.TrimSpace(line)
		if strings.HasPrefix(trim, "def ") || strings.HasPrefix(trim, "async def ") {
			starts = append(starts, start{line: i, indent: indentSpaces(line)})
		}
	}
	var out []Finding
	for _, st := range starts {
		end := len(lines)
		for i := st.line + 1; i < len(lines); i++ {
			if strings.TrimSpace(lines[i]) == "" {
				continue
			}
			if indentSpaces(lines[i]) <= st.indent {
				end = i
				break
			}
		}
		span := end - st.line
		if span >= longFunctionSpan {
			out = append(out, finding(filename, st.line+1, "long_function", "medium",
				fmt.Sprintf("Function starting here spans %d lines.", span), clip(lines[st.line])))
		}
	}
	return out
}

func indentSpaces(line string) int {
	n := 0
	for _, r := range line {
		if r == ' ' {
			n++
			continue
		}
		if r == '\t' {
			n += 4
			continue
		}
		break
	}
	return n
}

func braceScan(filename, src string) []Finding {
	var out []Finding
	var look strings.Builder
	depth := 0
	line := 1
	type frame struct {
		base int
		line int
	}
	var frames []frame
	inLine := false
	inBlock := false
	var quote byte
	escape := false
	nestedOnce := false
	b := []byte(src)
	for i := 0; i < len(b); i++ {
		c := b[i]
		if c == '\n' {
			line++
			inLine = false
			escape = false
			if quote != '`' {
				// Ordinary quotes rarely span lines in the languages we scan.
			}
			continue
		}
		if inLine {
			continue
		}
		if inBlock {
			if c == '*' && i+1 < len(b) && b[i+1] == '/' {
				inBlock = false
				i++
			}
			continue
		}
		if quote != 0 {
			if escape {
				escape = false
				continue
			}
			if c == '\\' && quote != '`' {
				escape = true
				continue
			}
			if c == quote {
				quote = 0
			}
			continue
		}
		if c == '/' && i+1 < len(b) && b[i+1] == '/' {
			inLine = true
			i++
			continue
		}
		if c == '/' && i+1 < len(b) && b[i+1] == '*' {
			inBlock = true
			i++
			continue
		}
		if c == '"' || c == '\'' || c == '`' {
			quote = c
			continue
		}
		if c == '{' {
			if hasFuncKeyword(look.String()) {
				frames = append(frames, frame{base: depth, line: line})
			}
			depth++
			if depth >= deepBraceDepth && !nestedOnce {
				nestedOnce = true
				out = append(out, finding(filename, line, "deep_nesting", "medium",
					fmt.Sprintf("Brace depth reaches %d.", depth), clip(lineText(src, line))))
			}
			look.Reset()
			continue
		}
		if c == '}' {
			if depth > 0 {
				depth--
			}
			if n := len(frames); n > 0 && frames[n-1].base == depth {
				span := line - frames[n-1].line + 1
				if span >= longFunctionSpan {
					out = append(out, finding(filename, frames[n-1].line, "long_function", "medium",
						fmt.Sprintf("Function starting here spans %d lines.", span), clip(lineText(src, frames[n-1].line))))
				}
				frames = frames[:n-1]
			}
			continue
		}
		if c == ' ' || c == '\t' || c == '\r' {
			if look.Len() > 0 && !strings.HasSuffix(look.String(), " ") {
				look.WriteByte(' ')
			}
			continue
		}
		look.WriteByte(c)
		if look.Len() > 180 {
			s := look.String()
			look.Reset()
			look.WriteString(s[len(s)-120:])
		}
	}
	return out
}

func hasFuncKeyword(s string) bool {
	for _, kw := range []string{"func", "function", "fn"} {
		if wordPresent(s, kw) {
			return true
		}
	}
	return false
}

func wordPresent(s, kw string) bool {
	for i := 0; i+len(kw) <= len(s); i++ {
		if s[i:i+len(kw)] != kw {
			continue
		}
		before := i == 0 || !isIdent(s[i-1])
		after := i+len(kw) == len(s) || !isIdent(s[i+len(kw)])
		if before && after {
			return true
		}
	}
	return false
}

func isIdent(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '_'
}

func lineAt(src string, idx int) int {
	if idx < 0 {
		return 1
	}
	return strings.Count(src[:idx], "\n") + 1
}

func snippetAt(src string, idx int) string {
	line := lineAt(src, idx)
	return lineText(src, line)
}

func lineText(src string, line int) string {
	parts := strings.Split(src, "\n")
	if line <= 0 || line > len(parts) {
		return ""
	}
	return parts[line-1]
}

func finding(file string, line int, rule, severity, message, snippet string) Finding {
	return Finding{
		Rule: rule, File: file, Line: line, Severity: severity,
		Message: message, Snippet: clip(snippet),
	}
}

func clip(s string) string {
	s = strings.TrimSpace(s)
	if utf8.RuneCountInString(s) <= 200 {
		return s
	}
	r := []rune(s)
	return string(r[:200]) + "…"
}

func isPython(filename string) bool {
	return strings.HasSuffix(strings.ToLower(filename), ".py")
}

func isBraceLang(filename string) bool {
	ext := strings.ToLower(filepath.Ext(filename))
	switch ext {
	case ".go", ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".java", ".php", ".rs", ".c", ".h", ".cc", ".cpp", ".cs":
		return true
	default:
		return false
	}
}

func isCodeFile(filename string) bool {
	return isPython(filename) || isBraceLang(filename) || strings.HasSuffix(strings.ToLower(filename), ".rb")
}

func skipDir(name string) bool {
	switch name {
	case ".git", ".hg", ".svn", "node_modules", "vendor", "dist", "build", "target", "__pycache__", ".venv", "venv", "third_party", "coverage":
		return true
	default:
		return false
	}
}

func skipFile(name string) bool {
	lower := strings.ToLower(name)
	switch lower {
	case "package-lock.json", "yarn.lock", "pnpm-lock.yaml", "cargo.lock", "go.sum":
		return true
	}
	for _, ext := range []string{".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".pdf", ".zip", ".gz", ".tgz", ".tar", ".woff", ".woff2", ".wasm", ".class", ".jar", ".bin", ".min.js", ".map"} {
		if strings.HasSuffix(lower, ext) {
			return true
		}
	}
	return false
}
