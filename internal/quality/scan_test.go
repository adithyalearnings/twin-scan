package quality

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func hasRule(findings []Finding, rule string) bool {
	for _, f := range findings {
		if f.Rule == rule {
			return true
		}
	}
	return false
}

func TestLongLineAndTodo(t *testing.T) {
	src := "// TODO: remove the debug bypass before this demo is copied\n" +
		"banner = \"" + strings.Repeat("x", 150) + "\"\n"
	got := ScanSource("app.py", src)
	if !hasRule(got, "todo_marker") {
		t.Fatal("missing todo")
	}
	if !hasRule(got, "long_line") {
		t.Fatal("missing long line")
	}
}

func TestShortLineIsQuiet(t *testing.T) {
	if hasRule(ScanSource("app.py", "banner = \"ok\"\n"), "long_line") {
		t.Fatal("flagged a short line")
	}
}

func TestPythonLongFunctionAndNestingAndExcept(t *testing.T) {
	var b strings.Builder
	b.WriteString("def bloated(rows):\n")
	b.WriteString("    total = 0\n")
	for i := 0; i < 46; i++ {
		b.WriteString("    total += 1\n")
	}
	b.WriteString("    return total\n")
	b.WriteString("def save(data):\n")
	b.WriteString("    try:\n")
	b.WriteString("        write(data)\n")
	b.WriteString("    except Exception:\n")
	b.WriteString("        pass\n")
	b.WriteString("def nested(a, b, c, d, e, f):\n")
	b.WriteString("    if a:\n")
	b.WriteString("        if b:\n")
	b.WriteString("            if c:\n")
	b.WriteString("                if d:\n")
	b.WriteString("                    if e:\n")
	b.WriteString("                        if f:\n")
	b.WriteString("                            return 1\n")
	b.WriteString("    return 0\n")
	got := ScanSource("app.py", b.String())
	if !hasRule(got, "long_function") {
		t.Fatal("missing long function")
	}
	if !hasRule(got, "empty_error_handler") {
		t.Fatal("missing empty except")
	}
	if !hasRule(got, "deep_nesting") {
		t.Fatal("missing deep nesting")
	}
}

func TestShortPythonFunctionIsQuiet(t *testing.T) {
	src := "def ok():\n    return 1\n"
	if hasRule(ScanSource("app.py", src), "long_function") {
		t.Fatal("flagged a short function")
	}
}

func TestGoLongFunctionIgnoredErrorAndEmptyCatch(t *testing.T) {
	var b strings.Builder
	b.WriteString("func Example() {\n")
	for i := 0; i < 50; i++ {
		b.WriteString("    x += 1\n")
	}
	b.WriteString("}\n")
	b.WriteString("func cleanup(path string) {\n    _ = os.Remove(path)\n}\n")
	got := ScanSource("main.go", b.String())
	if !hasRule(got, "long_function") {
		t.Fatal("missing go long function")
	}
	if !hasRule(got, "ignored_error") {
		t.Fatal("missing ignored error")
	}
	js := "try {\n  save();\n} catch (e) {\n}\n"
	if !hasRule(ScanSource("server.js", js), "empty_error_handler") {
		t.Fatal("missing empty catch")
	}
}

func TestLargeFile(t *testing.T) {
	src := strings.Repeat("line\n", largeFileLines)
	if !hasRule(ScanSource("legacy.py", src), "large_file") {
		t.Fatal("missing large file")
	}
	if hasRule(ScanSource("small.py", "print(1)\n"), "large_file") {
		t.Fatal("flagged a small file")
	}
}

func TestTreeSkipsVendor(t *testing.T) {
	root := t.TempDir()
	if err := os.Mkdir(filepath.Join(root, "vendor"), 0o755); err != nil {
		t.Fatal(err)
	}
	body := "// TODO: ship it\n"
	if err := os.WriteFile(filepath.Join(root, "app.py"), []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "vendor", "skip.py"), []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	got, err := ScanTree(root, 20, 10000)
	if err != nil {
		t.Fatal(err)
	}
	if got.FilesScanned != 1 {
		t.Fatalf("scanned %d", got.FilesScanned)
	}
	if !hasRule(got.Findings, "todo_marker") {
		t.Fatal("missing todo from tree")
	}
}
