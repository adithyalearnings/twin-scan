package fetch

import (
	"archive/zip"
	"bytes"
	"net"
	"os"
	"path/filepath"
	"testing"
)

func TestValidateRepoURL(t *testing.T) {
	public := func(host string) ([]net.IP, error) {
		return []net.IP{net.ParseIP("1.1.1.1")}, nil
	}
	private := func(host string) ([]net.IP, error) {
		return []net.IP{net.ParseIP("10.1.2.3")}, nil
	}
	cases := []struct {
		url    string
		lookup Resolver
		ok     bool
	}{
		{"https://github.com/org/repo.git", public, true},
		{"http://github.com/org/repo.git", public, false},
		{"https://user:pass@github.com/org/repo.git", public, false},
		{"git@github.com:org/repo.git", public, false},
		{"https://127.0.0.1/repo.git", public, false},
		{"https://10.0.0.8/repo.git", public, false},
		{"https://192.168.1.9/repo.git", public, false},
		{"https://169.254.169.254/latest/meta-data", public, false},
		{"https://localhost/repo.git", public, false},
		{"https://100.64.1.5/repo.git", public, false},
		{"https://internal.example/repo.git", private, false},
		{"https://8.8.8.8/repo.git", public, true},
	}
	for _, tc := range cases {
		err := ValidateRepoURL(tc.url, tc.lookup)
		if tc.ok && err != nil {
			t.Errorf("%s: %v", tc.url, err)
		}
		if !tc.ok && err == nil {
			t.Errorf("%s: expected rejection", tc.url)
		}
	}
}

func TestExtractZipRejectsSlip(t *testing.T) {
	buf := new(bytes.Buffer)
	w := zip.NewWriter(buf)
	f, err := w.Create("../evil.txt")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.Write([]byte("nope")); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	dest := t.TempDir()
	err = ExtractZip(bytes.NewReader(buf.Bytes()), int64(buf.Len()), dest, 1<<20, 10)
	if err == nil {
		t.Fatal("expected zip slip to fail")
	}
	if _, statErr := os.Stat(filepath.Join(filepath.Dir(dest), "evil.txt")); statErr == nil {
		t.Fatal("zip slip wrote outside the destination")
	}
}

func TestExtractZipNormalAndSizeCap(t *testing.T) {
	buf := new(bytes.Buffer)
	w := zip.NewWriter(buf)
	f, err := w.Create("src/app.py")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.Write([]byte("print('hi')\n")); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	dest := t.TempDir()
	if err := ExtractZip(bytes.NewReader(buf.Bytes()), int64(buf.Len()), dest, 1<<20, 10); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dest, "src", "app.py")); err != nil {
		t.Fatal(err)
	}
	err = ExtractZip(bytes.NewReader(buf.Bytes()), int64(buf.Len()), t.TempDir(), 4, 10)
	if err != ErrTooBig && err == nil {
		t.Fatal("expected size cap")
	}
}
