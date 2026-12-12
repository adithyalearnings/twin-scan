// Package fetch clones a public HTTPS repository or unpacks a zip, with
// size caps and a refusal to touch loopback or private addresses.
package fetch

import (
	"archive/zip"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

var ErrTooBig = errors.New("repository exceeds the size cap")
var ErrTooMany = errors.New("repository exceeds the file-count cap")

type Resolver func(host string) ([]net.IP, error)

func ValidateRepoURL(raw string, lookup Resolver) error {
	if lookup == nil {
		lookup = net.LookupIP
	}
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return errors.New("repo url is empty")
	}
	if len(raw) > 2000 {
		return errors.New("repo url is too long")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("repo url: %w", err)
	}
	if u.Scheme != "https" {
		return errors.New("only https repository URLs are accepted")
	}
	if u.User != nil {
		return errors.New("repository URL must not include credentials")
	}
	host := u.Hostname()
	if host == "" {
		return errors.New("repository URL is missing a host")
	}
	switch strings.ToLower(host) {
	case "localhost", "localhost.localdomain", "metadata.google.internal", "metadata.internal":
		return errors.New("repository host is not public")
	}
	if ip := net.ParseIP(host); ip != nil {
		if !isPublic(ip) {
			return errors.New("repository host is not a public address")
		}
		return nil
	}
	ips, err := lookup(host)
	if err != nil {
		return fmt.Errorf("could not resolve repository host: %w", err)
	}
	if len(ips) == 0 {
		return errors.New("repository host did not resolve")
	}
	for _, ip := range ips {
		if !isPublic(ip) {
			return errors.New("repository host resolves to a non-public address")
		}
	}
	return nil
}

func isPublic(ip net.IP) bool {
	if ip == nil || ip.IsUnspecified() || ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsMulticast() {
		return false
	}
	if v4 := ip.To4(); v4 != nil {
		if v4[0] == 0 {
			return false
		}
		// Carrier-grade NAT 100.64.0.0/10.
		if v4[0] == 100 && v4[1]&0xc0 == 64 {
			return false
		}
	}
	return true
}

func Clone(ctx context.Context, repoURL, dest string) error {
	if err := ValidateRepoURL(repoURL, nil); err != nil {
		return err
	}
	cmd := exec.CommandContext(ctx, "git",
		"-c", "protocol.file.allow=never",
		"-c", "core.hooksPath=/dev/null",
		"clone", "--depth", "1", "--single-branch", "--no-tags", "--",
		repoURL, dest,
	)
	cmd.Env = append(os.Environ(), "GIT_TERMINAL_PROMPT=0")
	var buf bytes.Buffer
	cmd.Stdout = &buf
	cmd.Stderr = &buf
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(buf.String())
		if len(msg) > 400 {
			msg = msg[:400]
		}
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			return fmt.Errorf("git clone timed out")
		}
		return fmt.Errorf("git clone: %v: %s", err, msg)
	}
	_ = os.RemoveAll(filepath.Join(dest, ".git"))
	return nil
}

func ExtractZip(r io.ReaderAt, size int64, dest string, maxBytes int64, maxFiles int) error {
	if size > maxBytes {
		return ErrTooBig
	}
	zr, err := zip.NewReader(r, size)
	if err != nil {
		return fmt.Errorf("zip: %w", err)
	}
	var files int
	var total int64
	for _, f := range zr.File {
		if f.FileInfo().IsDir() {
			target, err := safeJoin(dest, f.Name)
			if err != nil {
				return err
			}
			if err := os.MkdirAll(target, 0o755); err != nil {
				return err
			}
			continue
		}
		if f.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("zip entry %s is a symlink", f.Name)
		}
		files++
		if files > maxFiles {
			return ErrTooMany
		}
		total += int64(f.UncompressedSize64)
		if total > maxBytes {
			return ErrTooBig
		}
		target, err := safeJoin(dest, f.Name)
		if err != nil {
			return err
		}
		if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
			return err
		}
		rc, err := f.Open()
		if err != nil {
			return err
		}
		out, err := os.OpenFile(target, os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0o644)
		if err != nil {
			rc.Close()
			return err
		}
		_, copyErr := io.Copy(out, io.LimitReader(rc, maxBytes+1))
		closeErr := out.Close()
		rc.Close()
		if copyErr != nil {
			return copyErr
		}
		if closeErr != nil {
			return closeErr
		}
	}
	return nil
}

func safeJoin(root, name string) (string, error) {
	clean := filepath.Clean(name)
	if clean == "." {
		return root, nil
	}
	if filepath.IsAbs(clean) || strings.HasPrefix(clean, "..") || strings.Contains(clean, ":") {
		return "", fmt.Errorf("zip entry %q escapes the destination", name)
	}
	dest := filepath.Join(root, clean)
	rel, err := filepath.Rel(root, dest)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return "", fmt.Errorf("zip entry %q escapes the destination", name)
	}
	return dest, nil
}

// Measure counts files and bytes after directories such as .git are removed.
func Measure(root string) (files int, bytesTotal int64, err error) {
	err = filepath.Walk(root, func(path string, info os.FileInfo, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if info.IsDir() {
			if path != root && info.Name() == ".git" {
				return filepath.SkipDir
			}
			return nil
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return nil
		}
		files++
		bytesTotal += info.Size()
		return nil
	})
	return files, bytesTotal, err
}
