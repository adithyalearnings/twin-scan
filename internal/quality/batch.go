package quality

import (
	"bytes"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"unicode/utf8"
)

// SourceBatches packs source text into chunks of at most batchBytes.
// At most maxBatches chunks are returned. A file larger than the budget
// contributes a prefix only. The walk uses the same skip rules as ScanTree.
func SourceBatches(root string, batchBytes, maxBatches, maxFiles int, maxFileBytes int64) []string {
	if batchBytes < 1024 {
		batchBytes = 24 * 1024
	}
	if maxBatches <= 0 {
		maxBatches = 6
	}
	if maxFiles <= 0 {
		maxFiles = 1500
	}
	if maxFileBytes <= 0 {
		maxFileBytes = 512 << 10
	}
	var batches []string
	var cur strings.Builder
	flush := func() {
		if cur.Len() == 0 || len(batches) >= maxBatches {
			cur.Reset()
			return
		}
		batches = append(batches, cur.String())
		cur.Reset()
	}
	files := 0
	_ = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if len(batches) >= maxBatches && cur.Len() == 0 {
			return fs.SkipAll
		}
		if err != nil {
			return nil
		}
		name := d.Name()
		if d.IsDir() {
			if path != root && skipDir(name) {
				return fs.SkipDir
			}
			return nil
		}
		if d.Type()&os.ModeSymlink != 0 || skipFile(name) {
			return nil
		}
		if files >= maxFiles {
			return nil
		}
		info, err := d.Info()
		if err != nil || info.Size() == 0 || info.Size() > maxFileBytes {
			return nil
		}
		data, err := os.ReadFile(path)
		if err != nil || bytes.IndexByte(data, 0) >= 0 || !utf8.Valid(data) {
			return nil
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			rel = name
		}
		files++
		header := "\n--- " + filepath.ToSlash(rel) + " ---\n"
		room := batchBytes - cur.Len()
		if cur.Len() > 0 && len(header)+len(data) > room {
			flush()
			if len(batches) >= maxBatches {
				return fs.SkipAll
			}
			room = batchBytes
		}
		piece := header + string(data)
		if len(piece) > batchBytes {
			piece = piece[:batchBytes]
		}
		if cur.Len()+len(piece) > batchBytes && cur.Len() > 0 {
			flush()
			if len(batches) >= maxBatches {
				return fs.SkipAll
			}
		}
		cur.WriteString(piece)
		return nil
	})
	flush()
	if len(batches) > maxBatches {
		return batches[:maxBatches]
	}
	return batches
}
