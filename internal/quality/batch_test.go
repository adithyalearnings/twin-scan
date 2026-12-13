package quality

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSourceBatchesRespectSizeAndCap(t *testing.T) {
	dir := t.TempDir()
	for i := 0; i < 8; i++ {
		name := filepath.Join(dir, "f"+string(rune('a'+i))+".txt")
		if err := os.WriteFile(name, []byte(strings.Repeat("x", 3000)), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	batches := SourceBatches(dir, 8000, 2, 100, 100000)
	if len(batches) != 2 {
		t.Fatalf("batches %d", len(batches))
	}
	for i, batch := range batches {
		if len(batch) > 8000 {
			t.Fatalf("batch %d is %d bytes", i, len(batch))
		}
		if !strings.Contains(batch, "--- ") {
			t.Fatalf("batch %d missing a file header", i)
		}
	}
	one := SourceBatches(dir, 8000, 6, 100, 100000)
	if len(one) < 2 || len(one) > 6 {
		t.Fatalf("uncapped count %d", len(one))
	}
}
