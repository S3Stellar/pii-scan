package scan

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/S3Stellar/pii-scan/internal/detect"
)

func write(t *testing.T, path, body string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestPathsWalksTreeAndSkips(t *testing.T) {
	dir := t.TempDir()
	write(t, filepath.Join(dir, "a.txt"), "hello\ncard 4111 1111 1111 1111\n")
	write(t, filepath.Join(dir, "sub", "b.csv"), "name,email\ndana,dana@example.com\n")
	write(t, filepath.Join(dir, ".git", "c.txt"), "dana@example.com\n")      // hidden dir: skipped
	write(t, filepath.Join(dir, "img.bin"), "\x00\x01\x02 dana@example.com") // binary: skipped

	rep, err := Paths(context.Background(), []string{dir}, Config{Workers: 2})
	if err != nil {
		t.Fatal(err)
	}
	if rep.Files != 2 || rep.SkippedFiles != 1 {
		t.Fatalf("files=%d skipped=%d, want 2 and 1", rep.Files, rep.SkippedFiles)
	}
	if len(rep.Hits) != 2 {
		t.Fatalf("hits = %+v, want 2", rep.Hits)
	}
	if rep.Hits[0].Line != 2 || rep.Hits[0].Type != detect.CreditCard {
		t.Errorf("first hit = %+v, want card on line 2", rep.Hits[0])
	}
	if rep.ByType[detect.Email] != 1 {
		t.Errorf("by_type = %v", rep.ByType)
	}
}

func TestMaxFileSize(t *testing.T) {
	dir := t.TempDir()
	write(t, filepath.Join(dir, "big.txt"), strings.Repeat("dana@example.com\n", 100))
	rep, err := Paths(context.Background(), []string{dir}, Config{MaxFileSize: 64})
	if err != nil {
		t.Fatal(err)
	}
	if rep.SkippedFiles != 1 || len(rep.Hits) != 0 {
		t.Fatalf("want the big file skipped, got %+v", rep)
	}
}

func TestReaderStreams(t *testing.T) {
	r := strings.NewReader("x\ny\nIBAN GB82 WEST 1234 5698 7654 32\n")
	hits, err := Reader(context.Background(), r, "", Config{})
	if err != nil {
		t.Fatal(err)
	}
	if len(hits) != 1 || hits[0].Line != 3 || hits[0].Col != 6 {
		t.Fatalf("hits = %+v", hits)
	}
}

func TestCancelledContext(t *testing.T) {
	dir := t.TempDir()
	for i := range 50 {
		write(t, filepath.Join(dir, "f"+string(rune('a'+i%26))+string(rune('a'+i/26))+".txt"), "dana@example.com\n")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := Paths(ctx, []string{dir}, Config{Workers: 4}); err == nil {
		t.Fatal("expected an error from a cancelled context")
	}
}
