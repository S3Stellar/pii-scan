// Package scan walks files and directories and streams them through the
// detectors with a bounded worker pool.
package scan

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"sync"

	"github.com/S3Stellar/pii-scan/internal/detect"
)

// Hit is a finding located in a file.
type Hit struct {
	File string `json:"file,omitempty"`
	Line int    `json:"line"`
	Col  int    `json:"col"`
	detect.Finding
}

// Report summarises a scan.
type Report struct {
	Files        int                 `json:"files_scanned"`
	SkippedFiles int                 `json:"files_skipped"`
	Hits         []Hit               `json:"findings"`
	ByType       map[detect.Type]int `json:"by_type"`
}

// Config tunes a scan.
type Config struct {
	Workers     int   // defaults to GOMAXPROCS
	MaxFileSize int64 // bytes; larger files are skipped (default 64 MiB)
	MaxLineSize int   // bytes; longer lines are split (default 1 MiB)
	Detect      detect.Options
}

func (c Config) withDefaults() Config {
	if c.Workers <= 0 {
		c.Workers = runtime.GOMAXPROCS(0)
	}
	if c.MaxFileSize <= 0 {
		c.MaxFileSize = 64 << 20
	}
	if c.MaxLineSize <= 0 {
		c.MaxLineSize = 1 << 20
	}
	return c
}

// Reader scans a stream line by line without loading it into memory.
func Reader(ctx context.Context, r io.Reader, name string, cfg Config) ([]Hit, error) {
	cfg = cfg.withDefaults()
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64*1024), cfg.MaxLineSize)
	var hits []Hit
	line := 0
	for sc.Scan() {
		line++
		if line%1024 == 0 && ctx.Err() != nil {
			return hits, ctx.Err()
		}
		text := sc.Text()
		for _, f := range detect.Scan(text, cfg.Detect) {
			hits = append(hits, Hit{File: name, Line: line, Col: f.Start + 1, Finding: f})
		}
	}
	return hits, sc.Err()
}

// looksBinary reports whether the first bytes contain a NUL, a cheap and
// reliable signal for images, archives and executables.
func looksBinary(f *os.File) (bool, error) {
	buf := make([]byte, 8000)
	n, err := f.Read(buf)
	if err != nil && !errors.Is(err, io.EOF) {
		return false, err
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return false, err
	}
	return bytes.IndexByte(buf[:n], 0) >= 0, nil
}

func scanFile(ctx context.Context, path string, cfg Config) (hits []Hit, skipped bool, err error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, true, err
	}
	if info.Size() > cfg.MaxFileSize {
		return nil, true, nil
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, true, err
	}
	defer f.Close()
	if bin, err := looksBinary(f); err != nil || bin {
		return nil, true, err
	}
	hits, err = Reader(ctx, f, path, cfg)
	return hits, false, err
}

// Paths scans files and directory trees concurrently. Directories are walked
// recursively; hidden directories such as .git are skipped. Results are
// sorted by file, line and column so output is deterministic.
func Paths(ctx context.Context, roots []string, cfg Config) (Report, error) {
	cfg = cfg.withDefaults()
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	jobs := make(chan string)
	type result struct {
		hits    []Hit
		skipped bool
		err     error
	}
	results := make(chan result)

	var wg sync.WaitGroup
	for range cfg.Workers {
		wg.Go(func() {
			for p := range jobs {
				h, s, err := scanFile(ctx, p, cfg)
				select {
				case results <- result{h, s, err}:
				case <-ctx.Done():
					return
				}
			}
		})
	}

	walkErr := make(chan error, 1)
	go func() {
		defer close(jobs)
		for _, root := range roots {
			err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
				if err != nil {
					return err
				}
				if err := ctx.Err(); err != nil {
					return err
				}
				if d.IsDir() {
					if p != root && len(d.Name()) > 1 && d.Name()[0] == '.' {
						return filepath.SkipDir
					}
					return nil
				}
				if !d.Type().IsRegular() {
					return nil
				}
				select {
				case jobs <- p:
					return nil
				case <-ctx.Done():
					return ctx.Err()
				}
			})
			if err != nil {
				walkErr <- err
				return
			}
		}
		walkErr <- nil
	}()

	go func() { wg.Wait(); close(results) }()

	rep := Report{ByType: map[detect.Type]int{}}
	var firstErr error
	for r := range results {
		if r.err != nil && firstErr == nil {
			firstErr = r.err
		}
		if r.skipped {
			rep.SkippedFiles++
			continue
		}
		rep.Files++
		for _, h := range r.hits {
			rep.ByType[h.Type]++
		}
		rep.Hits = append(rep.Hits, r.hits...)
	}
	if err := <-walkErr; err != nil && firstErr == nil {
		firstErr = err
	}
	sort.Slice(rep.Hits, func(i, j int) bool {
		a, b := rep.Hits[i], rep.Hits[j]
		if a.File != b.File {
			return a.File < b.File
		}
		if a.Line != b.Line {
			return a.Line < b.Line
		}
		return a.Col < b.Col
	})
	return rep, firstErr
}
