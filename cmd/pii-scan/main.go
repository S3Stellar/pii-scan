// Command pii-scan finds personal data in files, over HTTP, or as an MCP tool.
//
//	pii-scan scan [flags] PATH...       scan files and directories (use - for stdin)
//	pii-scan serve [-addr :8080]        run the HTTP API
//	pii-scan mcp [-root DIR]            run an MCP server on stdio
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"sort"
	"strings"
	"syscall"
	"time"

	"github.com/S3Stellar/pii-scan/internal/detect"
	"github.com/S3Stellar/pii-scan/internal/mcp"
	"github.com/S3Stellar/pii-scan/internal/scan"
	"github.com/S3Stellar/pii-scan/internal/server"
)

var version = "dev" // set with -ldflags "-X main.version=..."

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	os.Exit(run(ctx, os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

func run(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		usage(stderr)
		return 2
	}
	switch args[0] {
	case "scan":
		return cmdScan(ctx, args[1:], stdin, stdout, stderr)
	case "serve":
		return cmdServe(ctx, args[1:], stderr)
	case "mcp":
		return cmdMCP(ctx, args[1:], stdin, stdout, stderr)
	case "version", "-v", "--version":
		fmt.Fprintln(stdout, "pii-scan", version)
		return 0
	}
	usage(stderr)
	return 2
}

func usage(w io.Writer) {
	fmt.Fprintln(w, `usage:
  pii-scan scan [-format text|json] [-types card,iban,...] [-min-confidence high] [-fail] PATH...
  pii-scan serve [-addr :8080]
  pii-scan mcp [-root DIR]
  pii-scan version`)
}

func parseTypes(s string) ([]detect.Type, error) {
	if s == "" {
		return nil, nil
	}
	alias := map[string]detect.Type{"card": detect.CreditCard, "ssn": detect.USSSN, "id": detect.IsraeliID, "ip": detect.IPv4}
	valid := map[detect.Type]bool{}
	for _, t := range detect.Types() {
		valid[t] = true
	}
	var out []detect.Type
	for _, p := range strings.Split(s, ",") {
		t := detect.Type(strings.TrimSpace(p))
		if a, ok := alias[string(t)]; ok {
			t = a
		}
		if !valid[t] {
			return nil, fmt.Errorf("unknown type %q (valid: %v)", p, detect.Types())
		}
		out = append(out, t)
	}
	return out, nil
}

func cmdScan(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("scan", flag.ContinueOnError)
	fs.SetOutput(stderr)
	format := fs.String("format", "text", "output format: text or json")
	types := fs.String("types", "", "comma-separated detector types (default: all)")
	minConf := fs.String("min-confidence", "medium", "medium or high")
	workers := fs.Int("workers", 0, "parallel workers (default: number of CPUs)")
	fail := fs.Bool("fail", false, "exit with status 1 when anything is found (for CI)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() == 0 {
		fmt.Fprintln(stderr, "scan: at least one PATH (or - for stdin) is required")
		return 2
	}
	only, err := parseTypes(*types)
	if err != nil {
		fmt.Fprintln(stderr, "scan:", err)
		return 2
	}
	cfg := scan.Config{Workers: *workers, Detect: detect.Options{Only: only}}
	if *minConf == string(detect.High) {
		cfg.Detect.MinConfidence = detect.High
	}

	var rep scan.Report
	if fs.NArg() == 1 && fs.Arg(0) == "-" {
		hits, err := scan.Reader(ctx, stdin, "<stdin>", cfg)
		rep = scan.Report{Files: 1, Hits: hits, ByType: map[detect.Type]int{}}
		for _, h := range hits {
			rep.ByType[h.Type]++
		}
		if err != nil {
			fmt.Fprintln(stderr, "scan:", err)
			return 2
		}
	} else {
		rep, err = scan.Paths(ctx, fs.Args(), cfg)
		if err != nil {
			fmt.Fprintln(stderr, "scan:", err)
			return 2
		}
	}

	if *format == "json" {
		if rep.Hits == nil {
			rep.Hits = []scan.Hit{}
		}
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		enc.Encode(rep)
	} else {
		for _, h := range rep.Hits {
			fmt.Fprintf(stdout, "%s:%d:%d\t%s\t%s\t%s\n", h.File, h.Line, h.Col, h.Type, h.Confidence, h.Masked)
		}
		keys := make([]string, 0, len(rep.ByType))
		for t, n := range rep.ByType {
			keys = append(keys, fmt.Sprintf("%s=%d", t, n))
		}
		sort.Strings(keys)
		fmt.Fprintf(stderr, "scanned %d files (%d skipped), %d findings %v\n", rep.Files, rep.SkippedFiles, len(rep.Hits), keys)
	}
	if *fail && len(rep.Hits) > 0 {
		return 1
	}
	return 0
}

func cmdServe(ctx context.Context, args []string, stderr io.Writer) int {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	fs.SetOutput(stderr)
	addr := fs.String("addr", ":8080", "listen address")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	log := slog.New(slog.NewJSONHandler(stderr, nil))
	srv := &http.Server{
		Addr:              *addr,
		Handler:           server.New(log),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
	}
	errc := make(chan error, 1)
	go func() { errc <- srv.ListenAndServe() }()
	log.Info("listening", "addr", *addr, "version", version)
	select {
	case err := <-errc:
		if !errors.Is(err, http.ErrServerClosed) {
			log.Error("server failed", "err", err)
			return 1
		}
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		log.Info("shutting down")
		if err := srv.Shutdown(shutdownCtx); err != nil {
			log.Error("shutdown", "err", err)
			return 1
		}
	}
	return 0
}

func cmdMCP(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("mcp", flag.ContinueOnError)
	fs.SetOutput(stderr)
	root := fs.String("root", "", "directory that scan_path may read (scan_path is disabled when empty)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	s := &mcp.Server{Root: *root, Version: version}
	if err := s.Serve(ctx, stdin, stdout); err != nil {
		fmt.Fprintln(stderr, "mcp:", err)
		return 1
	}
	return 0
}
