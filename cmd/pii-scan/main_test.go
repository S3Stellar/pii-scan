package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestScanCommandJSONAndFail(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "a.txt"), []byte("pay 4111 1111 1111 1111\n"), 0o644)
	var out, errb bytes.Buffer
	code := run(context.Background(), []string{"scan", "-format", "json", "-fail", dir}, nil, &out, &errb)
	if code != 1 {
		t.Fatalf("exit code %d, want 1 (findings + -fail); stderr=%s", code, errb.String())
	}
	var rep struct {
		Findings []map[string]any `json:"findings"`
	}
	if err := json.Unmarshal(out.Bytes(), &rep); err != nil {
		t.Fatal(err)
	}
	if len(rep.Findings) != 1 || rep.Findings[0]["masked"] != "**** **** **** 1111" {
		t.Fatalf("findings = %v", rep.Findings)
	}
}

func TestScanStdinTypes(t *testing.T) {
	var out, errb bytes.Buffer
	code := run(context.Background(), []string{"scan", "-types", "email", "-"},
		strings.NewReader("a@b.io 4111111111111111\n"), &out, &errb)
	if code != 0 {
		t.Fatalf("exit %d: %s", code, errb.String())
	}
	if !strings.Contains(out.String(), "email") || strings.Contains(out.String(), "credit_card") {
		t.Fatalf("output = %q", out.String())
	}
}

func TestBadArgs(t *testing.T) {
	var out, errb bytes.Buffer
	if code := run(context.Background(), []string{"scan", "-types", "nope", "x"}, nil, &out, &errb); code != 2 {
		t.Fatalf("bad type exit = %d", code)
	}
	if code := run(context.Background(), nil, nil, &out, &errb); code != 2 {
		t.Fatalf("no args exit = %d", code)
	}
}
