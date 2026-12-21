package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func run(t *testing.T, s *Server, lines ...string) []map[string]any {
	t.Helper()
	var out bytes.Buffer
	if err := s.Serve(context.Background(), strings.NewReader(strings.Join(lines, "\n")+"\n"), &out); err != nil {
		t.Fatal(err)
	}
	var resps []map[string]any
	dec := json.NewDecoder(&out)
	for dec.More() {
		var m map[string]any
		if err := dec.Decode(&m); err != nil {
			t.Fatal(err)
		}
		resps = append(resps, m)
	}
	return resps
}

func TestHandshakeAndList(t *testing.T) {
	resps := run(t, &Server{Version: "test"},
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"t","version":"1"}}}`,
		`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/list"}`,
	)
	if len(resps) != 2 {
		t.Fatalf("want 2 responses (notification gets none), got %d: %v", len(resps), resps)
	}
	init := resps[0]["result"].(map[string]any)
	if init["protocolVersion"] != ProtocolVersion {
		t.Errorf("protocolVersion = %v", init["protocolVersion"])
	}
	list := resps[1]["result"].(map[string]any)["tools"].([]any)
	if len(list) != 2 {
		t.Errorf("tools = %v", list)
	}
}

func TestScanTextTool(t *testing.T) {
	resps := run(t, &Server{},
		`{"jsonrpc":"2.0","id":"a","method":"tools/call","params":{"name":"scan_text","arguments":{"text":"card 4111 1111 1111 1111"}}}`)
	res := resps[0]["result"].(map[string]any)
	if res["isError"] != false {
		t.Fatalf("isError = %v", res["isError"])
	}
	text := res["content"].([]any)[0].(map[string]any)["text"].(string)
	if !strings.Contains(text, `"credit_card"`) || strings.Contains(text, "4111 1111 1111 1111") {
		t.Fatalf("unexpected tool output: %s", text)
	}
}

func TestScanPathConfinedToRoot(t *testing.T) {
	root := t.TempDir()
	os.WriteFile(filepath.Join(root, "notes.txt"), []byte("dana@example.com\n"), 0o644)
	s := &Server{Root: root}
	resps := run(t, s,
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"scan_path","arguments":{"path":"notes.txt"}}}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"scan_path","arguments":{"path":"../../etc/passwd"}}}`,
	)
	ok := resps[0]["result"].(map[string]any)
	okText := ok["content"].([]any)[0].(map[string]any)["text"].(string)
	if ok["isError"] != false || !strings.Contains(okText, `"email"`) {
		t.Fatalf("scan_path inside root failed: %v", ok)
	}
	if !strings.Contains(okText, `"file":"notes.txt"`) || strings.Contains(okText, filepath.ToSlash(root)) {
		t.Fatalf("paths must be relative to the root: %s", okText)
	}
	// "../../etc/passwd" is cleaned to <root>/etc/passwd, which does not exist,
	// so the call fails inside the root instead of escaping it.
	esc := resps[1]["result"].(map[string]any)
	if esc["isError"] != true {
		t.Fatalf("expected an error result for a path outside the scanned tree: %v", esc)
	}
}

func TestUnknownMethodAndParseError(t *testing.T) {
	resps := run(t, &Server{}, `{"jsonrpc":"2.0","id":9,"method":"resources/list"}`, `not json`)
	if resps[0]["error"].(map[string]any)["code"].(float64) != -32601 {
		t.Errorf("want -32601, got %v", resps[0])
	}
	if resps[1]["error"].(map[string]any)["code"].(float64) != -32700 {
		t.Errorf("want -32700, got %v", resps[1])
	}
}
