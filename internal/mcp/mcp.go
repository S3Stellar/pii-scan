// Package mcp implements a minimal Model Context Protocol server over stdio
// (newline-delimited JSON-RPC 2.0) so an AI agent can call the scanner as a
// tool. It supports initialize, ping, tools/list and tools/call.
package mcp

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"strings"
	"sync"

	"github.com/S3Stellar/pii-scan/internal/detect"
	"github.com/S3Stellar/pii-scan/internal/scan"
)

// ProtocolVersion is the MCP revision this server speaks.
const ProtocolVersion = "2025-06-18"

type request struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type response struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  any             `json:"result,omitempty"`
	Error   *rpcError       `json:"error,omitempty"`
}

// Server answers MCP requests. Root confines scan_path to one directory tree.
type Server struct {
	Root    string
	Version string
	mu      sync.Mutex
}

var tools = []map[string]any{
	{
		"name":        "scan_text",
		"description": "Find personal data (credit cards, IBANs, emails, Israeli IDs, US SSNs, phones, IPv4) in text. Returns masked findings only.",
		"inputSchema": map[string]any{
			"type": "object",
			"properties": map[string]any{
				"text":  map[string]any{"type": "string", "description": "Text to scan"},
				"types": map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "Optional subset of detector types"},
			},
			"required": []string{"text"},
		},
	},
	{
		"name":        "scan_path",
		"description": "Scan a file or directory (recursively) under the server's allowed root for personal data. Returns masked findings with file and line.",
		"inputSchema": map[string]any{
			"type": "object",
			"properties": map[string]any{
				"path": map[string]any{"type": "string", "description": "Path relative to the allowed root"},
			},
			"required": []string{"path"},
		},
	},
}

// Serve reads requests from r and writes responses to w until r is closed.
func (s *Server) Serve(ctx context.Context, r io.Reader, w io.Writer) error {
	in := bufio.NewScanner(r)
	in.Buffer(make([]byte, 64*1024), 16<<20)
	enc := json.NewEncoder(w)
	for in.Scan() {
		line := strings.TrimSpace(in.Text())
		if line == "" {
			continue
		}
		var req request
		if err := json.Unmarshal([]byte(line), &req); err != nil {
			s.write(enc, response{JSONRPC: "2.0", ID: json.RawMessage("null"), Error: &rpcError{-32700, "parse error"}})
			continue
		}
		if len(req.ID) == 0 { // notification, e.g. notifications/initialized: no reply
			continue
		}
		result, rerr := s.dispatch(ctx, req)
		s.write(enc, response{JSONRPC: "2.0", ID: req.ID, Result: result, Error: rerr})
	}
	return in.Err()
}

func (s *Server) write(enc *json.Encoder, resp response) {
	s.mu.Lock()
	defer s.mu.Unlock()
	enc.Encode(resp)
}

func (s *Server) dispatch(ctx context.Context, req request) (any, *rpcError) {
	switch req.Method {
	case "initialize":
		return map[string]any{
			"protocolVersion": ProtocolVersion,
			"capabilities":    map[string]any{"tools": map[string]any{}},
			"serverInfo":      map[string]any{"name": "pii-scan", "version": s.Version},
		}, nil
	case "ping":
		return map[string]any{}, nil
	case "tools/list":
		return map[string]any{"tools": tools}, nil
	case "tools/call":
		var p struct {
			Name      string          `json:"name"`
			Arguments json.RawMessage `json:"arguments"`
		}
		if err := json.Unmarshal(req.Params, &p); err != nil {
			return nil, &rpcError{-32602, "invalid params"}
		}
		out, err := s.call(ctx, p.Name, p.Arguments)
		if err != nil {
			// Tool failures are reported inside the result so the model can react.
			return toolResult(err.Error(), true), nil
		}
		return toolResult(out, false), nil
	}
	return nil, &rpcError{-32601, "method not found: " + req.Method}
}

func toolResult(text string, isErr bool) map[string]any {
	return map[string]any{"content": []map[string]any{{"type": "text", "text": text}}, "isError": isErr}
}

func (s *Server) call(ctx context.Context, name string, args json.RawMessage) (string, error) {
	switch name {
	case "scan_text":
		var a struct {
			Text  string        `json:"text"`
			Types []detect.Type `json:"types"`
		}
		if err := json.Unmarshal(args, &a); err != nil {
			return "", fmt.Errorf("invalid arguments: %w", err)
		}
		hits, err := scan.Reader(ctx, strings.NewReader(a.Text), "", scan.Config{Detect: detect.Options{Only: a.Types}})
		if err != nil {
			return "", err
		}
		return marshal(map[string]any{"findings": nonNil(hits)})
	case "scan_path":
		var a struct {
			Path string `json:"path"`
		}
		if err := json.Unmarshal(args, &a); err != nil {
			return "", fmt.Errorf("invalid arguments: %w", err)
		}
		p, err := s.resolve(a.Path)
		if err != nil {
			return "", err
		}
		rep, err := scan.Paths(ctx, []string{p}, scan.Config{})
		if err != nil {
			return "", err
		}
		// Report paths relative to the root so the host's directory layout is
		// never disclosed to the model.
		root, _ := filepath.Abs(s.Root)
		for i := range rep.Hits {
			if rel, err := filepath.Rel(root, rep.Hits[i].File); err == nil {
				rep.Hits[i].File = filepath.ToSlash(rel)
			}
		}
		rep.Hits = nonNil(rep.Hits)
		return marshal(rep)
	}
	return "", fmt.Errorf("unknown tool %q", name)
}

// resolve joins a requested path to Root and refuses anything that escapes it.
func (s *Server) resolve(p string) (string, error) {
	if s.Root == "" {
		return "", errors.New("scan_path is disabled: start the server with --root")
	}
	root, err := filepath.Abs(s.Root)
	if err != nil {
		return "", err
	}
	full := filepath.Join(root, filepath.Clean("/"+p))
	rel, err := filepath.Rel(root, full)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return "", fmt.Errorf("path %q is outside the allowed root", p)
	}
	return full, nil
}

func nonNil(h []scan.Hit) []scan.Hit {
	if h == nil {
		return []scan.Hit{}
	}
	return h
}

func marshal(v any) (string, error) {
	b, err := json.Marshal(v)
	return string(b), err
}
