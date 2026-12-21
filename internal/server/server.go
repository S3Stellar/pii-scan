// Package server exposes the scanner over HTTP with health and Prometheus
// metrics endpoints.
package server

import (
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"sync/atomic"
	"time"

	"github.com/S3Stellar/pii-scan/internal/detect"
	"github.com/S3Stellar/pii-scan/internal/scan"
)

// MaxBody caps request bodies so one caller cannot exhaust memory.
const MaxBody = 10 << 20

type metrics struct {
	requests atomic.Int64
	errors   atomic.Int64
	bytes    atomic.Int64
	findings [16]atomic.Int64
	nanos    atomic.Int64
}

// Server handles scan requests.
type Server struct {
	log *slog.Logger
	m   metrics
	mux *http.ServeMux
}

// New builds a Server with its routes registered.
func New(log *slog.Logger) *Server {
	s := &Server{log: log, mux: http.NewServeMux()}
	s.mux.HandleFunc("POST /v1/scan", s.handleScan)
	s.mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { w.Write([]byte("ok\n")) })
	s.mux.HandleFunc("GET /metrics", s.handleMetrics)
	return s
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) { s.mux.ServeHTTP(w, r) }

type scanRequest struct {
	Text          string        `json:"text"`
	Types         []detect.Type `json:"types,omitempty"`
	MinConfidence string        `json:"min_confidence,omitempty"`
}

type scanResponse struct {
	Findings []scan.Hit          `json:"findings"`
	ByType   map[detect.Type]int `json:"by_type"`
	TookMS   float64             `json:"took_ms"`
}

// handleScan accepts either JSON ({"text": ...}) or a raw text body. Raw
// bodies are streamed line by line; findings never include raw values.
func (s *Server) handleScan(w http.ResponseWriter, r *http.Request) {
	start := time.Now()
	s.m.requests.Add(1)
	body := http.MaxBytesReader(w, r.Body, MaxBody)
	defer body.Close()

	opts := detect.Options{}
	var hits []scan.Hit
	var err error
	if strings.HasPrefix(r.Header.Get("Content-Type"), "application/json") {
		var req scanRequest
		dec := json.NewDecoder(body)
		dec.DisallowUnknownFields()
		if err = dec.Decode(&req); err == nil {
			opts.Only = req.Types
			if req.MinConfidence == string(detect.High) {
				opts.MinConfidence = detect.High
			}
			s.m.bytes.Add(int64(len(req.Text)))
			hits, err = scan.Reader(r.Context(), strings.NewReader(req.Text), "", scan.Config{Detect: opts})
		}
	} else {
		cr := &countingReader{r: body}
		hits, err = scan.Reader(r.Context(), cr, "", scan.Config{Detect: opts})
		s.m.bytes.Add(cr.n)
	}
	if err != nil {
		s.m.errors.Add(1)
		status := http.StatusBadRequest
		var tooBig *http.MaxBytesError
		if errors.As(err, &tooBig) {
			status = http.StatusRequestEntityTooLarge
		}
		http.Error(w, err.Error(), status)
		return
	}

	resp := scanResponse{Findings: hits, ByType: map[detect.Type]int{}}
	if resp.Findings == nil {
		resp.Findings = []scan.Hit{}
	}
	for _, h := range hits {
		resp.ByType[h.Type]++
		s.m.findings[typeIndex(h.Type)].Add(1)
	}
	took := time.Since(start)
	s.m.nanos.Add(int64(took))
	resp.TookMS = float64(took.Microseconds()) / 1000
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(resp)
	s.log.Info("scan", "findings", len(hits), "took", took)
}

func typeIndex(t detect.Type) int {
	for i, x := range detect.Types() {
		if x == t {
			return i
		}
	}
	return 0
}

// handleMetrics writes counters in the Prometheus text exposition format.
func (s *Server) handleMetrics(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/plain; version=0.0.4")
	fmt.Fprintf(w, "# TYPE piiscan_requests_total counter\npiiscan_requests_total %d\n", s.m.requests.Load())
	fmt.Fprintf(w, "# TYPE piiscan_request_errors_total counter\npiiscan_request_errors_total %d\n", s.m.errors.Load())
	fmt.Fprintf(w, "# TYPE piiscan_scanned_bytes_total counter\npiiscan_scanned_bytes_total %d\n", s.m.bytes.Load())
	fmt.Fprintf(w, "# TYPE piiscan_scan_seconds_total counter\npiiscan_scan_seconds_total %g\n", time.Duration(s.m.nanos.Load()).Seconds())
	fmt.Fprintln(w, "# TYPE piiscan_findings_total counter")
	for i, t := range detect.Types() {
		fmt.Fprintf(w, "piiscan_findings_total{type=%q} %d\n", t, s.m.findings[i].Load())
	}
}

type countingReader struct {
	r interface{ Read([]byte) (int, error) }
	n int64
}

func (c *countingReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += int64(n)
	return n, err
}
