package server

import (
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func newTest() *httptest.Server {
	return httptest.NewServer(New(slog.New(slog.NewTextHandler(io.Discard, nil))))
}

func TestScanJSON(t *testing.T) {
	ts := newTest()
	defer ts.Close()
	res, err := http.Post(ts.URL+"/v1/scan", "application/json",
		strings.NewReader(`{"text":"mail dana@example.com\ncard 4111 1111 1111 1111"}`))
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	if res.StatusCode != 200 {
		t.Fatalf("status %d", res.StatusCode)
	}
	raw, _ := io.ReadAll(res.Body)
	if strings.Contains(string(raw), "4111 1111 1111 1111") || strings.Contains(string(raw), "dana@") {
		t.Fatalf("response leaked a raw value: %s", raw)
	}
	var body scanResponse
	if err := json.Unmarshal(raw, &body); err != nil {
		t.Fatal(err)
	}
	if len(body.Findings) != 2 || body.Findings[1].Line != 2 {
		t.Fatalf("findings = %+v", body.Findings)
	}
}

func TestScanRawText(t *testing.T) {
	ts := newTest()
	defer ts.Close()
	res, err := http.Post(ts.URL+"/v1/scan", "text/plain", strings.NewReader("IBAN DE89370400440532013000"))
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	var body scanResponse
	json.NewDecoder(res.Body).Decode(&body)
	if body.ByType["iban"] != 1 {
		t.Fatalf("by_type = %v", body.ByType)
	}
}

func TestRejectsUnknownFieldsAndWrongMethod(t *testing.T) {
	ts := newTest()
	defer ts.Close()
	res, _ := http.Post(ts.URL+"/v1/scan", "application/json", strings.NewReader(`{"txt":"x"}`))
	if res.StatusCode != http.StatusBadRequest {
		t.Fatalf("unknown field status = %d", res.StatusCode)
	}
	res, _ = http.Get(ts.URL + "/v1/scan")
	if res.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("GET status = %d", res.StatusCode)
	}
}

func TestBodyLimit(t *testing.T) {
	ts := newTest()
	defer ts.Close()
	big := strings.Repeat("a", MaxBody+10)
	res, err := http.Post(ts.URL+"/v1/scan", "application/json", strings.NewReader(`{"text":"`+big+`"}`))
	if err != nil {
		t.Fatal(err)
	}
	if res.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("status = %d, want 413", res.StatusCode)
	}
}

func TestMetrics(t *testing.T) {
	ts := newTest()
	defer ts.Close()
	http.Post(ts.URL+"/v1/scan", "text/plain", strings.NewReader("dana@example.com"))
	res, _ := http.Get(ts.URL + "/metrics")
	raw, _ := io.ReadAll(res.Body)
	for _, want := range []string{"piiscan_requests_total 1", `piiscan_findings_total{type="email"} 1`} {
		if !strings.Contains(string(raw), want) {
			t.Errorf("metrics missing %q:\n%s", want, raw)
		}
	}
}
