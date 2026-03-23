package handler_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"ip-investigator/internal/handler"
	"ip-investigator/internal/lookup"
	"ip-investigator/internal/store"
)

// mockGeoProvider is a test double for lookup.GeoProvider.
type mockGeoProvider struct {
	results []lookup.IPInfo
	err     error
}

func (m *mockGeoProvider) LookupBatch(ips []string) ([]lookup.IPInfo, error) {
	if m.err != nil {
		return nil, m.err
	}
	return m.results, nil
}

func newTestHandler(t *testing.T, mock *mockGeoProvider) *handler.Handler {
	t.Helper()
	dir := t.TempDir()
	s, err := store.New(
		filepath.Join(dir, "test.db"),
		filepath.Join(dir, "test.key"),
	)
	if err != nil {
		t.Fatalf("create store: %v", err)
	}
	t.Cleanup(func() { s.Close() })
	return handler.New(mock, s)
}

func TestAnalyze_Success(t *testing.T) {
	mock := &mockGeoProvider{
		results: []lookup.IPInfo{
			{IP: "8.8.8.8", Country: "United States", ISP: "Google LLC"},
		},
	}
	h := newTestHandler(t, mock)

	body := `{"input": "found 8.8.8.8 in logs"}`
	req := httptest.NewRequest(http.MethodPost, "/api/analyze", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()

	h.Analyze(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", w.Code)
	}

	var resp struct {
		IPs   []lookup.IPInfo `json:"ips"`
		Count int             `json:"count"`
	}
	json.NewDecoder(w.Body).Decode(&resp)

	if resp.Count != 1 {
		t.Fatalf("expected count 1, got %d", resp.Count)
	}
	if resp.IPs[0].IP != "8.8.8.8" {
		t.Errorf("expected IP 8.8.8.8, got %s", resp.IPs[0].IP)
	}
}

func TestAnalyze_NoIPs(t *testing.T) {
	h := newTestHandler(t, &mockGeoProvider{})

	body := `{"input": "no ips here"}`
	req := httptest.NewRequest(http.MethodPost, "/api/analyze", strings.NewReader(body))
	w := httptest.NewRecorder()

	h.Analyze(w, req)

	var resp struct {
		Count int `json:"count"`
	}
	json.NewDecoder(w.Body).Decode(&resp)

	if resp.Count != 0 {
		t.Errorf("expected count 0, got %d", resp.Count)
	}
}

func TestAnalyze_WrongMethod(t *testing.T) {
	h := newTestHandler(t, &mockGeoProvider{})

	req := httptest.NewRequest(http.MethodGet, "/api/analyze", nil)
	w := httptest.NewRecorder()

	h.Analyze(w, req)

	if w.Code != http.StatusMethodNotAllowed {
		t.Errorf("expected 405, got %d", w.Code)
	}
}

func TestAnalyze_InvalidBody(t *testing.T) {
	h := newTestHandler(t, &mockGeoProvider{})

	req := httptest.NewRequest(http.MethodPost, "/api/analyze", strings.NewReader("not json"))
	w := httptest.NewRecorder()

	h.Analyze(w, req)

	if w.Code != http.StatusBadRequest {
		t.Errorf("expected 400, got %d", w.Code)
	}
}

func TestVTReanalyze_RedirectsToVT(t *testing.T) {
	h := newTestHandler(t, &mockGeoProvider{})

	req := httptest.NewRequest(http.MethodGet, "/api/vt/reanalyze?ip=8.8.8.8", nil)
	w := httptest.NewRecorder()

	h.VTReanalyze(w, req)

	if w.Code != http.StatusFound {
		t.Fatalf("expected 302, got %d", w.Code)
	}
	loc := w.Header().Get("Location")
	expected := "https://www.virustotal.com/gui/ip-address/8.8.8.8"
	if loc != expected {
		t.Errorf("expected redirect to %q, got %q", expected, loc)
	}
}

func TestVTReanalyze_MissingIP(t *testing.T) {
	h := newTestHandler(t, &mockGeoProvider{})

	req := httptest.NewRequest(http.MethodGet, "/api/vt/reanalyze", nil)
	w := httptest.NewRecorder()

	h.VTReanalyze(w, req)

	if w.Code != http.StatusBadRequest {
		t.Errorf("expected 400, got %d", w.Code)
	}
}

func TestSaveKeys_AndGetStatus(t *testing.T) {
	h := newTestHandler(t, &mockGeoProvider{})

	// Save keys
	body := `{"vt_key": "my-vt-key", "abuse_key": "my-abuse-key"}`
	req := httptest.NewRequest(http.MethodPost, "/api/keys", strings.NewReader(body))
	w := httptest.NewRecorder()
	h.SaveKeys(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("save keys: expected 200, got %d", w.Code)
	}

	// Extract the session cookie
	cookies := w.Result().Cookies()
	if len(cookies) == 0 {
		t.Fatal("expected session cookie to be set")
	}

	// Check keys status
	req2 := httptest.NewRequest(http.MethodGet, "/api/keys/status", nil)
	req2.AddCookie(cookies[0])
	w2 := httptest.NewRecorder()
	h.GetKeysStatus(w2, req2)

	var status map[string]bool
	json.NewDecoder(w2.Body).Decode(&status)

	if !status["virustotal"] {
		t.Error("expected virustotal key to be present")
	}
	if !status["abuseipdb"] {
		t.Error("expected abuseipdb key to be present")
	}
}

func TestSaveKeys_DeleteWhenEmpty(t *testing.T) {
	h := newTestHandler(t, &mockGeoProvider{})

	// Save a key first
	body := `{"vt_key": "key", "abuse_key": ""}`
	req := httptest.NewRequest(http.MethodPost, "/api/keys", strings.NewReader(body))
	w := httptest.NewRecorder()
	h.SaveKeys(w, req)
	cookies := w.Result().Cookies()

	// Now clear it
	body2 := `{"vt_key": "", "abuse_key": ""}`
	req2 := httptest.NewRequest(http.MethodPost, "/api/keys", strings.NewReader(body2))
	req2.AddCookie(cookies[0])
	w2 := httptest.NewRecorder()
	h.SaveKeys(w2, req2)

	// Check status
	req3 := httptest.NewRequest(http.MethodGet, "/api/keys/status", nil)
	req3.AddCookie(cookies[0])
	w3 := httptest.NewRecorder()
	h.GetKeysStatus(w3, req3)

	var status map[string]bool
	json.NewDecoder(w3.Body).Decode(&status)

	if status["virustotal"] {
		t.Error("expected virustotal key to be deleted")
	}
}

func TestHealth(t *testing.T) {
	h := newTestHandler(t, &mockGeoProvider{})

	req := httptest.NewRequest(http.MethodGet, "/api/health", nil)
	w := httptest.NewRecorder()

	h.Health(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", w.Code)
	}
}
