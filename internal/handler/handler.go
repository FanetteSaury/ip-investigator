package handler

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"

	"ip-investigator/internal/extractor"
	"ip-investigator/internal/lookup"
	"ip-investigator/internal/store"
)

const (
	sessionCookieName = "ip_inv_session"
	sessionMaxAge     = 30 * 24 * 3600 // 30 days
)

// Handler holds dependencies for HTTP handlers.
type Handler struct {
	geo   lookup.GeoProvider
	store *store.Store
}

// New creates a Handler with the given dependencies.
func New(geo lookup.GeoProvider, s *store.Store) *Handler {
	return &Handler{geo: geo, store: s}
}

// getSessionID reads or creates a secure session cookie.
func (h *Handler) getSessionID(w http.ResponseWriter, r *http.Request) string {
	cookie, err := r.Cookie(sessionCookieName)
	if err == nil && cookie.Value != "" {
		return cookie.Value
	}

	// Generate cryptographically random session ID
	b := make([]byte, 32)
	rand.Read(b)
	sessionID := hex.EncodeToString(b)

	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    sessionID,
		Path:     "/",
		MaxAge:   sessionMaxAge,
		HttpOnly: true,
		Secure:   true,
		SameSite: http.SameSiteStrictMode,
	})
	return sessionID
}

type analyzeRequest struct {
	Input string `json:"input"`
}

type analyzeResponse struct {
	IPs    []lookup.IPInfo `json:"ips"`
	Count  int             `json:"count"`
	Errors []string        `json:"errors,omitempty"`
}

// Analyze extracts IPs from input and enriches them.
func (h *Handler) Analyze(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	var req analyzeRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "invalid request body", http.StatusBadRequest)
		return
	}

	ips := extractor.Extract(req.Input)
	if len(ips) == 0 {
		writeJSON(w, analyzeResponse{IPs: []lookup.IPInfo{}, Count: 0})
		return
	}

	results, err := h.geo.LookupBatch(ips)
	if err != nil {
		writeJSON(w, analyzeResponse{
			IPs:    []lookup.IPInfo{},
			Count:  0,
			Errors: []string{err.Error()},
		})
		return
	}

	writeJSON(w, analyzeResponse{IPs: results, Count: len(results)})
}

type saveKeysRequest struct {
	VTKey    string `json:"vt_key"`
	AbuseKey string `json:"abuse_key"`
}

// SaveKeys stores encrypted API keys server-side, associated with the session.
func (h *Handler) SaveKeys(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	sessionID := h.getSessionID(w, r)

	var req saveKeysRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "invalid request body", http.StatusBadRequest)
		return
	}

	// Save or delete VT key
	if req.VTKey != "" {
		if err := h.store.SaveKey(sessionID, "virustotal", req.VTKey); err != nil {
			http.Error(w, "failed to save key", http.StatusInternalServerError)
			return
		}
	} else {
		h.store.DeleteKey(sessionID, "virustotal")
	}

	// Save or delete AbuseIPDB key
	if req.AbuseKey != "" {
		if err := h.store.SaveKey(sessionID, "abuseipdb", req.AbuseKey); err != nil {
			http.Error(w, "failed to save key", http.StatusInternalServerError)
			return
		}
	} else {
		h.store.DeleteKey(sessionID, "abuseipdb")
	}

	writeJSON(w, map[string]string{"status": "saved"})
}

// GetKeysStatus returns which providers have keys configured (without revealing the keys).
func (h *Handler) GetKeysStatus(w http.ResponseWriter, r *http.Request) {
	sessionID := h.getSessionID(w, r)

	hasVT, _ := h.store.HasKey(sessionID, "virustotal")
	hasAbuse, _ := h.store.HasKey(sessionID, "abuseipdb")

	writeJSON(w, map[string]bool{
		"virustotal": hasVT,
		"abuseipdb":  hasAbuse,
	})
}

// VTReanalyze triggers a VirusTotal reanalysis for an IP, then redirects to the VT GUI.
// The API key is fetched from server-side store — never sent by the client.
func (h *Handler) VTReanalyze(w http.ResponseWriter, r *http.Request) {
	ip := r.URL.Query().Get("ip")
	if ip == "" {
		http.Error(w, "missing ip parameter", http.StatusBadRequest)
		return
	}

	vtURL := fmt.Sprintf("https://www.virustotal.com/gui/ip-address/%s", ip)

	// Retrieve VT key from server-side store
	sessionID := h.getSessionID(w, r)
	vtKey, _ := h.store.GetKey(sessionID, "virustotal")

	if vtKey != "" {
		go triggerVTReanalysis(ip, vtKey)
	}

	http.Redirect(w, r, vtURL, http.StatusFound)
}

func triggerVTReanalysis(ip, apiKey string) {
	url := fmt.Sprintf("https://www.virustotal.com/api/v3/ip_addresses/%s/analyse", ip)
	req, err := http.NewRequest(http.MethodPost, url, strings.NewReader(""))
	if err != nil {
		return
	}
	req.Header.Set("x-apikey", apiKey)
	client := &http.Client{Timeout: 10 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return
	}
	resp.Body.Close()
}

// Health returns a simple health check.
func (h *Handler) Health(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, map[string]string{"status": "ok"})
}

func writeJSON(w http.ResponseWriter, v interface{}) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(v)
}
