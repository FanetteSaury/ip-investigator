package lookup_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"ip-investigator/internal/lookup"
)

func TestIPAPIProvider_LookupBatch(t *testing.T) {
	// Mock ip-api.com batch response
	mockResponse := []map[string]interface{}{
		{
			"status":      "success",
			"query":       "57.129.2.10",
			"country":     "Germany",
			"regionName":  "Hesse",
			"city":        "Frankfurt am Main",
			"zip":         "60306",
			"timezone":    "Europe/Berlin",
			"isp":         "OVH SAS",
			"as":          "AS16276 OVH SAS",
			"org":         "OVH SAS",
			"reverse":     "de242.freeconnect.link",
		},
		{
			"status":      "success",
			"query":       "8.8.8.8",
			"country":     "United States",
			"regionName":  "Virginia",
			"city":        "Ashburn",
			"zip":         "20149",
			"timezone":    "America/New_York",
			"isp":         "Google LLC",
			"as":          "AS15169 Google LLC",
			"org":         "Google Public DNS",
			"reverse":     "dns.google",
		},
	}

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			t.Errorf("expected POST, got %s", r.Method)
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(mockResponse)
	}))
	defer server.Close()

	provider := lookup.NewIPAPIProvider(server.URL)
	results, err := provider.LookupBatch([]string{"57.129.2.10", "8.8.8.8"})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if len(results) != 2 {
		t.Fatalf("expected 2 results, got %d", len(results))
	}

	// Check first result
	r := results[0]
	assertEqual(t, "IP", r.IP, "57.129.2.10")
	assertEqual(t, "Country", r.Country, "Germany")
	assertEqual(t, "Region", r.Region, "Hesse")
	assertEqual(t, "City", r.City, "Frankfurt am Main")
	assertEqual(t, "ISP", r.ISP, "OVH SAS")
	assertEqual(t, "ReverseDNS", r.ReverseDNS, "de242.freeconnect.link")
	assertEqual(t, "ASN", r.ASN, "AS16276 OVH SAS")

	// Check VT/Abuse links are generated
	assertEqual(t, "VTLink", r.VTLink, "https://www.virustotal.com/gui/ip-address/57.129.2.10")
	assertEqual(t, "AbuseLink", r.AbuseLink, "https://www.abuseipdb.com/check/57.129.2.10")

	// Check second result
	assertEqual(t, "IP[1]", results[1].IP, "8.8.8.8")
	assertEqual(t, "ISP[1]", results[1].ISP, "Google LLC")
}

func TestIPAPIProvider_FailedLookup(t *testing.T) {
	mockResponse := []map[string]interface{}{
		{
			"status":  "fail",
			"query":   "999.999.999.999",
			"message": "invalid query",
		},
	}

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(mockResponse)
	}))
	defer server.Close()

	provider := lookup.NewIPAPIProvider(server.URL)
	results, err := provider.LookupBatch([]string{"999.999.999.999"})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if len(results) != 1 {
		t.Fatalf("expected 1 result, got %d", len(results))
	}
	// Failed lookups should still return with IP set but fields empty
	assertEqual(t, "IP", results[0].IP, "999.999.999.999")
	assertEqual(t, "Country", results[0].Country, "")
}

func TestIPAPIProvider_EmptyInput(t *testing.T) {
	provider := lookup.NewIPAPIProvider("http://unused")
	results, err := provider.LookupBatch([]string{})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(results) != 0 {
		t.Fatalf("expected 0 results, got %d", len(results))
	}
}

func assertEqual(t *testing.T, field, got, want string) {
	t.Helper()
	if got != want {
		t.Errorf("%s: expected %q, got %q", field, want, got)
	}
}
