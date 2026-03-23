package lookup_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"ip-investigator/internal/lookup"
)

func TestIPWhoisProvider_LookupBatch(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ip := strings.TrimPrefix(r.URL.Path, "/")
		resp := map[string]interface{}{
			"ip":      ip,
			"success": true,
			"country": "Germany",
			"region":  "Hesse",
			"city":    "Frankfurt am Main",
			"postal":  "60306",
			"connection": map[string]interface{}{
				"asn": 16276,
				"org": "OVH SAS",
				"isp": "OVH SAS",
			},
			"timezone": map[string]interface{}{
				"id": "Europe/Berlin",
			},
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(resp)
	}))
	defer server.Close()

	provider := lookup.NewIPWhoisProvider(server.URL)
	results, err := provider.LookupBatch([]string{"57.129.2.10", "8.8.8.8"})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if len(results) != 2 {
		t.Fatalf("expected 2 results, got %d", len(results))
	}

	r := results[0]
	if r.IP != "57.129.2.10" {
		t.Errorf("IP: expected 57.129.2.10, got %s", r.IP)
	}
	if r.Country != "Germany" {
		t.Errorf("Country: expected Germany, got %s", r.Country)
	}
	if r.ISP != "OVH SAS" {
		t.Errorf("ISP: expected OVH SAS, got %s", r.ISP)
	}
	if r.ASN != "AS16276" {
		t.Errorf("ASN: expected AS16276, got %s", r.ASN)
	}
	if r.VTLink != "https://www.virustotal.com/gui/ip-address/57.129.2.10" {
		t.Errorf("VTLink: got %s", r.VTLink)
	}
}

func TestIPWhoisProvider_FailedLookup(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		resp := map[string]interface{}{
			"ip":      "999.999.999.999",
			"success": false,
		}
		json.NewEncoder(w).Encode(resp)
	}))
	defer server.Close()

	provider := lookup.NewIPWhoisProvider(server.URL)
	results, err := provider.LookupBatch([]string{"999.999.999.999"})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if results[0].Country != "" {
		t.Errorf("expected empty country for failed lookup, got %s", results[0].Country)
	}
}

func TestIPWhoisProvider_EmptyInput(t *testing.T) {
	provider := lookup.NewIPWhoisProvider("http://unused")
	results, err := provider.LookupBatch([]string{})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(results) != 0 {
		t.Fatalf("expected 0 results, got %d", len(results))
	}
}
