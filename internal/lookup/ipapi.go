package lookup

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"time"
)

const (
	defaultIPAPIURL = "http://ip-api.com/batch"
	batchFields     = "status,message,query,country,regionName,city,zip,timezone,isp,as,org,reverse"
)

// ipAPIResponse maps the JSON response from ip-api.com batch endpoint.
type ipAPIResponse struct {
	Status     string `json:"status"`
	Query      string `json:"query"`
	Country    string `json:"country"`
	RegionName string `json:"regionName"`
	City       string `json:"city"`
	Zip        string `json:"zip"`
	Timezone   string `json:"timezone"`
	ISP        string `json:"isp"`
	AS         string `json:"as"`
	Org        string `json:"org"`
	Reverse    string `json:"reverse"`
}

// IPAPIProvider implements GeoProvider using ip-api.com.
type IPAPIProvider struct {
	baseURL string
	client  *http.Client
}

// NewIPAPIProvider creates a provider. Pass "" for baseURL to use the default.
func NewIPAPIProvider(baseURL string) *IPAPIProvider {
	if baseURL == "" {
		baseURL = defaultIPAPIURL
	}
	return &IPAPIProvider{
		baseURL: baseURL,
		client: &http.Client{
			Timeout: 30 * time.Second,
		},
	}
}

func (p *IPAPIProvider) LookupBatch(ips []string) ([]IPInfo, error) {
	if len(ips) == 0 {
		return nil, nil
	}

	// Build batch request body
	type query struct {
		Query  string `json:"query"`
		Fields string `json:"fields"`
	}
	queries := make([]query, len(ips))
	for i, ip := range ips {
		queries[i] = query{Query: ip, Fields: batchFields}
	}

	body, err := json.Marshal(queries)
	if err != nil {
		return nil, fmt.Errorf("marshal request: %w", err)
	}

	resp, err := p.client.Post(p.baseURL, "application/json", bytes.NewReader(body))
	if err != nil {
		return nil, fmt.Errorf("ip-api request: %w", err)
	}
	defer resp.Body.Close()

	var apiResults []ipAPIResponse
	if err := json.NewDecoder(resp.Body).Decode(&apiResults); err != nil {
		return nil, fmt.Errorf("decode ip-api response: %w", err)
	}

	results := make([]IPInfo, len(apiResults))
	for i, r := range apiResults {
		info := IPInfo{
			IP:        r.Query,
			VTLink:    fmt.Sprintf("https://www.virustotal.com/gui/ip-address/%s", r.Query),
			AbuseLink: fmt.Sprintf("https://www.abuseipdb.com/check/%s", r.Query),
		}
		if r.Status == "success" {
			info.ReverseDNS = r.Reverse
			info.Country = r.Country
			info.Region = r.RegionName
			info.City = r.City
			info.Zip = r.Zip
			info.Timezone = r.Timezone
			info.ISP = r.ISP
			info.ASN = r.AS
			info.Org = r.Org
		}
		results[i] = info
	}
	return results, nil
}
