package lookup

import (
	"encoding/json"
	"fmt"
	"net/http"
	"sync"
	"time"
)

const defaultIPWhoisURL = "https://ipwho.is"

// ipWhoisResponse maps the JSON response from ipwho.is.
type ipWhoisResponse struct {
	IP      string `json:"ip"`
	Success bool   `json:"success"`
	Country string `json:"country"`
	Region  string `json:"region"`
	City    string `json:"city"`
	Postal  string `json:"postal"`
	Connection struct {
		ASN int    `json:"asn"`
		Org string `json:"org"`
		ISP string `json:"isp"`
	} `json:"connection"`
	Timezone struct {
		ID string `json:"id"`
	} `json:"timezone"`
}

// IPWhoisProvider implements GeoProvider using ipwho.is (free, HTTPS, no key).
type IPWhoisProvider struct {
	baseURL string
	client  *http.Client
}

// NewIPWhoisProvider creates a provider. Pass "" for baseURL to use the default.
func NewIPWhoisProvider(baseURL string) *IPWhoisProvider {
	if baseURL == "" {
		baseURL = defaultIPWhoisURL
	}
	return &IPWhoisProvider{
		baseURL: baseURL,
		client: &http.Client{
			Timeout: 15 * time.Second,
		},
	}
}

func (p *IPWhoisProvider) LookupBatch(ips []string) ([]IPInfo, error) {
	if len(ips) == 0 {
		return nil, nil
	}

	results := make([]IPInfo, len(ips))
	errs := make([]error, len(ips))
	var wg sync.WaitGroup

	// Concurrent lookups (ipwho.is has no batch endpoint)
	// Limit concurrency to 10
	sem := make(chan struct{}, 10)

	for i, ip := range ips {
		wg.Add(1)
		go func(idx int, addr string) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()

			info, err := p.lookupSingle(addr)
			results[idx] = info
			errs[idx] = err
		}(i, ip)
	}

	wg.Wait()

	// Collect first error if any
	for _, err := range errs {
		if err != nil {
			return results, fmt.Errorf("some lookups failed: %w", err)
		}
	}

	return results, nil
}

func (p *IPWhoisProvider) lookupSingle(ip string) (IPInfo, error) {
	info := IPInfo{
		IP:        ip,
		VTLink:    fmt.Sprintf("https://www.virustotal.com/gui/ip-address/%s", ip),
		AbuseLink: fmt.Sprintf("https://www.abuseipdb.com/check/%s", ip),
	}

	url := fmt.Sprintf("%s/%s", p.baseURL, ip)
	resp, err := p.client.Get(url)
	if err != nil {
		return info, fmt.Errorf("ipwho.is request for %s: %w", ip, err)
	}
	defer resp.Body.Close()

	var r ipWhoisResponse
	if err := json.NewDecoder(resp.Body).Decode(&r); err != nil {
		return info, fmt.Errorf("decode ipwho.is response for %s: %w", ip, err)
	}

	if r.Success {
		info.Country = r.Country
		info.Region = r.Region
		info.City = r.City
		info.Zip = r.Postal
		info.Timezone = r.Timezone.ID
		info.ISP = r.Connection.ISP
		info.ASN = fmt.Sprintf("AS%d", r.Connection.ASN)
		info.Org = r.Connection.Org
	}

	return info, nil
}
