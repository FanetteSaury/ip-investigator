package lookup

// IPInfo holds all enrichment data for a single IP address.
type IPInfo struct {
	IP         string `json:"ip"`
	ReverseDNS string `json:"reverse_dns"`
	Country    string `json:"country"`
	Region     string `json:"region"`
	City       string `json:"city"`
	Zip        string `json:"zip"`
	Timezone   string `json:"timezone"`
	ISP        string `json:"isp"`
	ASN        string `json:"asn"`
	Org        string `json:"org"`
	VTLink     string `json:"vt_link"`
	AbuseLink  string `json:"abuse_link"`
	// Optional — populated only when user provides API keys
	VTScore    *int `json:"vt_score,omitempty"`
	AbuseScore *int `json:"abuse_score,omitempty"`
}

// GeoProvider fetches geo/ISP data for a batch of IPs.
type GeoProvider interface {
	LookupBatch(ips []string) ([]IPInfo, error)
}
