package extractor_test

import (
	"testing"

	"ip-investigator/internal/extractor"
)

func TestExtract_SingleIP(t *testing.T) {
	ips := extractor.Extract("192.168.1.1")
	assertIPs(t, ips, []string{"192.168.1.1"})
}

func TestExtract_CommaSeparated(t *testing.T) {
	ips := extractor.Extract("10.0.0.1, 10.0.0.2, 10.0.0.3")
	assertIPs(t, ips, []string{"10.0.0.1", "10.0.0.2", "10.0.0.3"})
}

func TestExtract_OnePerLine(t *testing.T) {
	ips := extractor.Extract("57.129.2.10\n89.163.140.140\n57.129.1.196")
	assertIPs(t, ips, []string{"57.129.2.10", "89.163.140.140", "57.129.1.196"})
}

func TestExtract_MixedWithArtifacts(t *testing.T) {
	input := `Here are suspicious IPs: 57.129.2.10 and also 89.163.140.140
	found in logs on server-02, plus 175.110.115.62 from firewall`
	ips := extractor.Extract(input)
	assertIPs(t, ips, []string{"57.129.2.10", "89.163.140.140", "175.110.115.62"})
}

func TestExtract_Deduplicates(t *testing.T) {
	ips := extractor.Extract("10.0.0.1, 10.0.0.1, 10.0.0.2, 10.0.0.1")
	assertIPs(t, ips, []string{"10.0.0.1", "10.0.0.2"})
}

func TestExtract_InvalidOctets(t *testing.T) {
	ips := extractor.Extract("999.999.999.999 10.0.0.1 256.1.1.1")
	assertIPs(t, ips, []string{"10.0.0.1"})
}

func TestExtract_Empty(t *testing.T) {
	ips := extractor.Extract("")
	if len(ips) != 0 {
		t.Errorf("expected 0 IPs, got %d", len(ips))
	}
}

func TestExtract_NoIPs(t *testing.T) {
	ips := extractor.Extract("no ips here, just some random text 123 abc")
	if len(ips) != 0 {
		t.Errorf("expected 0 IPs, got %d", len(ips))
	}
}

func TestExtract_PreservesOrder(t *testing.T) {
	ips := extractor.Extract("8.8.8.8, 1.1.1.1, 9.9.9.9")
	expected := []string{"8.8.8.8", "1.1.1.1", "9.9.9.9"}
	assertIPs(t, ips, expected)
}

func assertIPs(t *testing.T, got, want []string) {
	t.Helper()
	if len(got) != len(want) {
		t.Fatalf("expected %d IPs %v, got %d %v", len(want), want, len(got), got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("index %d: expected %q, got %q", i, want[i], got[i])
		}
	}
}
