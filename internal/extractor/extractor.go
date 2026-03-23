package extractor

import (
	"regexp"
	"strconv"
	"strings"
)

var ipRegex = regexp.MustCompile(`\b(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\b`)

// Extract finds all valid, unique IPv4 addresses from messy input text.
// Preserves first-seen order and deduplicates.
func Extract(input string) []string {
	matches := ipRegex.FindAllString(input, -1)
	seen := make(map[string]bool)
	var result []string

	for _, m := range matches {
		if seen[m] || !isValidIPv4(m) {
			continue
		}
		seen[m] = true
		result = append(result, m)
	}
	return result
}

func isValidIPv4(ip string) bool {
	parts := strings.Split(ip, ".")
	if len(parts) != 4 {
		return false
	}
	for _, p := range parts {
		n, err := strconv.Atoi(p)
		if err != nil || n < 0 || n > 255 {
			return false
		}
	}
	return true
}
