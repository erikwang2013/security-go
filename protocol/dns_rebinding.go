// Copyright (c) 2026 erik <erik@erik.xyz> — https://erik.xyz

package protocol

import (
	"regexp"
	"strings"

	"github.com/erikwang2013/security-go"
)

var dnsRebindingPatterns = []*regexp.Regexp{
	regexp.MustCompile(`(?i)Host:\s*(?:127\.|10\.|192\.168\.|172\.(?:1[6-9]|2\d|3[01])\.)`),
	regexp.MustCompile(`(?i)Host:\s*localhost`),
	regexp.MustCompile(`(?i)Host:\s*\[?::1\]?`),
	regexp.MustCompile(`(?i)Host:\s*\w+$`),
	regexp.MustCompile(`(?i)Host:\s*\d+\.\d+\.\d+\.\d+`),
}

var hostHeaderPattern = regexp.MustCompile(`(?i)\bHost:\s*([^\r\n]+)`)

type DNSRebinding struct{}

func (d *DNSRebinding) Name() string {
	return "dns_rebinding"
}

func (d *DNSRebinding) Detect(input string) *security.Result {
	if m, ok := security.FirstMatch(input, dnsRebindingPatterns); ok {
		return d.match(input, m)
	}
	// Catch private/mapped IPv6 hosts and numeric inet_aton forms such as
	// Host: [fd00::1] or Host: 0x7f.0.0.1 that the plain patterns miss.
	if m := hostHeaderPattern.FindStringSubmatch(input); m != nil {
		if ip := parseHostIP(hostOnly(strings.TrimSpace(m[1]))); ip != nil && isInternalIP(ip) {
			return d.match(input, m[0])
		}
	}
	return &security.Result{Name: d.Name(), Detected: false}
}

func (d *DNSRebinding) match(input, pattern string) *security.Result {
	return &security.Result{
		Name:     d.Name(),
		Detected: true,
		Severity: security.SeverityHigh,
		Message:  "DNS rebinding pattern detected: Host header targeting internal network",
		Details: map[string]interface{}{
			"matched_pattern": pattern,
			"input":           input,
		},
	}
}

func hostOnly(value string) string {
	if i := strings.IndexAny(value, " \t"); i >= 0 {
		value = value[:i]
	}
	if strings.HasPrefix(value, "[") {
		if end := strings.IndexByte(value, ']'); end > 0 {
			return value[1:end]
		}
		return value
	}
	if i := strings.LastIndexByte(value, ':'); i > 0 && strings.Count(value, ":") == 1 {
		return value[:i]
	}
	return value
}
