// Copyright (c) 2026 erik <erik@erik.xyz> — https://erik.xyz

package protocol

import (
	"net"
	"net/url"
	"regexp"
	"strconv"
	"strings"

	"github.com/erikwang2013/security-go"
)

var ssrfPatterns = []*regexp.Regexp{
	regexp.MustCompile(`(?i)https?://(?:127\.|10\.|172\.(?:1[6-9]|2\d|3[01])\.|192\.168\.|169\.254\.)`),
	regexp.MustCompile(`(?i)https?://localhost`),
	regexp.MustCompile(`(?i)https?://\[?::1\]?`),
	regexp.MustCompile(`(?i)https?://0\.0\.0\.0`),
	regexp.MustCompile(`(?i)(?:gopher|dict|file|ftp)://`),
	regexp.MustCompile(`(?i)169\.254\.169\.254`),
	regexp.MustCompile(`(?i)/latest/meta-data`),
	regexp.MustCompile(`(?i)metadata\.google\.internal`),
}

var ssrfURLPattern = regexp.MustCompile(`(?i)https?://[^\s"'<>\\]+`)

type SSRF struct{}

func (d *SSRF) Name() string {
	return "ssrf"
}

func (d *SSRF) Detect(input string) *security.Result {
	if m, ok := security.FirstMatch(input, ssrfPatterns); ok {
		return d.match(input, m)
	}
	// The regexes above cover only the usual textual forms; parse the host so
	// IPv6 private/mapped ranges and inet_aton short forms (127.1, 2130706433,
	// 0x7f000001, 0177.0.0.1) are classified instead of slipping through.
	for _, raw := range ssrfURLPattern.FindAllString(input, -1) {
		if isInternalURL(raw) {
			return d.match(input, raw)
		}
	}
	return &security.Result{Name: d.Name(), Detected: false}
}

func (d *SSRF) match(input, pattern string) *security.Result {
	return &security.Result{
		Name:     d.Name(),
		Detected: true,
		Severity: security.SeverityHigh,
		Message:  "SSRF attack pattern detected: internal or restricted URL target",
		Details: map[string]interface{}{
			"matched_pattern": pattern,
			"input":           input,
		},
	}
}

func isInternalURL(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil {
		return false
	}
	ip := parseHostIP(u.Hostname())
	return ip != nil && isInternalIP(ip)
}

// parseHostIP accepts net.ParseIP plus the shorthand inet_aton forms
// (127.1, 2130706433, 0x7f000001, 0177.0.0.1) URL parsers do not normalize.
func parseHostIP(host string) net.IP {
	host = strings.TrimSuffix(host, ".")
	if ip := net.ParseIP(host); ip != nil {
		return ip
	}
	parts := strings.Split(host, ".")
	if len(parts) == 0 || len(parts) > 4 {
		return nil
	}
	var v uint64
	for i, part := range parts {
		if part == "" {
			return nil
		}
		base := 10
		lower := strings.ToLower(part)
		if strings.HasPrefix(lower, "0x") {
			base, part = 16, lower[2:]
		} else if len(part) > 1 && part[0] == '0' {
			base, part = 8, part[1:]
		}
		n, err := strconv.ParseUint(part, base, 32)
		if err != nil {
			return nil
		}
		if i < len(parts)-1 {
			if n > 0xff {
				return nil
			}
			v |= n << (8 * uint(3-i))
			continue
		}
		// The last part carries the remaining bytes: 4, 3, 2 or 1.
		maxBytes := uint(5 - len(parts))
		if n >= uint64(1)<<(8*maxBytes) {
			return nil
		}
		v |= n
	}
	return net.IPv4(byte(v>>24), byte(v>>16), byte(v>>8), byte(v))
}

// isInternalIP reports whether ip is loopback, private, link-local,
// unspecified, CGNAT or reserved/multicast space that an SSRF must not reach.
func isInternalIP(ip net.IP) bool {
	if v4 := ip.To4(); v4 != nil {
		switch {
		case v4[0] == 0, v4[0] == 10, v4[0] == 127:
			return true
		case v4[0] == 100 && v4[1] >= 64 && v4[1] <= 127:
			return true
		case v4[0] == 169 && v4[1] == 254:
			return true
		case v4[0] == 172 && v4[1] >= 16 && v4[1] <= 31:
			return true
		case v4[0] == 192 && v4[1] == 168:
			return true
		case v4[0] == 192 && v4[1] == 0 && v4[2] == 0:
			return true
		case v4[0] == 198 && (v4[1] == 18 || v4[1] == 19):
			return true
		case v4[0] >= 224:
			return true
		}
		return false
	}
	return ip.IsLoopback() || ip.IsUnspecified() || ip.IsPrivate() ||
		ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsMulticast()
}
