// Copyright (c) 2026 erik <erik@erik.xyz> — https://erik.xyz

package httpval

import (
	"errors"
	"net"
	"strings"
	"time"

	"github.com/erikwang2013/security-go"
	"github.com/erikwang2013/security-go/storage"
)

// IPBlacklist detects and blocks IPs that exceed an attack threshold.
type IPBlacklist struct {
	Storage     storage.Backend
	Threshold   int
	Window      time.Duration
	BanDuration time.Duration
}

// NewIPBlacklist creates an IPBlacklist detector. Defaults: Threshold=5,
// Window=60s, BanDuration=15min.
func NewIPBlacklist(s storage.Backend) *IPBlacklist {
	return &IPBlacklist{
		Storage:     s,
		Threshold:   5,
		Window:      60 * time.Second,
		BanDuration: 15 * time.Minute,
	}
}

// Name returns the detector name.
func (b *IPBlacklist) Name() string {
	return "ip_blacklist"
}

// Detect checks whether the given IP is currently blocked.
func (b *IPBlacklist) Detect(input string) *security.Result {
	if b.Storage == nil {
		return &security.Result{Name: b.Name(), Detected: false}
	}
	ip := normalizeIP(input)
	blocked, err := b.Storage.IsBlocked(ip)
	if err != nil {
		return &security.Result{Name: b.Name(), Detected: false}
	}
	if blocked {
		return &security.Result{
			Name:     b.Name(),
			Detected: true,
			Message:  "IP is blocked: " + input,
			Severity: security.SeverityHigh,
		}
	}
	return &security.Result{Name: b.Name(), Detected: false}
}

// RecordAttack increments the attack counter for the given IP. If the
// threshold is reached within the window, the IP is blocked and returns true.
func (b *IPBlacklist) RecordAttack(ip string) (bool, error) {
	if b.Storage == nil {
		return false, errors.New("httpval: no storage")
	}
	ip = normalizeIP(ip)
	count, err := b.Storage.Incr(ip, b.Window)
	if err != nil {
		return false, err
	}
	if count >= b.Threshold {
		if err := b.Storage.Block(ip, b.BanDuration); err != nil {
			return false, err
		}
		return true, nil
	}
	return false, nil
}

// normalizeIP canonicalizes textual IP forms (IPv6 case/compression,
// IPv4-mapped IPv6) so the same address cannot dodge a ban by spelling.
func normalizeIP(ip string) string {
	if parsed := net.ParseIP(strings.TrimSpace(ip)); parsed != nil {
		return parsed.String()
	}
	return ip
}
