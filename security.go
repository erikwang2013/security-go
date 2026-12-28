// Copyright (c) 2026 erik <erik@erik.xyz> — https://erik.xyz

package security

import (
	"net/http"
	"net/url"
	"regexp"
	"sync"
)

// Severity represents the severity level of a detection result.
type Severity int

const (
	SeverityLow Severity = iota
	SeverityMedium
	SeverityHigh
	SeverityCritical
)

// Result is the unified detection result from any detector.
type Result struct {
	Name     string
	Detected bool
	Message  string
	Severity Severity
	Details  map[string]interface{}
}

// Detector is the interface all attack detectors implement.
type Detector interface {
	Name() string
	Detect(input string) *Result
}

// Engine manages detector registration and orchestration. It is safe for
// concurrent use: Register may run while requests are being scanned.
type Engine struct {
	mu        sync.RWMutex
	detectors map[string]Detector
}

// NewEngine creates a new Engine.
func NewEngine() *Engine {
	return &Engine{detectors: make(map[string]Detector)}
}

// Register adds a detector to the engine. A later detector with the same
// Name replaces the earlier one.
func (e *Engine) Register(d Detector) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.detectors[d.Name()] = d
}

// FirstMatch returns the first pattern that matches input and its source string.
func FirstMatch(input string, patterns []*regexp.Regexp) (string, bool) {
	for _, p := range patterns {
		if p.MatchString(input) {
			return p.String(), true
		}
	}
	return "", false
}

// Detect runs a named detector against input.
func (e *Engine) Detect(name, input string) *Result {
	e.mu.RLock()
	d, ok := e.detectors[name]
	e.mu.RUnlock()
	if ok {
		return d.Detect(input)
	}
	return nil
}

// DetectAll runs all registered detectors against input. The read lock is
// held for the whole scan, so a concurrent Register waits instead of racing
// the map.
func (e *Engine) DetectAll(input string) []*Result {
	e.mu.RLock()
	defer e.mu.RUnlock()
	var results []*Result
	for _, d := range e.detectors {
		if r := d.Detect(input); r != nil && r.Detected {
			results = append(results, r)
		}
	}
	return results
}

// DetectRequest runs all registered detectors against an HTTP request.
// Each input is also scanned URL-decoded (up to three rounds): `%3Cscript%3E`
// and double-encoded `%253Cscript%253E` payloads must not bypass detection.
func (e *Engine) DetectRequest(r *http.Request) []*Result {
	var results []*Result
	for _, input := range collectRequestInputs(r) {
		results = append(results, e.DetectAll(input)...)
		dec := input
		for i := 0; i < 3; i++ {
			next, err := url.QueryUnescape(dec)
			if err != nil || next == dec {
				break
			}
			dec = next
			results = append(results, e.DetectAll(dec)...)
		}
	}
	return results
}

func collectRequestInputs(r *http.Request) []string {
	if r == nil {
		return nil
	}
	var inputs []string
	if r.URL != nil {
		inputs = append(inputs, r.URL.String())
		inputs = append(inputs, r.URL.Query().Encode())
	}
	for key, vals := range r.Header {
		for _, v := range vals {
			inputs = append(inputs, key+": "+v)
		}
	}
	for _, c := range r.Cookies() {
		inputs = append(inputs, c.Name+"="+c.Value)
	}
	return inputs
}
