// SPDX-License-Identifier: Apache-2.0

package discover

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"unicode"

	"github.com/omarharoun/cagility/internal/model"
)

// DefaultTargetPort is the TCP port assumed when a target specification omits an explicit port.
const DefaultTargetPort = 443

// ParseTargetSpec parses a single CLI target specification of the form host or host:port
// (including bracketed IPv6 literals such as [::1]:8443) into a model.Target.
// When port is omitted, DefaultTargetPort (443) is used. SNI is set to the parsed host.
func ParseTargetSpec(raw string) (model.Target, error) {
	spec := strings.TrimSpace(raw)
	if spec == "" {
		return model.Target{}, errors.New("target must not be empty; expected host or host:port")
	}

	if strings.Contains(spec, "://") {
		return model.Target{}, fmt.Errorf("invalid target %q: URL schemes are not supported; pass host or host:port (for example, example.com or example.com:8443)", raw)
	}
	if strings.ContainsAny(spec, "/?#@") {
		return model.Target{}, fmt.Errorf("invalid target %q: paths, queries, fragments, and userinfo are not supported; expected host or host:port", raw)
	}
	if strings.IndexFunc(spec, unicode.IsSpace) >= 0 {
		return model.Target{}, fmt.Errorf("invalid target %q: whitespace is not allowed in host or host:port", raw)
	}

	host, port, err := splitTargetHostPort(spec, raw)
	if err != nil {
		return model.Target{}, err
	}

	return model.Target{
		Host: host,
		Port: port,
		SNI:  host,
	}, nil
}

// ParseTargetArgs parses positional CLI target arguments into a slice of model.Target values.
func ParseTargetArgs(args []string) ([]model.Target, error) {
	if len(args) == 0 {
		return []model.Target{}, nil
	}

	targets := make([]model.Target, 0, len(args))
	for _, arg := range args {
		t, err := ParseTargetSpec(arg)
		if err != nil {
			return nil, err
		}
		targets = append(targets, t)
	}
	return targets, nil
}

// FromReader reads targets from r, auto-detecting either a YAML targets list
// (matching FromFile's schema) or plain newline-delimited host[:port] lines
// (ignoring blank lines and '#' comment lines).
func FromReader(r io.Reader) ([]model.Target, error) {
	if r == nil {
		return nil, errors.New("targets reader must not be nil")
	}
	data, err := io.ReadAll(r)
	if err != nil {
		return nil, fmt.Errorf("read targets from input: %w", err)
	}

	if looksLikeYAMLTargets(data) {
		targets, err := ParseTargets(data)
		if err != nil {
			return nil, fmt.Errorf("validate YAML targets input: %w", err)
		}
		return targets, nil
	}

	return parsePlainTextTargets(data)
}

func splitTargetHostPort(spec, raw string) (string, int, error) {
	if strings.HasPrefix(spec, "[") {
		if strings.HasSuffix(spec, "]") {
			host := spec[1 : len(spec)-1]
			addr, err := netip.ParseAddr(host)
			if err != nil || !addr.Is6() {
				return "", 0, fmt.Errorf("invalid target %q: bracketed host must be a valid IPv6 literal", raw)
			}
			return host, DefaultTargetPort, nil
		}

		host, portStr, err := net.SplitHostPort(spec)
		if err != nil {
			return "", 0, fmt.Errorf("invalid target %q: expected [ipv6]:port (%w)", raw, err)
		}
		addr, err := netip.ParseAddr(host)
		if err != nil || !addr.Is6() {
			return "", 0, fmt.Errorf("invalid target %q: bracketed host must be a valid IPv6 literal", raw)
		}
		port, err := parseTargetPortString(portStr, raw)
		if err != nil {
			return "", 0, err
		}
		return host, port, nil
	}

	if strings.ContainsAny(spec, "[]") {
		return "", 0, fmt.Errorf("invalid target %q: unexpected brackets; use [ipv6]:port for IPv6 addresses", raw)
	}

	colonCount := strings.Count(spec, ":")
	switch colonCount {
	case 0:
		return spec, DefaultTargetPort, nil
	case 1:
		host, portStr, err := net.SplitHostPort(spec)
		if err != nil {
			return "", 0, fmt.Errorf("invalid target %q: expected host:port (%w)", raw, err)
		}
		if host == "" {
			return "", 0, fmt.Errorf("invalid target %q: host must not be empty", raw)
		}
		port, err := parseTargetPortString(portStr, raw)
		if err != nil {
			return "", 0, err
		}
		return host, port, nil
	default:
		// Bare IPv6 literal without port (for example "::1" or "2001:db8::1").
		if addr, err := netip.ParseAddr(spec); err == nil && addr.Is6() {
			return spec, DefaultTargetPort, nil
		}
		return "", 0, fmt.Errorf("invalid target %q: wrap IPv6 addresses with a port in brackets (for example, [::1]:8443)", raw)
	}
}

func parseTargetPortString(portStr, raw string) (int, error) {
	if portStr == "" {
		return 0, fmt.Errorf("invalid target %q: port must not be empty", raw)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port <= 0 || port > 65535 {
		return 0, fmt.Errorf("invalid target %q: port must be an integer between 1 and 65535", raw)
	}
	return port, nil
}

func looksLikeYAMLTargets(data []byte) bool {
	scanner := bufio.NewScanner(bytes.NewReader(data))
	for scanner.Scan() {
		trimmed := strings.TrimSpace(scanner.Text())
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		if trimmed == "---" || strings.HasPrefix(trimmed, "--- ") {
			return true
		}
		if trimmed == "-" || strings.HasPrefix(trimmed, "- ") {
			return true
		}
		if trimmed == "[]" {
			return true
		}
		if strings.HasPrefix(trimmed, "[") {
			rest := strings.TrimSpace(trimmed[1:])
			if strings.HasPrefix(rest, "{") {
				return true
			}
		}
		return false
	}
	return false
}

func parsePlainTextTargets(data []byte) ([]model.Target, error) {
	var (
		targets []model.Target
		errs    []FieldError
		lineNum int
	)

	scanner := bufio.NewScanner(bytes.NewReader(data))
	for scanner.Scan() {
		lineNum++
		trimmed := strings.TrimSpace(scanner.Text())
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		t, err := ParseTargetSpec(trimmed)
		if err != nil {
			errs = append(errs, FieldError{
				Line:    lineNum,
				Message: err.Error(),
			})
			continue
		}
		targets = append(targets, t)
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("scan targets input: %w", err)
	}
	if len(errs) > 0 {
		return nil, &ValidationError{Errors: errs}
	}
	if len(targets) == 0 {
		return nil, &ValidationError{
			Errors: []FieldError{{
				Line:    1,
				Message: "no targets found in input",
			}},
		}
	}
	return targets, nil
}
