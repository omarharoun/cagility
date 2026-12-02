// SPDX-License-Identifier: Apache-2.0

package discover_test

import (
	"errors"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/omarharoun/cagility/internal/discover"
	"github.com/omarharoun/cagility/internal/model"
)

func TestParseTargetSpec(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		input   string
		want    model.Target
		wantErr string
	}{
		{
			name:  "hostname defaults to port 443",
			input: "example.com",
			want: model.Target{
				Host: "example.com",
				Port: 443,
				SNI:  "example.com",
			},
		},
		{
			name:  "hostname with explicit port",
			input: "api.example.com:8443",
			want: model.Target{
				Host: "api.example.com",
				Port: 8443,
				SNI:  "api.example.com",
			},
		},
		{
			name:  "surrounding whitespace trimmed",
			input: "  edge.example.com:9443  ",
			want: model.Target{
				Host: "edge.example.com",
				Port: 9443,
				SNI:  "edge.example.com",
			},
		},
		{
			name:  "ipv4 with port",
			input: "127.0.0.1:8443",
			want: model.Target{
				Host: "127.0.0.1",
				Port: 8443,
				SNI:  "127.0.0.1",
			},
		},
		{
			name:  "ipv4 defaults to port 443",
			input: "127.0.0.1",
			want: model.Target{
				Host: "127.0.0.1",
				Port: 443,
				SNI:  "127.0.0.1",
			},
		},
		{
			name:  "bracketed ipv6 with port",
			input: "[::1]:8443",
			want: model.Target{
				Host: "::1",
				Port: 8443,
				SNI:  "::1",
			},
		},
		{
			name:  "bracketed ipv6 without port",
			input: "[2001:db8::1]",
			want: model.Target{
				Host: "2001:db8::1",
				Port: 443,
				SNI:  "2001:db8::1",
			},
		},
		{
			name:  "bare ipv6 without port",
			input: "::1",
			want: model.Target{
				Host: "::1",
				Port: 443,
				SNI:  "::1",
			},
		},
		{
			name:    "empty string rejected",
			input:   "   ",
			wantErr: "must not be empty",
		},
		{
			name:    "https scheme rejected with helpful message",
			input:   "https://example.com",
			wantErr: "URL schemes are not supported",
		},
		{
			name:    "http scheme with port rejected",
			input:   "http://example.com:8443",
			wantErr: "URL schemes are not supported",
		},
		{
			name:    "path rejected",
			input:   "example.com/healthz",
			wantErr: "paths, queries, fragments, and userinfo",
		},
		{
			name:    "query rejected",
			input:   "example.com?foo=bar",
			wantErr: "paths, queries, fragments, and userinfo",
		},
		{
			name:    "fragment rejected",
			input:   "example.com#section",
			wantErr: "paths, queries, fragments, and userinfo",
		},
		{
			name:    "missing host rejected",
			input:   ":8443",
			wantErr: "host must not be empty",
		},
		{
			name:    "empty port rejected",
			input:   "example.com:",
			wantErr: "port must not be empty",
		},
		{
			name:    "non-numeric port rejected",
			input:   "example.com:https",
			wantErr: "port must be an integer between 1 and 65535",
		},
		{
			name:    "port zero rejected",
			input:   "example.com:0",
			wantErr: "port must be an integer between 1 and 65535",
		},
		{
			name:    "port above 65535 rejected",
			input:   "example.com:70000",
			wantErr: "port must be an integer between 1 and 65535",
		},
		{
			name:    "invalid bracketed ipv6 rejected",
			input:   "[example.com]:8443",
			wantErr: "valid IPv6 literal",
		},
		{
			name:    "unbracketed ipv6 with trailing port rejected",
			// Not a valid IPv6 literal (group "99999" exceeds 4 hex digits), so the
			// parser must reject it. "2001:db8::1:8443:9999" would be a valid bare address.
			input:   "2001:db8::1:8443:99999",
			wantErr: "wrap IPv6 addresses",
		},
		{
			name:    "internal whitespace rejected",
			input:   "example.com 8443",
			wantErr: "whitespace is not allowed",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got, err := discover.ParseTargetSpec(tc.input)
			if tc.wantErr != "" {
				if err == nil {
					t.Fatalf("ParseTargetSpec(%q) = %+v, want error containing %q", tc.input, got, tc.wantErr)
				}
				if !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("ParseTargetSpec(%q) error = %q, want substring %q", tc.input, err.Error(), tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("ParseTargetSpec(%q) unexpected error: %v", tc.input, err)
			}
			if diff := cmp.Diff(tc.want, got); diff != "" {
				t.Errorf("ParseTargetSpec(%q) mismatch (-want +got):\n%s", tc.input, diff)
			}
		})
	}
}

func TestParseTargetArgs(t *testing.T) {
	t.Parallel()

	got, err := discover.ParseTargetArgs([]string{"example.com", "api.example.com:8443", "[::1]:9443"})
	if err != nil {
		t.Fatalf("ParseTargetArgs: %v", err)
	}
	want := []model.Target{
		{Host: "example.com", Port: 443, SNI: "example.com"},
		{Host: "api.example.com", Port: 8443, SNI: "api.example.com"},
		{Host: "::1", Port: 9443, SNI: "::1"},
	}
	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("ParseTargetArgs mismatch (-want +got):\n%s", diff)
	}
}

func TestFromReaderAutoDetect(t *testing.T) {
	t.Parallel()

	t.Run("plain newline-delimited host:port with comments and blank lines", func(t *testing.T) {
		t.Parallel()
		input := strings.Join([]string{
			"# comment header",
			"",
			"example.com",
			"  api.example.com:8443  ",
			"# ipv6 endpoint",
			"[::1]:9443",
			"",
		}, "\n")

		got, err := discover.FromReader(strings.NewReader(input))
		if err != nil {
			t.Fatalf("FromReader(plain): %v", err)
		}
		want := []model.Target{
			{Host: "example.com", Port: 443, SNI: "example.com"},
			{Host: "api.example.com", Port: 8443, SNI: "api.example.com"},
			{Host: "::1", Port: 9443, SNI: "::1"},
		}
		if diff := cmp.Diff(want, got); diff != "" {
			t.Errorf("FromReader(plain) mismatch (-want +got):\n%s", diff)
		}
	})

	t.Run("YAML target list schema", func(t *testing.T) {
		t.Parallel()
		input := `# yaml targets via stdin
- host: payments.internal.example
  port: 8443
  sni: payments.internal.example
  namespace: payments
  service: payments-api
- host: edge.example.com
  port: 443
`
		got, err := discover.FromReader(strings.NewReader(input))
		if err != nil {
			t.Fatalf("FromReader(yaml): %v", err)
		}
		want := []model.Target{
			{
				Host:      "payments.internal.example",
				Port:      8443,
				SNI:       "payments.internal.example",
				Namespace: "payments",
				Service:   "payments-api",
			},
			{
				Host: "edge.example.com",
				Port: 443,
			},
		}
		if diff := cmp.Diff(want, got); diff != "" {
			t.Errorf("FromReader(yaml) mismatch (-want +got):\n%s", diff)
		}
	})

	t.Run("YAML flow sequence", func(t *testing.T) {
		t.Parallel()
		input := `[{host: api.example.com, port: 443}]`
		got, err := discover.FromReader(strings.NewReader(input))
		if err != nil {
			t.Fatalf("FromReader(yaml flow): %v", err)
		}
		want := []model.Target{{Host: "api.example.com", Port: 443}}
		if diff := cmp.Diff(want, got); diff != "" {
			t.Errorf("FromReader(yaml flow) mismatch (-want +got):\n%s", diff)
		}
	})

	t.Run("plain text collects line errors", func(t *testing.T) {
		t.Parallel()
		input := "example.com\nhttps://bad.example.com\napi.example.com:99999\n"
		_, err := discover.FromReader(strings.NewReader(input))
		if err == nil {
			t.Fatalf("expected error for invalid plain-text lines")
		}
		var verr *discover.ValidationError
		if !errors.As(err, &verr) {
			t.Fatalf("expected *discover.ValidationError, got %T: %v", err, err)
		}
		if len(verr.Errors) != 2 {
			t.Fatalf("expected 2 field errors, got %d: %v", len(verr.Errors), verr)
		}
		if verr.Errors[0].Line != 2 || verr.Errors[1].Line != 3 {
			t.Errorf("unexpected error line numbers: %+v", verr.Errors)
		}
	})

	t.Run("empty or comment-only input returns validation error", func(t *testing.T) {
		t.Parallel()
		_, err := discover.FromReader(strings.NewReader("# only comments\n\n"))
		if err == nil {
			t.Fatalf("expected error for empty input")
		}
	})

	t.Run("nil reader rejected", func(t *testing.T) {
		t.Parallel()
		if _, err := discover.FromReader(nil); err == nil {
			t.Fatalf("expected error for nil reader")
		}
	})
}
