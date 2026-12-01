// SPDX-License-Identifier: Apache-2.0

package discover

import (
	"errors"
	"path/filepath"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/omarharoun/cagility/internal/model"
)

func TestFromFileValid(t *testing.T) {
	t.Parallel()

	got, err := FromFile(filepath.Join("..", "..", "testdata", "targets", "valid.yaml"))
	if err != nil {
		t.Fatalf("FromFile(valid.yaml) unexpected error: %v", err)
	}

	want := []model.Target{
		{
			Host:      "checkout.payments.svc",
			Port:      8443,
			SNI:       "checkout.payments.example",
			Namespace: "payments",
			Service:   "checkout",
			Labels: map[string]string{
				"tier": "1",
				"team": "core-payments",
			},
		},
		{
			Host:      "edge-gw.edge.svc",
			Port:      443,
			Namespace: "edge",
			Service:   "edge-gw",
		},
		{
			Host: "127.0.0.1",
			Port: 9443,
			SNI:  "localhost",
		},
	}

	if diff := cmp.Diff(want, got); diff != "" {
		t.Fatalf("FromFile(valid.yaml) mismatch (-want +got):\n%s", diff)
	}
}

func TestFromFileInvalidReportsAllErrorsWithLineNumbers(t *testing.T) {
	t.Parallel()

	_, err := FromFile(filepath.Join("..", "..", "testdata", "targets", "invalid.yaml"))
	if err == nil {
		t.Fatal("FromFile(invalid.yaml) expected validation error, got nil")
	}

	var valErr *ValidationError
	if !errors.As(err, &valErr) {
		t.Fatalf("expected *ValidationError, got %T: %v", err, err)
	}

	expectedChecks := []struct {
		line        int
		field       string
		msgContains string
	}{
		{line: 1, field: "host", msgContains: "missing required field"},
		{line: 3, field: "host", msgContains: "must not be empty"},
		{line: 4, field: "port", msgContains: "between 1 and 65535"},
		{line: 5, field: "host", msgContains: "non-scalar"},
		{line: 6, field: "port", msgContains: "got string"},
		{line: 8, field: "sni", msgContains: "non-scalar"},
		{line: 10, field: "labels", msgContains: "sequence"},
		{line: 11, field: "unknownField", msgContains: "unknown field"},
		{line: 12, field: "", msgContains: "must be a YAML mapping"},
		{line: 14, field: "port", msgContains: "between 1 and 65535"},
	}

	if len(valErr.Errors) != len(expectedChecks) {
		t.Fatalf("got %d validation errors, want %d:\n%s", len(valErr.Errors), len(expectedChecks), err.Error())
	}

	for i, want := range expectedChecks {
		got := valErr.Errors[i]
		if got.Line != want.line {
			t.Errorf("error[%d] line = %d, want %d (msg=%q)", i, got.Line, want.line, got.Message)
		}
		if got.Field != want.field {
			t.Errorf("error[%d] field = %q, want %q (msg=%q)", i, got.Field, want.field, got.Message)
		}
		if !strings.Contains(got.Message, want.msgContains) {
			t.Errorf("error[%d] message = %q, want substring %q", i, got.Message, want.msgContains)
		}
	}
}

func TestParseTargetsEdgeCases(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name      string
		yaml      string
		wantCount int
		wantLines []int
		wantSub   string
	}{
		{
			name:      "empty sequence",
			yaml:      "[]\n",
			wantCount: 0,
		},
		{
			name:      "empty document",
			yaml:      "\n",
			wantLines: []int{1},
			wantSub:   "empty YAML document",
		},
		{
			name:      "non-sequence root mapping",
			yaml:      "host: example.com\nport: 443\n",
			wantLines: []int{1},
			wantSub:   "expected a YAML list",
		},
		{
			name: "duplicate fields and invalid label value",
			yaml: strings.Join([]string{
				"- host: api.example",
				"  host: api2.example",
				"  port: 443",
				"  labels:",
				"    tier: 1",
				"    env: prod",
				"    env: staging",
			}, "\n"),
			wantLines: []int{2, 5, 7},
			wantSub:   "duplicate",
		},
		{
			name: "multiple documents rejected",
			yaml: strings.Join([]string{
				"- host: a.example",
				"  port: 443",
				"---",
				"- host: b.example",
				"  port: 443",
			}, "\n"),
			wantLines: []int{3},
			wantSub:   "multiple YAML documents",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			got, err := ParseTargets([]byte(tc.yaml))
			if len(tc.wantLines) == 0 {
				if err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
				if len(got) != tc.wantCount {
					t.Fatalf("got %d targets, want %d", len(got), tc.wantCount)
				}
				return
			}

			if err == nil {
				t.Fatalf("expected error, got nil")
			}
			var valErr *ValidationError
			if !errors.As(err, &valErr) {
				t.Fatalf("expected *ValidationError, got %T: %v", err, err)
			}
			var gotLines []int
			for _, fe := range valErr.Errors {
				gotLines = append(gotLines, fe.Line)
			}
			if diff := cmp.Diff(tc.wantLines, gotLines); diff != "" {
				t.Fatalf("error lines mismatch (-want +got):\n%s\nfull error:\n%v", diff, err)
			}
			if tc.wantSub != "" && !strings.Contains(err.Error(), tc.wantSub) {
				t.Fatalf("expected %q in error:\n%v", tc.wantSub, err)
			}
		})
	}
}

func TestFilterByNamespaces(t *testing.T) {
	t.Parallel()

	targets := []model.Target{
		{Host: "a.payments.svc", Port: 443, Namespace: "payments", Labels: map[string]string{"tier": "1"}},
		{Host: "b.edge.svc", Port: 443, Namespace: "edge"},
		{Host: "c.default.svc", Port: 443, Namespace: "default"},
		{Host: "external.example", Port: 443},
	}

	tests := []struct {
		name       string
		namespaces []string
		wantHosts  []string
	}{
		{
			name:       "nil allowlist keeps all",
			namespaces: nil,
			wantHosts:  []string{"a.payments.svc", "b.edge.svc", "c.default.svc", "external.example"},
		},
		{
			name:       "empty allowlist keeps all",
			namespaces: []string{"", "  "},
			wantHosts:  []string{"a.payments.svc", "b.edge.svc", "c.default.svc", "external.example"},
		},
		{
			name:       "specific namespaces filter matching only",
			namespaces: []string{"payments", " edge "},
			wantHosts:  []string{"a.payments.svc", "b.edge.svc"},
		},
		{
			name:       "non-matching namespace returns empty",
			namespaces: []string{"nonexistent"},
			wantHosts:  nil,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			got := FilterByNamespaces(targets, tc.namespaces)
			var gotHosts []string
			for _, item := range got {
				gotHosts = append(gotHosts, item.Host)
			}
			if diff := cmp.Diff(tc.wantHosts, gotHosts); diff != "" {
				t.Fatalf("FilterByNamespaces mismatch (-want +got):\n%s", diff)
			}
		})
	}
}
