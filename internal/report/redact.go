// SPDX-License-Identifier: Apache-2.0

package report

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"maps"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/omarharoun/cagility/internal/model"
)

const defaultSaltBytes = 32

// Redactor deterministically replaces hostnames and service names with salted SHA-256 pseudonyms.
type Redactor struct {
	salt []byte
}

// NewRedactor constructs a Redactor using salt. When salt is empty, 32 random bytes are read from crypto/rand.
func NewRedactor(salt []byte) (*Redactor, error) {
	if len(salt) == 0 {
		buf := make([]byte, defaultSaltBytes)
		if _, err := rand.Read(buf); err != nil {
			return nil, fmt.Errorf("generate redaction salt: %w", err)
		}
		return &Redactor{salt: buf}, nil
	}
	return &Redactor{salt: slices.Clone(salt)}, nil
}

// Pseudonym returns a deterministic salted SHA-256 pseudonym of the form "redacted-<12hex>".
// Empty values are returned unchanged.
func (r *Redactor) Pseudonym(value string) string {
	trimmed := strings.TrimSpace(value)
	if trimmed == "" {
		return ""
	}
	h := sha256.New()
	_, _ = h.Write(r.salt)
	_, _ = h.Write([]byte{':'})
	_, _ = h.Write([]byte(strings.ToLower(trimmed)))
	sum := h.Sum(nil)
	return "redacted-" + hex.EncodeToString(sum[:6])
}

// RedactTarget returns a copy of t with Host, SNI, and Service replaced by deterministic pseudonyms.
// Port, Namespace, and Labels are preserved.
func (r *Redactor) RedactTarget(t model.Target) model.Target {
	out := t
	out.Host = r.Pseudonym(t.Host)
	out.SNI = r.Pseudonym(t.SNI)
	out.Service = r.Pseudonym(t.Service)
	if t.Labels != nil {
		out.Labels = maps.Clone(t.Labels)
	}
	return out
}

// RedactObservations returns a deep copy of obs with hostnames redacted in Target fields and Error strings.
func (r *Redactor) RedactObservations(obs []model.Observation) []model.Observation {
	out := make([]model.Observation, len(obs))
	for i, o := range obs {
		redacted := o
		redacted.Target = r.RedactTarget(o.Target)
		if o.NegotiatedGroup != nil {
			g := *o.NegotiatedGroup
			redacted.NegotiatedGroup = &g
		}
		if o.Flags != nil {
			redacted.Flags = slices.Clone(o.Flags)
		}
		if o.Error != "" {
			redacted.Error = r.redactText(o.Error, targetTokens(o.Target))
		}
		out[i] = redacted
	}
	return out
}

// RedactFindings returns a copy of findings with any hostnames from obs redacted in Reason and RemediationRef.
func (r *Redactor) RedactFindings(findings []model.Finding, obs []model.Observation) []model.Finding {
	byObsID := make(map[string][]string, len(obs))
	allTokensSet := make(map[string]struct{})
	for _, o := range obs {
		toks := targetTokens(o.Target)
		byObsID[o.ID] = toks
		for _, tok := range toks {
			allTokensSet[tok] = struct{}{}
		}
	}
	allTokens := sortedUniqueTokens(allTokensSet)

	out := make([]model.Finding, len(findings))
	for i, f := range findings {
		redacted := f
		toks := byObsID[f.ObservationID]
		if len(toks) == 0 {
			toks = allTokens
		}
		if f.Reason != "" {
			redacted.Reason = r.redactText(f.Reason, toks)
		}
		if f.RemediationRef != "" {
			redacted.RemediationRef = r.redactText(f.RemediationRef, toks)
		}
		out[i] = redacted
	}
	return out
}

// RedactObservations redacts hostnames in obs using the provided salt (or a random salt when empty).
func RedactObservations(obs []model.Observation, salt []byte) ([]model.Observation, error) {
	r, err := NewRedactor(salt)
	if err != nil {
		return nil, err
	}
	return r.RedactObservations(obs), nil
}

// RedactFindings redacts hostnames in findings using the provided salt (or a random salt when empty).
func RedactFindings(findings []model.Finding, obs []model.Observation, salt []byte) ([]model.Finding, error) {
	r, err := NewRedactor(salt)
	if err != nil {
		return nil, err
	}
	return r.RedactFindings(findings, obs), nil
}

func targetTokens(t model.Target) []string {
	set := make(map[string]struct{}, 3)
	for _, v := range []string{t.Host, t.SNI, t.Service} {
		trimmed := strings.TrimSpace(v)
		if trimmed != "" {
			set[trimmed] = struct{}{}
		}
	}
	return sortedUniqueTokens(set)
}

func sortedUniqueTokens(set map[string]struct{}) []string {
	toks := make([]string, 0, len(set))
	for tok := range set {
		toks = append(toks, tok)
	}
	// Longest tokens first so full FQDNs match before shorter service prefixes.
	slices.SortFunc(toks, func(a, b string) int {
		if len(a) != len(b) {
			return len(b) - len(a)
		}
		return strings.Compare(a, b)
	})
	return toks
}

func (r *Redactor) redactText(text string, tokens []string) string {
	if text == "" || len(tokens) == 0 {
		return text
	}
	type replacement struct {
		token string
		value string
	}
	reps := make([]replacement, len(tokens))
	for i, tok := range tokens {
		reps[i] = replacement{
			token: tok,
			value: r.Pseudonym(tok),
		}
	}

	var b strings.Builder
	b.Grow(len(text))
	for i := 0; i < len(text); {
		matched := false
		for _, rep := range reps {
			n := len(rep.token)
			if i+n <= len(text) && strings.EqualFold(text[i:i+n], rep.token) && hasTokenBoundaries(text, i, i+n) {
				b.WriteString(rep.value)
				i += n
				matched = true
				break
			}
		}
		if !matched {
			b.WriteByte(text[i])
			i++
		}
	}
	return b.String()
}

func hasTokenBoundaries(s string, start, end int) bool {
	if start > 0 {
		prev, _ := utf8.DecodeLastRuneInString(s[:start])
		if isTokenChar(prev) {
			return false
		}
	}
	if end < len(s) {
		next, _ := utf8.DecodeRuneInString(s[end:])
		if isTokenChar(next) {
			return false
		}
	}
	return true
}

func isTokenChar(r rune) bool {
	return unicode.IsLetter(r) || unicode.IsDigit(r) || r == '-' || r == '_'
}
