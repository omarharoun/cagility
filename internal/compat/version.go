// SPDX-License-Identifier: Apache-2.0

package compat

import (
	"fmt"
	"strconv"
	"strings"
)

// Version represents a parsed semantic or Go toolchain version.
type Version struct {
	Major int
	Minor int
	Patch int
	Pre   string
}

// String formats the version in canonical major.minor.patch[-pre] form.
func (v Version) String() string {
	base := fmt.Sprintf("%d.%d.%d", v.Major, v.Minor, v.Patch)
	if v.Pre != "" {
		return base + "-" + v.Pre
	}
	return base
}

// ParseVersion parses semantic versions ("v1.24.0", "3.5.0", "1.25") and Go toolchain versions
// ("go1.27.4", "go1.24", "go1.24rc1").
func ParseVersion(raw string) (Version, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return Version{}, fmt.Errorf("empty version")
	}

	if idx := strings.IndexByte(s, '+'); idx >= 0 {
		s = s[:idx]
		if s == "" {
			return Version{}, fmt.Errorf("invalid version %q", raw)
		}
	}

	switch {
	case len(s) > 2 && strings.EqualFold(s[:2], "go") && isASCIIDigit(s[2]):
		s = s[2:]
	case len(s) > 1 && (s[0] == 'v' || s[0] == 'V') && isASCIIDigit(s[1]):
		s = s[1:]
	}

	var pre string
	if idx := strings.IndexByte(s, '-'); idx >= 0 {
		pre = s[idx+1:]
		s = s[:idx]
		if pre == "" || s == "" {
			return Version{}, fmt.Errorf("invalid prerelease in version %q", raw)
		}
	}

	parts := strings.Split(s, ".")
	if len(parts) < 2 || len(parts) > 3 {
		return Version{}, fmt.Errorf("version %q must have major.minor[.patch]", raw)
	}

	major, err := parseStrictUint(parts[0])
	if err != nil {
		return Version{}, fmt.Errorf("invalid major version in %q: %w", raw, err)
	}

	var minor int
	var patch int
	if len(parts) == 2 {
		mVal, inlinePre, splitErr := splitInlinePre(parts[1])
		if splitErr != nil {
			return Version{}, fmt.Errorf("invalid minor version in %q: %w", raw, splitErr)
		}
		if inlinePre != "" {
			if pre != "" {
				return Version{}, fmt.Errorf("invalid version %q", raw)
			}
			pre = inlinePre
		}
		minor = mVal
	} else {
		minor, err = parseStrictUint(parts[1])
		if err != nil {
			return Version{}, fmt.Errorf("invalid minor version in %q: %w", raw, err)
		}
		pVal, inlinePre, splitErr := splitInlinePre(parts[2])
		if splitErr != nil {
			return Version{}, fmt.Errorf("invalid patch version in %q: %w", raw, splitErr)
		}
		if inlinePre != "" {
			if pre != "" {
				return Version{}, fmt.Errorf("invalid version %q", raw)
			}
			pre = inlinePre
		}
		patch = pVal
	}

	return Version{
		Major: major,
		Minor: minor,
		Patch: patch,
		Pre:   pre,
	}, nil
}

// Compare compares two Versions using SemVer 2.0.0 ordering.
// It returns -1 if a < b, 0 if a == b, and +1 if a > b.
func Compare(a, b Version) int {
	if a.Major != b.Major {
		return cmpInt(a.Major, b.Major)
	}
	if a.Minor != b.Minor {
		return cmpInt(a.Minor, b.Minor)
	}
	if a.Patch != b.Patch {
		return cmpInt(a.Patch, b.Patch)
	}
	if a.Pre == b.Pre {
		return 0
	}
	if a.Pre == "" {
		return 1
	}
	if b.Pre == "" {
		return -1
	}
	return comparePre(a.Pre, b.Pre)
}

type constraintOp string

const (
	opGE constraintOp = ">="
	opLE constraintOp = "<="
	opNE constraintOp = "!="
	opGT constraintOp = ">"
	opLT constraintOp = "<"
	opEQ constraintOp = "="
)

type constraintClause struct {
	op  constraintOp
	ver Version
}

type constraint struct {
	raw     string
	clauses []constraintClause
}

func parseConstraint(raw string) (constraint, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return constraint{}, fmt.Errorf("empty version constraint")
	}

	parts := strings.Split(trimmed, ",")
	clauses := make([]constraintClause, 0, len(parts))
	for _, p := range parts {
		token := strings.TrimSpace(p)
		if token == "" {
			return constraint{}, fmt.Errorf("empty clause in constraint %q", raw)
		}
		clause, err := parseClause(token)
		if err != nil {
			return constraint{}, fmt.Errorf("invalid constraint %q: %w", raw, err)
		}
		clauses = append(clauses, clause)
	}

	return constraint{raw: trimmed, clauses: clauses}, nil
}

func parseClause(token string) (constraintClause, error) {
	ops := []constraintOp{opGE, opLE, opNE, opGT, opLT, opEQ}
	for _, op := range ops {
		if strings.HasPrefix(token, string(op)) {
			verStr := strings.TrimSpace(token[len(op):])
			ver, err := ParseVersion(verStr)
			if err != nil {
				return constraintClause{}, err
			}
			return constraintClause{op: op, ver: ver}, nil
		}
	}
	ver, err := ParseVersion(token)
	if err != nil {
		return constraintClause{}, err
	}
	return constraintClause{op: opEQ, ver: ver}, nil
}

func (c constraint) matches(v Version) bool {
	for _, cl := range c.clauses {
		cmp := Compare(v, cl.ver)
		switch cl.op {
		case opGE:
			if cmp < 0 {
				return false
			}
		case opLE:
			if cmp > 0 {
				return false
			}
		case opGT:
			if cmp <= 0 {
				return false
			}
		case opLT:
			if cmp >= 0 {
				return false
			}
		case opEQ:
			if cmp != 0 {
				return false
			}
		case opNE:
			if cmp == 0 {
				return false
			}
		}
	}
	return true
}

func isASCIIDigit(b byte) bool {
	return b >= '0' && b <= '9'
}

func parseStrictUint(s string) (int, error) {
	if s == "" {
		return 0, fmt.Errorf("empty numeric component")
	}
	for i := 0; i < len(s); i++ {
		if !isASCIIDigit(s[i]) {
			return 0, fmt.Errorf("non-digit character in %q", s)
		}
	}
	v, err := strconv.Atoi(s)
	if err != nil {
		return 0, err
	}
	return v, nil
}

func splitInlinePre(s string) (int, string, error) {
	if s == "" {
		return 0, "", fmt.Errorf("empty numeric component")
	}
	idx := 0
	for idx < len(s) && isASCIIDigit(s[idx]) {
		idx++
	}
	if idx == 0 {
		return 0, "", fmt.Errorf("missing numeric prefix in %q", s)
	}
	num, err := strconv.Atoi(s[:idx])
	if err != nil {
		return 0, "", err
	}
	if idx == len(s) {
		return num, "", nil
	}
	suffix := s[idx:]
	// Allow Go-style prerelease identifiers (alpha, beta, rc) directly attached to minor/patch.
	lower := strings.ToLower(suffix)
	if !strings.HasPrefix(lower, "alpha") && !strings.HasPrefix(lower, "beta") && !strings.HasPrefix(lower, "rc") {
		return 0, "", fmt.Errorf("unexpected suffix %q in %q", suffix, s)
	}
	return num, suffix, nil
}

func comparePre(a, b string) int {
	aParts := strings.Split(a, ".")
	bParts := strings.Split(b, ".")
	limit := min(len(aParts), len(bParts))
	for i := 0; i < limit; i++ {
		ap, bp := aParts[i], bParts[i]
		if ap == bp {
			continue
		}
		ai, aErr := parseStrictUint(ap)
		bi, bErr := parseStrictUint(bp)
		switch {
		case aErr == nil && bErr == nil:
			return cmpInt(ai, bi)
		case aErr == nil && bErr != nil:
			return -1
		case aErr != nil && bErr == nil:
			return 1
		default:
			if ap < bp {
				return -1
			}
			return 1
		}
	}
	return cmpInt(len(aParts), len(bParts))
}

func cmpInt(a, b int) int {
	if a < b {
		return -1
	}
	if a > b {
		return 1
	}
	return 0
}
