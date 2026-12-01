// SPDX-License-Identifier: Apache-2.0

package prbot

import (
	"bytes"
	"fmt"
	"go/ast"
	"go/format"
	"go/parser"
	"go/token"
	"path/filepath"
	"slices"
	"strings"
)

type groupSpec struct {
	Canonical string
	GoIdent   string
	Hybrid    bool
}

var knownGroupSpecs = []groupSpec{
	{Canonical: "X25519MLKEM768", GoIdent: "X25519MLKEM768", Hybrid: true},
	{Canonical: "SecP256r1MLKEM768", GoIdent: "SecP256r1MLKEM768", Hybrid: true},
	{Canonical: "SecP384r1MLKEM1024", GoIdent: "SecP384r1MLKEM1024", Hybrid: true},
	{Canonical: "X25519", GoIdent: "X25519", Hybrid: false},
	{Canonical: "P-256", GoIdent: "CurveP256", Hybrid: false},
	{Canonical: "P-384", GoIdent: "CurveP384", Hybrid: false},
	{Canonical: "P-521", GoIdent: "CurveP521", Hybrid: false},
}

func lookupGroupSpec(name string) (groupSpec, bool) {
	trimmed := strings.TrimSpace(name)
	if trimmed == "" {
		return groupSpec{}, false
	}
	lower := strings.ToLower(trimmed)
	lower = strings.TrimPrefix(lower, "tls.")
	for _, spec := range knownGroupSpecs {
		if strings.ToLower(spec.Canonical) == lower || strings.ToLower(spec.GoIdent) == lower {
			return spec, true
		}
	}
	return groupSpec{}, false
}

func isHybridCanonical(name string) bool {
	spec, ok := lookupGroupSpec(name)
	return ok && spec.Hybrid
}

type curveOccurrence struct {
	Line      int
	Groups    []string
	HasHybrid bool
}

type fileScanResult struct {
	Occurrences []curveOccurrence
	Groups      []string
	HasHybrid   bool
}

// tlsImportAliases inspects file.Imports for "crypto/tls".
// Returns the local package names used for crypto/tls and whether dot-import is present.
func tlsImportAliases(file *ast.File) (aliases []string, dotImported bool) {
	for _, imp := range file.Imports {
		if imp.Path == nil {
			continue
		}
		pathVal := strings.Trim(imp.Path.Value, `"`)
		if pathVal != "crypto/tls" {
			continue
		}
		if imp.Name == nil {
			aliases = append(aliases, "tls")
			continue
		}
		switch imp.Name.Name {
		case "_":
			continue
		case ".":
			dotImported = true
		default:
			aliases = append(aliases, imp.Name.Name)
		}
	}
	return aliases, dotImported
}

func isTLSCurveIDSliceType(expr ast.Expr, aliases []string, dotImported bool) (pkgAlias string, ok bool) {
	arr, isArr := expr.(*ast.ArrayType)
	if !isArr || arr.Len != nil {
		return "", false
	}
	switch elt := arr.Elt.(type) {
	case *ast.SelectorExpr:
		id, isIdent := elt.X.(*ast.Ident)
		if !isIdent || elt.Sel.Name != "CurveID" {
			return "", false
		}
		if slices.Contains(aliases, id.Name) {
			return id.Name, true
		}
	case *ast.Ident:
		if dotImported && elt.Name == "CurveID" {
			return "", true
		}
	}
	return "", false
}

func parseCurveExpr(expr ast.Expr, aliases []string, dotImported bool) (string, bool) {
	switch node := expr.(type) {
	case *ast.SelectorExpr:
		if id, ok := node.X.(*ast.Ident); ok && slices.Contains(aliases, id.Name) {
			if spec, found := lookupGroupSpec(node.Sel.Name); found {
				return spec.Canonical, true
			}
			return node.Sel.Name, false
		}
	case *ast.Ident:
		if dotImported {
			if spec, found := lookupGroupSpec(node.Name); found {
				return spec.Canonical, true
			}
			return node.Name, false
		}
	}
	var buf bytes.Buffer
	if err := format.Node(&buf, token.NewFileSet(), expr); err == nil {
		return strings.TrimSpace(buf.String()), false
	}
	return "unknown", false
}

func buildCurveExpr(spec groupSpec, pkgAlias string) ast.Expr {
	if pkgAlias == "" {
		return ast.NewIdent(spec.GoIdent)
	}
	return &ast.SelectorExpr{
		X:   ast.NewIdent(pkgAlias),
		Sel: ast.NewIdent(spec.GoIdent),
	}
}

func findCurveLiterals(file *ast.File) []curveLiteralMatch {
	aliases, dotImported := tlsImportAliases(file)
	if len(aliases) == 0 && !dotImported {
		return nil
	}

	var matches []curveLiteralMatch
	ast.Inspect(file, func(n ast.Node) bool {
		switch stmt := n.(type) {
		case *ast.KeyValueExpr:
			keyIdent, ok := stmt.Key.(*ast.Ident)
			if !ok || keyIdent.Name != "CurvePreferences" {
				return true
			}
			compLit, ok := stmt.Value.(*ast.CompositeLit)
			if !ok {
				return true
			}
			pkgAlias, isSlice := isTLSCurveIDSliceType(compLit.Type, aliases, dotImported)
			if !isSlice {
				return true
			}
			matches = append(matches, curveLiteralMatch{
				compLit:     compLit,
				pkgAlias:    pkgAlias,
				assignValue: func(replacement *ast.CompositeLit) { stmt.Value = replacement },
			})
		case *ast.AssignStmt:
			if len(stmt.Lhs) != len(stmt.Rhs) {
				return true
			}
			for i, lhs := range stmt.Lhs {
				sel, ok := lhs.(*ast.SelectorExpr)
				if !ok || sel.Sel.Name != "CurvePreferences" {
					continue
				}
				compLit, ok := stmt.Rhs[i].(*ast.CompositeLit)
				if !ok {
					continue
				}
				pkgAlias, isSlice := isTLSCurveIDSliceType(compLit.Type, aliases, dotImported)
				if !isSlice {
					continue
				}
				idx := i
				matches = append(matches, curveLiteralMatch{
					compLit:     compLit,
					pkgAlias:    pkgAlias,
					assignValue: func(replacement *ast.CompositeLit) { stmt.Rhs[idx] = replacement },
				})
			}
		}
		return true
	})

	return matches
}

type curveLiteralMatch struct {
	compLit     *ast.CompositeLit
	pkgAlias    string
	assignValue func(*ast.CompositeLit)
}

func scanGoSource(filePath string, src []byte) (fileScanResult, error) {
	if filepath.Ext(filePath) != ".go" {
		return fileScanResult{}, nil
	}
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, filePath, src, parser.ParseComments)
	if err != nil {
		return fileScanResult{}, fmt.Errorf("parse go file %q: %w", filePath, err)
	}

	aliases, dotImported := tlsImportAliases(file)
	if len(aliases) == 0 && !dotImported {
		return fileScanResult{}, nil
	}

	matches := findCurveLiterals(file)
	if len(matches) == 0 {
		return fileScanResult{}, nil
	}

	var result fileScanResult
	seenGroups := make(map[string]struct{})
	for _, m := range matches {
		pos := fset.Position(m.compLit.Pos())
		var occGroups []string
		occHybrid := false
		for _, elt := range m.compLit.Elts {
			g, _ := parseCurveExpr(elt, aliases, dotImported)
			occGroups = append(occGroups, g)
			if isHybridCanonical(g) {
				occHybrid = true
			}
			if _, ok := seenGroups[g]; !ok {
				seenGroups[g] = struct{}{}
				result.Groups = append(result.Groups, g)
			}
		}
		if occHybrid {
			result.HasHybrid = true
		}
		result.Occurrences = append(result.Occurrences, curveOccurrence{
			Line:      pos.Line,
			Groups:    occGroups,
			HasHybrid: occHybrid,
		})
	}

	return result, nil
}

// rewriteCurvePreferences rewrites hardcoded CurvePreferences slices in src to desiredSpecs.
// It preserves comments and guarantees gofmt-formatted output.
func rewriteCurvePreferences(filePath string, src []byte, desiredSpecs []groupSpec) ([]byte, bool, error) {
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, filePath, src, parser.ParseComments)
	if err != nil {
		return nil, false, fmt.Errorf("parse go file %q: %w", filePath, err)
	}

	aliases, dotImported := tlsImportAliases(file)
	if len(aliases) == 0 && !dotImported {
		return nil, false, fmt.Errorf("file %q does not import crypto/tls", filePath)
	}

	matches := findCurveLiterals(file)
	if len(matches) == 0 {
		return nil, false, fmt.Errorf("no hardcoded CurvePreferences found in %q", filePath)
	}

	wantNames := make([]string, 0, len(desiredSpecs))
	for _, spec := range desiredSpecs {
		wantNames = append(wantNames, spec.Canonical)
	}

	rewritten := false
	for _, m := range matches {
		currentNames := make([]string, 0, len(m.compLit.Elts))
		for _, elt := range m.compLit.Elts {
			g, _ := parseCurveExpr(elt, aliases, dotImported)
			currentNames = append(currentNames, g)
		}
		if slices.Equal(currentNames, wantNames) {
			continue
		}

		newElts := make([]ast.Expr, 0, len(desiredSpecs))
		for _, spec := range desiredSpecs {
			newElts = append(newElts, buildCurveExpr(spec, m.pkgAlias))
		}

		var eltType ast.Expr
		if m.pkgAlias == "" {
			eltType = ast.NewIdent("CurveID")
		} else {
			eltType = &ast.SelectorExpr{
				X:   ast.NewIdent(m.pkgAlias),
				Sel: ast.NewIdent("CurveID"),
			}
		}

		replacement := &ast.CompositeLit{
			Type: &ast.ArrayType{Elt: eltType},
			Elts: newElts,
		}
		m.assignValue(replacement)
		rewritten = true
	}

	if !rewritten {
		return slices.Clone(src), false, nil
	}

	var buf bytes.Buffer
	if err := format.Node(&buf, fset, file); err != nil {
		return nil, false, fmt.Errorf("format rewritten AST for %q: %w", filePath, err)
	}
	formatted, err := format.Source(buf.Bytes())
	if err != nil {
		return nil, false, fmt.Errorf("gofmt rewritten source for %q: %w", filePath, err)
	}
	return formatted, true, nil
}
