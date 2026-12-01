// SPDX-License-Identifier: Apache-2.0

package adapter

import (
	"fmt"
	"slices"
	"strings"
)

type diffOpKind uint8

const (
	diffEqual diffOpKind = iota
	diffDelete
	diffInsert
)

type diffOp struct {
	kind    diffOpKind
	line    string
	oldLine int // 1-based line number in old file (or line before insert)
	newLine int // 1-based line number in new file (or line before delete)
}

// UnifiedDiff produces a deterministic unified diff between before and after for path.
// It returns an empty string when before and after are identical.
func UnifiedDiff(path, before, after string) string {
	if before == after {
		return ""
	}

	cleanPath := strings.TrimPrefix(strings.TrimSpace(path), "/")
	if cleanPath == "" {
		cleanPath = "file"
	}

	oldLines := splitDiffLines(before)
	newLines := splitDiffLines(after)
	if slices.Equal(oldLines, newLines) {
		oldLines = strings.Split(before, "\n")
		newLines = strings.Split(after, "\n")
	}

	ops := computeLineDiff(oldLines, newLines)
	hunks := buildHunks(ops, 3)
	if len(hunks) == 0 {
		return ""
	}

	var b strings.Builder
	fmt.Fprintf(&b, "--- a/%s\n", cleanPath)
	fmt.Fprintf(&b, "+++ b/%s\n", cleanPath)

	for _, h := range hunks {
		fmt.Fprintf(&b, "@@ -%d,%d +%d,%d @@\n", h.oldStart, h.oldCount, h.newStart, h.newCount)
		for _, op := range h.ops {
			switch op.kind {
			case diffEqual:
				b.WriteByte(' ')
			case diffDelete:
				b.WriteByte('-')
			case diffInsert:
				b.WriteByte('+')
			}
			b.WriteString(op.line)
			b.WriteByte('\n')
		}
	}

	return b.String()
}

func splitDiffLines(s string) []string {
	if s == "" {
		return nil
	}
	trimmed := strings.TrimSuffix(s, "\n")
	return strings.Split(trimmed, "\n")
}

func computeLineDiff(oldLines, newLines []string) []diffOp {
	m := len(oldLines)
	n := len(newLines)

	dp := make([][]int, m+1)
	for i := range dp {
		dp[i] = make([]int, n+1)
	}
	for i := m - 1; i >= 0; i-- {
		for j := n - 1; j >= 0; j-- {
			if oldLines[i] == newLines[j] {
				dp[i][j] = dp[i+1][j+1] + 1
			} else if dp[i+1][j] >= dp[i][j+1] {
				dp[i][j] = dp[i+1][j]
			} else {
				dp[i][j] = dp[i][j+1]
			}
		}
	}

	ops := make([]diffOp, 0, m+n)
	i, j := 0, 0
	for i < m || j < n {
		switch {
		case i < m && j < n && oldLines[i] == newLines[j]:
			ops = append(ops, diffOp{
				kind:    diffEqual,
				line:    oldLines[i],
				oldLine: i + 1,
				newLine: j + 1,
			})
			i++
			j++
		case i < m && (j == n || dp[i+1][j] >= dp[i][j+1]):
			ops = append(ops, diffOp{
				kind:    diffDelete,
				line:    oldLines[i],
				oldLine: i + 1,
				newLine: j,
			})
			i++
		default:
			ops = append(ops, diffOp{
				kind:    diffInsert,
				line:    newLines[j],
				oldLine: i,
				newLine: j + 1,
			})
			j++
		}
	}
	return ops
}

type diffHunk struct {
	oldStart int
	oldCount int
	newStart int
	newCount int
	ops      []diffOp
}

func buildHunks(ops []diffOp, context int) []diffHunk {
	var changeRanges [][2]int
	for idx, op := range ops {
		if op.kind == diffEqual {
			continue
		}
		start := max(0, idx-context)
		end := min(len(ops), idx+context+1)
		if len(changeRanges) > 0 && start <= changeRanges[len(changeRanges)-1][1] {
			changeRanges[len(changeRanges)-1][1] = end
		} else {
			changeRanges = append(changeRanges, [2]int{start, end})
		}
	}

	hunks := make([]diffHunk, 0, len(changeRanges))
	for _, r := range changeRanges {
		slice := ops[r[0]:r[1]]
		var oldStart, oldCount, newStart, newCount int
		for _, op := range slice {
			switch op.kind {
			case diffEqual:
				if oldStart == 0 {
					oldStart = op.oldLine
				}
				if newStart == 0 {
					newStart = op.newLine
				}
				oldCount++
				newCount++
			case diffDelete:
				if oldStart == 0 {
					oldStart = op.oldLine
				}
				if newStart == 0 {
					newStart = op.newLine
				}
				oldCount++
			case diffInsert:
				if oldStart == 0 {
					oldStart = op.oldLine
				}
				if newStart == 0 {
					newStart = op.newLine
				}
				newCount++
			}
		}
		hunks = append(hunks, diffHunk{
			oldStart: oldStart,
			oldCount: oldCount,
			newStart: newStart,
			newCount: newCount,
			ops:      slice,
		})
	}
	return hunks
}
