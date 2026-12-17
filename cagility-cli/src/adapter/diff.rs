//! Port of adapter/diff.go: LCS line diff rendered as a unified diff with 3 lines of context.

#[derive(Clone, Copy, PartialEq)]
enum Kind {
    Equal,
    Delete,
    Insert,
}

#[derive(Clone)]
struct Op<'a> {
    kind: Kind,
    line: &'a str,
    old_line: usize,
    new_line: usize,
}

pub fn unified_diff(path: &str, before: &str, after: &str) -> String {
    if before == after {
        return String::new();
    }
    let clean = path.trim().trim_start_matches('/');
    let clean = if clean.is_empty() { "file" } else { clean };
    let split = |s: &'_ str| -> Vec<String> {
        if s.is_empty() { vec![] } else { s.strip_suffix('\n').unwrap_or(s).split('\n').map(String::from).collect() }
    };
    let (mut old, mut new) = (split(before), split(after));
    if old == new {
        old = before.split('\n').map(String::from).collect();
        new = after.split('\n').map(String::from).collect();
    }
    let ops = line_diff(&old, &new);
    let mut b = format!("--- a/{clean}\n+++ b/{clean}\n");
    for (start, end) in hunk_ranges(&ops, 3) {
        let slice = &ops[start..end];
        let (mut os, mut oc, mut ns, mut nc) = (0, 0, 0, 0);
        for op in slice {
            if os == 0 {
                os = op.old_line;
            }
            if ns == 0 {
                ns = op.new_line;
            }
            if op.kind != Kind::Insert {
                oc += 1;
            }
            if op.kind != Kind::Delete {
                nc += 1;
            }
        }
        b += &format!("@@ -{os},{oc} +{ns},{nc} @@\n");
        for op in slice {
            b.push(match op.kind {
                Kind::Equal => ' ',
                Kind::Delete => '-',
                Kind::Insert => '+',
            });
            b += op.line;
            b.push('\n');
        }
    }
    b
}

fn line_diff<'a>(old: &'a [String], new: &'a [String]) -> Vec<Op<'a>> {
    let (m, n) = (old.len(), new.len());
    let mut dp = vec![vec![0usize; n + 1]; m + 1];
    for i in (0..m).rev() {
        for j in (0..n).rev() {
            dp[i][j] = if old[i] == new[j] { dp[i + 1][j + 1] + 1 } else { dp[i + 1][j].max(dp[i][j + 1]) };
        }
    }
    let mut ops = Vec::with_capacity(m + n);
    let (mut i, mut j) = (0, 0);
    while i < m || j < n {
        if i < m && j < n && old[i] == new[j] {
            ops.push(Op { kind: Kind::Equal, line: &old[i], old_line: i + 1, new_line: j + 1 });
            i += 1;
            j += 1;
        } else if i < m && (j == n || dp[i + 1][j] >= dp[i][j + 1]) {
            ops.push(Op { kind: Kind::Delete, line: &old[i], old_line: i + 1, new_line: j });
            i += 1;
        } else {
            ops.push(Op { kind: Kind::Insert, line: &new[j], old_line: i, new_line: j + 1 });
            j += 1;
        }
    }
    ops
}

fn hunk_ranges(ops: &[Op], ctx: usize) -> Vec<(usize, usize)> {
    let mut ranges: Vec<(usize, usize)> = Vec::new();
    for (idx, op) in ops.iter().enumerate() {
        if op.kind == Kind::Equal {
            continue;
        }
        let (start, end) = (idx.saturating_sub(ctx), (idx + ctx + 1).min(ops.len()));
        match ranges.last_mut() {
            Some(last) if start <= last.1 => last.1 = end,
            _ => ranges.push((start, end)),
        }
    }
    ranges
}

#[cfg(test)]
mod tests {
    #[test]
    fn single_line_change() {
        let d = super::unified_diff("/a.txt", "x\ny\nz\n", "x\nY\nz\n");
        assert_eq!(d, "--- a/a.txt\n+++ b/a.txt\n@@ -1,3 +1,3 @@\n x\n-y\n+Y\n z\n");
        assert_eq!(super::unified_diff("p", "same", "same"), "");
    }
}
