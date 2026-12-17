//! Minimal yaml.v3-style node tree (kinds, resolved tags, 1-based lines) on yaml-rust2 events.
use std::collections::HashMap;
use yaml_rust2::parser::{Event, MarkedEventReceiver, Parser, Tag};
use yaml_rust2::scanner::{Marker, TScalarStyle};

#[derive(Debug, Clone, PartialEq)]
pub enum Kind {
    Scalar,
    Sequence,
    Mapping,
}

#[derive(Debug, Clone)]
pub struct Node {
    pub kind: Kind,
    pub tag: String,
    pub value: String,
    pub line: usize,
    pub content: Vec<Node>,
}

fn tag_str(t: &Option<Tag>) -> Option<String> {
    t.as_ref().map(|t| if t.handle == "!!" { format!("!!{}", t.suffix) } else { format!("{}{}", t.handle, t.suffix) })
}

/// yaml.v3's implicit tag resolution for plain scalars.
pub fn resolve_plain(v: &str) -> &'static str {
    match v {
        "" | "~" | "null" | "Null" | "NULL" => return "!!null",
        "true" | "True" | "TRUE" | "false" | "False" | "FALSE" => return "!!bool",
        ".inf" | ".Inf" | ".INF" | "+.inf" | "+.Inf" | "+.INF" | "-.inf" | "-.Inf" | "-.INF" | ".nan" | ".NaN" | ".NAN" => {
            return "!!float";
        }
        _ => {}
    }
    let first = v.as_bytes()[0];
    if first.is_ascii_digit() || first == b'-' || first == b'+' || first == b'.' {
        let plain = v.replace('_', "");
        let (neg, body) = match plain.strip_prefix('-') {
            Some(b) => (true, b),
            None => (false, plain.strip_prefix('+').unwrap_or(&plain)),
        };
        let _ = neg;
        let is_int = if let Some(h) = body.strip_prefix("0x") {
            !h.is_empty() && h.bytes().all(|b| b.is_ascii_hexdigit())
        } else if let Some(o) = body.strip_prefix("0o") {
            !o.is_empty() && o.bytes().all(|b| (b'0'..=b'7').contains(&b))
        } else if let Some(b) = body.strip_prefix("0b") {
            !b.is_empty() && b.bytes().all(|c| c == b'0' || c == b'1')
        } else {
            !body.is_empty() && body.bytes().all(|b| b.is_ascii_digit())
        };
        if is_int {
            return "!!int";
        }
        static FLOAT: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
        let re = FLOAT.get_or_init(|| regex::Regex::new(r"^[-+]?(\.[0-9]+|[0-9]+(\.[0-9]*)?)([eE][-+]?[0-9]+)?$").unwrap());
        if re.is_match(v) {
            return "!!float";
        }
    }
    "!!str"
}

#[derive(Default)]
struct Builder {
    docs: Vec<Node>,
    stack: Vec<(Node, usize)>,
    anchors: HashMap<usize, Node>,
    doc_lines: Vec<usize>,
}

impl Builder {
    fn push(&mut self, n: Node, anchor: usize) {
        if anchor > 0 {
            self.anchors.insert(anchor, n.clone());
        }
        match self.stack.last_mut() {
            Some((parent, _)) => parent.content.push(n),
            None => self.docs.push(n),
        }
    }
}

impl MarkedEventReceiver for Builder {
    fn on_event(&mut self, ev: Event, mark: Marker) {
        let line = mark.line();
        match ev {
            Event::DocumentStart => self.doc_lines.push(line),
            Event::Scalar(value, style, anchor, tag) => {
                let tag = tag_str(&tag).unwrap_or_else(|| {
                    if style == TScalarStyle::Plain { resolve_plain(&value).to_string() } else { "!!str".to_string() }
                });
                self.push(Node { kind: Kind::Scalar, tag, value, line, content: vec![] }, anchor);
            }
            Event::SequenceStart(anchor, ref tag) | Event::MappingStart(anchor, ref tag) => {
                let (kind, def) = if matches!(ev, Event::SequenceStart(..)) {
                    (Kind::Sequence, "!!seq")
                } else {
                    (Kind::Mapping, "!!map")
                };
                let tag = tag.clone();
                let tag = tag_str(&tag).unwrap_or_else(|| def.to_string());
                self.stack.push((Node { kind, tag, value: String::new(), line, content: vec![] }, anchor));
            }
            Event::SequenceEnd | Event::MappingEnd => {
                if let Some((n, anchor)) = self.stack.pop() {
                    self.push(n, anchor);
                }
            }
            Event::Alias(id) => {
                let n = self.anchors.get(&id).cloned().unwrap_or(Node {
                    kind: Kind::Scalar,
                    tag: "!!null".into(),
                    value: String::new(),
                    line,
                    content: vec![],
                });
                self.push(n, 0);
            }
            _ => {}
        }
    }
}

/// Parses every document. Returns (root nodes, line where each document starts).
pub fn parse_all(src: &str) -> Result<(Vec<Node>, Vec<usize>), String> {
    let mut b = Builder::default();
    Parser::new_from_str(src).load(&mut b, true).map_err(|e| e.to_string())?;
    Ok((b.docs, b.doc_lines))
}

impl Node {
    pub fn is_null(&self) -> bool {
        self.kind == Kind::Scalar && self.tag == "!!null"
    }
    pub fn pairs(&self) -> impl Iterator<Item = (&Node, &Node)> {
        self.content.chunks(2).filter(|c| c.len() == 2).map(|c| (&c[0], &c[1]))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn lines_and_tags() {
        let (docs, _) = parse_all("- host: a\n  port: 443\n- host: \"1\"\n  port: x\n").unwrap();
        let seq = &docs[0];
        assert_eq!(seq.kind, Kind::Sequence);
        let (k, v) = seq.content[1].pairs().nth(1).unwrap();
        assert_eq!((k.value.as_str(), k.line, v.tag.as_str()), ("port", 4, "!!str"));
        assert_eq!(seq.content[0].pairs().nth(1).unwrap().1.tag, "!!int");
        assert_eq!(seq.content[1].pairs().next().unwrap().1.tag, "!!str");
    }
}
