//! A small, strict-enough XML reader for package manifests (`.nuspec`, `pom.xml`). It builds an
//! element tree with local names (namespace prefixes dropped), attributes, text and children. It
//! doesn't resolve external entities or DTDs (they are skipped), so nothing is fetched or expanded
//! beyond the five predefined entities and numeric character references.

use crate::FormatError;

/// Most elements read from one document.
const MAX_NODES: usize = 200_000;
/// Deepest element nesting.
const MAX_DEPTH: usize = 128;

/// One element.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Node {
    /// Local name (anything before a `:` is dropped).
    pub name: String,
    pub attrs: Vec<(String, String)>,
    /// The element's own text, concatenated, not trimmed.
    pub text: String,
    pub children: Vec<Node>,
}

impl Node {
    pub fn attr(&self, name: &str) -> Option<&str> {
        self.attrs.iter().find(|(k, _)| k == name).map(|(_, v)| v.as_str())
    }

    /// First child with this local name.
    pub fn child(&self, name: &str) -> Option<&Node> {
        self.children.iter().find(|c| c.name == name)
    }

    /// Every child with this local name.
    pub fn children_named<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a Node> {
        self.children.iter().filter(move |c| c.name == name)
    }

    /// Trimmed text of the first child with this name; `None` when absent or empty.
    pub fn child_text(&self, name: &str) -> Option<String> {
        let t = self.child(name)?.text.trim();
        (!t.is_empty()).then(|| t.to_string())
    }
}

fn find_from(b: &[u8], from: usize, pat: &[u8]) -> Option<usize> {
    let tail = b.get(from..)?;
    tail.windows(pat.len()).position(|w| w == pat).map(|p| p + from)
}

fn decode_entities(s: &str) -> String {
    if !s.contains('&') {
        return s.to_string();
    }
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(p) = rest.find('&') {
        out.push_str(rest.get(..p).unwrap_or(""));
        let after = rest.get(p + 1..).unwrap_or("");
        let Some(semi) = after.find(';').filter(|&i| i <= 10) else {
            out.push('&');
            rest = after;
            continue;
        };
        let name = after.get(..semi).unwrap_or("");
        let decoded = match name {
            "lt" => Some('<'),
            "gt" => Some('>'),
            "amp" => Some('&'),
            "quot" => Some('"'),
            "apos" => Some('\''),
            _ => name
                .strip_prefix("#x")
                .or_else(|| name.strip_prefix("#X"))
                .and_then(|h| u32::from_str_radix(h, 16).ok())
                .or_else(|| name.strip_prefix('#').and_then(|d| d.parse::<u32>().ok()))
                .and_then(char::from_u32),
        };
        match decoded {
            Some(c) => {
                out.push(c);
                rest = after.get(semi + 1..).unwrap_or("");
            }
            None => {
                out.push('&');
                rest = after;
            }
        }
    }
    out.push_str(rest);
    out
}

fn local(name: &str) -> &str {
    name.rsplit(':').next().unwrap_or(name)
}

/// Parse one XML document into its root element.
pub fn parse(src: &str) -> Result<Node, FormatError> {
    let src = src.strip_prefix('\u{feff}').unwrap_or(src);
    let b = src.as_bytes();
    let mut i = 0usize;
    let mut stack: Vec<Node> = Vec::new();
    let mut root: Option<Node> = None;
    let mut count = 0usize;
    let bad = |what: &str| FormatError::Malformed(format!("XML: {what}"));
    while i < b.len() {
        if b.get(i) != Some(&b'<') {
            let end = find_from(b, i, b"<").unwrap_or(b.len());
            if let (Some(top), Some(t)) = (stack.last_mut(), src.get(i..end)) {
                top.text.push_str(&decode_entities(t));
            }
            i = end;
            continue;
        }
        let rest = b.get(i..).unwrap_or(&[]);
        if rest.starts_with(b"<!--") {
            let end = find_from(b, i + 4, b"-->").ok_or_else(|| bad("a comment never ends"))?;
            i = end + 3;
        } else if rest.starts_with(b"<![CDATA[") {
            let end = find_from(b, i + 9, b"]]>").ok_or_else(|| bad("a CDATA section never ends"))?;
            if let (Some(top), Some(t)) = (stack.last_mut(), src.get(i + 9..end)) {
                top.text.push_str(t);
            }
            i = end + 3;
        } else if rest.starts_with(b"<?") {
            let end = find_from(b, i + 2, b"?>").ok_or_else(|| bad("a processing instruction never ends"))?;
            i = end + 2;
        } else if rest.starts_with(b"<!") {
            // A DOCTYPE: skip it, including an internal subset in [...]. Nothing in it is used.
            let mut depth = 0i32;
            let mut j = i + 2;
            loop {
                match b.get(j) {
                    None => return Err(bad("a declaration never ends")),
                    Some(b'[') => depth += 1,
                    Some(b']') => depth -= 1,
                    Some(b'>') if depth <= 0 => break,
                    _ => {}
                }
                j += 1;
            }
            i = j + 1;
        } else if rest.starts_with(b"</") {
            let end = find_from(b, i, b">").ok_or_else(|| bad("an end tag never ends"))?;
            let name = src.get(i + 2..end).unwrap_or("").trim();
            let node = stack.pop().ok_or_else(|| bad("an end tag with no open element"))?;
            if node.name != local(name) {
                return Err(bad(&format!("end tag </{name}> does not match <{}>", node.name)));
            }
            match stack.last_mut() {
                Some(parent) => parent.children.push(node),
                None => {
                    if root.is_some() {
                        return Err(bad("more than one root element"));
                    }
                    root = Some(node);
                }
            }
            i = end + 1;
        } else {
            count += 1;
            if count > MAX_NODES || stack.len() >= MAX_DEPTH {
                return Err(FormatError::TooLarge("XML has too many or too deeply nested elements".into()));
            }
            let mut j = i + 1;
            let name_start = j;
            while b.get(j).is_some_and(|c| !c.is_ascii_whitespace() && *c != b'/' && *c != b'>') {
                j += 1;
            }
            let name = local(src.get(name_start..j).unwrap_or("")).to_string();
            if name.is_empty() {
                return Err(bad("an element with no name"));
            }
            let mut node = Node { name, ..Node::default() };
            let mut self_closing = false;
            loop {
                while b.get(j).is_some_and(u8::is_ascii_whitespace) {
                    j += 1;
                }
                match b.get(j) {
                    None => return Err(bad("a start tag never ends")),
                    Some(b'>') => {
                        j += 1;
                        break;
                    }
                    Some(b'/') => {
                        if b.get(j + 1) != Some(&b'>') {
                            return Err(bad("a stray '/' in a start tag"));
                        }
                        self_closing = true;
                        j += 2;
                        break;
                    }
                    Some(_) => {
                        let ks = j;
                        while b.get(j).is_some_and(|c| !c.is_ascii_whitespace() && !matches!(*c, b'=' | b'>' | b'/')) {
                            j += 1;
                        }
                        let key = src.get(ks..j).unwrap_or("").to_string();
                        while b.get(j).is_some_and(u8::is_ascii_whitespace) {
                            j += 1;
                        }
                        if b.get(j) != Some(&b'=') {
                            return Err(bad("an attribute has no value"));
                        }
                        j += 1;
                        while b.get(j).is_some_and(u8::is_ascii_whitespace) {
                            j += 1;
                        }
                        let q = *b.get(j).ok_or_else(|| bad("a start tag never ends"))?;
                        if q != b'"' && q != b'\'' {
                            return Err(bad("an attribute value is not quoted"));
                        }
                        let vs = j + 1;
                        let ve = find_from(b, vs, &[q]).ok_or_else(|| bad("an attribute value never ends"))?;
                        node.attrs.push((key, decode_entities(src.get(vs..ve).unwrap_or(""))));
                        j = ve + 1;
                    }
                }
            }
            if self_closing {
                match stack.last_mut() {
                    Some(parent) => parent.children.push(node),
                    None => {
                        if root.is_some() {
                            return Err(bad("more than one root element"));
                        }
                        root = Some(node);
                    }
                }
            } else {
                stack.push(node);
            }
            i = j;
        }
    }
    if !stack.is_empty() {
        return Err(FormatError::Truncated("XML: an element is never closed".into()));
    }
    root.ok_or_else(|| bad("no root element"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_nested_elements_attributes_text_and_entities() {
        let n = parse("\u{feff}<?xml version=\"1.0\"?><!-- c --><a:r xmlns:a='u' k=\"1 &amp; 2\"><x>t&lt;1</x><y/><z><![CDATA[<raw>]]></z></a:r>").unwrap();
        assert_eq!(n.name, "r");
        assert_eq!(n.attr("k"), Some("1 & 2"));
        assert_eq!(n.child_text("x").as_deref(), Some("t<1"));
        assert!(n.child("y").is_some());
        assert_eq!(n.child_text("z").as_deref(), Some("<raw>"));
    }

    #[test]
    fn broken_documents_are_errors_not_panics() {
        for bad in ["", "<a>", "<a></b>", "<a b=1/>", "<a><b></a>", "<a/><b/>", "<!-- never", "text only", "<a b='x"] {
            assert!(parse(bad).is_err(), "{bad:?}");
        }
        let deep = "<a>".repeat(MAX_DEPTH + 5);
        assert!(parse(&deep).is_err());
    }
}
