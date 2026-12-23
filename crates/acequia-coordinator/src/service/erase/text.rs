//! Finding a person's names in free text and putting a pseudonym in their
//! place.

/// One text to replace.
#[derive(Clone, Debug)]
struct Needle {
    text: Vec<char>,
    replacement: String,
    /// `-` and `.` are part of a word: `laptop` is not in `bob-laptop`.
    host_name: bool,
}

/// Replaces whole words, in any letter case, longest match first.
#[derive(Clone, Debug, Default)]
pub(in crate::service) struct Redactor {
    needles: Vec<Needle>,
    /// Names of others holding one of the needles (`Ana Ruiz` when `Ana`
    /// is replaced): left as they are.
    kept: Vec<Vec<char>>,
}

impl Redactor {
    /// Replaces `text`, a person's name or address, with `replacement`.
    pub(super) fn word(&mut self, text: &str, replacement: &str) {
        self.add(text, replacement, false);
    }

    /// Replaces the host name `text` with `replacement`.
    pub(super) fn host(&mut self, text: &str, replacement: &str) {
        self.add(text, replacement, true);
    }

    fn add(&mut self, text: &str, replacement: &str, host_name: bool) {
        let text = lower(text.trim());
        if text.is_empty() || self.needles.iter().any(|needle| needle.text == text) {
            return;
        }
        self.needles.push(Needle {
            text,
            replacement: replacement.to_owned(),
            host_name,
        });
        self.needles
            .sort_by_key(|needle| std::cmp::Reverse(needle.text.len()));
    }

    /// Leaves `text`, a name of someone or something else, as it is when it
    /// holds a needle. A text equal to a needle is not protected.
    pub(super) fn keep(&mut self, text: &str) {
        let lowered = lower(text);
        if self.touches(text)
            && !self.needles.iter().any(|needle| needle.text == lowered)
            && !self.kept.contains(&lowered)
        {
            self.kept.push(lowered);
            self.kept.sort_by_key(|kept| std::cmp::Reverse(kept.len()));
        }
    }

    /// Whether `text` holds a needle, protected names included.
    pub(super) fn touches(&self, text: &str) -> bool {
        starts(text).any(|(at, before)| self.needle_at(&text[at..], before).is_some())
    }

    /// `text` with every needle replaced; `None` when it holds none.
    pub(in crate::service) fn redact(&self, text: &str) -> Option<String> {
        let mut out = String::new();
        // Up to where `text` was copied, and where the search goes on.
        let (mut copied, mut next) = (0, 0);
        for (at, before) in starts(text) {
            if at < next {
                continue;
            }
            let rest = &text[at..];
            let kept = self.kept.iter().find_map(|kept| {
                matched(rest, kept).filter(|&len| edges(before, &rest[len..], false))
            });
            if let Some(len) = kept {
                next = at + len;
            } else if let Some((needle, len)) = self.needle_at(rest, before) {
                out.push_str(&text[copied..at]);
                out.push_str(&needle.replacement);
                next = at + len;
                copied = next;
            }
        }
        (copied > 0).then(|| {
            out.push_str(&text[copied..]);
            out
        })
    }

    fn needle_at(&self, rest: &str, before: Option<char>) -> Option<(&Needle, usize)> {
        self.needles.iter().find_map(|needle| {
            let len = matched(rest, &needle.text)?;
            edges(before, &rest[len..], needle.host_name).then_some((needle, len))
        })
    }

    /// `source`, a Cedar policy text, with needles replaced in comments and
    /// in the values of annotations (`@name("…")`): never in what the
    /// policy says, so it evaluates as before. `None` when nothing changed.
    pub(super) fn redact_policy(&self, source: &str) -> Option<String> {
        let mut out = String::with_capacity(source.len());
        let mut changed = false;
        let mut rest = source;
        while let Some(at) = rest.find(['"', '/']) {
            let (code, tail) = rest.split_at(at);
            out.push_str(code);
            if tail.starts_with("//") {
                let end = tail.find('\n').unwrap_or(tail.len());
                let (comment, after) = tail.split_at(end);
                let new = self.redact(comment);
                changed |= new.is_some();
                out.push_str(new.as_deref().unwrap_or(comment));
                rest = after;
            } else if tail.starts_with('"') {
                let end = string_end(tail);
                let (literal, after) = tail.split_at(end);
                let new = annotates(&out)
                    .then(|| literal.strip_prefix('"')?.strip_suffix('"'))
                    .flatten()
                    .and_then(|body| self.redact_literal(body));
                changed |= new.is_some();
                match new {
                    Some(new) => {
                        out.push('"');
                        out.push_str(&new);
                        out.push('"');
                    }
                    None => out.push_str(literal),
                }
                rest = after;
            } else {
                out.push('/');
                rest = &tail[1..];
            }
        }
        out.push_str(rest);
        changed.then_some(out)
    }

    /// The body of a string literal: as text, written back escaped.
    fn redact_literal(&self, body: &str) -> Option<String> {
        match unescape(body) {
            Some(text) => self.redact(&text).map(|new| escape(&new)),
            // An escape this does not know: the raw text is searched.
            None => self.redact(body),
        }
    }
}

fn lower(text: &str) -> Vec<char> {
    text.chars().flat_map(char::to_lowercase).collect()
}

/// Every character position with the character before it.
fn starts(text: &str) -> impl Iterator<Item = (usize, Option<char>)> {
    text.char_indices().scan(None, |before, (at, c)| {
        let found = (at, *before);
        *before = Some(c);
        Some(found)
    })
}

/// Length in bytes of `needle` (lowercase) at the start of `text`.
fn matched(text: &str, needle: &[char]) -> Option<usize> {
    let mut left = needle.iter();
    for (at, c) in text.char_indices() {
        if left.as_slice().is_empty() {
            return Some(at);
        }
        for c in c.to_lowercase() {
            if left.next() != Some(&c) {
                return None;
            }
        }
    }
    left.as_slice().is_empty().then_some(text.len())
}

/// Whether a match between `before` and `after` is a whole word.
fn edges(before: Option<char>, after: &str, host_name: bool) -> bool {
    let inside = |c: char| c.is_alphanumeric() || (host_name && matches!(c, '-' | '.'));
    // A host name at the end of a sentence is still whole.
    let mut following = after.chars();
    let next = following.next();
    let next = match next {
        Some('.') if !following.next().is_some_and(char::is_alphanumeric) => None,
        next => next,
    };
    !before.is_some_and(inside) && !next.is_some_and(inside)
}

/// Whether the literal after `code` is the value of an annotation:
/// `@ident(`.
fn annotates(code: &str) -> bool {
    code.trim_end()
        .strip_suffix('(')
        .map(str::trim_end)
        .and_then(|code| {
            code.trim_end_matches(|c: char| c.is_ascii_alphanumeric() || c == '_')
                .strip_suffix('@')
        })
        .is_some()
}

/// Where the string literal at the start of `text` ends, past its closing
/// quote.
fn string_end(text: &str) -> usize {
    let mut escaped = false;
    for (at, c) in text.char_indices().skip(1) {
        match c {
            _ if escaped => escaped = false,
            '\\' => escaped = true,
            '"' => return at + 1,
            _ => {}
        }
    }
    text.len()
}

fn unescape(body: &str) -> Option<String> {
    let mut out = String::with_capacity(body.len());
    let mut chars = body.chars();
    while let Some(c) = chars.next() {
        if c != '\\' {
            out.push(c);
            continue;
        }
        out.push(match chars.next()? {
            'n' => '\n',
            'r' => '\r',
            't' => '\t',
            '0' => '\0',
            c @ ('\\' | '"' | '\'') => c,
            'u' => {
                let digits = chars.as_str().strip_prefix('{')?.split_once('}')?.0;
                chars = chars.as_str()[digits.len() + 2..].chars();
                char::from_u32(u32::from_str_radix(digits, 16).ok()?)?
            }
            _ => return None,
        });
    }
    Some(out)
}

fn escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '\\' | '"' => out.extend(['\\', c]),
            c if c.is_control() => out.extend(c.escape_unicode()),
            c => out.push(c),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ana() -> Redactor {
        let mut redactor = Redactor::default();
        redactor.word("Ana", "erased-1");
        redactor.word("ana@corp.example", "erased-1");
        redactor.host("laptop", "erased-device-2");
        redactor.keep("Ana Ruiz");
        redactor.keep("bob-laptop");
        redactor
    }

    #[test]
    fn whole_words_in_any_case() {
        let ana = ana();
        for (text, expected) in [
            ("Ana", "erased-1"),
            ("ANA, ana; (Ana)", "erased-1, erased-1; (erased-1)"),
            ("user:Ana-old", "user:erased-1-old"),
            ("mail ana@corp.example now", "mail erased-1 now"),
            ("lost laptop.", "lost erased-device-2."),
            ("Ana and Ana Ruiz", "erased-1 and Ana Ruiz"),
        ] {
            assert_eq!(ana.redact(text).as_deref(), Some(expected), "{text}");
        }
        for text in ["", "banana", "Anabel", "bob-laptop", "Ana Ruiz", "ñana"] {
            assert_eq!(ana.redact(text), None, "{text}");
        }
    }

    #[test]
    fn letters_that_change_length_in_lower_case_match() {
        let mut redactor = Redactor::default();
        redactor.word("İpek Ñandú", "x");
        assert_eq!(redactor.redact("a İPEK ñANDÚ b").as_deref(), Some("a x b"));
    }

    #[test]
    fn the_same_name_is_not_protected() {
        let mut redactor = Redactor::default();
        redactor.word("Ana", "x");
        redactor.keep("ana");
        assert_eq!(redactor.redact("Ana").as_deref(), Some("x"));
    }

    #[test]
    fn policies_change_only_where_nothing_is_evaluated() {
        let source = "// Ana asked\n@name(\"Ana \\\"to\\\" NAS\")\n@description( \"for\\u{20}Ana\" )\n\
                      permit (principal == Acequia::User::\"Ana\", action, resource)\n\
                      when { 4 / 2 == 2 && context.x == \"Ana // Ana\" };";
        let expected = "// erased-1 asked\n@name(\"erased-1 \\\"to\\\" NAS\")\n@description( \"for erased-1\" )\n\
                        permit (principal == Acequia::User::\"Ana\", action, resource)\n\
                        when { 4 / 2 == 2 && context.x == \"Ana // Ana\" };";
        assert_eq!(ana().redact_policy(source).as_deref(), Some(expected));
        assert_eq!(
            ana().redact_policy("permit (principal, action, resource);"),
            None
        );
        // Text that ends inside a literal or a comment is still copied.
        assert_eq!(ana().redact_policy("@name(\"Ana"), None);
        assert_eq!(
            ana().redact_policy("// Ana").as_deref(),
            Some("// erased-1")
        );
    }
}
