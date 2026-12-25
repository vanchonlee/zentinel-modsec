//! Normalization transformations.

use super::Transformation;
use std::borrow::Cow;

/// Whether an ASCII byte is whitespace for `char::is_whitespace`, which the
/// whitespace transformations use: tab, LF, VT, FF, CR and space.
fn is_ascii_whitespace_char(b: u8) -> bool {
    matches!(b, b'\t'..=b'\r' | b' ')
}

/// Whether two adjacent bytes of `input` are `pair`. A plain scan: the values
/// are short, and `str::contains` first builds a searcher for the pattern.
fn contains_pair(input: &str, pair: &[u8; 2]) -> bool {
    input.as_bytes().windows(2).any(|w| w == pair)
}

/// Lowercase transformation.
pub struct Lowercase;

impl Transformation for Lowercase {
    fn transform<'a>(&self, input: &'a str) -> Cow<'a, str> {
        let lower = input.to_lowercase();
        if lower == input {
            Cow::Borrowed(input)
        } else {
            Cow::Owned(lower)
        }
    }

    // ASCII lowercases byte for byte, and only `A-Z` change. Text with
    // anything else in it goes through `to_lowercase`.
    fn leaves_unchanged(&self, input: &str) -> bool {
        input
            .bytes()
            .all(|b| b.is_ascii() && !b.is_ascii_uppercase())
    }

    fn name(&self) -> &'static str {
        "lowercase"
    }
}

/// Uppercase transformation.
pub struct Uppercase;

impl Transformation for Uppercase {
    fn transform<'a>(&self, input: &'a str) -> Cow<'a, str> {
        // A byte that is not ASCII is no letter to v3
        let upper = input.to_ascii_uppercase();
        if upper == input {
            Cow::Borrowed(input)
        } else {
            Cow::Owned(upper)
        }
    }

    // As for `lowercase`: in ASCII text only `a-z` change.
    fn leaves_unchanged(&self, input: &str) -> bool {
        input
            .bytes()
            .all(|b| b.is_ascii() && !b.is_ascii_lowercase())
    }

    fn name(&self) -> &'static str {
        "uppercase"
    }
}

/// Compress whitespace transformation.
pub struct CompressWhitespace;

impl Transformation for CompressWhitespace {
    fn transform<'a>(&self, input: &'a str) -> Cow<'a, str> {
        let mut result = String::new();
        let mut last_was_space = false;
        let mut modified = false;

        for c in input.chars() {
            if c.is_whitespace() {
                if !last_was_space {
                    result.push(' ');
                } else {
                    modified = true;
                }
                last_was_space = true;
            } else {
                result.push(c);
                last_was_space = false;
            }
        }

        if modified || result.chars().any(|c| c.is_whitespace() && c != ' ') {
            Cow::Owned(result)
        } else if result == input {
            Cow::Borrowed(input)
        } else {
            Cow::Owned(result)
        }
    }

    // In ASCII text the result differs only where there is whitespace other
    // than a space, or a space after a space.
    fn leaves_unchanged(&self, input: &str) -> bool {
        let mut after_space = false;
        input.bytes().all(|b| {
            let keeps =
                (b.is_ascii() && !is_ascii_whitespace_char(b)) || (b == b' ' && !after_space);
            after_space = b == b' ';
            keeps
        })
    }

    fn name(&self) -> &'static str {
        "compressWhitespace"
    }
}

/// Remove whitespace transformation, as `remove_whitespace.cc`: on bytes,
/// the ASCII whitespace and the bytes `A0` and `C2` of a no-break space, in
/// Latin-1 or UTF-8.
pub struct RemoveWhitespace;

impl Transformation for RemoveWhitespace {
    fn transform<'a>(&self, input: &'a str) -> Cow<'a, str> {
        if self.leaves_unchanged(input) {
            return Cow::Borrowed(input);
        }
        let bytes = crate::bytes::request_bytes(input);
        let kept: Vec<u8> = bytes
            .iter()
            .copied()
            .filter(|&b| !is_ascii_whitespace_char(b) && b != 0xa0 && b != 0xc2)
            .collect();
        if kept.len() == bytes.len() {
            return Cow::Borrowed(input);
        }
        Cow::Owned(crate::bytes::text_from_vec(kept))
    }

    fn transform_bytes(&self, input: &[u8]) -> Option<Vec<u8>> {
        let mut kept = input.to_vec();
        kept.retain(|&b| !is_ascii_whitespace_char(b) && b != 0xa0 && b != 0xc2);
        (kept.len() != input.len()).then_some(kept)
    }

    // ASCII text without whitespace has nothing to remove.
    fn leaves_unchanged(&self, input: &str) -> bool {
        input
            .bytes()
            .all(|b| b.is_ascii() && !is_ascii_whitespace_char(b))
    }

    fn name(&self) -> &'static str {
        "removeWhitespace"
    }
}

/// Remove null bytes transformation.
pub struct RemoveNulls;

impl Transformation for RemoveNulls {
    fn transform<'a>(&self, input: &'a str) -> Cow<'a, str> {
        if !input.contains('\0') {
            return Cow::Borrowed(input);
        }
        Cow::Owned(input.replace('\0', ""))
    }

    fn name(&self) -> &'static str {
        "removeNulls"
    }
}

/// Replace null bytes with spaces transformation.
pub struct ReplaceNulls;

impl Transformation for ReplaceNulls {
    fn transform<'a>(&self, input: &'a str) -> Cow<'a, str> {
        if !input.contains('\0') {
            return Cow::Borrowed(input);
        }
        Cow::Owned(input.replace('\0', " "))
    }

    fn name(&self) -> &'static str {
        "replaceNulls"
    }
}

/// Trim transformation.
pub struct Trim;

impl Transformation for Trim {
    fn transform<'a>(&self, input: &'a str) -> Cow<'a, str> {
        let trimmed = input.trim();
        if trimmed.len() == input.len() {
            Cow::Borrowed(input)
        } else {
            Cow::Owned(trimmed.to_string())
        }
    }

    fn name(&self) -> &'static str {
        "trim"
    }
}

/// Trim left transformation.
pub struct TrimLeft;

impl Transformation for TrimLeft {
    fn transform<'a>(&self, input: &'a str) -> Cow<'a, str> {
        let trimmed = input.trim_start();
        if trimmed.len() == input.len() {
            Cow::Borrowed(input)
        } else {
            Cow::Owned(trimmed.to_string())
        }
    }

    fn name(&self) -> &'static str {
        "trimLeft"
    }
}

/// Trim right transformation.
pub struct TrimRight;

impl Transformation for TrimRight {
    fn transform<'a>(&self, input: &'a str) -> Cow<'a, str> {
        let trimmed = input.trim_end();
        if trimmed.len() == input.len() {
            Cow::Borrowed(input)
        } else {
            Cow::Owned(trimmed.to_string())
        }
    }

    fn name(&self) -> &'static str {
        "trimRight"
    }
}

/// `normalize_path_inplace` as libmodsecurity v3.0.18 rewrote it
/// (`normalise_path.cc`): the value is split into segments at `/` (and at
/// `\\` with `win`); empty and `.` segments go; a `..` segment removes the
/// one before it, is dropped at the root of an absolute path, and is kept at
/// the start of a relative one. Only a segment that is exactly `..` counts:
/// up to v3.0.17 one that ended in two dots did too, so `;cat x..` became
/// empty and no rule saw it.
fn normalize_path_bytes(val: &[u8], win: bool) -> Vec<u8> {
    let is_sep = |c: u8| c == b'/' || (win && c == b'\\');
    let (Some(&first), Some(&last)) = (val.first(), val.last()) else {
        return Vec::new();
    };
    let absolute = is_sep(first);
    let mut segments: Vec<&[u8]> = Vec::new();
    // The leading `..` kept in a relative path
    let mut up = 0;
    for segment in val.split(|&c| is_sep(c)) {
        match segment {
            b"" | b"." => {}
            b".." if segments.len() > up => {
                segments.pop();
            }
            b".." if absolute => {}
            b".." => {
                up += 1;
                segments.push(segment);
            }
            _ => segments.push(segment),
        }
    }
    let mut out = Vec::with_capacity(val.len());
    if absolute {
        out.push(b'/');
    }
    out.extend_from_slice(&segments.join(&b'/'));
    if is_sep(last) && !segments.is_empty() {
        out.push(b'/');
    }
    out
}

fn normalize_path(input: &str, win: bool) -> Cow<'_, str> {
    let bytes = normalize_path_bytes(input.as_bytes(), win);
    if bytes == input.as_bytes() {
        Cow::Borrowed(input)
    } else {
        // Whole segments and ASCII separators are removed, never part of a
        // character, so the bytes stay the text they were
        Cow::Owned(crate::bytes::text_from_vec(bytes))
    }
}

/// Normalize path transformation (Unix-style): `t:normalizePath`.
pub struct NormalizePath;

impl Transformation for NormalizePath {
    fn transform<'a>(&self, input: &'a str) -> Cow<'a, str> {
        normalize_path(input, false)
    }

    // Only a repeated separator, a `.` or `..` segment, or (for
    // `normalizePathWin`) a backslash can change a value.
    fn leaves_unchanged(&self, input: &str) -> bool {
        !input.as_bytes().contains(&b'\\')
            && !contains_pair(input, b"//")
            && input.split('/').all(|part| part != "." && part != "..")
    }

    fn name(&self) -> &'static str {
        "normalizePath"
    }
}

/// Normalize path transformation (Windows-style, a backslash is a
/// separator): `t:normalizePathWin`.
pub struct NormalizePathWin;

impl Transformation for NormalizePathWin {
    fn transform<'a>(&self, input: &'a str) -> Cow<'a, str> {
        normalize_path(input, true)
    }

    fn leaves_unchanged(&self, input: &str) -> bool {
        NormalizePath.leaves_unchanged(input)
    }

    fn name(&self) -> &'static str {
        "normalizePathWin"
    }
}

/// Remove comments transformation, as `remove_comments.cc`: `/* */` and
/// `<!-- -->` (either end closes either), and from `--` or `#` to the end of
/// the line, whose line feed stays. A comment left open becomes a space.
pub struct RemoveComments;

impl Transformation for RemoveComments {
    fn transform<'a>(&self, input: &'a str) -> Cow<'a, str> {
        if self.leaves_unchanged(input) {
            return Cow::Borrowed(input);
        }
        // Only ASCII is removed, or whole comments that start and end with
        // it, so what is left is text still.
        let b = input.as_bytes();
        let mut out = Vec::with_capacity(b.len());
        let mut in_comment = false;
        let mut i = 0;
        while i < b.len() {
            let rest = &b[i..];
            if in_comment {
                if rest.starts_with(b"*/") {
                    in_comment = false;
                    i += 2;
                } else if rest.starts_with(b"-->") {
                    in_comment = false;
                    i += 3;
                } else {
                    i += 1;
                }
            } else if rest.starts_with(b"/*") {
                in_comment = true;
                i += 2;
            } else if rest.starts_with(b"<!--") {
                in_comment = true;
                i += 4;
            } else if rest.starts_with(b"--") || rest[0] == b'#' {
                i += memchr::memchr(b'\n', rest).unwrap_or(rest.len());
            } else {
                out.push(b[i]);
                i += 1;
            }
        }
        if in_comment {
            out.push(b' ');
        }
        Cow::Owned(crate::bytes::text_from_vec(out))
    }

    // None of what starts a comment occurs (`<!--` holds a `--`).
    fn leaves_unchanged(&self, input: &str) -> bool {
        !input.as_bytes().contains(&b'#')
            && !contains_pair(input, b"/*")
            && !contains_pair(input, b"--")
    }

    fn name(&self) -> &'static str {
        "removeComments"
    }
}

/// Replace comments transformation (replaces /* ... */ with space, and one
/// left open too, as `replace_comments.cc`).
pub struct ReplaceComments;

impl Transformation for ReplaceComments {
    fn transform<'a>(&self, input: &'a str) -> Cow<'a, str> {
        let mut result = String::with_capacity(input.len());
        let mut rest = input;
        while let Some(open) = rest.find("/*") {
            result.push_str(&rest[..open]);
            result.push(' ');
            rest = match rest[open + 2..].find("*/") {
                Some(close) => &rest[open + 2 + close + 2..],
                None => "",
            };
        }
        if result.is_empty() {
            return Cow::Borrowed(input);
        }
        result.push_str(rest);
        Cow::Owned(result)
    }

    fn transform_bytes(&self, input: &[u8]) -> Option<Vec<u8>> {
        let mut out = Vec::new();
        let mut rest = input;
        while let Some(open) = memchr::memmem::find(rest, b"/*") {
            out.extend_from_slice(&rest[..open]);
            out.push(b' ');
            rest = match memchr::memmem::find(&rest[open + 2..], b"*/") {
                Some(close) => &rest[open + 2 + close + 2..],
                None => b"",
            };
        }
        if out.is_empty() {
            return None;
        }
        out.extend_from_slice(rest);
        Some(out)
    }

    // A comment opens with `/*`; without one every character is copied.
    fn leaves_unchanged(&self, input: &str) -> bool {
        !contains_pair(input, b"/*")
    }

    fn name(&self) -> &'static str {
        "replaceComments"
    }
}

/// Remove comment characters transformation.
pub struct RemoveCommentsChar;

impl Transformation for RemoveCommentsChar {
    fn transform<'a>(&self, input: &'a str) -> Cow<'a, str> {
        if self.leaves_unchanged(input) {
            return Cow::Borrowed(input);
        }
        // In one pass from the left, as `remove_comments_char.cc`: what is
        // left on either side of a removed pair does not form a new one.
        let b = input.as_bytes();
        let mut out = Vec::with_capacity(b.len());
        let mut i = 0;
        while i < b.len() {
            let rest = &b[i..];
            let marker = [&b"/*"[..], b"*/", b"<!--", b"-->", b"--", b"#"]
                .into_iter()
                .find(|m| rest.starts_with(m));
            match marker {
                Some(m) => i += m.len(),
                None => {
                    out.push(b[i]);
                    i += 1;
                }
            }
        }
        Cow::Owned(crate::bytes::text_from_vec(out))
    }

    // None of the four replaced patterns occurs.
    fn leaves_unchanged(&self, input: &str) -> bool {
        !input.as_bytes().contains(&b'#')
            && !contains_pair(input, b"/*")
            && !contains_pair(input, b"*/")
            && !contains_pair(input, b"--")
    }

    fn name(&self) -> &'static str {
        "removeCommentsChar"
    }
}

/// SQL hex decode transformation, as `sql_hex_decode.cc`: `0x` or `0X`
/// and the hex digits after it are the bytes they write, an odd number of
/// digits having an implied leading 0 (`0x9` is a tab, as in MySQL).
/// Everything else is copied as it is.
pub struct SqlHexDecode;

impl Transformation for SqlHexDecode {
    fn transform<'a>(&self, input: &'a str) -> Cow<'a, str> {
        let raw = crate::bytes::request_bytes(input);
        let b = &*raw;
        let digit = |j: usize| b.get(j).copied().and_then(super::decode::hex_value);
        let mut result = Vec::with_capacity(b.len());
        let mut modified = false;
        let mut i = 0;
        while i < b.len() {
            if b[i] == b'0' && matches!(b.get(i + 1), Some(b'x' | b'X')) && digit(i + 2).is_some() {
                i += 2;
                let digits = (i..).take_while(|&j| digit(j).is_some()).count();
                if digits % 2 == 1 {
                    result.extend(digit(i));
                    i += 1;
                }
                // The bytes themselves, not the characters of their numbers
                while let (Some(high), Some(low)) = (digit(i), digit(i + 1)) {
                    result.push(high * 16 + low);
                    i += 2;
                }
                modified = true;
            } else {
                result.push(b[i]);
                i += 1;
            }
        }

        if modified {
            Cow::Owned(crate::bytes::text_from_vec(result))
        } else {
            Cow::Borrowed(input)
        }
    }

    // Decoding starts at `0x` or `0X`; without one every character is copied.
    fn leaves_unchanged(&self, input: &str) -> bool {
        !contains_pair(input, b"0x") && !contains_pair(input, b"0X")
    }

    fn name(&self) -> &'static str {
        "sqlHexDecode"
    }
}

/// Serialize non-ASCII code points as IIS-style %u escapes.
///
/// ModSecurity v3's `utf8ToUnicode` (utf8_to_unicode.cc) works on the
/// request's bytes, and so does this one: the stand-ins of invalid bytes are
/// read back as their bytes first. As v3 does, a sequence with the shape of
/// UTF-8 is written as the `%u` of its code point even when it is overlong
/// (`C0 AF` becomes `%u002f`, which `urlDecodeUni` makes `/`) or a surrogate;
/// one above U+10FFFF is kept as it is; the first byte of a sequence cut
/// short or with a byte that does not continue it is dropped; any other byte
/// from 0x80 up is kept; and NUL is dropped unless it is the last byte.
///
/// This is v3.0.19. Up to v3.0.17 the first byte of an overlong sequence or a
/// surrogate followed its `%u`, which let `etc%c0%afpasswd` past the rules.
pub struct Utf8ToUnicode;

/// v3's `encode()` in utf8_to_unicode.cc, on bytes.
fn utf8_to_unicode_v3(input: &[u8]) -> Vec<u8> {
    use std::io::Write;
    let mut out = Vec::with_capacity(input.len() * 2);
    let n = input.len();
    let cont = |i: usize| input.get(i).is_some_and(|b| b & 0xC0 == 0x80);
    let mut i = 0;
    while i < n {
        let c = input[i];
        let left = n - i;
        // The length of a sequence of the shape of UTF-8, or 0 when there is
        // none; with its code point.
        let mut len = 0usize;
        let mut d = 0u32;
        if c & 0x80 == 0 {
            if !(c == 0 && n > i + 1) {
                out.push(c);
            }
        } else if c & 0xE0 == 0xC0 {
            if left >= 2 && cont(i + 1) {
                len = 2;
                d = (u32::from(c & 0x1F) << 6) | u32::from(input[i + 1] & 0x3F);
            }
        } else if c & 0xF0 == 0xE0 {
            if left >= 3 && cont(i + 1) && cont(i + 2) {
                len = 3;
                d = (u32::from(c & 0x0F) << 12)
                    | (u32::from(input[i + 1] & 0x3F) << 6)
                    | u32::from(input[i + 2] & 0x3F);
            }
        } else if c & 0xF8 == 0xF0 {
            if c >= 0xF5 {
                out.push(c);
            } else if left >= 4 && cont(i + 1) && cont(i + 2) && cont(i + 3) {
                len = 4;
                d = (u32::from(c & 0x07) << 18)
                    | (u32::from(input[i + 1] & 0x3F) << 12)
                    | (u32::from(input[i + 2] & 0x3F) << 6)
                    | u32::from(input[i + 3] & 0x3F);
            }
        } else {
            out.push(c);
        }
        if d > 0x10_FFFF {
            out.push(c);
            i += 1;
        } else if len > 0 {
            write!(&mut out, "%u{d:04x}").expect("writing to a Vec");
            i += len;
        } else {
            i += 1;
        }
    }
    out
}

impl Transformation for Utf8ToUnicode {
    fn transform<'a>(&self, input: &'a str) -> Cow<'a, str> {
        if input.is_ascii() && !input.as_bytes()[..input.len().saturating_sub(1)].contains(&0) {
            return Cow::Borrowed(input);
        }
        let bytes = crate::bytes::request_bytes(input);
        Cow::Owned(crate::bytes::text_from_vec(utf8_to_unicode_v3(&bytes)))
    }

    fn name(&self) -> &'static str {
        "utf8ToUnicode"
    }
}

/// Command line normalization transformation.
pub struct CmdLine;

impl Transformation for CmdLine {
    /// Normalise a Windows/Unix command line the way ModSecurity does.
    ///
    /// The steps, and the order, are ModSecurity's:
    ///
    /// 1. delete backslashes, double quotes, single quotes and carets, which
    ///    a shell treats as noise but which break naive pattern matching;
    /// 2. turn any run of commas, semicolons, spaces, tabs and line ends into
    ///    a single space;
    /// 3. delete a space that immediately precedes `/` or `(`;
    /// 4. lowercase everything else.
    ///
    /// Step 3 is the one that matters most and was previously missing: CRS
    /// regexes are written against the collapsed form. Rule 932140 looks for
    /// `in\(`, with no space, so `for %v in (set) do cmd` only matches once
    /// `in (set)` has become `in(set)`.
    fn transform<'a>(&self, input: &'a str) -> Cow<'a, str> {
        let mut result = String::with_capacity(input.len());
        // Whether the last character written was a space we introduced, and so
        // may still be removed by a following `/` or `(`.
        let mut pending_space = false;

        for c in input.chars() {
            match c {
                // Deleted outright.
                '\\' | '"' | '\'' | '^' => {}
                // Separators and whitespace collapse to one space.
                ',' | ';' => {
                    if !pending_space {
                        result.push(' ');
                        pending_space = true;
                    }
                }
                ' ' | '\t' | '\r' | '\n' => {
                    if !pending_space {
                        result.push(' ');
                        pending_space = true;
                    }
                }
                // A space before either of these is dropped.
                '/' | '(' => {
                    if pending_space {
                        result.pop();
                    }
                    pending_space = false;
                    result.push(c);
                }
                _ => {
                    pending_space = false;
                    result.push(c.to_ascii_lowercase());
                }
            }
        }

        if result == input {
            Cow::Borrowed(input)
        } else {
            Cow::Owned(result)
        }
    }

    // Every character it reacts to is ASCII, so it is the same on bytes
    fn transform_bytes(&self, input: &[u8]) -> Option<Vec<u8>> {
        let mut out = Vec::with_capacity(input.len());
        let mut pending_space = false;
        for &b in input {
            match b {
                b'\\' | b'"' | b'\'' | b'^' => {}
                b',' | b';' | b' ' | b'\t' | b'\r' | b'\n' => {
                    if !pending_space {
                        out.push(b' ');
                        pending_space = true;
                    }
                }
                b'/' | b'(' => {
                    if pending_space {
                        out.pop();
                    }
                    pending_space = false;
                    out.push(b);
                }
                _ => {
                    pending_space = false;
                    out.push(b.to_ascii_lowercase());
                }
            }
        }
        (out != input).then_some(out)
    }

    // The four steps of `transform`, as a test for ASCII text that none of
    // them touches: no deleted character, no separator or whitespace other
    // than a single space, no space before `/` or `(`, no uppercase letter.
    fn leaves_unchanged(&self, input: &str) -> bool {
        let mut after_space = false;
        input.bytes().all(|b| {
            let keeps = match b {
                b'\\' | b'"' | b'\'' | b'^' | b',' | b';' => false,
                b' ' | b'/' | b'(' => !after_space,
                _ => b.is_ascii() && !is_ascii_whitespace_char(b) && !b.is_ascii_uppercase(),
            };
            after_space = b == b' ';
            keeps
        })
    }

    fn name(&self) -> &'static str {
        "cmdLine"
    }
}

/// Escape sequence decode transformation.
pub struct EscapeSeqDecode;

/// libmodsecurity v3's `ansi_c_sequences_decode_inplace`
/// (`escape_seq_decode.cc`, Apache-2.0, Copyright (c) 2015 - 2021 Trustwave
/// Holdings, Inc.), ported on bytes: `\\a \\b \\f \\n \\r \\t \\v \\\\ \\? \\' \\"`,
/// `\\xHH` and up to three octal digits; any other escaped byte is that byte,
/// its backslash dropped; a lone trailing backslash stays.
impl Transformation for EscapeSeqDecode {
    fn transform<'a>(&self, input: &'a str) -> Cow<'a, str> {
        if !input.contains('\\') {
            return Cow::Borrowed(input);
        }
        let b = input.as_bytes();
        let len = b.len();
        let hex = |c: u8| (c as char).to_digit(16).map(|d| d as u8);
        let oct = |c: u8| (b'0'..=b'7').contains(&c);
        let mut out = Vec::with_capacity(len);
        let mut i = 0;
        while i < len {
            if b[i] != b'\\' || i + 1 >= len {
                out.push(b[i]);
                i += 1;
                continue;
            }
            let simple = match b[i + 1] {
                b'a' => Some(0x07),
                b'b' => Some(0x08),
                b'f' => Some(0x0c),
                b'n' => Some(b'\n'),
                b'r' => Some(b'\r'),
                b't' => Some(b'\t'),
                b'v' => Some(0x0b),
                b'\\' => Some(b'\\'),
                b'?' => Some(b'?'),
                b'\'' => Some(b'\''),
                b'"' => Some(b'"'),
                _ => None,
            };
            if let Some(c) = simple {
                out.push(c);
                i += 2;
                continue;
            }
            if b[i + 1] == b'x' || b[i + 1] == b'X' {
                if i + 3 < len {
                    if let (Some(h), Some(l)) = (hex(b[i + 2]), hex(b[i + 3])) {
                        out.push(h * 16 + l);
                        i += 4;
                        continue;
                    }
                }
            } else if oct(b[i + 1]) {
                let mut j = 0;
                let mut value: u32 = 0;
                while i + 1 + j < len && j < 3 {
                    value = value * 8 + u32::from(b[i + 1 + j] - b'0');
                    j += 1;
                    if i + 1 + j >= len || !oct(b[i + 1 + j]) {
                        break;
                    }
                }
                out.push(value as u8);
                i += 1 + j;
                continue;
            }
            // Not an encoding: the byte, without its backslash
            out.push(b[i + 1]);
            i += 2;
        }
        // A decoded byte that is not UTF-8 (`\xff`) is kept as itself
        // (crate::bytes)
        Cow::Owned(crate::bytes::text_from_vec(out))
    }

    // Every character but `\` is copied.
    fn leaves_unchanged(&self, input: &str) -> bool {
        !input.as_bytes().contains(&b'\\')
    }

    fn name(&self) -> &'static str {
        "escapeSeqDecode"
    }
}

/// SHA-256 hash transformation.
pub struct Sha256;

impl Transformation for Sha256 {
    fn transform<'a>(&self, input: &'a str) -> Cow<'a, str> {
        use sha2::{Digest, Sha256 as Sha256Hasher};
        let mut hasher = Sha256Hasher::new();
        hasher.update(crate::bytes::request_bytes(input));
        let result = hasher.finalize();
        Cow::Owned(hex::encode(result))
    }

    fn name(&self) -> &'static str {
        "sha256"
    }
}

#[cfg(test)]
mod tests {

    /// `0xHH` is the byte, as v3 writes it (sql_hex_decode.cc:52), not the
    /// Latin-1 character of that number.
    #[test]
    fn sql_hex_decode_writes_bytes() {
        let out = SqlHexDecode.transform("0xff41 0xc3a9");
        assert_eq!(&*crate::bytes::request_bytes(&out), b"\xffA \xc3\xa9");
    }

    /// v3.0.19 gives an odd number of digits a leading 0, and copies a `0x`
    /// without digits as it is.
    #[test]
    fn sql_hex_decode_copies_what_is_no_pair() {
        let d = |s| SqlHexDecode.transform(s).into_owned();
        assert_eq!(d("0x00 exec"), "\0 exec");
        assert_eq!(d("0x414"), "\x04\x14");
        assert_eq!(d("0x41424"), "\x04\x14$");
        assert_eq!(d("0X4142"), "AB");
        assert_eq!(d("0x9"), "\t");
        assert_eq!(d("0x"), "0x");
        assert_eq!(d("0xg1 0X"), "0xg1 0X");
        assert_eq!(d("a0x41g"), "aAg");
        assert!(!SqlHexDecode.leaves_unchanged("0X41"));
        assert!(SqlHexDecode.leaves_unchanged("0 x41"));
        assert!(matches!(SqlHexDecode.transform("0xg"), Cow::Borrowed(_)));
    }

    /// libmodsecurity v3.0.19's normalize_path_inplace
    #[test]
    fn paths_normalize_as_modsecurity() {
        let n = |s| NormalizePath.transform(s).into_owned();
        let w = |s| NormalizePathWin.transform(s).into_owned();
        assert_eq!(n("/a/b/../c"), "/a/c");
        assert_eq!(n("/a/./b"), "/a/b");
        assert_eq!(n("/a//b"), "/a/b");
        assert_eq!(n("/../x"), "/x", "not above the root");
        assert_eq!(
            n("../.history"),
            "../.history",
            "a relative back-reference stays"
        );
        assert_eq!(n("a\\..\\b"), "a\\..\\b", "a backslash is not a separator");
        assert_eq!(w("a\\..\\b"), "b");
        assert_eq!(w("..\\pineapple"), "../pineapple");
        assert_eq!(n("/a/b/"), "/a/b/", "a trailing slash kept");
        assert_eq!(n("/a/b/.."), "/a");
        assert_eq!(n("/foo/.."), "/", "the root is never empty");
        assert_eq!(n("a/.."), "");
        // Only a segment that is exactly `..` is a back-reference
        assert_eq!(n("ab../cd"), "ab../cd");
        assert_eq!(n("1;cat x.."), "1;cat x..");
        assert_eq!(n("../a/../../b"), "../../b");
        assert!(NormalizePath.leaves_unchanged("ab../cd"));
        assert!(!NormalizePath.leaves_unchanged("ab/.."));
        assert!(NormalizePath.leaves_unchanged("/a/file.txt/b"));
    }

    /// libmodsecurity v3's ansi_c_sequences_decode_inplace, as ported
    #[test]
    fn escape_sequences_decode_as_modsecurity() {
        let d = |s| EscapeSeqDecode.transform(s).into_owned();
        assert_eq!(d(r#"1;.\"shell"#), r#"1;."shell"#);
        assert_eq!(d(r"1;.\'shell"), "1;.'shell");
        assert_eq!(d(r"\a\b\f\n\r\t\v\\\?"), "\u{7}\u{8}\u{c}\n\r\t\u{b}\\?");
        assert_eq!(d(r"\x41\101\0"), "AA\0");
        assert_eq!(
            d(r"\q\xZZ"),
            "qxZZ",
            "not an encoding: the byte, no backslash"
        );
        assert_eq!(d("tail\\"), "tail\\", "a lone trailing backslash stays");
    }
    use super::*;

    #[test]
    fn utf8_to_unicode_encodes_non_ascii_code_points() {
        let t = Utf8ToUnicode;
        assert_eq!(t.transform("École Ａ 🍺"), "%u00c9cole %uff21 %u1f37a");
        assert!(matches!(t.transform("ASCII%20\0"), Cow::Borrowed(_)));
    }

    /// As ModSecurity v3, on the bytes of the request: overlong sequences
    /// decode, a lead byte that nothing
    /// continues is dropped, a stray continuation byte is kept.
    #[test]
    fn utf8_to_unicode_on_bytes_as_v3() {
        let t = Utf8ToUnicode;
        let v = |b: &[u8]| {
            crate::bytes::request_bytes(&t.transform(&crate::bytes::text(b))).into_owned()
        };
        // Overlong `/` and `.` in two, three and four bytes.
        assert_eq!(v(b"..\xc0\xafetc"), b"..%u002fetc");
        // `C0 EE`: EE does not continue C0, and nothing continues EE.
        assert_eq!(v(b"\xc0\xee\xc0\xee\xc0\\etc"), b"\\etc");
        assert_eq!(v(b"\xe0\x80\xaf"), b"%u002f");
        assert_eq!(v(b"\xf0\x80\x80\xaf"), b"%u002f");
        assert_eq!(v(b"\xc1\x9c"), b"%u005c");
        // A lead byte not continued is dropped: `%c0.` is `.`.
        assert_eq!(v(b"\xc0.\xc0./"), b"../");
        assert_eq!(v(b"a\xe0"), b"a");
        // A stray continuation byte, and one from 0xF8, are kept.
        assert_eq!(v(b"\x80\xff"), b"\x80\xff");
        // Surrogates decode too; above U+10FFFF nothing does.
        assert_eq!(v(b"\xed\xa0\x80"), b"%ud800");
        assert_eq!(v(b"\xf4\x8f\xbf\xbf"), b"%u10ffff");
        assert_eq!(v(b"\xf4\x90\x80\x80"), b"\xf4\x90\x80\x80");
        assert_eq!(v(b"\xf5\x80\x80\x80"), b"\xf5\x80\x80\x80");
        // Valid UTF-8 as before; NUL dropped unless last.
        assert_eq!(v("\u{e9}\u{1f37a}".as_bytes()), b"%u00e9%u1f37a");
        assert_eq!(v(b"a\0b\0"), b"ab\0");
    }

    #[test]
    fn test_lowercase() {
        let t = Lowercase;
        assert_eq!(t.transform("Hello World"), "hello world");
        assert_eq!(t.transform("already lower"), "already lower");
    }

    #[test]
    fn test_compress_whitespace() {
        let t = CompressWhitespace;
        assert_eq!(t.transform("hello   world"), "hello world");
        assert_eq!(t.transform("a\t\nb"), "a b");
    }

    #[test]
    fn test_remove_whitespace() {
        let t = RemoveWhitespace;
        assert_eq!(t.transform("hello world"), "helloworld");
    }

    #[test]
    fn test_normalize_path() {
        let t = NormalizePath;
        assert_eq!(t.transform("/a/b/../c"), "/a/c");
        assert_eq!(t.transform("/a//b/./c"), "/a/b/c");
        // A backslash is a separator for normalizePathWin alone, as in
        // ModSecurity
        assert_eq!(t.transform("a\\b\\c"), "a\\b\\c");
        assert_eq!(NormalizePathWin.transform("a\\b\\c"), "a/b/c");
    }

    #[test]
    fn normalize_path_win_uses_forward_slashes() {
        let t = NormalizePathWin;
        assert_eq!(t.transform("/var/log"), "/var/log");
        assert_eq!(t.transform(r"C:\temp\..\docs/file"), "C:/docs/file");
    }

    #[test]
    fn test_cmdline() {
        let t = CmdLine;
        // Caret is the Windows escape character - it is simply removed.
        assert_eq!(t.transform("echo^hello"), "echohello");
        // Backslashes and quotes are deleted, not replaced.
        assert_eq!(t.transform(r"c:\\windows\\system32"), "c:windowssystem32");
        assert_eq!(t.transform("\"cat\" '/etc/passwd'"), "cat/etc/passwd");
        // Commas and semicolons become a space; runs collapse to one.
        assert_eq!(t.transform("DIR,,,X"), "dir x");
        assert_eq!(t.transform("a \t\n b"), "a b");
        // A space before `/` or `(` is deleted -- this is what CRS regexes are
        // written against, e.g. 932140 matching `in\(`.
        assert_eq!(t.transform("CMD;/C"), "cmd/c");
        assert_eq!(t.transform("CMD,/C;DIR"), "cmd/c dir");
        assert_eq!(
            t.transform("for %v in (set) do cmd"),
            "for %v in(set) do cmd"
        );
        assert_eq!(t.transform("cat /etc/passwd"), "cat/etc/passwd");
        // Nothing to change: borrowed, not reallocated.
        assert!(matches!(t.transform("already normal"), Cow::Borrowed(_)));
    }
}
