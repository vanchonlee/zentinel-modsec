//! Decoding transformations.

use super::unicode_map::UnicodeMap;
use super::Transformation;
use std::borrow::Cow;
use std::sync::Arc;

/// The value of an ASCII hex digit.
pub(super) fn hex_value(c: u8) -> Option<u8> {
    (c as char).to_digit(16).map(|d| d as u8)
}

/// Non-strict URL decoding on the request's bytes, as ModSecurity decodes
/// (v3 `utils::urldecode_nonstrict_inplace`, `UrlDecodeUni::inplace`): `%XX`
/// is the byte it names, an invalid or truncated escape is kept as it is, `+`
/// is a space, and with `unicode`, `%uXXXX` is decoded too, to one byte: the
/// one `map` gives the code point if it gives one. Decoded bytes that do not
/// form UTF-8 are kept as themselves (crate::bytes), so neither the rest of
/// the value nor `@validateUtf8Encoding` loses them. `None` when nothing was
/// decoded.
fn url_decode(input: &str, unicode: bool, map: Option<&UnicodeMap>) -> Option<String> {
    url_decode_bytes(&crate::bytes::request_bytes(input), unicode, map)
        .map(crate::bytes::text_from_vec)
}

fn url_decode_bytes(b: &[u8], unicode: bool, map: Option<&UnicodeMap>) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(b.len());
    let mut changed = false;
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'+' {
            out.push(b' ');
            changed = true;
            i += 1;
            continue;
        }
        if b[i] != b'%' {
            out.push(b[i]);
            i += 1;
            continue;
        }
        if unicode && matches!(b.get(i + 1), Some(b'u' | b'U')) {
            // `%uXXXX`: the byte the unicode map gives the code point
            // (`SecUnicodeMapFile`), else its low byte, or the ASCII
            // character of a fullwidth form (url_decode_uni.cc:56-98)
            match hex(b.get(i + 2..i + 6)).and_then(hex_u32) {
                Some(code) => {
                    out.push(map.and_then(|m| m.get(code)).unwrap_or(low_byte(code)));
                    changed = true;
                    i += 6;
                }
                None => {
                    // Invalid or truncated: v3 copies the `%u` and goes on
                    // decoding at the character after it
                    out.extend_from_slice(&b[i..i + 2]);
                    i += 2;
                }
            }
            continue;
        }
        match (
            b.get(i + 1).copied().and_then(hex_value),
            b.get(i + 2).copied().and_then(hex_value),
        ) {
            (Some(h), Some(l)) => {
                out.push(h * 16 + l);
                i += 3;
                changed = true;
            }
            _ => {
                out.push(b'%');
                i += 1;
            }
        }
    }
    changed.then_some(out)
}

/// URL decode transformation.
///
/// Decodes `%XX` escapes into bytes and `+` into a space. A result that is not UTF-8 is still
/// the decoded value, its other bytes kept as themselves (crate::bytes): it
/// used to be dropped, leaving the whole value encoded, so one `%ff` hid the
/// rest of the value from every rule that decodes it.
pub struct UrlDecode;

impl Transformation for UrlDecode {
    fn transform<'a>(&self, input: &'a str) -> Cow<'a, str> {
        url_decode(input, false, None).map_or(Cow::Borrowed(input), Cow::Owned)
    }

    fn transform_bytes(&self, input: &[u8]) -> Option<Vec<u8>> {
        url_decode_bytes(input, false, None)
    }

    // Only `%` and `+` are changed.
    fn leaves_unchanged(&self, input: &str) -> bool {
        !input.as_bytes().contains(&b'%') && !input.as_bytes().contains(&b'+')
    }

    fn name(&self) -> &'static str {
        "urlDecode"
    }
}

/// URL decode with Unicode support: `%XX` as bytes, as `t:urlDecode`, and
/// `%uXXXX` as the low byte of the code point, or the ASCII character of a
/// fullwidth form, as `t:jsDecode` writes `\uHHHH`.
pub struct UrlDecodeUni;

impl Transformation for UrlDecodeUni {
    fn transform<'a>(&self, input: &'a str) -> Cow<'a, str> {
        url_decode(input, true, None).map_or(Cow::Borrowed(input), Cow::Owned)
    }

    fn transform_bytes(&self, input: &[u8]) -> Option<Vec<u8>> {
        url_decode_bytes(input, true, None)
    }

    // Every character but `%` and `+` is copied.
    fn leaves_unchanged(&self, input: &str) -> bool {
        !input.as_bytes().contains(&b'%') && !input.as_bytes().contains(&b'+')
    }

    fn name(&self) -> &'static str {
        "urlDecodeUni"
    }
}

/// `t:urlDecodeUni` with the unicode map `SecUnicodeMapFile` loaded: a
/// `%uXXXX` the map has a byte for is that byte, any other is decoded as
/// [`UrlDecodeUni`] decodes it (v3 `url_decode_uni.cc`).
pub(crate) struct MappedUrlDecodeUni(pub(crate) Arc<UnicodeMap>);

impl Transformation for MappedUrlDecodeUni {
    fn transform<'a>(&self, input: &'a str) -> Cow<'a, str> {
        url_decode(input, true, Some(&self.0)).map_or(Cow::Borrowed(input), Cow::Owned)
    }

    fn transform_bytes(&self, input: &[u8]) -> Option<Vec<u8>> {
        url_decode_bytes(input, true, Some(&self.0))
    }

    fn leaves_unchanged(&self, input: &str) -> bool {
        UrlDecodeUni.leaves_unchanged(input)
    }

    fn name(&self) -> &'static str {
        UrlDecodeUni.name()
    }
}

/// Base64 decode transformation.
///
/// As ModSecurity v3.0.19: what is outside the standard alphabet (padding,
/// NUL, `-` and `_` too) is skipped. Up to v3.0.17 it ended the decoding or
/// left the value encoded, which hid it from the rules.
pub struct Base64Decode;

impl Transformation for Base64Decode {
    fn transform<'a>(&self, input: &'a str) -> Cow<'a, str> {
        if input.is_empty() {
            return Cow::Borrowed(input);
        }
        let decoded = base64_decode_forgiving(input.as_bytes(), false);
        Cow::Owned(crate::bytes::text_from_vec(decoded))
    }

    fn transform_bytes(&self, input: &[u8]) -> Option<Vec<u8>> {
        // A byte that is not ASCII is skipped, in either form
        (!input.is_empty()).then(|| base64_decode_forgiving(input, false))
    }

    fn name(&self) -> &'static str {
        "base64Decode"
    }
}

/// Forgiving base64 decode: `t:base64DecodeExt`.
pub struct Base64DecodeExt;

/// The value of a digit of either base64 alphabet.
const fn base64_digit(byte: u8) -> Option<u8> {
    match byte {
        b'A'..=b'Z' => Some(byte - b'A'),
        b'a'..=b'z' => Some(byte - b'a' + 26),
        b'0'..=b'9' => Some(byte - b'0' + 52),
        b'+' | b'-' => Some(62),
        b'/' | b'_' => Some(63),
        _ => None,
    }
}

/// As `Base64::decodeForgivenTable` (`utils/base64.cc`, v3.0.19): the digits
/// of the standard alphabet, with `url_safe` those of the URL-safe one too,
/// are decoded and every other byte is skipped, padding included, so neither
/// a foreign character nor padding in the wrong place keeps a value from
/// being decoded. Digits that do not fill a byte are dropped.
fn base64_decode_forgiving(input: &[u8], url_safe: bool) -> Vec<u8> {
    let mut out = Vec::with_capacity(input.len() / 4 * 3 + 2);
    let mut bits = 0u32;
    let mut digits = 0usize;
    const DIGITS: [u8; 256] = {
        let mut t = [0xff; 256];
        let mut b = 0;
        while b < 256 {
            if let Some(digit) = base64_digit(b as u8) {
                t[b] = digit;
            }
            b += 1;
        }
        t
    };
    for &byte in input {
        let digit = DIGITS[usize::from(byte)];
        if digit == 0xff || (!url_safe && matches!(byte, b'-' | b'_')) {
            continue;
        }
        bits = (bits << 6) | u32::from(digit);
        digits += 1;
        match digits % 4 {
            2 => out.push((bits >> 4) as u8),
            3 => out.push((bits >> 2) as u8),
            0 => out.push(bits as u8),
            _ => {}
        }
    }
    out
}

impl Transformation for Base64DecodeExt {
    fn transform<'a>(&self, input: &'a str) -> Cow<'a, str> {
        if input.is_empty() {
            return Cow::Borrowed(input);
        }
        // No part of a character that is not ASCII is a digit, so the
        // stand-in of a byte is skipped as the byte would be.
        let decoded = base64_decode_forgiving(input.as_bytes(), true);
        Cow::Owned(crate::bytes::text_from_vec(decoded))
    }

    fn name(&self) -> &'static str {
        "base64DecodeExt"
    }
}

/// Hex decode transformation, as `hex_decode.cc`: every two bytes are read
/// as digits, whatever they are, and an odd last one is dropped.
pub struct HexDecode;

impl Transformation for HexDecode {
    fn transform<'a>(&self, input: &'a str) -> Cow<'a, str> {
        // v3's `x2c`
        let digit = |c: u8| {
            if c >= b'A' {
                (c & 0xdf).wrapping_sub(b'A').wrapping_add(10)
            } else {
                c.wrapping_sub(b'0')
            }
        };
        let bytes = crate::bytes::request_bytes(input);
        let out = bytes
            .chunks_exact(2)
            .map(|c| digit(c[0]).wrapping_mul(16).wrapping_add(digit(c[1])))
            .collect();
        Cow::Owned(crate::bytes::text_from_vec(out))
    }

    fn name(&self) -> &'static str {
        "hexDecode"
    }
}

/// The named entities of `html_entity_decode.cc` (v3.0.19): every one of the
/// HTML specification that is a single ASCII character, a no-break space or
/// a soft hyphen. Those marked `true` are also written without a semicolon,
/// so a browser reads them at the start of a longer name: `&ltimg` is
/// `<img`.
const HTML_ENTITIES: [(&str, u8, bool); 44] = [
    ("amp", b'&', true),
    ("apos", b'\'', false),
    ("ast", b'*', false),
    ("bsol", b'\\', false),
    ("colon", b':', false),
    ("comma", b',', false),
    ("commat", b'@', false),
    ("diacriticalgrave", b'`', false),
    ("dollar", b'$', false),
    ("equals", b'=', false),
    ("excl", b'!', false),
    ("grave", b'`', false),
    ("gt", b'>', true),
    ("hat", b'^', false),
    ("lbrace", b'{', false),
    ("lbrack", b'[', false),
    ("lcub", b'{', false),
    ("lowbar", b'_', false),
    ("lpar", b'(', false),
    ("lsqb", b'[', false),
    ("lt", b'<', true),
    ("midast", b'*', false),
    ("nbsp", 0xa0, true),
    ("newline", b'\n', false),
    ("nonbreakingspace", 0xa0, false),
    ("num", b'#', false),
    ("percnt", b'%', false),
    ("period", b'.', false),
    ("plus", b'+', false),
    ("quest", b'?', false),
    ("quot", b'"', true),
    ("rbrace", b'}', false),
    ("rbrack", b']', false),
    ("rcub", b'}', false),
    ("rpar", b')', false),
    ("rsqb", b']', false),
    ("semi", b';', false),
    ("shy", 0xad, true),
    ("sol", b'/', false),
    ("tab", b'\t', false),
    ("underbar", b'_', false),
    ("verbar", b'|', false),
    ("vert", b'|', false),
    ("verticalline", b'|', false),
];

/// The entity at the start of `s`, which starts with `&`: the byte it writes
/// and its length without a semicolon. `Err` is how much to copy as it is.
fn html_entity(s: &[u8]) -> Result<(u8, usize), usize> {
    let run = |from: usize, is: fn(&u8) -> bool| {
        s.get(from..)
            .map_or(0, |t| t.iter().take_while(|b| is(b)).count())
    };
    if s.get(1) == Some(&b'#') {
        let hex = matches!(s.get(2), Some(b'x' | b'X'));
        let (from, radix, digits) = if hex {
            (3, 16, run(3, u8::is_ascii_hexdigit))
        } else {
            (2, 10, run(2, u8::is_ascii_digit))
        };
        if digits == 0 {
            return Err(from.min(s.len()));
        }
        // `strtol`, which stops at the largest long, cut to a byte
        let code = s[from..from + digits].iter().fold(0i64, |n, &b| {
            let digit = char::from(b).to_digit(radix).unwrap_or(0);
            n.saturating_mul(i64::from(radix))
                .saturating_add(i64::from(digit))
        });
        return Ok((code as u8, from + digits));
    }
    let len = run(1, u8::is_ascii_alphanumeric);
    let name = &s[1..1 + len];
    HTML_ENTITIES
        .iter()
        .filter(|(n, _, legacy)| {
            (n.len() == len || (*legacy && n.len() < len))
                && name[..n.len()].eq_ignore_ascii_case(n.as_bytes())
        })
        .max_by_key(|(n, _, _)| n.len())
        .map(|(n, byte, _)| (*byte, 1 + n.len()))
        .ok_or(1 + len)
}

/// HTML entity decode transformation, as `html_entity_decode.cc`: the
/// semicolon is optional, and a number is cut to its low byte.
pub struct HtmlEntityDecode;

impl Transformation for HtmlEntityDecode {
    fn transform<'a>(&self, input: &'a str) -> Cow<'a, str> {
        if self.leaves_unchanged(input) {
            return Cow::Borrowed(input);
        }
        let bytes = crate::bytes::request_bytes(input);
        let mut out = Vec::with_capacity(bytes.len());
        let mut rest = &bytes[..];
        while let Some(at) = memchr::memchr(b'&', rest) {
            out.extend_from_slice(&rest[..at]);
            rest = &rest[at..];
            match html_entity(rest) {
                Ok((byte, len)) => {
                    out.push(byte);
                    let semicolon = rest.get(len) == Some(&b';');
                    rest = &rest[len + usize::from(semicolon)..];
                }
                Err(len) => {
                    out.extend_from_slice(&rest[..len]);
                    rest = &rest[len..];
                }
            }
        }
        out.extend_from_slice(rest);
        if out == *bytes {
            return Cow::Borrowed(input);
        }
        Cow::Owned(crate::bytes::text_from_vec(out))
    }

    // An entity starts with `&`.
    fn leaves_unchanged(&self, input: &str) -> bool {
        !input.as_bytes().contains(&b'&')
    }

    fn name(&self) -> &'static str {
        "htmlEntityDecode"
    }
}

/// The digits of an escape, if every one of them is a hexadecimal digit.
fn hex(digits: Option<&[u8]>) -> Option<&[u8]> {
    digits.filter(|d| d.iter().all(u8::is_ascii_hexdigit))
}

/// The number the hexadecimal digits of an escape write.
fn hex_u32(digits: &[u8]) -> Option<u32> {
    u32::from_str_radix(std::str::from_utf8(digits).ok()?, 16).ok()
}

/// The byte v3 writes for an escaped code point: for a fullwidth form of
/// an ASCII character that character, for any other its low byte.
fn low_byte(code: u32) -> u8 {
    if (0xff01..=0xff5e).contains(&code) {
        (code - 0xfee0) as u8
    } else {
        code as u8
    }
}

/// Run an escape decoder over the bytes of `input`, which holds a
/// backslash. A decoded byte is that byte in the result: with its
/// neighbours it is the text they form, and where they form none it is kept
/// as itself (crate::bytes).
fn decode_escapes(input: &str, decode: fn(&[u8], &mut Vec<u8>)) -> String {
    let input = crate::bytes::request_bytes(input);
    let mut out = Vec::with_capacity(input.len());
    decode(&input, &mut out);
    crate::bytes::text_from_vec(out)
}

/// JavaScript decode transformation.
pub struct JsDecode;

/// Decode the escapes of `input`, which holds a backslash, as `js_decode.cc`
/// reads them: `\uHHHH`, `\xHH`, up to three octal digits (two when three
/// would exceed a byte), and the C escapes `\a \b \f \n \r \t \v`. `\uHHHH`
/// is the low byte of the code point, or the ASCII character of a fullwidth
/// form. A backslash before anything else is dropped and the character after
/// it kept, and one that ends the value stays.
fn js_decode(input: &[u8], out: &mut Vec<u8>) {
    let mut run = 0;
    let mut i = 0;
    while let Some(offset) = memchr::memchr(b'\\', &input[i..]) {
        let at = i + offset;
        let Some(&escaped) = input.get(at + 1) else {
            break;
        };
        out.extend_from_slice(&input[run..at]);
        // Unless an escape is decoded, only the backslash goes.
        run = at + 1;
        i = at + 2;
        match escaped {
            b'u' => {
                if let Some(code) = hex(input.get(at + 2..at + 6)).and_then(hex_u32) {
                    out.push(low_byte(code));
                    i = at + 6;
                    run = i;
                }
            }
            b'x' => {
                if let Some(byte) = hex(input.get(at + 2..at + 4)).and_then(hex_u32) {
                    out.push(byte as u8);
                    i = at + 4;
                    run = i;
                }
            }
            b'0'..=b'7' => {
                let digits = input[at + 1..]
                    .iter()
                    .take(3)
                    .take_while(|b| matches!(b, b'0'..=b'7'))
                    .count();
                let digits = if digits == 3 && escaped > b'3' {
                    2
                } else {
                    digits
                };
                i = at + 1 + digits;
                run = i;
                out.push(
                    input[at + 1..i]
                        .iter()
                        .fold(0, |value, digit| value * 8 + (digit - b'0')),
                );
            }
            b'a' | b'b' | b'f' | b'n' | b'r' | b't' | b'v' => {
                out.push(match escaped {
                    b'a' => 0x07,
                    b'b' => 0x08,
                    b'f' => 0x0c,
                    b'n' => b'\n',
                    b'r' => b'\r',
                    b't' => b'\t',
                    _ => 0x0b,
                });
                run = i;
            }
            _ => {}
        }
    }
    out.extend_from_slice(&input[run..]);
}

impl Transformation for JsDecode {
    fn transform<'a>(&self, input: &'a str) -> Cow<'a, str> {
        if !input.as_bytes().contains(&b'\\') {
            return Cow::Borrowed(input);
        }
        Cow::Owned(decode_escapes(input, js_decode))
    }

    fn transform_bytes(&self, input: &[u8]) -> Option<Vec<u8>> {
        input.contains(&b'\\').then(|| {
            let mut out = Vec::with_capacity(input.len());
            js_decode(input, &mut out);
            out
        })
    }

    // Every character but `\` is copied.
    fn leaves_unchanged(&self, input: &str) -> bool {
        !input.as_bytes().contains(&b'\\')
    }

    fn name(&self) -> &'static str {
        "jsDecode"
    }
}

/// CSS decode transformation.
pub struct CssDecode;

/// Decode the escapes of `input`, which holds a backslash, as
/// `css_decode_inplace` (`css_decode.cc`) reads them: a backslash and up to
/// six hexadecimal digits are the low byte of that number (or the ASCII
/// character of a fullwidth form), and one
/// whitespace character (or a CRLF) after the digits belongs to the escape. A
/// backslash before a newline (LF, CR, CRLF or FF) goes with it, one before any other
/// character is dropped and the character kept, and one that ends the value
/// is dropped.
fn css_decode(input: &[u8], out: &mut Vec<u8>) {
    let mut run = 0;
    let mut i = 0;
    while let Some(offset) = memchr::memchr(b'\\', &input[i..]) {
        let at = i + offset;
        out.extend_from_slice(&input[run..at]);
        let start = at + 1;
        let end = start
            + input[start..]
                .iter()
                .take(6)
                .take_while(|b| b.is_ascii_hexdigit())
                .count();
        if end > start {
            let space = match input[end..] {
                [b'\r', b'\n', ..] => 2,
                [b' ' | b'\t'..=b'\r', ..] => 1,
                _ => 0,
            };
            i = end + space;
            let code = hex_u32(&input[start..end]).expect("one to six hex digits");
            out.push(low_byte(code));
            run = i;
        } else {
            let newline = match input[start..] {
                [b'\r', b'\n', ..] => 2,
                [b'\n' | b'\r' | b'\x0c', ..] => 1,
                _ => 0,
            };
            run = start + newline;
            i = (start + newline.max(1)).min(input.len());
        }
    }
    out.extend_from_slice(&input[run..]);
}

impl Transformation for CssDecode {
    fn transform<'a>(&self, input: &'a str) -> Cow<'a, str> {
        if !input.as_bytes().contains(&b'\\') {
            return Cow::Borrowed(input);
        }
        Cow::Owned(decode_escapes(input, css_decode))
    }

    // Every character but `\` is copied.
    fn leaves_unchanged(&self, input: &str) -> bool {
        !input.as_bytes().contains(&b'\\')
    }

    fn name(&self) -> &'static str {
        "cssDecode"
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_url_decode() {
        let t = UrlDecode;
        assert_eq!(t.transform("hello%20world"), "hello world");
        assert_eq!(t.transform("test%2Fpath"), "test/path");
    }

    /// A decoded byte that is not UTF-8 no longer stops decoding.
    #[test]
    fn url_decoding_keeps_bytes_that_are_not_utf8() {
        for t in [&UrlDecode as &dyn Transformation, &UrlDecodeUni] {
            let out = t.transform("%3Cscript%3E%ff");
            assert_eq!(&*crate::bytes::request_bytes(&out), b"<script>\xff");
            let out = t.transform("%c0%af..%c0%af");
            assert_eq!(&*crate::bytes::request_bytes(&out), b"\xc0\xaf..\xc0\xaf");
            assert_eq!(t.transform("%E2%82%AC"), "\u{20ac}");
            assert_eq!(t.transform("100%"), "100%");
            assert_eq!(t.transform("a%zzb%4"), "a%zzb%4");
            assert_eq!(t.transform("cat+/etc/passwd"), "cat /etc/passwd");
            assert!(matches!(t.transform("plain"), Cow::Borrowed(_)));
        }
        // `%XX` is a byte in t:urlDecodeUni too, not a Latin-1 character
        assert_eq!(UrlDecodeUni.transform("caf%c3%a9"), "caf\u{e9}");
        assert_eq!(UrlDecodeUni.transform("%u0041%u00"), "A%u00");
        assert_eq!(UrlDecode.transform("%u0041"), "%u0041");
    }

    #[test]
    fn url_decode_reads_a_plus_as_a_space() {
        let t = UrlDecode;
        assert_eq!(t.transform("a+b%2Bc"), "a b+c");
        assert_eq!(t.transform("%4+%+5%"), "%4 % 5%");
        assert!(matches!(t.transform("a%zzb"), Cow::Borrowed(_)));
        assert!(!t.leaves_unchanged("a+b"));
        // What does not decode to UTF-8 is kept as the byte it is.
        let out = t.transform("%FF+");
        assert_eq!(&*crate::bytes::request_bytes(&out), b"\xff ");
    }

    #[test]
    fn url_decode_uni_folds_fullwidth_ascii_escapes() {
        let t = UrlDecodeUni;
        for ascii in b'!'..=b'~' {
            let escaped = format!("%u{:04X}", u32::from(ascii) + 0xfee0);
            assert_eq!(t.transform(&escaped), char::from(ascii).to_string());
        }
        assert_eq!(t.transform("%UFF21"), "A");
        assert_eq!(t.transform("Ａ"), "Ａ");
    }

    /// Without a unicode map v3 keeps only the low byte of `%uXXXX`, or the
    /// ASCII character of a fullwidth form (url_decode_uni.cc:83-98), as
    /// t:jsDecode and t:cssDecode do.
    #[test]
    fn url_decode_uni_keeps_only_the_low_byte() {
        assert_eq!(
            decoded_bytes(&UrlDecodeUni, "%u4f60%ud800%uFF00%uff5f%u00e9%u0041"),
            b"`\0\0_\xe9A"
        );
    }

    #[test]
    fn test_base64_decode() {
        let t = Base64Decode;
        assert_eq!(t.transform("aGVsbG8="), "hello");
    }

    #[test]
    fn base64_decode_ext_skips_what_is_no_digit() {
        let t = Base64DecodeExt;
        for (input, decoded) in [
            (&b"YWJj??ZGVm"[..], &b"abcdef"[..]),
            (b"YWJj\r\nZGVm", b"abcdef"),
            (b"YQ", b"a"),
            (b"YQ==", b"a"),
            (b"YWI", b"ab"),
            (b"YWI=", b"ab"),
            (b"YWJjZ", b"abc"),
            (b"/w.\xffCA", b"\xff\0\x80"),
            (b"_wCA", b"\xff\0\x80"),
            (b"-_-_", b"\xfb\xff\xbf"),
            (b"Y=Q", b"a"),
            (b"YWJjZ=", b"abc"),
            (b"Y==Q", b"a"),
            (b"??", b""),
        ] {
            let input = crate::bytes::text(input);
            let out = t.transform(&input);
            assert_eq!(&*crate::bytes::request_bytes(&out), decoded, "{input:?}");
        }
        assert_eq!(t.transform("aGVs bG8"), "hello");
        assert!(matches!(t.transform(""), Cow::Borrowed(_)));
    }

    #[test]
    fn test_html_entity_decode() {
        let t = HtmlEntityDecode;
        assert_eq!(t.transform("&lt;script&gt;"), "<script>");
        assert_eq!(t.transform("&#60;"), "<");
    }

    #[test]
    fn test_js_decode() {
        let t = JsDecode;
        assert_eq!(t.transform(r"\x3cscript\x3e"), "<script>");
        assert_eq!(t.transform(r"\u003c"), "<");
    }

    /// The bytes `t` makes of `input`, a stand-in read as its byte.
    fn decoded_bytes(t: &dyn Transformation, input: &str) -> Vec<u8> {
        crate::bytes::request_bytes(&t.transform(input)).into_owned()
    }

    /// An escape below 256 is the byte of that number, as v3 writes it, not
    /// the two bytes of the Latin-1 character; decoded bytes that form
    /// UTF-8 are that text.
    #[test]
    fn escape_decoders_write_the_byte_an_escape_names() {
        assert_eq!(decoded_bytes(&JsDecode, r"\xff\x00\u00e9"), b"\xff\0\xe9");
        assert_eq!(JsDecode.transform(r"\xc3\xa9"), "\u{e9}");
        assert_eq!(decoded_bytes(&CssDecode, r"\ff \0 \e9"), b"\xff\0\xe9");
        assert_eq!(CssDecode.transform(r"\c3\a9"), "\u{e9}");
        // A byte that was not UTF-8 in the input stays that byte
        let raw = crate::bytes::text(b"\xff\\x41");
        assert_eq!(decoded_bytes(&JsDecode, &raw), b"\xffA");
        assert_eq!(decoded_bytes(&CssDecode, &raw), b"\xffx41");
    }

    #[test]
    fn js_decode_reads_octal_and_c_escapes_and_drops_other_backslashes() {
        let t = JsDecode;
        for (input, decoded) in [
            (&br"\q\?\/"[..], &b"q?/"[..]),
            (br"\a\b\f\n\r\t\v", b"\x07\x08\x0c\n\r\t\x0b"),
            (br"\101\7\18\0", b"A\x07\x018\0"),
            (br"\377\400\777", b"\xff\x200?7"),
            (br"\x4\xzz\u00e\uzzzz", b"x4xzzu00euzzzz"),
            (br"\uff1c\uFF5E\uff5f", b"<~_"),
            (br"\\\'\x22", b"\\'\""),
            (b"\\\xc3\xa9\\", b"\xc3\xa9\\"),
            (b"a\\", b"a\\"),
        ] {
            let input = crate::bytes::text(input);
            let out = t.transform(&input);
            assert_eq!(&*crate::bytes::request_bytes(&out), decoded, "{input:?}");
        }
        assert_eq!(t.transform(r"\xc3\251"), "\u{e9}");
        assert_eq!(t.transform("caf\u{e9}\\\u{e9}\\"), "caf\u{e9}\u{e9}\\");
    }

    #[test]
    fn css_decode_drops_a_stray_backslash_and_folds_fullwidth_forms() {
        let t = CssDecode;
        for (input, decoded) in [
            (&br"\q\-\\"[..], &b"q-\\"[..]),
            (b"a\\\nb", b"ab"),
            (b"a\\", b"a"),
            (br"\ff1c\00ff1c\FF5E\ff5f", b"<<~_"),
            (b"\\41\rb\\42\x0bc\\43\x0c\\44  d", b"AbBcCD d"),
            (br"\ff\0 \41", b"\xff\0A"),
            (b"\\\xc3\xa9\\ x", b"\xc3\xa9 x"),
        ] {
            let input = crate::bytes::text(input);
            let out = t.transform(&input);
            assert_eq!(&*crate::bytes::request_bytes(&out), decoded, "{input:?}");
        }
        assert_eq!(t.transform("caf\u{e9}\\\u{e9}\\"), "caf\u{e9}\u{e9}");
    }

    /// v3 keeps only the low byte of a code point above 255 that is no
    /// fullwidth form of ASCII (js_decode.cc:41-48, css_decode.cc:58-112).
    #[test]
    fn escapes_above_255_keep_only_the_low_byte() {
        assert_eq!(
            decoded_bytes(&JsDecode, r"\u4f60\ud800\uff00\uff5f\uFF5C"),
            b"`\0\0_|"
        );
        assert_eq!(
            decoded_bytes(&CssDecode, r"\4f60\d800 \fff\1f37a\1ff1c\110000"),
            b"`\0\xffz\x1c\0"
        );
        assert_eq!(
            decoded_bytes(&CssDecode, r"\0ff1c\00ff1c\ff00\ff5f"),
            b"<<\0_"
        );
    }
}
