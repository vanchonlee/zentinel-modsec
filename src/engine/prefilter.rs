//! One pass over a value for every pattern rule of a phase.
//!
//! Without it each `@rx` and `@pm` rule transforms and searches every value on
//! its own. Here a value is transformed once per distinct step (the rules'
//! pipelines share prefixes, see [`Step`]), and each distinct text that comes
//! out is read once ([`Grams`]) for the literals every rule's pattern cannot
//! match without ([`Needs`]). A rule whose literals do not occur is not run on
//! the value; any other runs as before, on the text already made. The filter
//! only ever leaves out rules that cannot match, so what a request matches,
//! in which order and with what data, is the same with and without it.
//!
//! Patterns without a useful literal are searched together by one
//! [`RegexSet`], and each runs on its own only when that finds any of them.

use super::ruleset::CompiledRule;
use crate::parser::{VariableName, VariableSpec};
use crate::transformations::Transformation;
use crate::variables::{HashMapCollection, RequestData};
use regex::bytes::{RegexSet, RegexSetBuilder};
use regex_syntax::hir::{Class, Hir, HirKind};
use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

/// Conjuncts kept per rule: a match needs a literal of each.
const PLANES: usize = 3;
/// Longest cross product of exact strings kept while reading a pattern.
const CROSS_LIMIT: usize = 256;
/// Most literals one conjunct may have.
const SET_LIMIT: usize = 4000;
/// Expected hits per byte above which a conjunct is not worth having.
const COST_LIMIT: f64 = 0.03;

type Set = BTreeSet<Vec<u8>>;

/// How often a byte (lowercased) is expected in a value. Only steers which
/// literals are chosen, never what is correct.
fn frequency(b: u8) -> f64 {
    match b {
        b'0'..=b'9' => 0.03,
        b'e' | b'a' | b't' | b'o' | b'i' | b'n' | b's' | b'r' => 0.04,
        b'a'..=b'z' => 0.02,
        b'.' | b'-' | b'_' | b'=' | b':' | b'/' | b'%' | b' ' | b',' | b'"' => 0.02,
        b'{' | b'}' | b'(' | b')' | b'[' | b']' | b'\'' | b'+' | b'?' | b';' | b'|' => 0.004,
        _ => 0.001,
    }
}
fn literal_cost(l: &[u8]) -> f64 {
    // Any value of some length holds any one letter.
    if let [b'a'..=b'z' | b'0'..=b'9'] = l {
        return 1.0;
    }
    l.iter().map(|&b| frequency(b)).product()
}
fn cost(s: &Set) -> f64 {
    s.iter().map(|l| literal_cost(l)).sum()
}

/// Per word of the planes, the bits a literal sets.
type Sets = Box<[(u32, u64)]>;

struct Literal {
    text: Box<[u8]>,
    /// How many bytes of it follow the gram.
    after: usize,
    sets: Sets,
}

/// Finds literals by one gram of each: its rarest four bytes, or all of a
/// shorter one. Two small bitmaps answer for almost every position of a text
/// that no literal's gram ends there, without a branch or a chain of loads as
/// an automaton has.
struct Grams {
    /// Hashed grams of four and three bytes.
    long: Vec<u64>,
    /// Grams of two bytes as they are.
    pair: Vec<u64>,
    /// The literals of one byte, looked for by presence.
    single: Vec<(Vec<u8>, Sets)>,
    /// Open addressing: length and gram, then where its literals are.
    index: Vec<(u64, u32, u32)>,
    literals: Vec<Literal>,
}
const LONG_BITS: u32 = 18;
#[inline(always)]
fn hash(gram: u32) -> usize {
    (gram.wrapping_mul(0x9E37_79B1) >> (32 - LONG_BITS)) as usize
}
#[inline(always)]
fn hash3(gram: u32) -> usize {
    ((gram & 0xff_ffff).wrapping_mul(0x85EB_CA77) >> (32 - LONG_BITS)) as usize
}

impl Grams {
    fn new(literals: BTreeMap<Vec<u8>, BTreeMap<u32, u64>>) -> Self {
        let mut by_gram: BTreeMap<u64, Vec<Literal>> = BTreeMap::new();
        let mut single = Vec::new();
        for (literal, sets) in literals {
            if let [byte] = literal[..] {
                let sets: Sets = sets.into_iter().collect();
                match single
                    .iter_mut()
                    .find(|s: &&mut (Vec<u8>, Sets)| s.1 == sets)
                {
                    Some(s) => s.0.push(byte),
                    None => single.push((vec![byte], sets)),
                }
                continue;
            }
            let n = literal.len().min(4);
            let at = (0..=literal.len() - n)
                .min_by(|&a, &b| {
                    literal_cost(&literal[a..a + n]).total_cmp(&literal_cost(&literal[b..b + n]))
                })
                .unwrap_or(0);
            let gram = literal[at..at + n]
                .iter()
                .fold(0u32, |g, &b| g << 8 | u32::from(b));
            let after = literal.len() - at - n;
            by_gram
                .entry((n as u64) << 32 | u64::from(gram))
                .or_default()
                .push(Literal {
                    text: literal.into_boxed_slice(),
                    after,
                    sets: sets.into_iter().collect(),
                });
        }
        let mut out = Self {
            long: vec![0; 1 << (LONG_BITS - 6)],
            pair: vec![0; 1024],
            single,
            index: vec![(0, 0, 0); (by_gram.len() * 4).next_power_of_two()],
            literals: Vec::new(),
        };
        for (key, literals) in by_gram {
            let gram = key as u32;
            let mut set = |map: usize, at: usize| {
                let map = if map == 0 {
                    &mut out.long
                } else {
                    &mut out.pair
                };
                map[at / 64] |= 1 << (at % 64);
            };
            match key >> 32 {
                4 => set(0, hash(gram)),
                3 => set(0, hash3(gram)),
                _ => set(1, gram as usize),
            }
            let mut at = Self::slot(key, out.index.len());
            while out.index[at].0 != 0 {
                at = (at + 1) & (out.index.len() - 1);
            }
            let start = out.literals.len() as u32;
            out.literals.extend(literals);
            out.index[at] = (key, start, out.literals.len() as u32);
        }
        out
    }
    fn slot(key: u64, len: usize) -> usize {
        (key.wrapping_mul(0x9E37_79B9_7F4A_7C15) >> 32) as usize & (len - 1)
    }

    fn scan(&self, text: &[u8], folded: &mut Vec<u8>, planes: &mut [u64]) {
        let long: &[u64; 1 << (LONG_BITS - 6)] = match self.long.as_slice().try_into() {
            Ok(long) => long,
            Err(_) => return,
        };
        let pair: &[u64; 1024] = match self.pair.as_slice().try_into() {
            Ok(pair) => pair,
            Err(_) => return,
        };
        folded.clear();
        folded.extend_from_slice(text);
        folded.make_ascii_lowercase();
        let mut test = |i: usize, gram: u32, four: bool| {
            let (h4, h3, h2) = (hash(gram), hash3(gram), (gram & 0xffff) as usize);
            let hit4 = long[h4 / 64] >> (h4 % 64);
            let hit3 = long[h3 / 64] >> (h3 % 64);
            let hit2 = pair[h2 / 64] >> (h2 % 64);
            if (hit4 | hit3 | hit2) & 1 != 0 {
                if hit4 & 1 != 0 && four {
                    self.verify(4 << 32 | u64::from(gram), text, i, planes);
                }
                if hit3 & 1 != 0 && i >= 2 {
                    self.verify(3 << 32 | u64::from(gram & 0xff_ffff), text, i, planes);
                }
                if hit2 & 1 != 0 && i >= 1 {
                    self.verify(2 << 32 | u64::from(gram & 0xffff), text, i, planes);
                }
            }
        };
        let mut gram = 0;
        for (i, &b) in folded.iter().take(3).enumerate() {
            gram = gram << 8 | u32::from(b);
            test(i, gram, false);
        }
        for (i, w) in folded.windows(4).enumerate() {
            test(i + 3, u32::from_be_bytes([w[0], w[1], w[2], w[3]]), true);
        }
    }

    /// Set the bits of the literals whose gram `key` ends at `last`, where
    /// the rest of the literal is there too.
    #[inline(never)]
    fn verify(&self, key: u64, text: &[u8], last: usize, planes: &mut [u64]) {
        let mut at = Self::slot(key, self.index.len());
        while self.index[at].0 != key {
            if self.index[at].0 == 0 {
                return;
            }
            at = (at + 1) & (self.index.len() - 1);
        }
        for Literal {
            text: literal,
            after,
            sets,
        } in &self.literals[self.index[at].1 as usize..self.index[at].2 as usize]
        {
            if sets
                .iter()
                .all(|&(word, mask)| planes[word as usize] & mask == mask)
            {
                continue;
            }
            let end = last + 1 + after;
            let found = end >= literal.len()
                && text
                    .get(end - literal.len()..end)
                    .is_some_and(|t| t.eq_ignore_ascii_case(literal));
            if found {
                for &(word, mask) in &**sets {
                    planes[word as usize] |= mask;
                }
            }
        }
    }
}

/// What every match of a pattern contains, ASCII case folded.
struct Needs {
    /// All the strings it matches, when they are few.
    exact: Option<Set>,
    /// Sets of which every match contains a member each.
    all_of: Vec<Set>,
}

fn unit() -> Set {
    Set::from([Vec::new()])
}
fn useful(s: &Set) -> bool {
    !s.is_empty() && !s.contains(&Vec::new())
}
fn cross(a: &Set, b: &Set) -> Option<Set> {
    if a.len() * b.len() > CROSS_LIMIT {
        return None;
    }
    let mut out = Set::new();
    for x in a {
        for y in b {
            out.insert([x.as_slice(), y].concat());
        }
    }
    Some(out)
}

impl Needs {
    fn none() -> Self {
        Self {
            exact: None,
            all_of: vec![],
        }
    }
    fn exactly(s: Set) -> Self {
        Self {
            exact: Some(s),
            all_of: vec![],
        }
    }
    fn sets(self) -> Vec<Set> {
        let mut all = self.all_of;
        all.extend(self.exact.filter(useful));
        all
    }
    fn best(self) -> Option<Set> {
        self.sets()
            .into_iter()
            .min_by(|a, b| cost(a).total_cmp(&cost(b)))
    }

    fn of(hir: &Hir) -> Self {
        match hir.kind() {
            HirKind::Empty | HirKind::Look(_) => Self::exactly(unit()),
            HirKind::Literal(l) => Self::exactly(Set::from([l.0.to_ascii_lowercase()])),
            HirKind::Class(class) => {
                let mut set = Set::new();
                match class {
                    Class::Bytes(c) => {
                        for r in c.iter() {
                            set.extend((r.start()..=r.end()).map(|b| vec![b.to_ascii_lowercase()]));
                        }
                    }
                    Class::Unicode(c) => {
                        for r in c.iter() {
                            if u32::from(r.end()) - u32::from(r.start()) > 64 {
                                return Self::none();
                            }
                            set.extend(
                                (r.start()..=r.end())
                                    .map(|c| c.to_string().to_ascii_lowercase().into_bytes()),
                            );
                        }
                    }
                }
                if set.is_empty() || set.len() > 24 {
                    Self::none()
                } else {
                    Self::exactly(set)
                }
            }
            HirKind::Capture(c) => Self::of(&c.sub),
            HirKind::Repetition(r) => {
                let sub = Self::of(&r.sub);
                if r.min == 0 {
                    return match sub.exact {
                        Some(mut e) if r.max == Some(1) => {
                            e.insert(Vec::new());
                            Self::exactly(e)
                        }
                        _ => Self::none(),
                    };
                }
                let Some(e) = &sub.exact else {
                    return Self {
                        exact: None,
                        all_of: sub.all_of,
                    };
                };
                let mut power = e.clone();
                let mut n = 1;
                while n < r.min.min(4) {
                    let Some(next) = cross(&power, e) else { break };
                    power = next;
                    n += 1;
                }
                if r.max == Some(r.min) && n == r.min {
                    Self::exactly(power)
                } else {
                    Self {
                        exact: None,
                        all_of: [power].into_iter().filter(useful).collect(),
                    }
                }
            }
            HirKind::Concat(parts) => {
                let mut run = unit();
                let mut whole = true;
                let mut all_of = Vec::new();
                for part in parts {
                    let needs = Self::of(part);
                    match needs.exact {
                        Some(e) => match cross(&run, &e) {
                            Some(next) => run = next,
                            None => {
                                all_of.push(std::mem::replace(&mut run, e));
                                whole = false;
                            }
                        },
                        None => {
                            all_of.push(std::mem::replace(&mut run, unit()));
                            all_of.extend(needs.all_of);
                            whole = false;
                        }
                    }
                }
                if whole {
                    return Self::exactly(run);
                }
                all_of.push(run);
                all_of.retain(useful);
                Self {
                    exact: None,
                    all_of,
                }
            }
            HirKind::Alternation(branches) => {
                let needs: Vec<Needs> = branches.iter().map(Self::of).collect();
                if needs.iter().all(|n| n.exact.is_some()) {
                    let all: Set = needs
                        .into_iter()
                        .filter_map(|n| n.exact)
                        .flatten()
                        .collect();
                    return if all.len() <= SET_LIMIT {
                        Self::exactly(all)
                    } else {
                        Self::none()
                    };
                }
                let mut all = Set::new();
                for n in needs {
                    let Some(best) = n.best() else {
                        return Self::none();
                    };
                    all.extend(best);
                }
                if all.len() > SET_LIMIT {
                    return Self::none();
                }
                Self {
                    exact: None,
                    all_of: vec![all],
                }
            }
        }
    }
}

/// The conjuncts worth looking for, the most selective first.
pub(crate) fn conjuncts(hir: &Hir) -> Vec<Set> {
    chosen(Needs::of(hir).sets())
}
/// The one conjunct of a phrase list. None if a phrase holds a character that
/// stands for a byte (crate::bytes): the operator reads the value as text,
/// the automaton as the request's bytes, and only there they differ.
pub(crate) fn phrases(list: &[String]) -> Vec<Set> {
    if !list
        .iter()
        .all(|p| !p.is_empty() && p.chars().all(|c| crate::bytes::raw_byte(c).is_none()))
    {
        return Vec::new();
    }
    chosen(vec![list
        .iter()
        .map(|p| p.to_ascii_lowercase().into_bytes())
        .collect()])
}
fn chosen(sets: Vec<Set>) -> Vec<Set> {
    let mut sets: Vec<(f64, Set)> = sets
        .into_iter()
        .filter(useful)
        .map(|s| (cost(&s), s))
        .filter(|(c, _)| *c < COST_LIMIT)
        .collect();
    sets.sort_by(|a, b| a.0.total_cmp(&b.0));
    sets.dedup_by(|a, b| a.1 == b.1);
    sets.into_iter().take(PLANES).map(|(_, s)| s).collect()
}

// What a text holds, one bit per kind of byte a transformation reacts to.
const PCT: u32 = 1;
const PLUS: u32 = 1 << 1;
const AMP: u32 = 1 << 2;
const BSL: u32 = 1 << 3;
const NUL: u32 = 1 << 4;
const HIGH: u32 = 1 << 5;
const UPPER: u32 = 1 << 6;
const SPACE: u32 = 1 << 7;
const QUOTE: u32 = 1 << 8;
const SEPARATOR: u32 = 1 << 9;
const SLASH: u32 = 1 << 10;
const HASH: u32 = 1 << 11;
const STAR: u32 = 1 << 12;
const DASH: u32 = 1 << 13;

/// Kinds take the low half; above them a text's single-byte literals.
const KINDS: [u32; 256] = {
    let mut t = [0; 256];
    let mut b = 0;
    while b < 256 {
        t[b] = match b as u8 {
            b'%' => PCT,
            b'+' => PLUS,
            b'&' => AMP,
            b'\\' => BSL,
            0 => NUL,
            0x80..=0xff => HIGH,
            b'A'..=b'Z' => UPPER,
            b' ' | b'\t'..=b'\r' => SPACE,
            b'"' | b'\'' | b'^' => QUOTE,
            b',' | b';' => SEPARATOR,
            b'/' => SLASH,
            b'#' => HASH,
            b'*' => STAR,
            b'-' => DASH,
            _ => 0,
        };
        b += 1;
    }
    t
};
fn kinds(s: &[u8], table: &[u64; 256]) -> u64 {
    s.iter().fold(0, |m, &b| m | table[usize::from(b)])
}

/// How a transformation is known to leave a text alone without running it.
#[derive(Clone, Copy)]
struct Reacts {
    /// Without any of these the text stays as it is.
    to: u32,
    /// With only `UPPER` of these it is at most lowercased.
    lowercases: bool,
    /// Its own test is worth running before it.
    ask: bool,
    /// `.` and `..` alone change too.
    lone: bool,
}

fn reacts(name: &str) -> Reacts {
    let r = |to, lowercases, ask| Reacts {
        to,
        lowercases,
        ask,
        lone: false,
    };
    match name {
        "urlDecode" | "urlDecodeUni" => r(PCT | PLUS, false, false),
        "utf8ToUnicode" => r(HIGH | NUL, false, false),
        "htmlEntityDecode" => r(AMP, false, false),
        "jsDecode" | "cssDecode" => r(BSL, false, false),
        "removeNulls" => r(NUL, false, false),
        "removeWhitespace" => r(HIGH | SPACE, false, false),
        "compressWhitespace" => r(HIGH | SPACE, false, true),
        "replaceComments" => r(STAR, false, true),
        "removeCommentsChar" => r(HASH | STAR | DASH, false, true),
        "lowercase" => r(UPPER | HIGH, true, false),
        "cmdLine" => r(UPPER | HIGH | BSL | QUOTE | SEPARATOR | SPACE, true, false),
        "normalizePath" | "normalizePathWin" => Reacts {
            lone: true,
            ..r(SLASH | BSL, false, true)
        },
        _ => r(u32::MAX, false, true),
    }
}

/// One transformation after the steps before it: the rules' pipelines form a
/// tree, so a prefix several rules share runs once.
struct Step {
    parent: usize,
    transformation: Arc<dyn Transformation>,
    /// The first step with the same transformation.
    alike: usize,
    reacts: Reacts,
}

/// What the filter knows of one rule.
#[derive(Clone, Copy)]
pub(super) struct Slot {
    /// Its bit, when its pattern has literals to look for.
    bit: Option<u32>,
    /// Which of the filter's `quick` to try first on a text not read yet.
    quick: Option<u32>,
    /// The step its pipeline ends at.
    step: usize,
    /// Every step of it, when its operator reads each stage.
    each_stage: bool,
}

/// The step of a rule that transforms its values itself.
const NOWHERE: usize = usize::MAX;

/// The request collections read whole by most rules.
const SOURCES: usize = 6;
fn sources(spec: &VariableSpec) -> u8 {
    if spec.count_mode || spec.selection.is_some() {
        return 0;
    }
    match spec.name {
        VariableName::Args => 1 | 4,
        VariableName::ArgsGet => 1,
        VariableName::ArgsPost => 4,
        VariableName::ArgsNames => 2 | 8,
        VariableName::ArgsGetNames => 2,
        VariableName::ArgsPostNames => 8,
        VariableName::RequestCookies => 16,
        VariableName::RequestCookiesNames => 32,
        _ => 0,
    }
}
/// Whether the variable's values are the request's own, which stay in place
/// while a phase runs. `XML` too, but it also has a source of its own.
fn from_request(spec: &VariableSpec) -> bool {
    use VariableName::*;
    !spec.count_mode
        && matches!(
            spec.name,
            Args | ArgsGet
                | ArgsPost
                | ArgsNames
                | ArgsGetNames
                | ArgsPostNames
                | RequestCookies
                | RequestCookiesNames
                | RequestHeaders
                | RequestHeadersNames
                | RequestUri
                | RequestUriRaw
                | QueryString
                | RequestFilename
                | RequestBasename
                | Files
                | FilesNames
                | MultipartPartHeaders
                | MultipartName
                | MultipartFilename
                | Xml
                | RequestBody
        )
}

/// The rules of a phase prepared for filtering.
pub(super) struct Prefilter {
    steps: Vec<Step>,
    slots: Vec<Slot>,
    /// Of each rule's targets: the sources they read, 0 for any other target,
    /// and whether the values are the request's.
    targets: Vec<Box<[(u8, bool)]>>,
    /// The steps some rule needs of each source's values, then of any other.
    wanted: [Vec<usize>; SOURCES],
    /// Whether a rule of `rest` reads the text after each step.
    rest_reads: Vec<bool>,
    /// Bits of the rules that look at the text after each step.
    at_step: Vec<Box<[u64]>>,
    grams: Grams,
    /// Per byte, its kind and, from bit 32 up, the entries of `grams.single`
    /// it is of (its last bit stands for all past the 31st).
    table: Box<[u64; 256]>,
    /// The planes before any literal is found: set where a rule has no
    /// conjunct.
    unmet: Vec<u64>,
    words: usize,
    /// The patterns without such literals, searched together, and the bits
    /// of their rules.
    rest: Option<RegexSet>,
    weak: Vec<u64>,
    /// Conjuncts of few literals without letters, quick to look for alone.
    quick: Vec<Vec<Vec<u8>>>,
}

fn regex_set(patterns: &[String]) -> Option<RegexSet> {
    // As `@rx` compiles them, always multi-line: what matches otherwise
    // matches so too.
    RegexSetBuilder::new(patterns)
        .unicode(false)
        .dot_matches_new_line(true)
        .multi_line(true)
        .size_limit(200 << 20)
        .dfa_size_limit(8 << 20)
        .build()
        .ok()
}

impl Prefilter {
    /// `dormant` tells the rules this configuration jumps over (those of a
    /// higher paranoia level), which are left to run without a filter.
    pub(super) fn of(rules: &[CompiledRule], dormant: &[bool]) -> Option<Self> {
        let mut steps: Vec<Step> = Vec::new(); // step 0, the value itself, is implied
        let mut slots = Vec::new();
        let mut paths = Vec::new();
        let mut filtered: Vec<Vec<Set>> = Vec::new();
        let (mut rest, mut rest_bits, mut quick) = (Vec::new(), Vec::new(), Vec::new());
        for (rule, dormant) in rules.iter().zip(dormant) {
            if *dormant {
                slots.push(Slot {
                    bit: None,
                    quick: None,
                    step: NOWHERE,
                    each_stage: false,
                });
                continue;
            }
            let mut at = 0;
            let mut path = vec![0];
            for t in rule.transformations.iter() {
                let known = steps
                    .iter()
                    .position(|s| s.parent == at && s.transformation.name() == t.name());
                at = 1 + known.unwrap_or_else(|| {
                    let alike = steps
                        .iter()
                        .position(|s| s.transformation.name() == t.name());
                    steps.push(Step {
                        parent: at,
                        alike: alike.unwrap_or(steps.len()),
                        transformation: Arc::clone(t),
                        reacts: reacts(t.name()),
                    });
                    steps.len() - 1
                });
                path.push(at);
            }
            let plain =
                !rule.operator_negated && !rule.operand_has_macro && !rule.operand_unresolvable;
            let conjuncts = if plain {
                rule.operator.needed_literals()
            } else {
                Vec::new()
            };
            let mut weak = false;
            if plain
                && conjuncts.is_empty()
                && !rule.multi_match
                && rule.variables.iter().any(|v| sources(v) != 0)
            {
                if let Some(pattern) = rule.operator.byte_pattern() {
                    if regex_set(std::slice::from_ref(&pattern))
                        .is_some_and(|set| !set.is_match(b""))
                    {
                        rest.push(pattern);
                        rest_bits.push(filtered.len());
                        weak = true;
                    }
                }
            }
            let few = conjuncts.iter().find(|set| {
                set.len() <= 3
                    && set
                        .iter()
                        .flatten()
                        .all(|b| b.is_ascii() && !b.is_ascii_alphabetic())
            });
            let quick_at = few.map(|set| {
                quick.push(set.iter().cloned().collect::<Vec<_>>());
                quick.len() as u32 - 1
            });
            let bit = (weak || !conjuncts.is_empty()).then(|| {
                filtered.push(conjuncts);
                paths.push(if rule.multi_match { path } else { vec![at] });
                filtered.len() as u32 - 1
            });
            slots.push(Slot {
                bit,
                quick: quick_at,
                step: at,
                each_stage: rule.multi_match,
            });
        }
        if filtered.is_empty() || steps.len() > 120 {
            return None;
        }
        let mut wanted: [Vec<usize>; SOURCES] = Default::default();
        for (rule, slot) in rules.iter().zip(&slots).filter(|(_, s)| s.bit.is_some()) {
            let mut path = vec![slot.step];
            while slot.each_stage && path[path.len() - 1] != 0 {
                path.push(steps[path[path.len() - 1] - 1].parent);
            }
            for spec in &rule.variables {
                for (_, steps) in wanted
                    .iter_mut()
                    .enumerate()
                    .filter(|(s, _)| sources(spec) >> s & 1 != 0)
                {
                    steps.extend(&path);
                }
            }
        }
        for steps in &mut wanted {
            steps.sort_unstable();
            steps.dedup();
        }
        let mut rest_reads = vec![false; steps.len() + 1];
        for &bit in &rest_bits {
            rest_reads[paths[bit][0]] = true;
        }
        let words = filtered.len().div_ceil(64);
        let mut at_step = vec![vec![0u64; words].into_boxed_slice(); steps.len() + 1];
        let mut unmet = vec![0u64; words * PLANES];
        let mut literals: BTreeMap<Vec<u8>, BTreeMap<u32, u64>> = BTreeMap::new();
        for (bit, conjuncts) in filtered.into_iter().enumerate() {
            let (word, mask) = (bit / 64, 1u64 << (bit % 64));
            for &s in &paths[bit] {
                at_step[s][word] |= mask;
            }
            for plane in conjuncts.len()..PLANES {
                unmet[plane * words + word] |= mask;
            }
            for (plane, set) in conjuncts.into_iter().enumerate() {
                for literal in set {
                    *literals
                        .entry(literal)
                        .or_default()
                        .entry((plane * words + word) as u32)
                        .or_default() |= mask;
                }
            }
        }
        let mut weak = vec![0u64; words];
        let rest = regex_set(&rest).filter(|s| !s.is_empty());
        if rest.is_some() {
            for bit in rest_bits {
                weak[bit / 64] |= 1 << (bit % 64);
            }
        }
        let grams = Grams::new(literals);
        Some(Self {
            slots,
            targets: rules
                .iter()
                .map(|r| {
                    r.variables
                        .iter()
                        .map(|v| (sources(v), from_request(v)))
                        .collect()
                })
                .collect(),
            at_step,
            wanted,
            rest_reads,
            table: {
                let mut table = Box::new([0u64; 256]);
                for (b, t) in table.iter_mut().enumerate() {
                    *t = u64::from(KINDS[b]);
                    for (i, (bytes, _)) in grams.single.iter().enumerate() {
                        if bytes.contains(&(b as u8).to_ascii_lowercase()) {
                            *t |= 1 << (32 + i.min(31));
                        }
                    }
                }
                table
            },
            grams,
            unmet,
            rest,
            weak,
            quick,
            words,
            steps,
        })
    }

    /// Read `text` once and leave in `met` which rules have a literal of
    /// each of their conjuncts in it.
    fn scan(
        &self,
        bytes: &[u8],
        singles: u32,
        folded: &mut Vec<u8>,
        planes: &mut [u64],
        met: &mut Vec<u64>,
    ) {
        planes.copy_from_slice(&self.unmet);
        let mut left = singles;
        while left != 0 {
            let i = left.trailing_zeros() as usize;
            left &= left - 1;
            let last = if i == 31 {
                self.grams.single.len()
            } else {
                i + 1
            };
            for (_, sets) in &self.grams.single[i..last] {
                for &(word, mask) in &**sets {
                    planes[word as usize] |= mask;
                }
            }
        }
        self.grams.scan(bytes, folded, planes);
        let w = self.words;
        met.extend((0..w).map(|i| (0..PLANES).fold(u64::MAX, |m, p| m & planes[p * w + i])));
    }
}

/// Set on a text's number when the step's text is that one in lowercase.
const LOWERED: u8 = 0x80;
const UNKNOWN: u8 = 0xff;
const UNREAD: u32 = u32::MAX;

/// A text a value turned into, as the request's bytes.
struct Text {
    /// `None` for the value itself, which the caller holds.
    changed: Option<Vec<u8>>,
    kinds: u32,
    singles: u32,
    /// Where its result starts in `met`, once it was read.
    met: u32,
    rest_read: bool,
}

struct Value {
    texts: Vec<Text>,
    /// Transformations run: which, on which text, and what came out.
    run: Vec<(usize, u8, u8)>,
}

/// What a phase has worked out so far of the request's values. It names them
/// by address: the request does not change while a phase runs, and this does
/// not outlive the phase.
pub(super) struct Scanned<'p> {
    filter: &'p Prefilter,
    /// Open addressing: address, length, number + 1.
    index: Vec<(usize, usize, u32)>,
    values: Vec<Value>,
    /// By value and step: the text there.
    at: Vec<u8>,
    planes: Vec<u64>,
    folded: Vec<u8>,
    /// By text read: the rules whose needs it meets.
    met: Vec<u64>,
    by_source: [Option<Vec<u64>>; SOURCES],
}

impl<'p> Scanned<'p> {
    pub(super) fn new(filter: &'p Prefilter) -> Self {
        Self {
            filter,
            index: Vec::new(),
            values: Vec::new(),
            at: Vec::new(),
            planes: vec![0; filter.unmet.len()],
            folded: Vec::new(),
            met: Vec::new(),
            by_source: Default::default(),
        }
    }

    /// Whether rule `rule` can match no value of any of its targets.
    pub(super) fn rules_out_rule(&mut self, rule: usize, request: &RequestData) -> bool {
        self.filter.slots[rule].bit.is_some()
            && (0..self.filter.targets[rule].len()).all(|t| self.rules_out_target(rule, t, request))
    }

    pub(super) fn rules_out_target(
        &mut self,
        rule: usize,
        target: usize,
        request: &RequestData,
    ) -> bool {
        let Some(bit) = self.filter.slots[rule].bit else {
            return false;
        };
        let mut sources = self.filter.targets[rule][target].0;
        if sources == 0 {
            return false;
        }
        while sources != 0 {
            let source = sources.trailing_zeros() as usize;
            sources &= sources - 1;
            if self.by_source[source].is_none() {
                self.read(source, request);
            }
            let any = self.by_source[source].as_deref().unwrap_or(&[]);
            if any[bit as usize / 64] >> (bit % 64) & 1 != 0 {
                return false;
            }
        }
        true
    }

    /// Read every value of a collection for every rule that reads it.
    fn read(&mut self, source: usize, request: &RequestData) {
        let filter = self.filter;
        let w = filter.words;
        let mut any = vec![0; w];
        let collection: &HashMapCollection = match source {
            0 | 1 => &request.args_get,
            2 | 3 => &request.args_post,
            _ => &request.cookies,
        };
        for (key, value) in collection.iter() {
            let s = if source & 1 == 0 { value } else { key };
            let v = self.value(s);
            for &step in &filter.wanted[source] {
                let text = self.ensure(v, s, step) & !LOWERED;
                let met = self.met(v, s, text, filter.rest_reads[step]);
                for ((a, m), rules) in any
                    .iter_mut()
                    .zip(&self.met[met..])
                    .zip(&*filter.at_step[step])
                {
                    *a |= m & rules;
                }
            }
        }
        self.by_source[source] = Some(any);
    }

    /// The number of a value of the request, given now if it is new.
    fn value(&mut self, s: &str) -> usize {
        let key = (s.as_ptr() as usize, s.len());
        if (self.values.len() + 1) * 2 > self.index.len() {
            let old = std::mem::take(&mut self.index);
            self.index = vec![(0, 0, 0); (old.len() * 2).max(64)];
            for e in old.into_iter().filter(|e| e.2 != 0) {
                let at = self.place((e.0, e.1)).1;
                self.index[at] = e;
            }
        }
        match self.place(key) {
            (Some(n), _) => n,
            (None, at) => {
                self.index[at] = (key.0, key.1, self.values.len() as u32 + 1);
                let changed = s
                    .as_bytes()
                    .contains(&0xEF)
                    .then(|| crate::bytes::request_bytes(s).into_owned());
                let all = kinds(
                    changed.as_deref().unwrap_or(s.as_bytes()),
                    &self.filter.table,
                );
                let kinds = all as u32;
                self.values.push(Value {
                    texts: vec![Text {
                        changed,
                        kinds,
                        singles: (all >> 32) as u32,
                        met: UNREAD,
                        rest_read: false,
                    }],
                    run: Vec::new(),
                });
                self.at.push(0);
                self.at
                    .resize(self.at.len() + self.filter.steps.len(), UNKNOWN);
                self.values.len() - 1
            }
        }
    }

    #[inline]
    fn place(&self, key: (usize, usize)) -> (Option<usize>, usize) {
        let mask = self.index.len() - 1;
        let mut at =
            ((key.0 ^ key.1.rotate_left(20)).wrapping_mul(0x9E37_79B9_7F4A_7C15) >> 32) & mask;
        loop {
            let e = self.index[at];
            if e.2 == 0 {
                return (None, at);
            }
            if (e.0, e.1) == key {
                return (Some(e.2 as usize - 1), at);
            }
            at = (at + 1) & mask;
        }
    }

    /// The text of value `v`, which is `s`, after `step`.
    #[inline]
    fn ensure(&mut self, v: usize, s: &str, step: usize) -> u8 {
        let here = v * (self.filter.steps.len() + 1) + step;
        if self.at[here] == UNKNOWN {
            let from = self.ensure(v, s, self.filter.steps[step - 1].parent);
            self.at[here] = apply(
                &self.filter.steps[step - 1],
                from,
                s,
                &mut self.values[v],
                &self.filter.table,
            );
        }
        self.at[here]
    }

    /// Where the rules met by a text start in `self.met`, reading it now if
    /// nothing has.
    #[inline]
    fn met(&mut self, v: usize, s: &str, text: u8, rest: bool) -> usize {
        let t = &mut self.values[v].texts[usize::from(text)];
        if t.met == UNREAD {
            t.met = self.met.len() as u32;
            self.filter.scan(
                t.changed.as_deref().unwrap_or(s.as_bytes()),
                t.singles,
                &mut self.folded,
                &mut self.planes,
                &mut self.met,
            );
        }
        let at = t.met as usize;
        if rest && !t.rest_read {
            t.rest_read = true;
            if let Some(set) = &self.filter.rest {
                let hit = set.is_match(t.changed.as_deref().unwrap_or(s.as_bytes()));
                if !hit {
                    for (m, weak) in self.met[at..].iter_mut().zip(&self.filter.weak) {
                        *m &= !weak;
                    }
                }
            }
        }
        at
    }

    /// Whether rule `index` may match `value`, for a value
    /// [`reads`](Self::reads) admits.
    pub(super) fn may_match(&mut self, index: usize, value: &str) -> bool {
        let slot = self.filter.slots[index];
        let Some(bit) = slot.bit else { return true };
        let v = self.value(value);
        let mut step = slot.step;
        loop {
            let text = self.ensure(v, value, step) & !LOWERED;
            let t = &self.values[v].texts[usize::from(text)];
            if let (UNREAD, Some(quick)) = (t.met, slot.quick) {
                let bytes = t.changed.as_deref().unwrap_or(value.as_bytes());
                if self.filter.quick[quick as usize]
                    .iter()
                    .any(|l| memchr::memmem::find(bytes, l).is_some())
                {
                    return true;
                }
                if !slot.each_stage || step == 0 {
                    return false;
                }
                step = self.filter.steps[step - 1].parent;
                continue;
            }
            let met = self.met(v, value, text, false);
            if self.met[met + bit as usize / 64] >> (bit % 64) & 1 != 0 {
                return true;
            }
            if !slot.each_stage || step == 0 {
                return false;
            }
            step = self.filter.steps[step - 1].parent;
        }
    }

    /// `value` as the rule's pipeline leaves it.
    pub(super) fn text<'v>(
        &'v mut self,
        rule: &CompiledRule,
        index: usize,
        value: &'v str,
    ) -> Cow<'v, str> {
        let step = self.filter.slots[index].step;
        let v = self.value(value);
        let at = self.ensure(v, value, step);
        let text = &self.values[v].texts[usize::from(at & !LOWERED)];
        let text = match &text.changed {
            _ if at & !LOWERED == 0 => value,
            // Text that is not ASCII is made again from the value, so that it
            // is to the byte what the rule would have made of it.
            Some(bytes) if text.kinds & HIGH == 0 => match std::str::from_utf8(bytes) {
                Ok(text) => text,
                Err(_) => return rule.transformations.apply(value),
            },
            _ => return rule.transformations.apply(value),
        };
        if at & LOWERED != 0 {
            Cow::Owned(text.to_ascii_lowercase())
        } else {
            Cow::Borrowed(text)
        }
    }

    pub(super) fn reads(&self, rule: usize, target: usize) -> bool {
        self.filter.slots[rule].step != NOWHERE && self.filter.targets[rule][target].1
    }
}

/// The text after `step` on text `from`, adding it to the value's if new.
#[inline]
fn apply(step: &Step, from: u8, value: &str, v: &mut Value, table: &[u64; 256]) -> u8 {
    let source = &v.texts[usize::from(from & !LOWERED)];
    let lowered = from & LOWERED != 0;
    let held = source.kinds & step.reacts.to & if lowered { !UPPER } else { u32::MAX };
    if held == 0 {
        // An unknown transformation may react to a text of no kind at all.
        if step.reacts.to != u32::MAX && !step.reacts.lone {
            return from;
        }
        if step.reacts.lone
            && !matches!(
                source.changed.as_deref().unwrap_or(value.as_bytes()),
                b"." | b".."
            )
        {
            return from;
        }
    } else if held == UPPER && step.reacts.lowercases {
        return from | LOWERED;
    }
    if let Some(done) = v.run.iter().find(|r| (r.0, r.1) == (step.alike, from)) {
        return done.2;
    }
    let to = run(step, from, value, v, table);
    v.run.push((step.alike, from, to));
    to
}

#[inline(never)]
fn run(step: &Step, from: u8, value: &str, v: &mut Value, table: &[u64; 256]) -> u8 {
    let source = &v.texts[usize::from(from & !LOWERED)];
    let bytes = source.changed.as_deref().unwrap_or(value.as_bytes());
    let bytes = if from & LOWERED != 0 {
        Cow::Owned(bytes.to_ascii_lowercase())
    } else {
        Cow::Borrowed(bytes)
    };
    if step.reacts.ask
        && source.kinds & HIGH == 0
        && std::str::from_utf8(&bytes).is_ok_and(|t| step.transformation.leaves_unchanged(t))
    {
        return from;
    }
    let new = step
        .transformation
        .transform_bytes(&bytes)
        .map(crate::bytes::settled);
    let Some(new) = new.filter(|new| **new != *bytes) else {
        return from;
    };
    let all = kinds(&new, table);
    let kinds = all as u32;
    for (i, t) in v.texts.iter().enumerate() {
        let known = t.changed.as_deref().unwrap_or(value.as_bytes());
        if known.len() == new.len() {
            if known == new {
                return i as u8;
            }
            if (kinds | t.kinds) & HIGH == 0
                && kinds & UPPER == 0
                && known.eq_ignore_ascii_case(&new)
            {
                return i as u8 | LOWERED;
            }
        }
    }
    v.texts.push(Text {
        changed: Some(new),
        kinds,
        singles: (all >> 32) as u32,
        met: UNREAD,
        rest_read: false,
    });
    v.texts.len() as u8 - 1
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::ruleset::CompiledRuleset;
    use crate::engine::transaction::Transaction;
    use crate::variables::Collection;

    /// A small generator, so that a failure can be repeated.
    struct Random(u64);
    impl Random {
        fn below(&mut self, n: usize) -> usize {
            self.0 = self
                .0
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            (self.0 >> 33) as usize % n
        }
        /// Up to `most` of `parts` in a row.
        fn text(&mut self, parts: &[&[u8]], most: usize) -> Vec<u8> {
            (0..self.below(most + 1))
                .flat_map(|_| parts[self.below(parts.len())])
                .copied()
                .collect()
        }
    }

    /// Pieces that the rules below look for, that transformations react to,
    /// and that are neither.
    const PARTS: &[&[u8]] = &[
        b"select",
        b"SELECT",
        b"union",
        b"sel/**/ect",
        b"cat",
        b"c'a't",
        b"/etc/passwd",
        b"/etc/./",
        b"../",
        b"..\\",
        b".",
        b"..",
        b"<script",
        b"%3cscript",
        b"%253c",
        b"&lt;",
        b"&#x3c;",
        b"\\x3c",
        b"\\u003c",
        b"%u003c",
        b"${jndi:",
        b"$",
        b"{",
        b"${",
        b"}",
        b"(",
        b")",
        b" ",
        b"  ",
        b"\t",
        b"\n",
        b"\0",
        b"%00",
        b"+",
        b"%",
        b"&",
        b";",
        b"|",
        b"'",
        b"\"",
        b"^",
        b"/",
        b"\\",
        b"/*",
        b"*/",
        b"--",
        b"#",
        b"a",
        b"b",
        b"Z",
        b"1",
        b"0x41",
        b"c2VsZWN0",
        b"QUFB",
        b"=",
        b"-",
        b"_",
        b"\xc3\xa9",
        b"\xe2\x84\xaa",
        b"\xc0\xaf",
        b"\xa0",
        b"\xff",
        b"\xc2",
        b"\xef\x9e\x80",
        b"\xef\xbf\xbd",
        b"hello world",
        b"wget http",
        b"xp_cmdshell",
    ];

    /// Rules with the pipelines, options and kinds of pattern of CRS.
    fn rules() -> String {
        let pipelines = [
            "t:none",
            "t:none,t:urlDecodeUni",
            "t:none,t:urlDecodeUni,t:lowercase",
            "t:none,t:utf8toUnicode,t:urlDecodeUni,t:htmlEntityDecode,t:jsDecode,t:cssDecode,t:removeNulls",
            "t:none,t:urlDecodeUni,t:replaceComments",
            "t:none,t:cmdLine,t:normalizePath",
            "t:none,t:urlDecodeUni,t:normalizePathWin,t:lowercase",
            "t:none,t:base64Decode",
            "t:none,t:lowercase,t:removeWhitespace",
            "t:none,t:compressWhitespace,t:removeCommentsChar",
            "t:none,t:hexEncode",
            "t:none,t:urlDecodeUni,t:cmdLine,multiMatch",
        ];
        let operators = [
            "@rx (?i)union.*select",
            "@rx (?i)<script[^>]*",
            r"@rx \$\{(?:jndi|env):",
            r"@rx (?:^|/)etc/+passwd",
            "@rx [a-c]{2}[0-9]",
            "@rx (?i:k|select)[ ]",
            "@rx ^$",
            "@rx ^[^a]*$",
            r"@rx (?:\.\.[/\\]|\x00)",
            r"@rx \bcat\b|\(\)|a+b+",
            "@rx [[:alpha:]]{5}",
            "!@rx ^[a-z/%.]*$",
            "@pm select union /etc/ xp_cmdshell \u{e9}",
            "@pm cat wget",
            "@pm $ {",
            "@contains passwd",
            "@detectSQLi",
        ];
        let targets = [
            "ARGS|ARGS_NAMES|REQUEST_COOKIES|XML:/*",
            "REQUEST_COOKIES_NAMES|REQUEST_HEADERS|QUERY_STRING|REQUEST_BASENAME",
            "ARGS_GET|!ARGS:b|REQUEST_FILENAME|REQUEST_BODY",
            "ARGS:a|&ARGS|TX:seen",
        ];
        let mut out = String::from("SecRuleEngine On\nSecRequestBodyAccess On\n");
        let mut id = 100;
        for (p, pipeline) in pipelines.iter().enumerate() {
            for (o, operator) in operators.iter().enumerate() {
                let (phase, target) = (1 + (p + o) % 2, targets[(p * 5 + o) % targets.len()]);
                out += &format!(
                    "SecRule {target} \"{operator}\" \"id:{id},phase:{phase},pass,capture,{pipeline},logdata:'%{{MATCHED_VAR_NAME}}=%{{MATCHED_VAR}} %{{TX.0}}',setvar:'tx.seen=%{{MATCHED_VAR}}'\"\n"
                );
                id += 1;
            }
        }
        // A chain, and one whose second rule reads what the first captured
        out + "SecRule ARGS \"@rx (?i)select\" \"id:900,phase:2,pass,t:none,t:urlDecodeUni,chain\"\nSecRule ARGS|REQUEST_COOKIES \"@rx union|cat\" \"t:none,t:lowercase\"\n"
    }

    fn outcome(ruleset: &Arc<CompiledRuleset>, seed: u64) -> String {
        let mut random = Random(seed);
        let mut tx = Transaction::new(Arc::clone(ruleset), 403);
        let encode = |bytes: Vec<u8>| -> Vec<u8> {
            bytes
                .into_iter()
                .flat_map(|b| match b {
                    b'&' | b'=' | b'%' | b'#' | b' ' | b'+' | 0..=0x1f
                        if b != b'%' || seed.is_multiple_of(3) =>
                    {
                        format!("%{b:02x}").into_bytes()
                    }
                    _ => vec![b],
                })
                .collect()
        };
        let mut pairs = |separator: &[u8]| -> Vec<u8> {
            let mut out = Vec::new();
            for _ in 0..random.below(5) {
                out.extend(if random.below(3) == 0 {
                    encode(random.text(PARTS, 3))
                } else {
                    vec![b'a' + random.below(3) as u8]
                });
                out.push(b'=');
                out.extend(encode(random.text(PARTS, 8)));
                out.extend(separator);
            }
            out
        };
        let uri = [b"/shop/item?".to_vec(), pairs(b"&")].concat();
        let (cookie, body) = (pairs(b"; "), pairs(b"&"));
        tx.process_uri_bytes(&uri, b"POST", b"HTTP/1.1").unwrap();
        let form = b"application/x-www-form-urlencoded";
        for (name, value) in [
            (&b"Host"[..], &b"shop.example"[..]),
            (b"Content-Type", form),
            (b"Cookie", &cookie),
            (b"X-Note", &random.text(PARTS, 6)),
        ] {
            tx.add_request_header_bytes(name, value).unwrap();
        }
        tx.process_request_headers().unwrap();
        tx.append_request_body(&body).unwrap();
        tx.process_request_body().unwrap();
        format!(
            "{:?}\n{:?}\n{:?}\n{:?}",
            tx.matched_rules(),
            tx.matched_data(),
            tx.messages(),
            tx.tx().all()
        )
    }

    #[test]
    fn a_request_matches_the_same_with_and_without_the_filter() {
        let load = || CompiledRuleset::from_string(&rules()).expect("rules load");
        let (with, without) = (Arc::new(load()), Arc::new(load().without_prefilters()));
        let filters = [
            super::super::phase::Phase::RequestHeaders,
            super::super::phase::Phase::RequestBody,
        ]
        .map(|p| with.prefilter_for_phase(p).expect("a filter"));
        assert!(filters
            .iter()
            .all(|f| f.slots.iter().filter(|s| s.bit.is_some()).count() > 40));
        assert!(filters.iter().all(|f| f.rest.is_some()));
        let mut matched = 0;
        for seed in 0..3000 {
            let outcome_with = outcome(&with, seed);
            assert_eq!(outcome_with, outcome(&without, seed), "seed {seed}");
            matched += outcome_with
                .lines()
                .next()
                .map_or(0, |l| l.matches(',').count());
        }
        assert!(matched > 10_000, "{matched} matches");
    }

    const TRANSFORMATIONS: &[&str] = &[
        "urlDecode",
        "urlDecodeUni",
        "utf8ToUnicode",
        "htmlEntityDecode",
        "jsDecode",
        "cssDecode",
        "removeNulls",
        "removeWhitespace",
        "compressWhitespace",
        "replaceComments",
        "removeCommentsChar",
        "removeComments",
        "lowercase",
        "uppercase",
        "cmdLine",
        "normalizePath",
        "normalizePathWin",
        "base64Decode",
        "base64DecodeExt",
        "hexEncode",
        "hexDecode",
        "escapeSeqDecode",
        "trim",
        "replaceNulls",
        "length",
        "sha1",
        "md5",
    ];

    /// What is made of the bytes is what is made of the text, and a text
    /// without the kinds of byte a transformation reacts to is left alone.
    #[test]
    fn transformations_do_the_same_on_bytes_and_react_only_as_listed() {
        let table: Box<[u64; 256]> = Box::new(std::array::from_fn(|b| u64::from(KINDS[b])));
        let mut random = Random(7);
        for name in TRANSFORMATIONS {
            let t = crate::transformations::create_transformation(name).expect(name);
            assert_eq!(t.name(), *name, "the name reacts() knows it by");
            let reacts = reacts(t.name());
            for _ in 0..4000 {
                let most = 1 + random.below(6);
                let input = crate::bytes::settled(random.text(PARTS, most));
                let text = crate::bytes::text_cow(&input);
                let expected = crate::bytes::request_bytes(&t.transform(&text)).into_owned();
                let made = t
                    .transform_bytes(&input)
                    .map_or_else(|| input.clone(), crate::bytes::settled);
                assert_eq!(made, expected, "{name} of {input:?}");
                if input.is_empty() || reacts.to == u32::MAX {
                    continue;
                }
                let held = kinds(&input, &table) as u32 & reacts.to;
                if held == 0 && !(reacts.lone && matches!(&input[..], b"." | b"..")) {
                    assert_eq!(made, input, "{name} of {input:?}");
                } else if held == UPPER && reacts.lowercases {
                    assert_eq!(made, input.to_ascii_lowercase(), "{name} of {input:?}");
                }
            }
        }
    }

    /// The conjuncts found in `pattern`, as text.
    fn needs(pattern: &str) -> Vec<Vec<String>> {
        let hir = regex_syntax::ParserBuilder::new()
            .unicode(false)
            .utf8(false)
            .build()
            .parse(pattern)
            .unwrap();
        conjuncts(&hir)
            .into_iter()
            .map(|s| {
                s.iter()
                    .map(|l| String::from_utf8_lossy(l).into_owned())
                    .collect()
            })
            .collect()
    }

    #[test]
    fn every_match_needs_the_literals_found() {
        assert_eq!(needs("(?i)UNION.+select"), [["select"], ["union"]]);
        assert_eq!(needs("jndi:(?:ldap|rmi)"), [["jndi:ldap", "jndi:rmi"]]);
        // The optional part is no need, nor is one that only one branch has
        assert_eq!(needs("passwd(?:shadow)?x*"), [["passwd", "passwdshadow"]]);
        assert!(needs("passwd|[a-z]+").is_empty());
        assert!(needs("(?:passwd)*").is_empty());
        // A single letter is in any value
        assert!(needs("a.*b").is_empty());
    }
}
