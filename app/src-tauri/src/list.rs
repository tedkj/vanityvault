//! The hunt list: many words hunted at once, next to the main pattern.
//!
//! Every word is looked for at both ends of the address. The first address that starts with a
//! word is kept, and the first that ends with it; after that the word stops being looked for at
//! that end, so a short word cannot flood the vault.
//!
//! Checking each key against every word would get slower with each word added. Instead the words
//! are packed into one table (`Packed`) with a small bitmap over the three characters nearest
//! each end. Nearly every key fails the bitmap after two lookups; only the rare key that passes
//! is compared with the few words sharing those three characters. The processor uses the table
//! through `Packed::hit`, and the graphics card gets the same table and does the same steps in
//! `kernel/grind.cl`. `Words::take` then confirms each find by plain comparison.

use crate::pattern::{self, Pattern};

pub const MIN_LEN: usize = 3;
pub const MAX_WORDS: usize = 5000;

// The table layout, mirrored in grind.cl.
const BITMAP: usize = 8192;
const START_BITS: usize = 128;
const END_BITS: usize = START_BITS + BITMAP;
const ENTRIES: usize = END_BITS + BITMAP;
const CODE: u32 = 0x3FFFF;
/// The table's full size, which is how big the graphics card's copy is.
pub const PACKED_LEN: usize = ENTRIES + 4 * 2 * MAX_WORDS;

struct Word {
    text: Vec<u8>,
    /// Still looked for at the start / at the end.
    start: bool,
    end: bool,
}

pub struct Words {
    any_case: bool,
    words: Vec<Word>,
}

/// What an address did for the list.
pub struct Taken {
    /// Length of the longest word it starts with and ends with.
    pub start_len: usize,
    pub end_len: usize,
    /// True when it is the first address for at least one word and end.
    pub fresh: bool,
}

/// The 6-bit code of a character. With any case, both forms of a letter get the same code.
fn code(c: u8, any_case: bool) -> u32 {
    let lower = c.to_ascii_lowercase();
    let pick = if any_case && pattern::index(lower).is_some() { lower } else if any_case { c.to_ascii_uppercase() } else { c };
    pattern::index(pick).map_or(63, |i| i as u32)
}

/// The most characters one table entry holds.
const ENTRY_CHARS: usize = 15;
const _: () = assert!(pattern::MAX_LEN <= ENTRY_CHARS);

/// One table entry: the characters, five per number and six bits each, then how many there are.
fn entry(codes: impl Iterator<Item = u32>) -> [u32; 4] {
    let mut e = [0u32; 4];
    for (i, c) in codes.enumerate() {
        e[i / 5] |= c << (6 * (i % 5));
        e[3] += 1;
    }
    e
}

/// The bits of the first `k` characters of one entry number (five or more means all five).
fn mask(k: u32) -> u32 {
    if k >= 5 {
        0x3FFF_FFFF
    } else {
        (1 << (6 * k)) - 1
    }
}

impl Words {
    /// Words separated by spaces, commas or new lines.
    pub fn parse(text: &str, any_case: bool) -> Result<Self, String> {
        let mut words: Vec<Word> = Vec::new();
        let mut seen = std::collections::HashSet::new();
        for token in text.split(|c: char| c.is_whitespace() || c == ',' || c == ';').filter(|t| !t.is_empty()) {
            let shown: String = token.chars().take(16).collect();
            let bytes = pattern::check(token, any_case).map_err(|e| format!("Hunt list, \"{shown}\": {e}"))?;
            if bytes.len() < MIN_LEN {
                return Err(format!("Hunt list, \"{shown}\": words need at least {MIN_LEN} characters."));
            }
            let key: Vec<u32> = bytes.iter().map(|&c| code(c, any_case)).collect();
            if seen.insert(key) {
                words.push(Word { text: bytes, start: true, end: true });
            }
        }
        if words.len() > MAX_WORDS {
            return Err(format!("The hunt list can hold {MAX_WORDS} words; this one has {}.", words.len()));
        }
        Ok(Self { any_case, words })
    }

    pub fn len(&self) -> usize {
        self.words.len()
    }

    /// True when every word has been found at both ends.
    pub fn done(&self) -> bool {
        self.words.iter().all(|w| !w.start && !w.end)
    }

    /// Average number of keys between finds, for the words still being looked for.
    pub fn mean_tries(&self) -> f64 {
        let chance = |start: &[u8], end: &[u8]| {
            1.0 / Pattern { start: start.to_vec(), end: end.to_vec(), any_case: self.any_case }.mean_tries()
        };
        let p: f64 = self
            .words
            .iter()
            .map(|w| if w.start { chance(&w.text, &[]) } else { 0.0 } + if w.end { chance(&[], &w.text) } else { 0.0 })
            .sum();
        if p > 0.0 {
            1.0 / p
        } else {
            0.0
        }
    }

    /// How many finds to expect within the first `tries` keys: for every word and end still
    /// looked for, the chance that it has turned up by then, added together.
    pub fn soon(&self, tries: f64) -> f64 {
        let by_then = |start: &[u8], end: &[u8]| {
            1.0 - (-tries / Pattern { start: start.to_vec(), end: end.to_vec(), any_case: self.any_case }.mean_tries()).exp()
        };
        self.words.iter().map(|w| if w.start { by_then(&w.text, &[]) } else { 0.0 } + if w.end { by_then(&[], &w.text) } else { 0.0 }).sum()
    }

    /// Checks an address against every word by plain comparison and ticks off what it found.
    /// None means it fits no word at all.
    pub fn take(&mut self, addr: &[u8]) -> Option<Taken> {
        let mut t = Taken { start_len: 0, end_len: 0, fresh: false };
        let mut any = false;
        let same = |a: &[u8], b: &[u8]| if self.any_case { a.eq_ignore_ascii_case(b) } else { a == b };
        for w in &mut self.words {
            let n = w.text.len();
            if addr.len() < n {
                continue;
            }
            if same(&addr[..n], &w.text) {
                any = true;
                t.start_len = t.start_len.max(n);
                t.fresh |= std::mem::take(&mut w.start);
            }
            if same(&addr[addr.len() - n..], &w.text) {
                any = true;
                t.end_len = t.end_len.max(n);
                t.fresh |= std::mem::take(&mut w.end);
            }
        }
        any.then_some(t)
    }

    /// The lookup table for the words still being looked for.
    pub fn pack(&self) -> Packed {
        let mut data = vec![0u32; ENTRIES];
        for c in 0..128u8 {
            data[c as usize] = code(c, self.any_case);
        }
        let codes = |w: &Word| w.text.iter().map(|&c| code(c, self.any_case)).collect::<Vec<_>>();
        let mut starts: Vec<[u32; 4]> = self.words.iter().filter(|w| w.start).map(|w| entry(codes(w).into_iter())).collect();
        let mut ends: Vec<[u32; 4]> = self.words.iter().filter(|w| w.end).map(|w| entry(codes(w).into_iter().rev())).collect();
        for (list, bits) in [(&mut starts, START_BITS), (&mut ends, END_BITS)] {
            // By three-character code; within one code the words under five characters first,
            // then the rest in the order of their fourth and fifth characters.
            list.sort_unstable_by_key(|e| (e[0] & CODE, e[3] >= 5, e[0] >> 18, e[1], e[2]));
            for e in list.iter() {
                let c = (e[0] & CODE) as usize;
                data[bits + c / 32] |= 1 << (c % 32);
            }
        }
        let (starts_n, ends_n) = (starts.len(), ends.len());
        data.extend(starts.into_iter().chain(ends).flatten());
        Packed { data, starts: starts_n, ends: ends_n }
    }
}

pub struct Packed {
    pub data: Vec<u32>,
    pub starts: usize,
    pub ends: usize,
}

impl Packed {
    /// True when the address starts or ends with a word that is still being looked for.
    /// The same steps as `list_any` in grind.cl.
    pub fn hit(&self, addr: &[u8]) -> bool {
        let len = addr.len();
        if len < ENTRY_CHARS {
            return false;
        }
        let d = &self.data;
        let at = |i: usize| d[(addr[i] & 127) as usize];
        if self.starts > 0 {
            let c = at(0) | at(1) << 6 | at(2) << 12;
            if d[START_BITS + (c >> 5) as usize] >> (c & 31) & 1 == 1 && self.side(c, ENTRIES, self.starts, |i| at(i)) {
                return true;
            }
        }
        if self.ends > 0 {
            let c = at(len - 1) | at(len - 2) << 6 | at(len - 3) << 12;
            if d[END_BITS + (c >> 5) as usize] >> (c & 31) & 1 == 1 && self.side(c, ENTRIES + 4 * self.starts, self.ends, |i| at(len - 1 - i)) {
                return true;
            }
        }
        false
    }

    /// `nth(i)` is the code of the i-th character counted from the end being checked.
    fn side(&self, code: u32, base: usize, n: usize, nth: impl Fn(usize) -> u32) -> bool {
        let entries = &self.data[base..base + 4 * n];
        let (mut i, mut hi) = (0, n);
        while i < hi {
            let mid = (i + hi) / 2;
            if entries[4 * mid] & CODE < code {
                i = mid + 1;
            } else {
                hi = mid;
            }
        }
        let (mut a0, mut a1, mut a2) = (0u32, 0u32, 0u32);
        for k in 0..5 {
            a0 |= nth(k) << (6 * k);
            a1 |= nth(5 + k) << (6 * k);
            a2 |= nth(10 + k) << (6 * k);
        }
        // The words of under five characters.
        while i < n {
            let e = &entries[4 * i..4 * i + 4];
            if e[0] & CODE != code {
                return false;
            }
            if e[3] >= 5 {
                break;
            }
            if (a0 ^ e[0]) & mask(e[3]) == 0 {
                return true;
            }
            i += 1;
        }
        // The first word whose five characters are not below the address's: out in doubling
        // steps, then halving back in.
        let below = |i: usize| i < n && entries[4 * i] & CODE == code && entries[4 * i] >> 18 < a0 >> 18;
        if below(i) {
            let mut step = 1;
            while below(i + step) {
                step <<= 1;
            }
            let (mut l, mut h) = (i + step / 2 + 1, (i + step).min(n));
            while l < h {
                let mid = (l + h) / 2;
                if below(mid) {
                    l = mid + 1;
                } else {
                    h = mid;
                }
            }
            i = l;
        }
        // The words that share all five.
        while i < n {
            let e = &entries[4 * i..4 * i + 4];
            if e[0] != a0 {
                break;
            }
            let k = e[3];
            if ((a1 ^ e[1]) & mask(k - 5)) | ((a2 ^ e[2]) & mask(k.saturating_sub(10))) == 0 {
                return true;
            }
            i += 1;
        }
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pattern::ALPHABET;

    #[test]
    fn parsing_rules() {
        let w = Words::parse("moon, ted\nTED  moon;sun", false).unwrap();
        assert_eq!(w.len(), 4);
        assert_eq!(Words::parse("moon ted TED Moon", true).unwrap().len(), 2);
        assert!(Words::parse("ab", false).err().unwrap().contains("at least 3"));
        assert!(Words::parse("sol0", false).err().unwrap().contains("sol0"));
        assert!(Words::parse(&"a".repeat(pattern::MAX_LEN), false).is_ok());
        assert!(Words::parse(&"a".repeat(pattern::MAX_LEN + 1), false).is_err());
        assert_eq!(Words::parse("  \n ", false).unwrap().len(), 0);
    }

    #[test]
    fn take_ticks_words_off_one_end_at_a_time() {
        let mut w = Words::parse("ted teddy moon", false).unwrap();
        let t = w.take(b"teddyXXXXXXXXXXXXXXXXXXXXXmoon").unwrap();
        assert!((t.start_len, t.end_len, t.fresh) == (5, 4, true));
        // The same again fits, but brings nothing new.
        assert!(!w.take(b"teddyXXXXXXXXXXXXXXXXXXXXXmoon").unwrap().fresh);
        assert!(w.take(b"XXXXXXXXXXXXXXXXXXXXXXXXXXXXXX").is_none());
        // "ted" is still wanted at the end, "moon" at the start.
        assert!(w.take(b"moonXXXXXXXXXXXXXXXXXXXXXXXted").unwrap().fresh);
        assert!(!w.done());
        assert!(w.take(b"XXXXXXXXXXXXXXXXXXXXXXXXXteddy").unwrap().fresh);
        assert!(w.done());
        assert_eq!(w.mean_tries(), 0.0);
    }

    #[test]
    fn mean_tries_adds_up_the_chances() {
        let w = Words::parse("ted", false).unwrap();
        let (s, e) = (999.3 * 58.0 * 58.0, 58f64.powi(3));
        assert!((w.mean_tries() / (1.0 / (1.0 / s + 1.0 / e)) - 1.0).abs() < 0.01);
    }

    /// The packed table must agree with plain comparison on every address, for both case modes.
    #[test]
    fn packed_table_agrees_with_plain_comparison() {
        // A small fixed generator, so the test is the same on every run.
        let mut x = 0x9E3779B97F4A7C15u64;
        let mut next = move || {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x
        };
        let letters = b"abAB12";
        for any_case in [false, true] {
            let mut text = String::new();
            for _ in 0..4000 {
                let n = 3 + (next() % (pattern::MAX_LEN as u64 - 2)) as usize;
                let word: String = (0..n).map(|_| letters[(next() % 6) as usize] as char).collect();
                text.push_str(&word);
                text.push(' ');
            }
            let mut words = Words::parse(&text, any_case).unwrap();
            let (mut hits, mut finds) = (0, 0);
            let mut packed = words.pack();
            for round in 0..60_000 {
                // Addresses over a small alphabet, so short and long words both get hit.
                let len = 43 + (next() % 2) as usize;
                let pool: &[u8] = if round % 3 == 0 { ALPHABET } else { letters };
                let addr: Vec<u8> = (0..len).map(|_| pool[(next() % pool.len() as u64) as usize]).collect();
                let fast = packed.hit(&addr);
                let fresh = words.take(&addr).is_some_and(|t| t.fresh);
                assert_eq!(fast, fresh, "{any_case} {}", String::from_utf8_lossy(&addr));
                if fresh {
                    packed = words.pack();
                }
                hits += fast as u32;
                finds += fresh as u32;
            }
            assert!(hits > 100 && hits == finds, "{hits}");
        }
    }

    #[test]
    fn soon_counts_the_finds_that_come_early() {
        // Three-letter words turn up at both ends almost at once; ten-letter words never do.
        let short = Words::parse("abc def ghj kmn", false).unwrap();
        assert!((short.soon(1e12) - 8.0).abs() < 1e-6);
        let long = Words::parse("abcdefghjk mnpqrstuvw", false).unwrap();
        assert!(long.soon(1e9) < 1e-6);
        // Halfway: after as many tries as an end takes on average, 63% of ends are found.
        let one = Words::parse("abcd", false).unwrap();
        let end = 58f64.powi(4);
        assert!(one.soon(end) > 0.63 && one.soon(end) < 0.75);
        assert_eq!(one.soon(0.0), 0.0);
    }
}
