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

/// The words of one length still looked for at one end: how many, and their chances per key added
/// together. Kept per length, so that ticking off a short word (one key in thousands) does not
/// leave rounding errors bigger than the chance of a long one (one in 10^18).
#[derive(Clone, Copy, Default)]
struct Odds {
    words: usize,
    chance: f64,
}

pub struct Words {
    any_case: bool,
    words: Vec<Word>,
    /// By word length: for the start, and for the end.
    odds: Vec<[Odds; 2]>,
}

/// What an address did for the list.
pub struct Taken {
    /// Length of the longest word it starts with and ends with.
    pub start_len: usize,
    pub end_len: usize,
    /// True when it is the first address for at least one word and end.
    pub fresh: bool,
    /// The words it is the first address for, by number, at the start and at the end.
    done: Vec<(usize, Side)>,
}

#[derive(Clone, Copy, PartialEq, Debug)]
enum Side {
    Start,
    End,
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

/// The chance that one key's address has this word at this side.
fn chance(text: &[u8], side: Side, any_case: bool) -> f64 {
    let (start, end) = if side == Side::Start { (text.to_vec(), Vec::new()) } else { (Vec::new(), text.to_vec()) };
    1.0 / Pattern { start, end, any_case }.mean_tries()
}

impl Words {
    /// Words separated by spaces, commas or new lines.
    pub fn parse(text: &str, any_case: bool) -> Result<Self, String> {
        let mut words: Vec<Word> = Vec::new();
        let mut seen = std::collections::HashSet::new();
        for token in text.split(|c: char| c.is_whitespace() || c == ',' || c == ';').filter(|t| !t.is_empty()) {
            let bytes = pattern::check(token, any_case).map_err(|e| {
                let shown: String = token.chars().take(16).collect();
                format!("Hunt list, \"{shown}\": {e}")
            })?;
            if bytes.len() < MIN_LEN {
                return Err(format!("Hunt list, \"{token}\": words need at least {MIN_LEN} characters."));
            }
            let key: Vec<u32> = bytes.iter().map(|&c| code(c, any_case)).collect();
            if seen.insert(key) {
                words.push(Word { text: bytes, start: true, end: true });
            }
        }
        if words.len() > MAX_WORDS {
            return Err(format!("The hunt list can hold {MAX_WORDS} words; this one has {}.", words.len()));
        }
        let mut odds = vec![[Odds::default(); 2]; pattern::MAX_LEN + 1];
        for w in &words {
            for side in [Side::Start, Side::End] {
                let o = &mut odds[w.text.len()][side as usize];
                o.words += 1;
                o.chance += chance(&w.text, side, any_case);
            }
        }
        Ok(Self { any_case, words, odds })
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
        let p: f64 = self.odds.iter().flatten().filter(|o| o.words > 0).map(|o| o.chance).sum();
        if p > 0.0 {
            1.0 / p
        } else {
            0.0
        }
    }

    /// How many finds to expect within the first `tries` keys: for every word and end still
    /// looked for, the chance that it has turned up by then, added together.
    pub fn soon(&self, tries: f64) -> f64 {
        // hunt_start requests a zero-length forecast. Avoid recalculating every word's odds.
        if tries == 0.0 {
            return 0.0;
        }
        let by_then = |start: &[u8], end: &[u8]| {
            1.0 - (-tries / Pattern { start: start.to_vec(), end: end.to_vec(), any_case: self.any_case }.mean_tries()).exp()
        };
        self.words.iter().map(|w| if w.start { by_then(&w.text, &[]) } else { 0.0 } + if w.end { by_then(&[], &w.text) } else { 0.0 }).sum()
    }

    /// Checks an address against every word by plain comparison and ticks off what it found.
    /// None means it fits no word at all.
    pub fn take(&mut self, addr: &[u8]) -> Option<Taken> {
        let mut t = Taken { start_len: 0, end_len: 0, fresh: false, done: Vec::new() };
        let mut any = false;
        let same = |a: &[u8], b: &[u8]| if self.any_case { a.eq_ignore_ascii_case(b) } else { a == b };
        for (i, w) in self.words.iter_mut().enumerate() {
            let n = w.text.len();
            if addr.len() < n {
                continue;
            }
            if same(&addr[..n], &w.text) {
                any = true;
                t.start_len = t.start_len.max(n);
                if std::mem::take(&mut w.start) {
                    t.done.push((i, Side::Start));
                }
            }
            if same(&addr[addr.len() - n..], &w.text) {
                any = true;
                t.end_len = t.end_len.max(n);
                if std::mem::take(&mut w.end) {
                    t.done.push((i, Side::End));
                }
            }
        }
        for &(i, side) in &t.done {
            let text = &self.words[i].text;
            let o = &mut self.odds[text.len()][side as usize];
            o.words -= 1;
            o.chance = (o.chance - chance(text, side, self.any_case)).max(0.0);
        }
        t.fresh = !t.done.is_empty();
        any.then_some(t)
    }

    /// Takes the words an address just ticked off out of the lookup table. Returns the places
    /// that changed, for the graphics card's copy. Much quicker than a new `pack`, which sorts the
    /// whole list again: that matters when it is a million words long.
    pub fn strike(&self, taken: &Taken, table: &mut Packed) -> Vec<usize> {
        let place = |&(i, side): &(usize, Side)| {
            let codes: Vec<u32> = self.words[i].text.iter().map(|&c| code(c, self.any_case)).collect();
            let e = if side == Side::Start { entry(codes.into_iter()) } else { entry(codes.into_iter().rev()) };
            table.blank(side, e)
        };
        taken.done.iter().filter_map(place).collect()
    }

    /// The lookup table for the words still being looked for.
    pub fn pack(&self) -> Packed {
        let mut data = vec![0u32; ENTRIES];
        for c in 0..128u8 {
            data[c as usize] = code(c, self.any_case);
        }
        // The validated words are ASCII. Reuse the table above without allocating per word.
        let digit = |&c: &u8| data[c as usize];
        let mut starts: Vec<[u32; 4]> = self.words.iter().filter(|w| w.start).map(|w| entry(w.text.iter().map(digit))).collect();
        let mut ends: Vec<[u32; 4]> = self.words.iter().filter(|w| w.end).map(|w| entry(w.text.iter().rev().map(digit))).collect();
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

#[derive(Clone)]
pub struct Packed {
    pub data: Vec<u32>,
    pub starts: usize,
    pub ends: usize,
}

impl Packed {
    /// Makes one entry impossible to match, and returns where it stands in `data`. Its first five
    /// characters keep their order, which the search depends on; behind them it asks for a
    /// character code (63) that no address has.
    fn blank(&mut self, side: Side, e: [u32; 4]) -> Option<usize> {
        let (base, n) = if side == Side::Start { (ENTRIES, self.starts) } else { (ENTRIES + 4 * self.starts, self.ends) };
        let code = e[0] & CODE;
        let entries = &mut self.data[base..base + 4 * n];
        let (mut lo, mut hi) = (0, n);
        while lo < hi {
            let mid = (lo + hi) / 2;
            if entries[4 * mid] & CODE < code {
                lo = mid + 1;
            } else {
                hi = mid;
            }
        }
        let at = (lo..n).take_while(|i| entries[4 * i] & CODE == code).find(|i| entries[4 * i..4 * i + 4] == e)?;
        let new = if e[3] < 5 { [code | 0xFFF << 18, 0, 0, 4] } else { [e[0], 0x3FFF_FFFF, 0x3FFF_FFFF, ENTRY_CHARS as u32] };
        entries[4 * at..4 * at + 4].copy_from_slice(&new);
        Some(base + 4 * at)
    }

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
            if d[START_BITS + (c >> 5) as usize] >> (c & 31) & 1 == 1 && self.side(c, ENTRIES, self.starts, at) {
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
    fn zero_forecast_keeps_the_remaining_odds_for_the_next_estimate() {
        for any_case in [false, true] {
            let mut words = Words::parse("abc xyz", any_case).unwrap();
            assert!(words.take(b"abc123xyz").unwrap().fresh);
            let before = words.mean_tries();
            assert_eq!(words.soon(0.0), 0.0);
            assert_eq!(words.mean_tries(), before);
            assert_eq!(words.soon(1e12), 2.0);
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

    /// A table with words struck out one by one must answer like a table packed afresh, for every
    /// address, and must say exactly which places changed.
    #[test]
    fn striking_a_word_is_the_same_as_packing_again() {
        let mut x = 7u64;
        let mut next = move || {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x
        };
        for any_case in [false, true] {
            // Few letters, so words share starts, ends and whole prefixes.
            let mut word = |n: usize| (0..n).map(|_| b"abAB"[(next() % 4) as usize] as char).collect::<String>();
            let text = (0..300).map(|i| word(3 + i % (pattern::MAX_LEN - 2))).collect::<Vec<_>>().join(" ");
            let mut words = Words::parse(&text, any_case).unwrap();
            let mut table = words.pack();
            let mut copy = table.data.clone();
            let addresses: Vec<String> = (0..400).map(|_| word(44)).collect();
            for a in &addresses {
                let before = words.mean_tries();
                let Some(taken) = words.take(a.as_bytes()) else { continue };
                for at in words.strike(&taken, &mut table) {
                    copy[at..at + 4].copy_from_slice(&table.data[at..at + 4]);
                }
                assert!(!taken.fresh || words.mean_tries() > before || words.done());
                let packed = words.pack();
                for b in &addresses {
                    assert_eq!(table.hit(b.as_bytes()), packed.hit(b.as_bytes()), "{b} after {a}");
                }
            }
            assert!(copy == table.data, "a change was not reported");
        }
    }

    /// Ticking off short words must not spoil the odds of the long ones that are left.
    #[test]
    fn the_odds_follow_the_words_that_are_left() {
        let mut words = Words::parse("abc xyz moon Wagmi12345", false).unwrap();
        for a in ["abc11111111111111111111111111111111111111xyz", "xyz11111111111111111111111111111111111111abc", "moon111111111111111111111111111111111111moon"] {
            assert!(words.take(a.as_bytes()).unwrap().fresh);
        }
        let alone = Words::parse("Wagmi12345", false).unwrap().mean_tries();
        assert!((words.mean_tries() / alone - 1.0).abs() < 1e-9);
    }
}
