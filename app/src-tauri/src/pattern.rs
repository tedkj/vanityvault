//! Pattern rules and the difficulty estimate.
//!
//! A Solana address is the base58 form of a 32-byte key, which is 43 or 44 characters long. Because
//! 2^256 is not a power of 58, the first character is far from uniform: a 44-character address can
//! only start with a low character ('2'..'J'), and every other first character needs the rarer
//! 43-character form. An address that starts with '1' is rarer still: each leading '1' stands
//! for a whole zero byte at the front of the key. So the chance of a start is counted exactly
//! (`p_start`); the positions at the end are close enough to uniform.

pub const ALPHABET: &[u8; 58] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
/// Longest allowed start or end, each.
pub const MAX_LEN: usize = 10;

/// What to look for: a start, an end, or both at once.
#[derive(Clone, Debug)]
pub struct Pattern {
    pub start: Vec<u8>,
    pub end: Vec<u8>,
    pub any_case: bool,
}

pub(crate) fn index(c: u8) -> Option<usize> {
    ALPHABET.iter().position(|&a| a == c)
}

/// The base58 characters that count as a match for `c`.
fn variants(c: u8, any_case: bool) -> Vec<u8> {
    if any_case && c.is_ascii_alphabetic() {
        let mut v: Vec<u8> = [c.to_ascii_lowercase(), c.to_ascii_uppercase()]
            .into_iter()
            .filter(|&x| index(x).is_some())
            .collect();
        v.dedup();
        v
    } else if index(c).is_some() {
        vec![c]
    } else {
        Vec::new()
    }
}

pub(crate) fn check(text: &str, any_case: bool) -> Result<Vec<u8>, String> {
    if text.chars().count() > MAX_LEN {
        return Err(format!("Keep each part to {MAX_LEN} characters or fewer."));
    }
    for ch in text.chars() {
        let ok = ch.is_ascii() && !variants(ch as u8, any_case).is_empty();
        if !ok {
            return Err(match ch {
                '0' | 'O' | 'I' | 'l' => {
                    format!("\"{ch}\" never appears in a Solana address. The four missing characters are 0, O, I and l.")
                }
                _ => format!("\"{ch}\" can't appear in a Solana address. Use letters and digits only."),
            });
        }
    }
    Ok(text.as_bytes().to_vec())
}

impl Pattern {
    pub fn parse(start: &str, end: &str, any_case: bool) -> Result<Self, String> {
        if start.is_empty() && end.is_empty() {
            return Err("Type at least one character.".into());
        }
        Ok(Self { start: check(start, any_case)?, end: check(end, any_case)?, any_case })
    }

    pub fn matches(&self, addr: &[u8]) -> bool {
        let (s, e) = (self.start.len(), self.end.len());
        if addr.len() < s + e {
            return false;
        }
        let (head, tail) = (&addr[..s], &addr[addr.len() - e..]);
        if self.any_case {
            head.eq_ignore_ascii_case(&self.start) && tail.eq_ignore_ascii_case(&self.end)
        } else {
            head == &self.start[..] && tail == &self.end[..]
        }
    }

    /// Average number of keys to try before one matches.
    pub fn mean_tries(&self) -> f64 {
        // Every spelling the start can match (one, or several with "any case"), each counted
        // exactly: for as many characters as stay within EXACT spellings. That is every
        // character without "any case", and all the leading '1's and the first few letters
        // with it. Past those, where a character sits no longer matters and it counts as one
        // in 58, so a long hunt list in any case costs a few sums a word, not thousands.
        let choices: Vec<Vec<usize>> = self.start.iter().map(|&c| variants(c, self.any_case).into_iter().filter_map(index).collect()).collect();
        let (mut exact, mut spellings) = (0, 1);
        while exact < choices.len() && spellings * choices[exact].len() <= EXACT {
            spellings *= choices[exact].len();
            exact += 1;
        }
        let mut p = p_spellings(&choices[..exact], &mut Vec::with_capacity(exact));
        for here in &choices[exact..] {
            p *= here.len() as f64 / 58.0;
        }
        for &c in &self.end {
            p *= variants(c, self.any_case).len() as f64 / 58.0;
        }
        if p > 0.0 {
            1.0 / p
        } else {
            f64::INFINITY
        }
    }
}

/// The most spellings of a start that are counted one by one (`mean_tries`).
const EXACT: usize = 16;

/// The chances of every spelling added up: `choices[i]` are the base58 digits allowed at place i.
fn p_spellings(choices: &[Vec<usize>], digits: &mut Vec<usize>) -> f64 {
    let Some(here) = choices.get(digits.len()) else { return p_start(digits) };
    let mut total = 0.0;
    for &d in here {
        digits.push(d);
        total += p_spellings(choices, digits);
        digits.pop();
    }
    total
}

/// Chance that a random 32-byte key's address starts with exactly these base58 digits.
///
/// An address is one '1' for each zero byte at the front of the key, then the rest of the key
/// as a base58 number. So a start of n '1's and then other digits needs exactly n zero bytes in
/// front, and the number after them, which is then at least 256^(31-n) and under 256^(32-n),
/// must begin with those other digits. For each length the number can have, the numbers that
/// begin with the digits are one stretch; what counts is how much of it lies in that range.
fn p_start(digits: &[usize]) -> f64 {
    let ones = digits.iter().take_while(|&&d| d == 0).count();
    let rest = &digits[ones..];
    if rest.is_empty() {
        // Only '1's: at least that many zero bytes in front.
        return 256f64.powi(-(ones as i32));
    }
    if ones > 31 {
        return 0.0;
    }
    let bits = 8.0 * (32 - ones) as f64;
    let (from, to) = (2f64.powf(bits - 8.0), 2f64.powf(bits));
    let lead = rest.iter().fold(0.0, |v, &d| v * 58.0 + d as f64);
    let places = rest.len() as i32;
    // How many base58 digits a number of this many bits has.
    let length = |bits: f64| (bits * std::f64::consts::LN_2 / 58f64.ln()).floor() as i32 + 1;
    let mut count = 0.0;
    for len in length(bits - 8.0).max(places)..=length(bits) {
        // In units of 58^(len - places), the stretch is from `lead` to `lead + 1`.
        let unit = 58f64.powi(len - places);
        let (lo, hi) = (from / unit, to / unit);
        let share = if lo <= lead && lead + 1.0 <= hi { 1.0 } else { (hi.min(lead + 1.0) - lo.max(lead)).max(0.0) };
        count += share * unit;
    }
    count / 2f64.powi(256)
}

#[cfg(test)]
fn p_first(c: u8) -> f64 {
    index(c).map_or(0.0, |d| p_start(&[d]))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_the_four_missing_characters() {
        for bad in ["0", "O", "I", "l", "te d", "é"] {
            assert!(Pattern::parse(bad, "", false).is_err(), "{bad}");
            assert!(Pattern::parse("", bad, false).is_err(), "{bad}");
        }
        assert!(Pattern::parse("", "", false).is_err());
        // With any case, "l" can match "L" and "O" can match "o".
        assert!(Pattern::parse("l", "", true).is_ok());
        assert!(Pattern::parse("O", "", true).is_ok());
        assert!(Pattern::parse("0", "", true).is_err());
    }

    #[test]
    fn first_character_chances_add_up() {
        let sum: f64 = ALPHABET.iter().map(|&c| p_first(c)).sum();
        // Every address starts with one of the 58 characters, '1' (a zero byte in front) included.
        assert!((sum - 1.0).abs() < 1e-9, "{sum}");
        // A lowercase first letter needs the rare 43-character form: about 1 in 999.
        assert!((1.0 / p_first(b't') - 999.3).abs() < 0.5);
        // A low first character is about 1 in 17.
        assert!((1.0 / p_first(b'A') - 16.94).abs() < 0.05);
    }

    #[test]
    fn mean_tries_known_values() {
        let m = |s: &str, e: &str, any: bool| Pattern::parse(s, e, any).unwrap().mean_tries();
        assert!((m("", "ted", false) - 58f64.powi(3)).abs() < 1.0);
        assert!((m("ted", "", false) / (999.3 * 58.0 * 58.0) - 1.0).abs() < 0.01);
        // Any case: T/t is 2 of the rare kind, e and d have two variants each.
        assert!((m("ted", "", true) / (999.3 / 2.0 * 29.0 * 29.0) - 1.0).abs() < 0.01);
        // Both ends at once multiply.
        assert!((m("te", "kj", false) / (999.3 * 58.0 * 58.0 * 58.0) - 1.0).abs() < 0.01);
    }

    #[test]
    fn starts_with_1_and_starts_at_the_edge_of_the_longest_form() {
        let m = |s: &str, any: bool| Pattern::parse(s, "", any).unwrap().mean_tries();
        // Each leading '1' is a zero byte in front of the key.
        assert!((m("1", false) - 256.0).abs() < 1e-6);
        assert!((m("11", false) - 65536.0).abs() < 1e-3);
        // '1' and then another digit: exactly one zero byte, then a 31-byte number starting
        // with that digit. Every second character after a '1' adds up to the chance of
        // exactly one zero byte in front, 1/256 - 1/65536.
        let after_one: f64 = ALPHABET.iter().skip(1).map(|&c| 1.0 / m(&format!("1{}", c as char), false)).sum();
        assert!((after_one / (1.0 / 256.0 - 1.0 / 65536.0) - 1.0).abs() < 1e-9, "{after_one}");
        // No 44-character address starts with "JZ" (the largest key's address starts lower),
        // so "JZ" needs the 43-character form: far rarer than a first 'J' alone suggests.
        assert!((m("JZ", false) / 57_960.0 - 1.0).abs() < 0.005, "{}", m("JZ", false));
        assert!((m("ted", false) / 3.36e6 - 1.0).abs() < 0.005);
        // Every two-character start together is every address.
        let all: f64 = ALPHABET.iter().flat_map(|&a| ALPHABET.iter().map(move |&b| format!("{}{}", a as char, b as char))).map(|s| 1.0 / m(&s, false)).sum();
        assert!((all - 1.0).abs() < 1e-9, "{all}");
        // A long start in any case: counted exactly for the first letters, one in 58 (two
        // spellings) for each after them, and close to the full sum.
        let long = 1.0 / m("tedkjtedkj", true);
        let first = 1.0 / m("tedk", true);
        assert!((long / (first * (2.0f64 / 58.0).powi(6)) - 1.0).abs() < 1e-9);
        // Leading '1's stay exact however long the start is.
        assert!((m("1111", true) / 256f64.powi(4) - 1.0).abs() < 1e-9);
        // Any case adds the spellings up.
        assert!((1.0 / m("jz", true) - (1.0 / m("jz", false) + 1.0 / m("jZ", false) + 1.0 / m("Jz", false) + 1.0 / m("JZ", false))).abs() < 1e-12);
    }

    #[test]
    fn matching() {
        let p = Pattern::parse("ted", "", false).unwrap();
        assert!(p.matches(b"tedXYZ"));
        assert!(!p.matches(b"TedXYZ"));
        let p = Pattern::parse("", "ted", true).unwrap();
        assert!(p.matches(b"XYZTeD"));
        assert!(!p.matches(b"ted123"));
        let p = Pattern::parse("te", "kj", false).unwrap();
        assert!(p.matches(b"teXYZkj"));
        assert!(!p.matches(b"teXYZkJ"));
        assert!(!p.matches(b"tkj"));
    }
}
