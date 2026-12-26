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

// A byte can stand for at most two digits. Build both lookup tables once at compile time.
#[derive(Clone, Copy)]
struct Digits {
    values: [u8; 2],
    len: u8,
}

static EXACT_DIGITS: [Digits; 256] = {
    let mut table = [Digits { values: [0; 2], len: 0 }; 256];
    let mut i = 0;
    while i < ALPHABET.len() {
        table[ALPHABET[i] as usize] = Digits { values: [i as u8, 0], len: 1 };
        i += 1;
    }
    table
};

static FOLDED_DIGITS: [Digits; 256] = {
    let mut table = EXACT_DIGITS;
    let mut c = b'a';
    while c <= b'z' {
        let upper = c.to_ascii_uppercase();
        let lower_digit = EXACT_DIGITS[c as usize];
        let upper_digit = EXACT_DIGITS[upper as usize];
        // Keep lowercase first so the estimate adds probabilities in the same order.
        let both = Digits { values: [lower_digit.values[0], upper_digit.values[0]], len: 2 };
        let valid = if lower_digit.len == 0 { upper_digit } else if upper_digit.len == 0 { lower_digit } else { both };
        table[c as usize] = valid;
        table[upper as usize] = valid;
        c += 1;
    }
    table
};

pub(crate) fn index(c: u8) -> Option<usize> {
    let entry = EXACT_DIGITS[c as usize];
    (entry.len != 0).then_some(entry.values[0] as usize)
}

pub(crate) fn check(text: &str, any_case: bool) -> Result<&[u8], String> {
    if text.len() > MAX_LEN && text.chars().count() > MAX_LEN {
        return Err(format!("Keep each part to {MAX_LEN} characters or fewer."));
    }
    let table = if any_case { &FOLDED_DIGITS } else { &EXACT_DIGITS };
    for ch in text.chars() {
        let ok = ch.is_ascii() && table[ch as usize].len != 0;
        if !ok {
            return Err(match ch {
                '0' | 'O' | 'I' | 'l' => {
                    format!("\"{ch}\" never appears in a Solana address. The four missing characters are 0, O, I and l.")
                }
                _ => format!("\"{ch}\" can't appear in a Solana address. Use letters and digits only."),
            });
        }
    }
    Ok(text.as_bytes())
}

impl Pattern {
    pub fn parse(start: &str, end: &str, any_case: bool) -> Result<Self, String> {
        if start.is_empty() && end.is_empty() {
            return Err("Type at least one character.".into());
        }
        Ok(Self { start: check(start, any_case)?.to_vec(), end: check(end, any_case)?.to_vec(), any_case })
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
        mean_tries_for(&self.start, &self.end, self.any_case)
    }
}

/// The same estimate for validated parts borrowed from a hunt list.
pub(crate) fn mean_tries_for(start: &[u8], end: &[u8], any_case: bool) -> f64 {
    let mut digits = [0usize; MAX_LEN];
    let table = if any_case { &FOLDED_DIGITS } else { &EXACT_DIGITS };
    let mut p = if !any_case {
        for (i, &c) in start.iter().enumerate() {
            let Some(digit) = index(c) else { return f64::INFINITY };
            digits[i] = digit;
        }
        p_start(&digits[..start.len()])
    } else {
        // Count spellings exactly through all leading '1's and as many following
        // characters as fit within EXACT. Each remaining position counts independently.
        let (mut exact, mut spellings) = (0, 1);
        for &c in start {
            let count = table[c as usize].len as usize;
            if spellings * count > EXACT {
                break;
            }
            spellings *= count;
            exact += 1;
        }
        let mut p = p_spellings(&start[..exact], &mut digits[..exact], 0);
        for &c in &start[exact..] {
            p *= table[c as usize].len as f64 / 58.0;
        }
        p
    };
    for &c in end {
        p *= table[c as usize].len as f64 / 58.0;
    }
    if p > 0.0 { 1.0 / p } else { f64::INFINITY }
}

/// The most spellings of a start that are counted one by one (`mean_tries`).
const EXACT: usize = 16;

/// Add up all spellings using a single scratch buffer for the current prefix.
fn p_spellings(start: &[u8], digits: &mut [usize], i: usize) -> f64 {
    let Some(&c) = start.get(i) else { return p_start(digits) };
    let here = FOLDED_DIGITS[c as usize];
    let mut total = 0.0;
    for &d in &here.values[..here.len as usize] {
        digits[i] = d as usize;
        total += p_spellings(start, digits, i + 1);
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
    fn digit_tables_match_the_alphabet_in_spelling_order() {
        for c in 0..=u8::MAX {
            let find = |x| ALPHABET.iter().position(|&a| a == x);
            assert_eq!(index(c), find(c));
            let mut expected: Vec<_> = [c.to_ascii_lowercase(), c.to_ascii_uppercase()]
                .into_iter().filter_map(find).map(|i| i as u8).collect();
            expected.dedup();
            let here = FOLDED_DIGITS[c as usize];
            assert_eq!(&here.values[..here.len as usize], expected.as_slice(), "byte {c}");
        }
    }

    #[test]
    fn validation_borrows_original_spelling_and_counts_characters() {
        let token = String::from("OlI1");
        assert!(std::ptr::eq(check(&token, true).unwrap(), token.as_bytes()));
        assert!(check(&token, false).is_err());
        // The length error takes priority only when there are too many characters.
        let mut text = "é".repeat(MAX_LEN);
        assert!(check(&text, true).unwrap_err().starts_with("\"é\""));
        text.push('a');
        assert_eq!(check(&text, true).unwrap_err(), format!("Keep each part to {MAX_LEN} characters or fewer."));
    }

    #[test]
    fn folded_estimate_keeps_single_spellings_before_the_cutoff() {
        // J, a, b and c fill the 16-spelling budget. I and 1 still fit, d does not.
        let mut total = 0.0;
        for j in [b'j', b'J'] {
            let mut a_sum = 0.0;
            for a in [b'a', b'A'] {
                let mut b_sum = 0.0;
                for b in [b'b', b'B'] {
                    let mut c_sum = 0.0;
                    for c in [b'c', b'C'] {
                        let digits = [b'1', b'1', j, a, b, c, b'i', b'1'].map(|x| index(x).unwrap());
                        c_sum += p_start(&digits);
                    }
                    b_sum += c_sum;
                }
                a_sum += b_sum;
            }
            total += a_sum;
        }
        for count in [2.0, 1.0, 1.0, 2.0] { // d, then the suffix O1T
            total *= count / 58.0;
        }
        assert_eq!(mean_tries_for(b"11JabcI1d", b"O1T", true).to_bits(), (1.0 / total).to_bits());
    }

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
