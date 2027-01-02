//! One to four changes to a valid input, at places that carry data.

use crate::rng::Rng;

/// A place of an input that carries data, as its generator described it or as it was guessed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Field {
    pub at: usize,
    pub length: usize,
    /// The generator named it, so it is a number or another value that stands for itself.
    pub named: bool,
}

/// An input to start from.
#[derive(Debug, Clone)]
pub struct Base {
    pub bytes: Vec<u8>,
    fields: Vec<Field>,
    /// How many of the fields the generator named. They come first.
    named: usize,
    text: bool,
}

/// Zero bytes in a row that are taken for padding.
const PADDING: usize = 16;
/// The bytes at each end of padding that are still changed, because a field can begin or end in zeros.
const EDGE: usize = 4;
/// The most that an input grows by.
const GROWTH: usize = 64 * 1024;

const VALUES: [u64; 12] =
    [0, 1, 0x7fff_ffff, 0x8000_0000, 0xffff_ffff, 0xffff_fffe, 2, 0x7f, 0x80, 0xff, 0x7fff, 0x8000];
const WIDE: [u64; 4] = [0x7fff_ffff_ffff_ffff, 0x8000_0000_0000_0000, 0xffff_ffff_ffff_ffff, 0x1_0000_0000];
const NUMBERS: [&str; 12] = [
    "0", "-1", "1", "2147483647", "2147483648", "-2147483648", "4294967295", "4294967296", "9223372036854775807",
    "9223372036854775808", "18446744073709551616", "1e999",
];

impl Base {
    /// `map` is what the generator says about the input: a line for each field, with its offset and
    /// its length, and whatever follows is for a reader.
    pub fn new(bytes: Vec<u8>, map: Option<&str>) -> Self {
        let mut fields: Vec<Field> = map
            .unwrap_or_default()
            .lines()
            .filter_map(|line| {
                let mut words = line.split_whitespace();
                let (at, length) = (words.next()?.parse().ok()?, words.next()?.parse().ok()?);
                Some(Field { at, length, named: true })
            })
            .filter(|f: &Field| f.length > 0 && f.at.checked_add(f.length).is_some_and(|end| end <= bytes.len()))
            .collect();
        let named = fields.len();
        fields.extend(with_data(&bytes));
        let printable = |b: &u8| matches!(b, b'\t' | b'\n' | b'\r' | 0x20..=0x7e);
        let text = !bytes.is_empty() && bytes.iter().filter(|b| printable(b)).count() * 20 >= bytes.len() * 19;
        Base { bytes, fields, named, text }
    }

    /// A place to change. Half of them are fields that the generator named, when there are any.
    fn place(&self, rng: &mut Rng) -> Option<Field> {
        let guessed = &self.fields[self.named..];
        if self.named > 0 && (guessed.is_empty() || rng.below(2) == 0) {
            return Some(*rng.pick(&self.fields[..self.named]));
        }
        if guessed.is_empty() {
            return None;
        }
        // Each byte is as likely as another, whatever the length of its range.
        let total: usize = guessed.iter().map(|f| f.length).sum();
        let mut at = rng.below(total);
        for field in guessed {
            if at < field.length {
                return Some(Field { at: field.at + at, length: 1, named: false });
            }
            at -= field.length;
        }
        None
    }
}

/// The ranges that are not padding.
fn with_data(bytes: &[u8]) -> Vec<Field> {
    let mut out = Vec::new();
    let mut from = 0;
    let mut at = 0;
    let mut push = |from: usize, to: usize| {
        if to > from {
            out.push(Field { at: from, length: to - from, named: false });
        }
    };
    while at < bytes.len() {
        if bytes[at] != 0 {
            at += 1;
            continue;
        }
        let end = bytes[at..].iter().position(|b| *b != 0).map_or(bytes.len(), |n| at + n);
        if end - at >= PADDING {
            push(from, at + EDGE);
            from = end - EDGE;
        }
        at = end;
    }
    push(from, bytes.len());
    out
}

fn put(out: &mut [u8], at: usize, width: usize, value: u64, big: bool) {
    let width = width.min(out.len().saturating_sub(at)).min(8);
    let little = value.to_le_bytes();
    for n in 0..width {
        out[at + n] = little[if big { width - 1 - n } else { n }];
    }
}

fn get(bytes: &[u8], at: usize, width: usize, big: bool) -> u64 {
    let part = &bytes[at..(at + width).min(bytes.len())];
    let add = |sum: u64, b: &u8| sum << 8 | u64::from(*b);
    if big { part.iter().fold(0, add) } else { part.iter().rev().fold(0, add) }
}

/// Which of `count` valid inputs input `number` is made from.
pub fn base_of(count: usize, seed: u64, number: u64) -> usize {
    Rng::of(seed, number).below(count)
}

/// Input `number` of the run with `seed`. The same arguments always give the same bytes.
pub fn mutate(bases: &[Base], seed: u64, number: u64) -> Vec<u8> {
    if bases.is_empty() {
        return Vec::new();
    }
    let mut rng = Rng::of(seed, number);
    let base = rng.pick(bases);
    let mut out = base.bytes.clone();
    for _ in 0..1 + rng.below(4) {
        if base.text && rng.below(3) > 0 {
            change_text(&mut out, &mut rng);
        } else {
            change(base, bases, &mut out, &mut rng);
        }
    }
    out
}

fn change(base: &Base, bases: &[Base], out: &mut Vec<u8>, rng: &mut Rng) {
    let Some(field) = base.place(rng).filter(|f| f.at < out.len()) else {
        out.push(rng.draw() as u8);
        return;
    };
    let width = if field.named && matches!(field.length, 1 | 2 | 4 | 8) { field.length } else { *rng.pick(&[1, 2, 4, 4, 8]) };
    let big = rng.below(2) == 0;
    match rng.below(20) {
        0..=8 => {
            let wide = width == 8 && rng.below(2) == 0;
            let value = if wide { *rng.pick(&WIDE) } else { *rng.pick(&VALUES) };
            put(out, field.at, width, value, big);
        }
        9..=12 => {
            let at = field.at + rng.below(field.length);
            if let Some(byte) = out.get_mut(at) {
                *byte ^= 1 << rng.below(8);
            }
        }
        // A count or an offset that is a little off.
        13..=15 => {
            let by = 1 + rng.below(16) as u64;
            let value = get(out, field.at, width, big);
            let value = if rng.below(2) == 0 { value.wrapping_add(by) } else { value.wrapping_sub(by) };
            put(out, field.at, width, value, big);
        }
        16 => {
            if let Some(byte) = out.get_mut(field.at) {
                *byte = rng.draw() as u8;
            }
        }
        17 => out.truncate(rng.below(out.len())),
        18 => {
            // A piece of the same input at another place, which makes pointers that agree with nothing.
            let length = (1 + rng.below(64)).min(out.len());
            let from = rng.below(out.len() - length + 1);
            let piece = out[from..from + length].to_vec();
            let end = (field.at + length).min(out.len());
            out[field.at..end].copy_from_slice(&piece[..end - field.at]);
        }
        _ => {
            let other = rng.pick(bases);
            let cut = rng.below(out.len().min(other.bytes.len()) + 1);
            out.truncate(cut);
            out.extend_from_slice(&other.bytes[cut..]);
        }
    }
}

/// A change that leaves most of a text readable, so that its parser gets past the first character.
fn change_text(out: &mut Vec<u8>, rng: &mut Rng) {
    if out.is_empty() {
        return out.extend_from_slice(rng.pick(&NUMBERS).as_bytes());
    }
    let at = rng.below(out.len());
    match rng.below(7) {
        0..=2 => {
            // The next number, or else one from the beginning.
            let digit = |from: usize| out[from..].iter().position(u8::is_ascii_digit).map(|n| from + n);
            let number = rng.pick(&NUMBERS).as_bytes();
            let Some(start) = digit(at).or_else(|| digit(0)) else {
                out.splice(at..at, number.iter().copied());
                return;
            };
            let end = out[start..].iter().position(|b| !b.is_ascii_digit()).map_or(out.len(), |n| start + n);
            out.splice(start..end, number.iter().copied());
        }
        3 => drop(out.remove(at)),
        4 => {
            let end = (at + 1 + rng.below(32)).min(out.len());
            let piece = out[at..end].to_vec();
            let times = 1 + rng.below(4);
            out.splice(at..at, piece.repeat(times));
        }
        5 => {
            // Something that opens, many times.
            let opens: Vec<u8> = out.iter().copied().filter(|b| b"([{<\"'".contains(b)).collect();
            let byte = if opens.is_empty() { out[at] } else { *rng.pick(&opens) };
            let times = *rng.pick(&[2, 64, 4096, GROWTH]);
            out.splice(at..at, std::iter::repeat_n(byte, times));
        }
        _ => out[at] = *rng.pick(b"\0\n\"'\\/,:;{}[]()<>=%-+ \x7f\xff"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn page() -> Vec<u8> {
        let mut bytes = b"HEAD\x00\x00\x00\x07".to_vec();
        bytes.extend([0; 200]);
        bytes.extend(b"\x01\x02tail");
        bytes
    }

    #[test]
    fn an_input_is_made_again_from_its_seed_and_number() {
        let bases = [Base::new(page(), None), Base::new(b"{\"n\": 12}".to_vec(), None)];
        let of = |seed: u64| (0..500).map(|n| mutate(&bases, seed, n)).collect::<Vec<_>>();
        assert_eq!(of(7), of(7));
        assert_ne!(of(7), of(8));
        assert_eq!(mutate(&bases, 7, 321), of(7)[321]);
    }

    #[test]
    fn padding_is_left_alone() {
        let bytes = page();
        assert_eq!(
            with_data(&bytes),
            [Field { at: 0, length: 12, named: false }, Field { at: 204, length: 10, named: false }]
        );
        let bases = [Base::new(bytes.clone(), None)];
        // Only changes in place say where the change was. The widest writes eight bytes.
        let touched = (0..4000)
            .map(|n| mutate(&bases, 1, n))
            .filter(|out| out.len() == bytes.len())
            .filter(|out| (100..140).any(|at| out[at] != 0))
            .count();
        assert!(touched < 40, "{touched}");
    }

    #[test]
    fn a_named_field_gets_every_boundary_value_in_both_orders() {
        let bases = [Base::new(page(), Some("4 4 count of records\nnonsense\n900 4 outside\n"))];
        let seen: std::collections::BTreeSet<Vec<u8>> =
            (0..20_000).map(|n| mutate(&bases, 3, n)).filter(|o| o.len() > 8).map(|o| o[4..8].to_vec()).collect();
        for value in [0u32, 1, 0x7fff_ffff, 0x8000_0000, 0xffff_ffff] {
            assert!(seen.contains(value.to_be_bytes().as_slice()), "{value:x} big");
            assert!(seen.contains(value.to_le_bytes().as_slice()), "{value:x} little");
        }
    }

    #[test]
    fn an_empty_input_and_no_input_are_no_problem() {
        assert_eq!(mutate(&[], 1, 1), Vec::<u8>::new());
        let bases = [Base::new(Vec::new(), None)];
        (0..2000).for_each(|n| drop(mutate(&bases, 1, n)));
    }

    #[test]
    fn a_text_stays_mostly_text() {
        let bases = [Base::new(b"{\"count\": 12, \"items\": [1, 2]}".to_vec(), None)];
        let outs: Vec<String> = (0..3000).map(|n| String::from_utf8_lossy(&mutate(&bases, 5, n)).into_owned()).collect();
        assert!(outs.iter().any(|o| o.contains("\"count\": -1")));
        assert!(outs.iter().any(|o| o.contains(&"[".repeat(4096))));
    }
}
