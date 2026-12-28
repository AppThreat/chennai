//! Measuring colors and repairing their contrast. A color is `0xRRGGBB`.
//!
//! Both interfaces make a theme with these: which colors of a palette are taken for what, how a
//! color is made readable without losing its hue, and whether two marks can be told apart, also
//! by someone who does not see the difference between red and green.

use super::Colors;

/// The least contrast of text on what it is on.
pub const TEXT: f64 = 4.5;

pub const BLACK: u32 = 0x000000;
pub const WHITE: u32 = 0xffffff;

fn channels(rgb: u32) -> [u8; 3] {
    let [_, r, g, b] = rgb.to_be_bytes();
    [r, g, b]
}

fn joined([r, g, b]: [u8; 3]) -> u32 {
    u32::from_be_bytes([0, r, g, b])
}

fn linear(rgb: u32) -> [f64; 3] {
    channels(rgb).map(|c| {
        let c = f64::from(c) / 255.0;
        if c <= 0.04045 { c / 12.92 } else { ((c + 0.055) / 1.055).powf(2.4) }
    })
}

fn encoded(linear: [f64; 3]) -> u32 {
    joined(linear.map(|c| {
        let c = c.clamp(0.0, 1.0);
        let c = if c <= 0.003_130_8 { c * 12.92 } else { 1.055 * c.powf(1.0 / 2.4) - 0.055 };
        (c * 255.0).round() as u8
    }))
}

/// The relative luminance of a color, as WCAG has it.
pub fn luminance(rgb: u32) -> f64 {
    let [r, g, b] = linear(rgb);
    0.2126 * r + 0.7152 * g + 0.0722 * b
}

/// The contrast of two colors, from 1 to 21.
pub fn contrast(a: u32, b: u32) -> f64 {
    let (a, b) = (luminance(a), luminance(b));
    (a.max(b) + 0.05) / (a.min(b) + 0.05)
}

/// The least contrast of `color` on any of `fills`.
pub fn worst(color: u32, fills: &[u32]) -> f64 {
    fills.iter().map(|&fill| contrast(color, fill)).fold(21.0, f64::min)
}

/// Whether a background is a dark one, on which light text is read.
pub fn is_dark(rgb: u32) -> bool {
    contrast(rgb, WHITE) > contrast(rgb, BLACK)
}

/// `a` with the part `t` of it replaced by `b`, as the eye sees the two mixed.
pub fn mix(a: u32, b: u32, t: f64) -> u32 {
    let (a, b) = (channels(a), channels(b));
    joined([0, 1, 2].map(|i| (f64::from(a[i]) + (f64::from(b[i]) - f64::from(a[i])) * t).round() as u8))
}

/// A color as lightness and two axes of hue (OKLab).
pub fn oklab(rgb: u32) -> [f64; 3] {
    let [r, g, b] = linear(rgb);
    let l = (0.412_221_470_8 * r + 0.536_332_536_3 * g + 0.051_445_992_9 * b).cbrt();
    let m = (0.211_903_498_2 * r + 0.680_699_545_1 * g + 0.107_396_956_6 * b).cbrt();
    let s = (0.088_302_461_9 * r + 0.281_718_837_6 * g + 0.629_978_700_5 * b).cbrt();
    [
        0.210_454_255_3 * l + 0.793_617_785_0 * m - 0.004_072_046_8 * s,
        1.977_998_495_1 * l - 2.428_592_205_0 * m + 0.450_593_709_9 * s,
        0.025_904_037_1 * l + 0.782_771_766_2 * m - 0.808_675_766_0 * s,
    ]
}

/// The linear sRGB of a color of OKLab, which may lie outside what a screen shows.
fn linear_of([light, a, b]: [f64; 3]) -> [f64; 3] {
    let l = (light + 0.396_337_777_4 * a + 0.215_803_757_3 * b).powi(3);
    let m = (light - 0.105_561_345_8 * a - 0.063_854_172_8 * b).powi(3);
    let s = (light - 0.089_484_177_5 * a - 1.291_485_548_0 * b).powi(3);
    [
        4.076_741_662_1 * l - 3.307_711_591_3 * m + 0.230_969_929_2 * s,
        -1.268_438_004_6 * l + 2.609_757_401_1 * m - 0.341_319_396_5 * s,
        -0.004_196_086_3 * l - 0.703_418_614_7 * m + 1.707_614_701_0 * s,
    ]
}

/// A color of OKLab. One that a screen cannot show is made less colorful, which keeps its hue
/// where cutting off the channels would turn a dark yellow into a brown.
fn from_oklab([light, a, b]: [f64; 3]) -> u32 {
    let shows = |linear: &[f64; 3]| linear.iter().all(|c| (-0.001..=1.001).contains(c));
    let found = (0..=20).map(|i| 1.0 - f64::from(i) * 0.05).map(|keep| linear_of([light, a * keep, b * keep]));
    encoded(found.into_iter().find(shows).unwrap_or_else(|| linear_of([light, 0.0, 0.0])))
}

/// How far two colors are apart to the eye. About 0.02 is just seen.
pub fn apart(a: u32, b: u32) -> f64 {
    let (a, b) = (oklab(a), oklab(b));
    (0..3).map(|i| (a[i] - b[i]) * (a[i] - b[i])).sum::<f64>().sqrt()
}

/// How much color there is in `rgb`, as opposed to grey.
pub fn chroma(rgb: u32) -> f64 {
    let [_, a, b] = oklab(rgb);
    a.hypot(b)
}

/// `color` with the lightness moved by `by`, its hue kept.
pub fn lightened(color: u32, by: f64) -> u32 {
    let [l, a, b] = oklab(color);
    from_oklab([(l + by).clamp(0.0, 1.0), a, b])
}

/// The color that is shown for `color` when it reads on all `fills` with a contrast of `min`:
/// itself, or else the same hue as much lighter or darker as that takes. `snap` gives the color
/// that the screen shows for one that is asked for.
pub fn readable_as(color: u32, fills: &[u32], min: f64, snap: impl Fn(u32) -> u32) -> u32 {
    let shown = snap(color);
    if worst(shown, fills) >= min {
        return shown;
    }
    let pole = if worst(WHITE, fills) >= worst(BLACK, fills) { WHITE } else { BLACK };
    let [l, a, b] = oklab(color);
    let target = oklab(pole)[0];
    for step in 1..=50 {
        let t = f64::from(step) / 50.0;
        // The hue fades only near the end of the way, where there is no room for it.
        let keep = 1.0 - t * t * t;
        let next = snap(from_oklab([l + (target - l) * t, a * keep, b * keep]));
        if worst(next, fills) >= min {
            return next;
        }
    }
    snap(pole)
}

/// [`readable_as`] on a screen that shows every color.
pub fn readable(color: u32, fills: &[u32], min: f64) -> u32 {
    readable_as(color, fills, min, |c| c)
}

/// How red and green can be missing from what someone sees.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Sight {
    /// Deuteranopia: no receptors for green.
    NoGreen,
    /// Protanopia: no receptors for red.
    NoRed,
}

/// `color` as it is seen with `sight` (Machado, Oliveira and Fernandes, 2009).
pub fn seen(color: u32, sight: Sight) -> u32 {
    let m: [[f64; 3]; 3] = match sight {
        Sight::NoGreen => [[0.367322, 0.860646, -0.227968], [0.280085, 0.672501, 0.047413], [-0.011820, 0.042940, 0.968881]],
        Sight::NoRed => [[0.152286, 1.052583, -0.204868], [0.114503, 0.786281, 0.099216], [-0.003882, -0.048116, 1.051998]],
    };
    let from = linear(color);
    encoded(m.map(|row| row[0] * from[0] + row[1] * from[1] + row[2] * from[2]))
}

/// The least distances at which two marks are told apart without reading their words.
const APART: f64 = 0.075;
const APART_SEEN: f64 = 0.05;

/// How well two colors are told apart: at least 1 when they are.
fn told(a: u32, b: u32) -> f64 {
    let seen = [Sight::NoGreen, Sight::NoRed].map(|sight| apart(seen(a, sight), seen(b, sight)) / APART_SEEN);
    (apart(a, b) / APART).min(seen[0]).min(seen[1])
}

/// The names of the severities, in the order of the colors that [`look_alike`] takes.
const SEVERITIES: [&str; 4] = ["critical", "high", "medium", "low"];

/// The note about a theme whose colors for critical, high, medium and low include two that are
/// hard to tell apart, if there are such two. The words of a severity are always beside its color.
pub fn look_alike(colors: [u32; 4]) -> Option<String> {
    let mut worst: Option<(f64, usize, usize)> = None;
    for i in 0..4 {
        for j in i + 1..4 {
            let far = told(colors[i], colors[j]);
            if far < 1.0 && worst.is_none_or(|(least, ..)| far < least) {
                worst = Some((far, i, j));
            }
        }
    }
    let (_, i, j) = worst?;
    let (a, b) = (colors[i], colors[j]);
    let whom = if apart(a, b) < APART { "" } else { " with red-green color blindness" };
    Some(format!("Here {} and {} look alike{whom}.", SEVERITIES[i], SEVERITIES[j]))
}

/// The colors of the palette at `normal` and its bright one, the better read first, and then
/// `fallback`. A grey in the place of a color says nothing and comes after the other.
pub fn of_palette(colors: &Colors, normal: usize, fallback: u32) -> [u32; 3] {
    let (a, b) = (colors.palette[normal], colors.palette[normal + 8]);
    let worth = |c: u32| if chroma(c) < 0.04 { 0.0 } else { contrast(c, colors.background) };
    let (first, second) = if worth(b) > worth(a).max(TEXT) || worth(a) == 0.0 { (b, a) } else { (a, b) };
    match chroma(first) < 0.04 {
        true => [fallback, fallback, fallback],
        false => [first, second, fallback],
    }
}

/// The first of the `candidates` that keeps its hue when it is made to read on `surfaces` and is
/// not taken for one of `taken`, else the one that comes closest to that. A theme may have the
/// same color twice, or none at all.
pub fn pick(candidates: &[u32], surfaces: &[u32], taken: &[u32], snap: impl Fn(u32) -> u32 + Copy) -> u32 {
    let mut best: Option<(f64, u32)> = None;
    for &candidate in candidates {
        let read = readable_as(candidate, surfaces, TEXT, snap);
        let far = taken.iter().map(|&t| told(read, t)).fold(f64::MAX, f64::min);
        if far >= 1.0 {
            return read;
        }
        if best.is_none_or(|(most, _)| far > most) {
            best = Some((far, read));
        }
    }
    best.map_or(surfaces[0], |(_, color)| color)
}

/// A background on which black or white can be read well. That of a theme in the middle of the
/// two is moved away from it.
pub fn background(colors: &Colors) -> u32 {
    let dark = colors.dark();
    let pole = if dark { WHITE } else { BLACK };
    let mut background = colors.background;
    for _ in 0..20 {
        if contrast(pole, background) >= 10.0 {
            break;
        }
        background = mix(background, if dark { BLACK } else { WHITE }, 0.1);
    }
    background
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn contrast_is_that_of_wcag() {
        assert!((contrast(BLACK, WHITE) - 21.0).abs() < 1e-9);
        assert!((contrast(0x777777, WHITE) - 4.48).abs() < 0.01);
    }

    #[test]
    fn a_color_goes_to_oklab_and_back() {
        for color in [0x000000, 0xffffff, 0xdc322f, 0x268bd2, 0x859900, 0x123456] {
            assert_eq!(from_oklab(oklab(color)), color, "{color:06x}");
        }
    }

    #[test]
    fn a_color_that_does_not_read_is_moved_and_one_that_does_is_kept() {
        assert_eq!(readable(0x000000, &[WHITE], TEXT), 0x000000);
        for (color, fills) in [(0xb58900, [0xfdf6e3, 0xeee8d5]), (0x5e81ac, [0x2e3440, 0x3b4252]), (0x808080, [0x777777, 0x888888])] {
            let read = readable(color, &fills, TEXT);
            assert!(worst(read, &fills) >= TEXT || read == BLACK || read == WHITE, "{read:06x}");
        }
        let blue = readable(0x268bd2, &[0xfdf6e3], TEXT);
        assert!(oklab(blue)[2] < -0.05, "the hue is kept: {blue:06x}");
    }

    #[test]
    fn red_and_green_of_one_lightness_look_alike_without_a_receptor() {
        let (red, green) = (0xc04040, 0x56801f);
        assert!(apart(red, green) > APART);
        assert!(apart(seen(red, Sight::NoGreen), seen(green, Sight::NoGreen)) < apart(red, green) / 2.0);
        let said = look_alike([red, green, 0x2060d0, 0xf0f0f0]).unwrap();
        assert!(said.contains("critical and high") && said.contains("color blindness"), "{said}");
        assert!(look_alike([0x000000, 0x0000ff, 0x808080, 0xffffff]).is_none());
        let same = look_alike([red, red, 0x2060d0, 0xf0f0f0]).unwrap();
        assert_eq!(same, "Here critical and high look alike.");
    }
}
