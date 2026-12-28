use super::choose::{WORDS, unknown};
use super::*;
use crate::themes::color::{self, TEXT};
use crate::themes::{BUILTIN, Places, parse};

fn env<'a>(pairs: &'a [(&str, &str)]) -> impl Fn(&str) -> Option<String> + 'a {
    move |name| pairs.iter().find(|(n, _)| *n == name).map(|(_, v)| v.to_string())
}

fn colors(theme: &Theme) -> Vec<Color> {
    theme.clone().colors_mut().into_iter().map(|c| *c).collect()
}

fn terminal(background: Option<u32>, pairs: &[(&str, &str)]) -> Terminal {
    Terminal::new(env(pairs), background)
}

const FULL: (&str, &str) = ("COLORTERM", "truecolor");

/// What a theme promises of its text, on a screen whose own background is `base`.
fn reads(t: &Theme, base: u32) {
    let value = |c: Color| Theme::value(c).unwrap_or_else(|| panic!("{}: {c:?} is not a known color", t.name));
    let base = if t.background == Color::Reset { base } else { value(t.background) };
    let texts = [
        t.text, t.dim, t.faint, t.accent, t.secondary, t.critical, t.high, t.medium, t.low, t.ok, t.keyword, t.string,
        t.number,
    ];
    for text in texts {
        for background in [base, value(t.surface), value(t.raised), value(t.selection)] {
            let found = color::contrast(value(text), background);
            assert!(found >= TEXT, "{}: {text:?} on {background:06x} is {found:.2}", t.name);
        }
    }
    // The text of the filled chips.
    for fill in [t.accent, t.critical, t.high, t.medium, t.low] {
        let found = color::contrast(value(t.ink), value(fill));
        assert!(found >= TEXT, "{}: ink on {fill:?} is {found:.2}", t.name);
    }
}

#[test]
fn text_has_a_contrast_of_at_least_4_5_on_every_background_in_both_themes() {
    // The terminal's own background is not known, so a usual one of each kind stands for it.
    reads(&Theme::dark(), 0x1e2227);
    reads(&Theme::light(), 0xffffff);
}

#[test]
fn every_built_in_theme_of_ghostty_reads_and_tells_the_severities_apart() {
    for (name, text) in BUILTIN {
        let found = parse(text).unwrap();
        for depth in [("COLORTERM", "truecolor"), ("TERM", "xterm-256color")] {
            let theme = Theme::from_colors(name, &found, &terminal(None, &[depth]));
            reads(&theme, found.background);
            assert_ne!(theme.background, Color::Reset, "{name}");
            let severities = [theme.critical, theme.high, theme.medium, theme.low];
            for (i, a) in severities.iter().enumerate() {
                for b in &severities[i + 1..] {
                    let far = color::apart(Theme::value(*a).unwrap(), Theme::value(*b).unwrap());
                    assert!(far >= 0.04, "{name}: {a:?} and {b:?} are {far:.3} apart");
                }
            }
        }
    }
}

#[test]
fn themes_of_one_color_or_in_the_middle_still_read() {
    for text in [
        "background = #777777\nforeground = #888888",
        "background = #000000\nforeground = #000000",
        "background = #202020\nforeground = #eeeeee\npalette = 1=#eeeeee\npalette = 3=#eeeeee\npalette = 4=#eeeeee",
    ] {
        let found = parse(text).unwrap();
        reads(&Theme::from_colors("odd", &found, &terminal(None, &[FULL])), found.background);
    }
}

#[test]
fn a_background_is_painted_only_where_it_differs_from_the_terminal_one() {
    let nord = Places::default().find("Nord").unwrap();
    let same = Theme::from_colors("Nord", &nord, &terminal(Some(nord.background), &[FULL]));
    assert_eq!(same.background, Color::Reset);
    let other = Theme::from_colors("Nord", &nord, &terminal(Some(0xffffff), &[FULL]));
    assert_eq!(other.background, Color::Rgb(0x2e, 0x34, 0x40));
    let places = Places::default();
    let light = Theme::wanted(&Wanted::Light, &terminal(Some(0), &[FULL]), &places).unwrap();
    assert_eq!(light.background, Color::Rgb(255, 255, 255));
    for background in [None, Some(0xfafafa)] {
        let light = Theme::wanted(&Wanted::Light, &terminal(background, &[FULL]), &places).unwrap();
        assert_eq!(light, Theme::light());
    }
}

#[test]
fn auto_follows_the_background_then_colorfgbg_and_else_is_dark() {
    let auto = |background, pairs: &[(&str, &str)]| {
        Theme::wanted(&Wanted::Auto, &terminal(background, pairs), &Places::default()).unwrap().name
    };
    assert_eq!(auto(Some(0xfdf6e3), &[FULL]), "light");
    assert_eq!(auto(Some(0x002b36), &[FULL, ("COLORFGBG", "0;15")]), "dark");
    assert_eq!(auto(None, &[FULL, ("COLORFGBG", "0;15")]), "light");
    assert_eq!(auto(None, &[FULL, ("COLORFGBG", "0;default;7")]), "light");
    assert_eq!(auto(None, &[FULL, ("COLORFGBG", "15;0")]), "dark");
    assert_eq!(auto(None, &[FULL, ("COLORFGBG", "what")]), "dark");
    assert_eq!(auto(None, &[FULL]), "dark");
}

#[test]
fn the_option_wins_over_no_color_which_wins_over_the_file() {
    let file = || Some(Ok("Nord".to_string()));
    let wanted = |option, file, pairs: &[(&str, &str)]| Asked::new(option, file, env(pairs)).wanted;
    assert_eq!(wanted(None, file(), &[]), Wanted::Named("Nord".into()));
    assert_eq!(wanted(None, file(), &[("NO_COLOR", "1")]), Wanted::NoColor);
    assert_eq!(wanted(None, file(), &[("TERM", "dumb")]), Wanted::NoColor);
    assert_eq!(wanted(None, file(), &[("NO_COLOR", "")]), Wanted::Named("Nord".into()));
    assert_eq!(wanted(Some("light"), file(), &[("NO_COLOR", "1")]), Wanted::Light);
    assert_eq!(wanted(None, None, &[]), Wanted::Auto);
    let asked = Asked::new(None, Some(Err("broken".into())), env(&[]));
    assert_eq!((asked.wanted, asked.problem.as_deref()), (Wanted::Auto, Some("broken")));
    for word in WORDS.iter().chain(&["ghostty", "Rose Pine"]) {
        assert_eq!(Wanted::parse(word).word(), *word);
    }
    assert!(unknown("so\u{1b}lar").starts_with("unknown theme 'so"));
    assert!(!unknown("so\u{1b}lar").contains('\u{1b}'));
}

#[test]
fn the_colors_fit_what_the_terminal_says_it_shows() {
    let rgb = |theme: &Theme| colors(theme).iter().any(|c| matches!(c, Color::Rgb(..)));
    let indexed = |theme: &Theme| colors(theme).iter().any(|c| matches!(c, Color::Indexed(_)));
    let places = Places::default();
    for word in ["dark", "light", "Dracula"] {
        let of = |pairs: &[(&str, &str)]| Theme::wanted(&Wanted::parse(word), &terminal(None, pairs), &places).unwrap();
        assert!(rgb(&of(&[("COLORTERM", "24bit"), ("TERM", "xterm")])), "{word}");
        let many = of(&[("TERM", "xterm-256color")]);
        assert!(!rgb(&many) && indexed(&many), "{word}");
        let few = of(&[("TERM", "xterm")]);
        assert!(!rgb(&few) && !indexed(&few) && few.sixteen, "{word}");
        assert_ne!(few.selection, Color::Reset);
        assert_eq!(few.background, Color::Reset);
    }
    assert!(colors(&Theme::no_color()).iter().all(|c| *c == Color::Reset));
}

#[test]
fn a_chosen_row_is_told_apart_without_color() {
    let sixteen = Theme::dark().for_depth(Depth::Ansi);
    for theme in [Theme::dark(), Theme::light(), Theme::no_color(), sixteen] {
        let chosen = theme.row(true, true).add_modifier;
        assert!(chosen.contains(Modifier::BOLD), "{}", theme.name);
        assert_eq!(theme.row(false, true).add_modifier, Modifier::empty());
    }
    assert!(Theme::no_color().row(true, true).add_modifier.contains(Modifier::REVERSED));
    assert_ne!(Theme::no_color().row(true, true), Theme::no_color().row(true, false));
}

#[test]
fn colors_of_a_256_color_terminal_are_the_nearest_ones() {
    assert_eq!(indexed(0, 0, 0), 16);
    assert_eq!(indexed(255, 255, 255), 231);
    assert_eq!(indexed(95, 135, 175), 67);
    assert_eq!(indexed(45, 45, 45), 236);
}

#[test]
#[ignore = "prints the severities of every built-in theme, to look at them"]
fn print_the_notes_of_the_themes() {
    for (name, text) in BUILTIN {
        let theme = Theme::from_colors(name, &parse(text).unwrap(), &terminal(None, &[FULL]));
        let values = [theme.critical, theme.high, theme.medium, theme.low].map(|c| format!("{:06x}", Theme::value(c).unwrap()));
        println!("{name}: {values:?} {:?}", theme.look_alike());
    }
    for theme in [Theme::dark(), Theme::light()] {
        println!("{}: {:?}", theme.name, theme.look_alike());
    }
}
