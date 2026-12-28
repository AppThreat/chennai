use super::*;

fn teller(progress: Way, title: bool) -> Teller {
    let terminal = Terminal { progress, title, ..Terminal::NONE };
    Teller { terminal, tmux: None, last: Said::default(), way: None, at: None }
}

fn said(title: &str, progress: Shown) -> Said {
    Said { title: title.into(), short: String::new(), progress }
}

#[test]
fn only_what_changed_is_written_at_most_once_a_second_and_taken_back() {
    let (mut teller, mut written) = (teller(Way::Direct, true), Written::default());
    let start = Instant::now();
    let after = |seconds: u64| start + Duration::from_secs(seconds);
    let first = teller.bytes(&said("chennai: shop", Shown::Busy), start, &mut written);
    assert_eq!(first, "\x1b[22;0t\x1b]2;chennai: shop\x1b\\\x1b]9;4;3\x1b\\");
    assert_eq!(teller.bytes(&said("chennai: shop", Shown::Busy), after(2), &mut written), "");
    // Too soon, so it is said at the next chance.
    let soon = start + Duration::from_millis(2100);
    teller.at = Some(after(2));
    assert_eq!(teller.bytes(&said("chennai: shop, scan 40%", Shown::At(40)), soon, &mut written), "");
    let later = teller.bytes(&said("chennai: shop, scan 40%", Shown::At(40)), after(3), &mut written);
    assert_eq!(later, "\x1b]2;chennai: shop, scan 40%\x1b\\\x1b]9;4;1;40\x1b\\");
    // A bar is written again before the terminal takes it away.
    assert_eq!(teller.bytes(&said("chennai: shop, scan 40%", Shown::At(40)), after(14), &mut written), "\x1b]9;4;1;40\x1b\\");
    assert_eq!(leaving(&mut written), "\x1b]9;4;0\x1b\\\x1b]2;\x1b\\\x1b[23;0t");
    assert_eq!(leaving(&mut written), "");
}

#[test]
fn a_failure_is_not_written_again_and_the_end_is_written_at_once() {
    let (mut teller, mut written) = (teller(Way::Direct, false), Written::default());
    let start = Instant::now();
    assert_eq!(teller.bytes(&said("a", Shown::Failed), start, &mut written), "\x1b]9;4;2\x1b\\");
    assert_eq!(teller.bytes(&said("a", Shown::Failed), start + AGAIN * 2, &mut written), "");
    assert_eq!(teller.bytes(&said("a", Shown::Nothing), start + AGAIN * 2, &mut written), "\x1b]9;4;0\x1b\\");
    assert_eq!(leaving(&mut written), "");
}

#[test]
fn a_terminal_that_shows_no_bar_gets_none() {
    let (mut teller, mut written) = (teller(Way::Not, true), Written::default());
    let bytes = teller.bytes(&said("a", Shown::Busy), Instant::now(), &mut written);
    assert!(!bytes.contains("]9;"), "{bytes:?}");
    assert_eq!(leaving(&mut written), "\x1b]2;\x1b\\\x1b[23;0t");
}

#[test]
fn the_envelope_of_tmux_doubles_each_escape_and_a_title_holds_no_control_character() {
    assert_eq!(progress_sequence(Shown::Busy, true), "\x1bPtmux;\x1b\x1b]9;4;3\x1b\x1b\\\x1b\\");
    let title = title_sequence("a\x1b]9;x\x07b\u{9c}c\n");
    assert_eq!(title, "\x1b]2;a]9;xbc \x1b\\");
}
