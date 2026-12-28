use super::*;

fn chars(keys: &[KeyEvent]) -> String {
    keys.iter().filter_map(|k| match k.code { KeyCode::Char(c) => Some(c), _ => None }).collect()
}

#[test]
fn an_answer_is_read_in_every_form_and_typed_keys_are_kept() {
    for (read, color) in [
        (&b"\x1b]11;rgb:fdfd/f6f6/e3e3\x1b\\\x1b[?62;22c"[..], 0xfdf6e3),
        (b"\x1b]11;rgb:00/2b/36\x07\x1b[?1;2c", 0x002b36),
        (b"\x1b]11;rgba:ffff/ffff/ffff/ffff\x07\x1b[?64c", 0xffffff),
    ] {
        let answer = sorted(read);
        assert_eq!((answer.color, answer.late, answer.typed.len()), (Some(color), false, 0), "{read:?}");
    }
    let answer = sorted(b"ab\x1b]11;rgb:1111/2222/3333\x07c\x1b[Ad\r\x1b[?6c\x03\x1b[15~e");
    assert_eq!(answer.color, Some(0x112233));
    assert_eq!(chars(&answer.typed), "abcdce");
    let codes: Vec<KeyCode> = answer.typed.iter().map(|k| k.code).collect();
    assert_eq!(codes[3], KeyCode::Up);
    assert_eq!(codes[5], KeyCode::Enter);
    assert_eq!(answer.typed[6].modifiers, KeyModifiers::CONTROL);
}

#[test]
fn a_terminal_without_a_color_or_with_a_broken_one_gives_none() {
    let answer = sorted(b"\x1b[?62c");
    assert_eq!((answer.color, answer.late), (None, false));
    for read in [&b"\x1b]11;rgb:zz/00/00\x07"[..], b"\x1b]11;rgb:12345/0/0\x07", b"\x1b]11;rgb:ff", b"\x1b]11;#ffffff\x07"] {
        let answer = sorted(read);
        assert_eq!((answer.color, answer.late, chars(&answer.typed)), (None, true, String::new()), "{read:?}");
    }
}

#[test]
fn a_late_answer_is_not_taken_for_typing() {
    let alt = |c| KeyEvent::new(KeyCode::Char(c), KeyModifiers::ALT);
    let key = |c| KeyEvent::new(KeyCode::Char(c), KeyModifiers::NONE);
    let mut late = Late::new(false);
    assert!(!late.takes(&key('a')));
    assert!(late.takes(&alt(']')));
    assert!("11;rgb:0/0/0".chars().all(|c| late.takes(&key(c))));
    assert!(late.takes(&alt('\\')));
    assert!(!late.takes(&key('b')));
    assert!(late.takes(&alt(']')));
    let taken = (0..100).filter(|_| late.takes(&key('x'))).count();
    assert!(taken < 50, "{taken}");
}

/// A terminal behind a pty: what chennai asks on one side is read and answered on the other.
#[cfg(unix)]
mod pty {
    use super::*;
    use std::fs::File;
    use std::io::{Read, Write};
    use std::os::fd::{AsFd, FromRawFd};

    fn open() -> (File, File) {
        let (mut main, mut side) = (0, 0);
        // SAFETY: the two numbers are filled in, and the other arguments may be null.
        let opened = unsafe { libc::openpty(&mut main, &mut side, std::ptr::null_mut(), std::ptr::null_mut(), std::ptr::null_mut()) };
        assert_eq!(opened, 0);
        // SAFETY: the descriptors are new and owned by nothing else, and the settings are read
        // before they are changed.
        unsafe {
            let mut raw: libc::termios = std::mem::zeroed();
            assert_eq!(libc::tcgetattr(side, &mut raw), 0);
            libc::cfmakeraw(&mut raw);
            assert_eq!(libc::tcsetattr(side, libc::TCSANOW, &raw), 0);
            (File::from_raw_fd(main), File::from_raw_fd(side))
        }
    }

    #[test]
    fn a_terminal_that_answers_is_not_waited_for_and_what_was_typed_is_kept() {
        let (mut terminal, side) = open();
        terminal.write_all(b"hi").unwrap();
        let answering = std::thread::spawn(move || {
            let mut asked = Vec::new();
            while !asked.ends_with(b"\x1b[c") {
                let mut buffer = [0u8; 64];
                let got = terminal.read(&mut buffer).unwrap();
                asked.extend_from_slice(&buffer[..got]);
            }
            terminal.write_all(b"\x1b]11;rgb:2828/2a2a/3636\x1b\\\x1b[?62;22c").unwrap();
            (terminal, asked)
        });
        let started = Instant::now();
        let answer = ask(side.as_fd(), side.as_fd(), Duration::from_secs(2));
        let (_terminal, asked) = answering.join().unwrap();
        assert!(started.elapsed() < Duration::from_secs(1));
        assert_eq!(asked, QUESTION);
        assert_eq!((answer.color, answer.late, chars(&answer.typed).as_str()), (Some(0x282a36), false, "hi"));
    }

    #[test]
    fn a_terminal_that_never_answers_is_waited_for_a_moment() {
        let (mut terminal, side) = open();
        terminal.write_all(b"q").unwrap();
        let started = Instant::now();
        let answer = ask(side.as_fd(), side.as_fd(), WAIT);
        let took = started.elapsed();
        assert!(took >= WAIT && took < Duration::from_secs(1), "{took:?}");
        assert_eq!((answer.color, answer.late, chars(&answer.typed).as_str()), (None, true, "q"));
    }
}

#[test]
fn an_answer_that_is_cut_off_goes_on_later_and_is_not_typed() {
    let answer = sorted(b"j\x1b]11;rgb:1e1e/22");
    assert!(answer.begun && answer.late && answer.color.is_none());
    assert_eq!(answer.typed.len(), 1);
    let mut late = Late::new(answer.begun);
    for c in "22/2727\\".chars() {
        assert!(late.takes(&KeyCode::Char(c).into()), "{c}");
    }
    assert!(!late.takes(&KeyCode::Char('q').into()));
}
