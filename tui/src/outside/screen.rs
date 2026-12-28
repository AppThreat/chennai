//! The screen of the terminal interface with links. A cell of ratatui cannot hold the sequence of
//! a link, so this writes it around the cells that [`super::places`] marked. ratatui gives only
//! the cells that changed, so a cell whose link alone changed is written here as well.

use super::places::{self, Cells};
use super::uri;
use ratatui::backend::{Backend, ClearType, CrosstermBackend, WindowSize};
use ratatui::buffer::Cell;
use ratatui::layout::{Position, Size};
use std::collections::BTreeMap;
use std::io::{self, Write};
use std::sync::Arc;

pub struct Screen<W: Write> {
    inner: CrosstermBackend<W>,
    /// The linked cells as they are on the terminal.
    shown: Cells,
}

impl<W: Write> Screen<W> {
    pub fn new(writer: W) -> Self {
        Screen { inner: CrosstermBackend::new(writer), shown: Cells::new() }
    }
}

fn wide(cell: &Cell) -> bool {
    crate::ui::draw::width_of(cell.symbol()) > 1
}

impl<W: Write> Backend for Screen<W> {
    type Error = io::Error;

    fn draw<'a, I>(&mut self, content: I) -> io::Result<()>
    where
        I: Iterator<Item = (u16, u16, &'a Cell)>,
    {
        let links = places::take();
        if links.is_empty() && self.shown.is_empty() {
            return self.inner.draw(content);
        }
        let mut out: BTreeMap<(u16, u16), Cell> = content.map(|(x, y, cell)| ((y, x), cell.clone())).collect();
        let changed: std::collections::BTreeSet<(u16, u16)> = out.keys().copied().collect();
        // Behind a wide character that is written now there is no cell to write.
        let covered = |out: &BTreeMap<(u16, u16), Cell>, (y, x): (u16, u16)| {
            x > 0 && changed.contains(&(y, x - 1)) && out.get(&(y, x - 1)).is_some_and(wide)
        };
        for (&at, (_, cell)) in &self.shown {
            if !links.contains_key(&at) && !out.contains_key(&at) && !covered(&out, at) {
                out.insert(at, cell.clone());
            }
        }
        for (&at, (target, cell)) in &links {
            let same = self.shown.get(&at).is_some_and(|(was, _)| was == target);
            if !same && !out.contains_key(&at) {
                out.insert(at, cell.clone());
            }
        }
        // Runs of cells with the same target, in the order of the screen.
        let mut run: Vec<(u16, u16, &Cell)> = Vec::new();
        let mut of: Option<Arc<str>> = None;
        let write = |inner: &mut CrosstermBackend<W>, run: &mut Vec<(u16, u16, &Cell)>, of: &Option<Arc<str>>| {
            if run.is_empty() {
                return Ok(());
            }
            if let Some(target) = of {
                inner.write_all(uri::open(target).as_bytes())?;
            }
            inner.draw(run.drain(..))?;
            match of {
                Some(_) => inner.write_all(uri::CLOSE.as_bytes()),
                None => Ok(()),
            }
        };
        for (&(y, x), cell) in &out {
            let target = links.get(&(y, x)).map(|(target, _)| target);
            if target != of.as_ref() {
                write(&mut self.inner, &mut run, &of)?;
                of = target.cloned();
            }
            run.push((x, y, cell));
        }
        write(&mut self.inner, &mut run, &of)?;
        self.shown = links;
        Ok(())
    }

    fn append_lines(&mut self, n: u16) -> io::Result<()> {
        self.inner.append_lines(n)
    }

    fn hide_cursor(&mut self) -> io::Result<()> {
        self.inner.hide_cursor()
    }

    fn show_cursor(&mut self) -> io::Result<()> {
        self.inner.show_cursor()
    }

    fn get_cursor_position(&mut self) -> io::Result<Position> {
        self.inner.get_cursor_position()
    }

    fn set_cursor_position<P: Into<Position>>(&mut self, position: P) -> io::Result<()> {
        self.inner.set_cursor_position(position)
    }

    fn clear(&mut self) -> io::Result<()> {
        self.shown.clear();
        self.inner.clear()
    }

    fn clear_region(&mut self, clear_type: ClearType) -> io::Result<()> {
        self.shown.clear();
        self.inner.clear_region(clear_type)
    }

    fn size(&self) -> io::Result<Size> {
        self.inner.size()
    }

    fn window_size(&mut self) -> io::Result<WindowSize> {
        self.inner.window_size()
    }

    fn flush(&mut self) -> io::Result<()> {
        Backend::flush(&mut self.inner)
    }
}

/// For the commands of crossterm, such as leaving the alternate screen.
impl<W: Write> Write for Screen<W> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.inner.write(bytes)
    }

    fn flush(&mut self) -> io::Result<()> {
        Write::flush(&mut self.inner)
    }
}

#[cfg(test)]
mod tests;
