//! The tree of the dependencies, and beside it what is known of the chosen component and what
//! brings it in.

use super::draw::{self, Framed, cut, width_of};
use super::{render_scrollbar, theme::Theme};
use crate::app::{App, Panel, TreePage};
use crate::bom::tree::{Item, Mark, NOT_RECORDED, Row, how_to_record};
use crate::views::{one_line, wrap};
use ratatui::Frame;
use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::Paragraph;

/// From this width on the details are beside the tree, below it they are under it.
const BESIDE: u16 = 100;
/// The most neighbours of a component that are named.
const MOST: usize = 20;

/// The columns before the sign of a row. A deep row keeps two thirds of the width for its name.
pub(crate) fn indent(depth: usize, width: usize) -> usize {
    (depth * 2).min(width / 3)
}

fn sign(mark: Mark) -> &'static str {
    match mark {
        Mark::Leaf => "  ",
        Mark::Folded => "\u{25b8} ",
        Mark::Unfolded => "\u{25be} ",
        Mark::Elsewhere => "\u{21b7} ",
        Mark::Circle => "\u{21ba} ",
    }
}

fn row(page: &TreePage, theme: &Theme, row: &Row, width: usize, selected: bool, focused: bool) -> Line<'static> {
    let dim = Style::default().fg(theme.dim);
    let (name, version, note) = page.view.tree.words(row);
    let searched = page.view.found().is_some();
    let style = match (row.item, searched && !row.found) {
        (Item::Component(_), false) => Style::default().fg(theme.text).add_modifier(Modifier::BOLD),
        _ => dim,
    };
    let before = indent(row.depth, width);
    let room = width.saturating_sub(before + 3);
    // The name comes first, then its version, then the note.
    let name = cut(&name, room);
    let version = cut(&version, room.saturating_sub(width_of(&name) + 1));
    let note = cut(&note, room.saturating_sub(width_of(&name) + width_of(&version) + 3));
    let spans = vec![
        Span::raw(" ".repeat(before)),
        Span::styled(sign(row.mark), dim),
        Span::styled(name, style),
        Span::styled(format!(" {version}"), dim),
        Span::styled(format!("  {note}"), Style::default().fg(theme.medium)),
    ];
    draw::row(theme, spans, width, selected, focused)
}

/// What is known of the chosen component, in lines of `width` columns.
fn details(page: &TreePage, theme: &Theme, width: usize) -> Vec<Line<'static>> {
    let dim = Style::default().fg(theme.dim);
    let text = Style::default().fg(theme.text);
    let bold = text.add_modifier(Modifier::BOLD);
    let (Some(id), Some(why)) = (page.view.chosen(), &page.why) else {
        let said = "Nothing is recorded about what these components depend on, or what depends on them.";
        return wrap(said, width).into_iter().map(|l| Line::styled(l, dim)).collect();
    };
    let tree = &page.view.tree;
    let package = tree.package(id);
    let mut out: Vec<Line<'static>> = Vec::new();
    let say = |out: &mut Vec<Line<'static>>, words: &str, style: Style| {
        out.extend(wrap(words, width).into_iter().map(|l| Line::styled(l, style)));
    };
    let title = |out: &mut Vec<Line<'static>>, words: &str| {
        out.push(Line::default());
        out.extend(wrap(words, width).into_iter().map(|l| Line::styled(l, bold)));
    };
    say(&mut out, &tree.name(id), bold);
    let licences = package.licenses.join(", ");
    let facts: Vec<&str> =
        [package.kind.as_str(), &package.scope, &licences].into_iter().filter(|w| !w.is_empty()).collect();
    if !facts.is_empty() {
        say(&mut out, &facts.join(", "), dim);
    }
    if !package.purl.is_empty() {
        say(&mut out, &package.purl, dim);
    }
    if tree.is_bare(id) {
        say(&mut out, "The SBOM refers to it and does not have it among its components.", dim);
    }
    title(&mut out, "What brings it in");
    say(&mut out, &why.said, text);
    if !why.ways.is_empty() {
        say(&mut out, &format!("{}:", tree.ways_title(why)), dim);
        for way in &why.ways {
            // A way goes on indented, so that each can be told from the next.
            for (i, line) in wrap(&tree.way_words(way), width.saturating_sub(2)).into_iter().enumerate() {
                out.push(Line::styled(format!("{}{line}", if i == 0 { "" } else { "  " }), text));
            }
        }
    }
    let neighbours = [("Needed by", why.needed_by.as_slice()), ("Depends on", tree.needs(id))];
    for (what, ids) in neighbours.into_iter().filter(|(_, ids)| !ids.is_empty()) {
        title(&mut out, &format!("{what} {}", ids.len()));
        ids.iter().take(MOST).for_each(|&id| say(&mut out, &tree.name(id), text));
        if ids.len() > MOST {
            say(&mut out, &format!("and {} more", ids.len() - MOST), dim);
        }
    }
    if !package.vulnerabilities.is_empty() {
        title(&mut out, "Vulnerabilities that the SBOM names");
        for v in &package.vulnerabilities {
            say(&mut out, format!("{} {}", v.id, v.severity).trim_end(), text);
        }
    }
    if !package.declared.is_empty() {
        title(&mut out, "Named by these files");
        package.declared.iter().take(MOST).for_each(|file| say(&mut out, file, text));
    }
    out
}

fn frame_of(page: &TreePage, area: Rect, focused: bool) -> Framed {
    let room = area.width.saturating_sub(2) as usize;
    let search = match (page.typing, page.query.is_empty()) {
        (true, _) => format!(" /{}_ ", one_line(&page.query)),
        (false, false) => format!(" /{} ", one_line(&page.query)),
        (false, true) => String::new(),
    };
    let search = draw::cut_start(&search, room / 2);
    let count = page.view.found().map(|n| format!("{n} found ")).unwrap_or_default();
    let title = cut(&format!(" Dependencies {count}"), room.saturating_sub(width_of(&search)));
    Framed::new(area, title, focused).note(search)
}

pub(super) fn render(frame: &mut Frame, app: &mut App, theme: &Theme, area: Rect) {
    let focused = app.focus == Panel::Output;
    let source = app.source_root.clone();
    let reports = app.deferred_reports_dir.clone();
    let Some(page) = app.tree_page_mut() else { return };
    (page.rows_area, page.detail_area) = (None, None);
    if !page.view.tree.is_recorded() {
        let panel = frame_of(page, area, focused);
        let inner = panel.inner();
        draw::frame_panels(frame, theme, &[panel]);
        let reports = reports.unwrap_or_else(|| ".chen/chennai-reports".into());
        let width = draw::column(inner) as usize;
        let mut detail: Vec<String> = Vec::new();
        for paragraph in how_to_record(source.as_deref(), std::path::Path::new(&reports)) {
            if !detail.is_empty() {
                detail.push(String::new());
            }
            detail.extend(wrap(&paragraph, width));
        }
        draw::empty_state(frame, theme, inner, NOT_RECORDED, &detail, &[("t", "list of components")], 0);
        return;
    }
    let beside = area.width >= BESIDE;
    let layout = if beside { Layout::horizontal } else { Layout::vertical };
    let share = if beside { 52 } else { 58 };
    let [list, detail] =
        layout([Constraint::Percentage(share), Constraint::Min(0)]).spacing(-1).areas(area);
    let panels = [
        frame_of(page, list, focused && !page.in_detail),
        Framed::new(detail, " Component ", focused && page.in_detail),
    ];
    let (rows_area, text_area) = (panels[0].inner(), panels[1].inner());
    draw::frame_panels(frame, theme, &panels);

    let viewport = rows_area.height as usize;
    let len = page.view.rows.len();
    page.list.visible = viewport;
    page.list.select(page.view.at, len);
    page.list.scroll = page.list.scroll.min(len.saturating_sub(viewport));
    page.rows_area = Some(rows_area);
    let lines: Vec<Line> = (page.list.scroll..len)
        .take(viewport)
        .map(|at| {
            let chosen = at == page.view.at;
            row(page, theme, &page.view.rows[at], rows_area.width as usize, chosen, focused && !page.in_detail)
        })
        .collect();
    frame.render_widget(Paragraph::new(lines), rows_area);
    render_scrollbar(frame, list, theme, len, page.list.scroll, viewport);
    if len == 0 {
        let what = format!("No component matches /{}", one_line(&page.query));
        let detail = wrap("Press Esc to see all of them.", draw::column(rows_area) as usize);
        draw::empty_state(frame, theme, rows_area, &what, &detail, &[], 0);
        return;
    }

    let text_area = Rect { x: text_area.x + 1, width: text_area.width.saturating_sub(2), ..text_area };
    page.detail_area = Some(text_area);
    let lines = details(page, theme, text_area.width as usize);
    let (total, viewport) = (lines.len(), text_area.height as usize);
    page.scroll = page.scroll.min(total.saturating_sub(viewport));
    let shown: Vec<Line> = lines.into_iter().skip(page.scroll).take(viewport).collect();
    frame.render_widget(Paragraph::new(shown), text_area);
    render_scrollbar(frame, detail, theme, total, page.scroll, viewport);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::components::tests::with_bom;
    use crate::keys::Action;
    use crate::ui::testing::{SIZES, drawn, lines_of};

    #[test]
    fn the_tree_is_drawn_with_what_brings_the_chosen_component_in() {
        for (width, height) in SIZES {
            for theme in [Theme::dark(), Theme::light(), Theme::no_color()] {
                let mut app = with_bom(true);
                app.execute("bom tree");
                app.tree_key(Action::UnfoldAll);
                app.tree_key(Action::Down);
                app.tree_key(Action::Down);
                let text = lines_of(&drawn(&mut app, &theme, width, height)).join("\n");
                for words in ["\u{25be} shop 1.0", "ms 2.0.0", "\u{21b7} debug 2.6.9  shown elsewhere", "No recorded relation 1", "What brings it in"] {
                    assert!(text.contains(words), "{width}x{height} {words}:\n{text}");
                }
                assert!(text.contains("Transitive"), "{text}");
            }
        }
    }

    #[test]
    fn an_sbom_without_dependencies_says_how_to_get_them() {
        for (width, height) in SIZES {
            let mut app = with_bom(false);
            app.execute("bom tree");
            let text = lines_of(&drawn(&mut app, &Theme::dark(), width, height)).join("\n");
            assert!(text.contains(NOT_RECORDED) && text.contains("cdxgen -o"), "{width}x{height}:\n{text}");
        }
    }

    #[test]
    fn a_click_chooses_a_row_and_its_sign_folds_it() {
        let mut app = with_bom(true);
        app.execute("bom tree");
        drawn(&mut app, &Theme::dark(), 120, 40);
        let area = app.tree_page().unwrap().rows_area.unwrap();
        app.on_click(area.x + 8, area.y + 1);
        assert_eq!(app.tree_page().unwrap().view.at, 1);
        assert_eq!(app.tree_page().unwrap().view.rows.len(), 4);
        app.on_click(area.x + 3, area.y + 1);
        assert_eq!(app.tree_page().unwrap().view.rows.len(), 5, "debug is unfolded");
        app.scroll_at(area.x + 3, area.y + 1, true);
        assert_eq!(app.tree_page().unwrap().view.at, 2);
    }
}
