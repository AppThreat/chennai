//! A patch as it is read, with the colours of the window. The model is in the library.

use crate::state::source::colour;
use rune_kit::syntax::Paint;

pub use chennai::diff::{Change, DRAWN, holds_hidden};

pub type Line = chennai::diff::Line<Paint>;
pub type File = chennai::diff::File<Paint>;

/// The files of the unified diff `text`.
pub fn parse(text: &str) -> Vec<File> {
    chennai::diff::parse(text, |name, code| colour(name, code).into_iter().map(|l| l.paints).collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_code_of_a_patch_is_coloured() {
        let text = "--- a/A.java\n+++ b/A.java\n@@ -7,3 +9,3 @@\n class A {\n-    String name = old(\"a\");\n+    String name = fresh(\"a\");\n }\n";
        let lines = &parse(text)[0].lines;
        assert!(lines[5].paints.iter().any(|(range, _)| &lines[5].text[1..][range.clone()] == "\"a\""));
    }
}
