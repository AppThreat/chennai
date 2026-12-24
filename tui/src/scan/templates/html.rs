//! Where in a page the text of a template is, so that a value that is written there has a context.

/// The place in a page where a value is written.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Context {
    #[default]
    Text,
    Attribute,
    /// The start of an address in an attribute, which can name the scheme `javascript:`.
    Url,
    /// In a script, outside of a text of the script.
    Script,
    /// In a text of a script.
    ScriptText,
}

impl Context {
    pub fn words(self) -> &'static str {
        match self {
            Context::Text => "the text of an element",
            Context::Attribute => "an attribute",
            Context::Url => "the address in an attribute",
            Context::Script | Context::ScriptText => "a script",
        }
    }
}

/// The attributes that hold an address.
pub const ADDRESSES: &[&str] = &["href", "src", "action", "formaction", "xlink:href"];

#[derive(Default)]
enum State {
    #[default]
    Text,
    /// Between `<` and the end of the name of a tag.
    Name,
    /// In a tag, between its attributes.
    Tag,
    /// In the value of an attribute, with the quote that ends it.
    Value(Option<char>),
    Comment,
    /// In a script, with the quote of the text or the comment that it is in.
    Script(Option<char>),
}

/// Reads the text of a page piece by piece, without what the template language writes.
#[derive(Default)]
pub struct Page {
    state: State,
    /// The name of the tag.
    tag: String,
    /// The name of the attribute that is read, or was read last.
    attribute: String,
    /// The value of the attribute so far.
    value: String,
    /// Whether the script that the tag starts holds data only.
    data: bool,
    /// The last characters, to see the ends of comments and scripts.
    last: String,
}

impl Page {
    pub fn read(&mut self, text: &str) {
        for c in text.chars() {
            self.take(c);
        }
    }

    fn take(&mut self, c: char) {
        self.last.push(c.to_ascii_lowercase());
        if self.last.len() > 16 {
            let cut = (self.last.len() - 9..).find(|i| self.last.is_char_boundary(*i)).unwrap_or(0);
            self.last.drain(..cut);
        }
        match self.state {
            State::Text if c == '<' => {
                self.tag.clear();
                self.data = false;
                self.state = State::Name;
            }
            State::Text => {}
            State::Name if c.is_alphanumeric() || matches!(c, '/' | '-' | ':') || c == '!' && self.tag.is_empty() => {
                self.tag.push(c.to_ascii_lowercase());
                if self.tag == "!" && self.last.ends_with("<!") {
                    self.state = State::Comment;
                }
            }
            State::Name if self.tag.is_empty() => self.state = State::Text,
            State::Name => {
                self.attribute.clear();
                self.state = State::Tag;
                self.take_in_tag(c);
            }
            State::Tag => self.take_in_tag(c),
            State::Value(quote) => {
                let ends = match quote {
                    Some(q) => c == q,
                    None => c.is_whitespace() || c == '>',
                };
                if quote.is_none() && c == '"' || quote.is_none() && c == '\'' {
                    if self.value.is_empty() {
                        self.state = State::Value(Some(c));
                    }
                } else if ends {
                    if self.attribute == "type" && self.tag == "script" {
                        let kind = self.value.to_ascii_lowercase();
                        self.data = !(kind.contains("javascript") || kind == "module" || kind.is_empty());
                    }
                    self.attribute.clear();
                    self.state = State::Tag;
                    if quote.is_none() {
                        self.take_in_tag(c);
                    }
                } else {
                    self.value.push(c);
                }
            }
            State::Comment => {
                if self.last.ends_with("-->") {
                    self.state = State::Text;
                }
            }
            State::Script(quote) => {
                if self.last.ends_with("</script") {
                    self.tag = "/script".into();
                    self.state = State::Name;
                    return;
                }
                let before = self.last.chars().rev().nth(1);
                self.state = State::Script(match quote {
                    // A line comment is kept as `/` and a block comment as `*`.
                    Some('/') if c == '\n' => None,
                    Some('*') if c == '/' && before == Some('*') => None,
                    Some(q @ ('/' | '*')) => Some(q),
                    Some(q) if c == q && before != Some('\\') => None,
                    Some(q) if c == '\n' && q != '`' => None,
                    Some(q) => Some(q),
                    None if matches!(c, '"' | '\'' | '`') => Some(c),
                    None if c == '/' && before == Some('/') => Some('/'),
                    None if c == '*' && before == Some('/') => Some('*'),
                    None => None,
                });
            }
        }
    }

    fn take_in_tag(&mut self, c: char) {
        match c {
            '>' => {
                let script = self.tag == "script" && !self.data;
                self.state = if script { State::Script(None) } else { State::Text };
            }
            '=' => {
                self.value.clear();
                self.state = State::Value(None);
            }
            c if c.is_whitespace() || c == '/' => {}
            c => {
                if self.last.chars().rev().nth(1).is_some_and(char::is_whitespace) {
                    self.attribute.clear();
                }
                self.attribute.push(c.to_ascii_lowercase());
            }
        }
    }

    /// The context of a value that is written here.
    pub fn context(&self) -> Context {
        match self.state {
            State::Script(None) => Context::Script,
            State::Script(Some('/' | '*')) | State::Comment | State::Text => Context::Text,
            State::Script(Some(_)) => Context::ScriptText,
            State::Name | State::Tag => Context::Attribute,
            State::Value(_) if self.attribute.starts_with("on") => Context::Attribute,
            State::Value(_) if ADDRESSES.contains(&self.attribute.as_str()) && self.value.trim().is_empty() => {
                Context::Url
            }
            State::Value(_) => Context::Attribute,
        }
    }

    /// Note that something is written here.
    pub fn wrote(&mut self) {
        if let State::Value(_) = self.state {
            self.value.push('x');
        }
    }
}
