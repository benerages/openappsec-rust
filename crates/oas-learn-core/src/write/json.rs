//! JSON with 4 spaces of indentation.

use std::io::{self, Write};

pub struct Writer<'a> {
    to: &'a mut dyn Write,
    /// The arrays and objects that are open.
    depth: usize,
    /// Whether the innermost one has no element yet.
    empty: bool,
}

impl<'a> Writer<'a> {
    pub(super) fn new(to: &'a mut dyn Write) -> Self {
        Self {
            to,
            depth: 0,
            empty: true,
        }
    }

    fn line(&mut self) -> io::Result<()> {
        self.to.write_all(b"\n")?;
        for _ in 0..self.depth {
            self.to.write_all(b"    ")?;
        }
        Ok(())
    }

    /// Begins an element or a field.
    fn element(&mut self) -> io::Result<()> {
        if !self.empty {
            self.to.write_all(b",")?;
        }
        self.empty = false;
        self.line()
    }

    fn within(
        &mut self,
        [open, close]: [&[u8]; 2],
        content: impl FnOnce(&mut Self) -> io::Result<()>,
    ) -> io::Result<()> {
        self.to.write_all(open)?;
        self.depth = self.depth.saturating_add(1);
        self.empty = true;
        content(self)?;
        self.depth = self.depth.saturating_sub(1);
        if !self.empty {
            self.line()?;
        }
        self.empty = false;
        self.to.write_all(close)
    }

    pub(super) fn object(
        &mut self,
        fields: impl FnOnce(&mut Self) -> io::Result<()>,
    ) -> io::Result<()> {
        self.within([b"{", b"}"], fields)
    }

    pub(super) fn field(
        &mut self,
        name: &str,
        value: impl FnOnce(&mut Self) -> io::Result<()>,
    ) -> io::Result<()> {
        self.element()?;
        self.text(name)?;
        self.to.write_all(b": ")?;
        value(self)
    }

    pub(super) fn list<T>(
        &mut self,
        list: impl IntoIterator<Item = T>,
        mut value: impl FnMut(&mut Self, T) -> io::Result<()>,
    ) -> io::Result<()> {
        self.within([b"[", b"]"], |to| {
            for one in list {
                to.element()?;
                value(to, one)?;
            }
            Ok(())
        })
    }

    pub(super) fn list_or_null<T>(
        &mut self,
        list: Option<&[T]>,
        value: impl FnMut(&mut Self, &T) -> io::Result<()>,
    ) -> io::Result<()> {
        match list {
            Some(list) => self.list(list, value),
            None => self.word("null"),
        }
    }

    pub(super) fn word(&mut self, word: &str) -> io::Result<()> {
        self.to.write_all(word.as_bytes())
    }

    pub(super) fn text(&mut self, text: &str) -> io::Result<()> {
        self.to.write_all(b"\"")?;
        let mut rest = text;
        while let Some(place) = rest.find(|one| matches!(one, '"' | '\\' | '\0'..' ')) {
            let (before, from) = rest.split_at_checked(place).unwrap_or((rest, ""));
            self.to.write_all(before.as_bytes())?;
            let mut chars = from.chars();
            match chars.next() {
                Some('\n') => self.to.write_all(b"\\n")?,
                Some('\r') => self.to.write_all(b"\\r")?,
                Some('\t') => self.to.write_all(b"\\t")?,
                Some(one @ ('"' | '\\')) => write!(self.to, "\\{one}")?,
                Some(one) => write!(self.to, "\\u{:04x}", u32::from(one))?,
                None => {}
            }
            rest = chars.as_str();
        }
        self.to.write_all(rest.as_bytes())?;
        self.to.write_all(b"\"")
    }

    pub(super) fn whole(&mut self, number: i64) -> io::Result<()> {
        write!(self.to, "{number}")
    }

    /// The shortest number with the same bits, in the form of JavaScript.
    pub(super) fn float(&mut self, number: f64) -> io::Result<()> {
        if !number.is_finite() {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let size = number.abs();
        if size == 0.0 || (1e-6..1e21).contains(&size) {
            // Rust never writes an exponent here.
            return write!(self.to, "{number}");
        }
        let text = format!("{number:e}");
        match text.split_once('e') {
            Some((digits, power)) if !power.starts_with('-') => {
                write!(self.to, "{digits}e+{power}")
            }
            _ => self.word(&text),
        }
    }
}
