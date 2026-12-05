//! Reading rockspecs, which are Lua source: the declarative part of Lua that
//! rockspecs use (assignments, `local`s, table constructors, strings,
//! numbers, booleans, `..`, and reading names and fields), evaluated without
//! running any code. A rockspec that calls a function or uses control flow is
//! refused with the line it was found on.

use std::collections::HashMap;

/// A rockspec larger than this is refused before it is read.
pub const MAX_SOURCE: usize = 1024 * 1024;
const MAX_DEPTH: usize = 64;

#[derive(Clone, Debug, PartialEq)]
pub enum Lua {
    Nil,
    Bool(bool),
    Number(f64),
    Str(String),
    Table(Table),
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Table {
    /// Positional entries, from 1.
    pub array: Vec<Lua>,
    /// Keyed entries in source order; a later assignment replaces an earlier one.
    pub fields: Vec<(String, Lua)>,
}

impl Table {
    pub fn get(&self, key: &str) -> Option<&Lua> {
        self.fields.iter().rev().find(|(k, _)| k == key).map(|(_, v)| v)
    }

    fn set(&mut self, key: Key, value: Lua) {
        match key {
            Key::Index(i) if i >= 1 && i as usize <= self.array.len() + 1 => {
                let i = i as usize - 1;
                if i == self.array.len() {
                    self.array.push(value);
                } else {
                    self.array[i] = value;
                }
            }
            Key::Index(i) => self.set_field(i.to_string(), value),
            Key::Name(name) => self.set_field(name, value),
        }
    }

    fn set_field(&mut self, key: String, value: Lua) {
        self.fields.retain(|(k, _)| *k != key);
        self.fields.push((key, value));
    }

    fn lookup(&self, key: &Key) -> Lua {
        match key {
            Key::Index(i) if *i >= 1 && (*i as usize) <= self.array.len() => self.array[*i as usize - 1].clone(),
            Key::Index(i) => self.get(&i.to_string()).cloned().unwrap_or(Lua::Nil),
            Key::Name(name) => self.get(name).cloned().unwrap_or(Lua::Nil),
        }
    }
}

impl Lua {
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Self::Str(s) => Some(s),
            _ => None,
        }
    }

    pub fn as_table(&self) -> Option<&Table> {
        match self {
            Self::Table(t) => Some(t),
            _ => None,
        }
    }

    fn type_name(&self) -> &'static str {
        match self {
            Self::Nil => "nil",
            Self::Bool(_) => "boolean",
            Self::Number(_) => "number",
            Self::Str(_) => "string",
            Self::Table(_) => "table",
        }
    }
}

enum Key {
    Index(i64),
    Name(String),
}

#[derive(Debug)]
pub struct LuaError {
    pub line: usize,
    pub message: String,
}

impl std::fmt::Display for LuaError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "line {}: {}", self.line, self.message)
    }
}

type Result<T> = std::result::Result<T, LuaError>;

#[derive(Clone, Debug, PartialEq)]
enum Token {
    Name(String),
    Str(String),
    Number(f64),
    Sym(&'static str),
    Eof,
}

const SYMBOLS: &[&str] = &[
    "...", "..", "==", "~=", "<=", ">=", "//", "::", "<<", ">>", "=", ".", ",", ";", "(", ")", "{", "}", "[", "]", "+",
    "-", "*", "/", "%", "^", "#", "<", ">", ":", "&", "|", "~",
];

struct Lexer<'a> {
    src: &'a [u8],
    pos: usize,
    line: usize,
}

impl<'a> Lexer<'a> {
    fn error<T>(&self, message: impl Into<String>) -> Result<T> {
        Err(LuaError { line: self.line, message: message.into() })
    }

    fn peek(&self, ahead: usize) -> u8 {
        self.src.get(self.pos + ahead).copied().unwrap_or(0)
    }

    fn bump(&mut self) -> u8 {
        let c = self.peek(0);
        self.pos += 1;
        if c == b'\n' {
            self.line += 1;
        }
        c
    }

    /// The level of a long bracket opening at the cursor (`[[` is 0, `[==[` is 2).
    fn long_bracket(&self) -> Option<usize> {
        if self.peek(0) != b'[' {
            return None;
        }
        let level = self.src[self.pos + 1..].iter().take_while(|c| **c == b'=').count();
        (self.peek(level + 1) == b'[').then_some(level)
    }

    fn long_string(&mut self, level: usize) -> Result<String> {
        self.pos += level + 2;
        if self.peek(0) == b'\r' {
            self.bump();
        }
        if self.peek(0) == b'\n' {
            self.bump();
        }
        let start = self.pos;
        loop {
            if self.pos >= self.src.len() {
                return self.error("unfinished long string or comment");
            }
            if self.peek(0) == b']'
                && self.src[self.pos + 1..].iter().take(level).all(|c| *c == b'=')
                && self.peek(level + 1) == b']'
            {
                let text = String::from_utf8_lossy(&self.src[start..self.pos]).into_owned();
                self.pos += level + 2;
                return Ok(text);
            }
            self.bump();
        }
    }

    fn skip_space(&mut self) -> Result<()> {
        loop {
            match self.peek(0) {
                b' ' | b'\t' | b'\r' | b'\n' | 0x0b | 0x0c => {
                    self.bump();
                }
                b'-' if self.peek(1) == b'-' => {
                    self.pos += 2;
                    if let Some(level) = self.long_bracket() {
                        self.long_string(level)?;
                    } else {
                        while self.pos < self.src.len() && self.peek(0) != b'\n' {
                            self.bump();
                        }
                    }
                }
                b'#' if self.pos == 0 && self.peek(1) == b'!' => {
                    while self.pos < self.src.len() && self.peek(0) != b'\n' {
                        self.bump();
                    }
                }
                _ => return Ok(()),
            }
        }
    }

    fn next(&mut self) -> Result<(Token, usize)> {
        self.skip_space()?;
        let line = self.line;
        if self.pos >= self.src.len() {
            return Ok((Token::Eof, line));
        }
        let c = self.peek(0);
        let token = if c.is_ascii_alphabetic() || c == b'_' {
            let start = self.pos;
            while self.peek(0).is_ascii_alphanumeric() || self.peek(0) == b'_' {
                self.bump();
            }
            Token::Name(String::from_utf8_lossy(&self.src[start..self.pos]).into_owned())
        } else if c.is_ascii_digit() || (c == b'.' && self.peek(1).is_ascii_digit()) {
            self.number()?
        } else if c == b'"' || c == b'\'' {
            Token::Str(self.quoted(c)?)
        } else if let Some(level) = self.long_bracket() {
            Token::Str(self.long_string(level)?)
        } else {
            let rest = &self.src[self.pos..];
            let Some(sym) = SYMBOLS.iter().find(|s| rest.starts_with(s.as_bytes())) else {
                return self.error(format!("unexpected character {:?}", c as char));
            };
            self.pos += sym.len();
            Token::Sym(sym)
        };
        Ok((token, line))
    }

    fn number(&mut self) -> Result<Token> {
        let start = self.pos;
        if self.peek(0) == b'0' && matches!(self.peek(1), b'x' | b'X') {
            self.pos += 2;
            let digits = self.pos;
            while self.peek(0).is_ascii_hexdigit() {
                self.bump();
            }
            let text = std::str::from_utf8(&self.src[digits..self.pos]).unwrap_or_default();
            return match i64::from_str_radix(text, 16) {
                Ok(n) => Ok(Token::Number(n as f64)),
                Err(_) => self.error("malformed hexadecimal number"),
            };
        }
        while self.peek(0).is_ascii_digit() || self.peek(0) == b'.' {
            self.bump();
        }
        if matches!(self.peek(0), b'e' | b'E') {
            self.bump();
            if matches!(self.peek(0), b'+' | b'-') {
                self.bump();
            }
            while self.peek(0).is_ascii_digit() {
                self.bump();
            }
        }
        let text = std::str::from_utf8(&self.src[start..self.pos]).unwrap_or_default();
        match text.parse() {
            Ok(n) => Ok(Token::Number(n)),
            Err(_) => self.error(format!("malformed number {text:?}")),
        }
    }

    fn quoted(&mut self, quote: u8) -> Result<String> {
        self.bump();
        let mut out = Vec::new();
        loop {
            let c = self.bump();
            match c {
                0 if self.pos > self.src.len() => return self.error("unfinished string"),
                b'\n' => return self.error("unfinished string"),
                c if c == quote => break,
                b'\\' => {
                    let e = self.bump();
                    match e {
                        b'n' => out.push(b'\n'),
                        b't' => out.push(b'\t'),
                        b'r' => out.push(b'\r'),
                        b'a' => out.push(7),
                        b'b' => out.push(8),
                        b'f' => out.push(12),
                        b'v' => out.push(11),
                        b'\\' | b'"' | b'\'' | b'\n' => out.push(e),
                        b'z' => {
                            while self.peek(0).is_ascii_whitespace() {
                                self.bump();
                            }
                        }
                        b'x' => {
                            let hex = [self.bump(), self.bump()];
                            match u8::from_str_radix(std::str::from_utf8(&hex).unwrap_or("x"), 16) {
                                Ok(b) => out.push(b),
                                Err(_) => return self.error("bad \\x escape"),
                            }
                        }
                        b'0'..=b'9' => {
                            let mut n = u32::from(e - b'0');
                            for _ in 0..2 {
                                if self.peek(0).is_ascii_digit() {
                                    n = n * 10 + u32::from(self.bump() - b'0');
                                }
                            }
                            match u8::try_from(n) {
                                Ok(b) => out.push(b),
                                Err(_) => return self.error("decimal escape too large"),
                            }
                        }
                        b'u' if self.peek(0) == b'{' => {
                            self.bump();
                            let start = self.pos;
                            while self.peek(0).is_ascii_hexdigit() {
                                self.bump();
                            }
                            let code = std::str::from_utf8(&self.src[start..self.pos])
                                .ok()
                                .and_then(|h| u32::from_str_radix(h, 16).ok())
                                .and_then(char::from_u32);
                            if self.bump() != b'}' {
                                return self.error("bad \\u escape");
                            }
                            let Some(code) = code else { return self.error("bad \\u escape") };
                            out.extend_from_slice(code.to_string().as_bytes());
                        }
                        _ => return self.error("invalid escape sequence"),
                    }
                }
                c => out.push(c),
            }
        }
        Ok(String::from_utf8_lossy(&out).into_owned())
    }
}

struct Parser<'a> {
    lexer: Lexer<'a>,
    token: Token,
    line: usize,
    globals: Table,
    locals: HashMap<String, Lua>,
    depth: usize,
}

/// Evaluates a rockspec's source and returns its globals.
pub fn eval(source: &[u8]) -> Result<Table> {
    if source.len() > MAX_SOURCE {
        return Err(LuaError { line: 0, message: format!("larger than {} KiB", MAX_SOURCE >> 10) });
    }
    let mut lexer = Lexer { src: source, pos: 0, line: 1 };
    let (token, line) = lexer.next()?;
    let mut parser = Parser { lexer, token, line, globals: Table::default(), locals: HashMap::new(), depth: 0 };
    parser.chunk()?;
    Ok(parser.globals)
}

impl Parser<'_> {
    fn error<T>(&self, message: impl Into<String>) -> Result<T> {
        Err(LuaError { line: self.line, message: message.into() })
    }

    fn advance(&mut self) -> Result<Token> {
        let (next, line) = self.lexer.next()?;
        self.line = line;
        Ok(std::mem::replace(&mut self.token, next))
    }

    fn is(&self, sym: &str) -> bool {
        matches!(&self.token, Token::Sym(s) if *s == sym)
    }

    fn expect(&mut self, sym: &str) -> Result<()> {
        if !self.is(sym) {
            return self.error(format!("expected `{sym}`, found {}", describe(&self.token)));
        }
        self.advance()?;
        Ok(())
    }

    fn name(&mut self) -> Result<String> {
        match self.advance()? {
            Token::Name(name) if !is_keyword(&name) => Ok(name),
            other => self.error(format!("expected a name, found {}", describe(&other))),
        }
    }

    fn chunk(&mut self) -> Result<()> {
        loop {
            match &self.token {
                Token::Eof => return Ok(()),
                Token::Sym(";") => {
                    self.advance()?;
                }
                Token::Name(n) if n == "local" => {
                    self.advance()?;
                    if matches!(&self.token, Token::Name(n) if n == "function") {
                        return self.error(unsupported("a local function"));
                    }
                    let mut names = vec![self.name()?];
                    while self.is(",") {
                        self.advance()?;
                        names.push(self.name()?);
                    }
                    let values = if self.is("=") {
                        self.advance()?;
                        self.expr_list()?
                    } else {
                        Vec::new()
                    };
                    let mut values = values.into_iter();
                    for name in names {
                        self.locals.insert(name, values.next().unwrap_or(Lua::Nil));
                    }
                }
                Token::Name(n) if !is_keyword(n) => self.assignment()?,
                other => return self.error(unsupported(&describe(other))),
            }
        }
    }

    /// `name = expr`, or a field of a table: `build.modules.foo = expr`.
    fn assignment(&mut self) -> Result<()> {
        let name = self.name()?;
        let mut path = Vec::new();
        loop {
            if self.is(".") {
                self.advance()?;
                path.push(Key::Name(self.name()?));
            } else if self.is("[") {
                self.advance()?;
                let key = self.expr()?;
                self.expect("]")?;
                path.push(self.key(key)?);
            } else {
                break;
            }
        }
        if !self.is("=") {
            return self.error(unsupported(&format!("{} after `{name}`", describe(&self.token))));
        }
        self.advance()?;
        let value = self.expr()?;
        let Some(last) = path.pop() else {
            if let Some(local) = self.locals.get_mut(&name) {
                *local = value;
            } else {
                self.globals.set_field(name, value);
            }
            return Ok(());
        };
        let line = self.line;
        let root = match self.locals.get_mut(&name) {
            Some(local) => local,
            None => {
                if self.globals.get(&name).is_none() {
                    return Err(LuaError { line, message: format!("`{name}` is not a table") });
                }
                let at = self.globals.fields.iter().rposition(|(k, _)| *k == name).expect("present");
                &mut self.globals.fields[at].1
            }
        };
        let mut target = root;
        for key in path {
            let Lua::Table(table) = target else {
                return Err(LuaError { line, message: format!("indexing a {} value", target.type_name()) });
            };
            let index = match &key {
                Key::Index(i) if *i >= 1 && (*i as usize) <= table.array.len() => Some(*i as usize - 1),
                _ => None,
            };
            target = match (index, key) {
                (Some(i), _) => &mut table.array[i],
                (None, key) => {
                    let name = match key {
                        Key::Index(i) => i.to_string(),
                        Key::Name(n) => n,
                    };
                    let Some(at) = table.fields.iter().rposition(|(k, _)| *k == name) else {
                        return Err(LuaError { line, message: format!("indexing a nil field `{name}`") });
                    };
                    &mut table.fields[at].1
                }
            };
        }
        match target {
            Lua::Table(table) => table.set(last, value),
            other => return Err(LuaError { line, message: format!("indexing a {} value", other.type_name()) }),
        }
        Ok(())
    }

    fn key(&self, key: Lua) -> Result<Key> {
        match key {
            Lua::Str(s) => Ok(Key::Name(s)),
            Lua::Number(n) if n.fract() == 0.0 && n.abs() < 1e15 => Ok(Key::Index(n as i64)),
            Lua::Bool(b) => Ok(Key::Name(b.to_string())),
            other => self.error(format!("a {} table key is not supported", other.type_name())),
        }
    }

    fn expr_list(&mut self) -> Result<Vec<Lua>> {
        let mut values = vec![self.expr()?];
        while self.is(",") {
            self.advance()?;
            values.push(self.expr()?);
        }
        Ok(values)
    }

    /// Concatenation (right associative) over simple expressions.
    fn expr(&mut self) -> Result<Lua> {
        self.depth += 1;
        if self.depth > MAX_DEPTH {
            return self.error("nested too deeply");
        }
        let left = self.simple()?;
        let value = if self.is("..") {
            self.advance()?;
            let right = self.expr()?;
            match (to_text(&left), to_text(&right)) {
                (Some(a), Some(b)) if a.len() + b.len() <= MAX_SOURCE => Lua::Str(a + &b),
                (Some(_), Some(_)) => return self.error("string too long"),
                _ => {
                    return self.error(format!(
                        "attempt to concatenate a {} with a {}",
                        left.type_name(),
                        right.type_name()
                    ));
                }
            }
        } else if let Token::Sym(op) = &self.token
            && !matches!(*op, "," | ";" | ")" | "}" | "]" | "=")
        {
            return self.error(unsupported(&format!("the operator `{op}`")));
        } else {
            left
        };
        self.depth -= 1;
        Ok(value)
    }

    fn simple(&mut self) -> Result<Lua> {
        let token = self.advance()?;
        let mut value = match token {
            Token::Str(s) => Lua::Str(s),
            Token::Number(n) => Lua::Number(n),
            Token::Sym("-") => match self.simple()? {
                Lua::Number(n) => Lua::Number(-n),
                other => return self.error(format!("attempt to negate a {}", other.type_name())),
            },
            Token::Sym("(") => {
                let value = self.expr()?;
                self.expect(")")?;
                value
            }
            Token::Sym("{") => Lua::Table(self.table()?),
            Token::Name(n) => match n.as_str() {
                "nil" => Lua::Nil,
                "true" => Lua::Bool(true),
                "false" => Lua::Bool(false),
                n if is_keyword(n) => return self.error(unsupported(&format!("`{n}`"))),
                n => match self.locals.get(n).cloned().or_else(|| self.globals.get(n).cloned()) {
                    Some(value) => value,
                    // Standard library functions (`os`, `io`, `string`) do not exist here.
                    None if self.is(".") || self.is(":") || self.is("(") || self.is("[") => {
                        return self.error(unsupported(&format!("`{n}`")));
                    }
                    None => Lua::Nil,
                },
            },
            other => return self.error(format!("unexpected {}", describe(&other))),
        };
        loop {
            let key = if self.is(".") {
                self.advance()?;
                Key::Name(self.name()?)
            } else if self.is("[") {
                self.advance()?;
                let key = self.expr()?;
                self.expect("]")?;
                self.key(key)?
            } else if self.is("(") || self.is(":") || matches!(self.token, Token::Str(_)) || self.is("{") {
                return self.error(unsupported("a function call"));
            } else {
                return Ok(value);
            };
            value = match &value {
                Lua::Table(table) => table.lookup(&key),
                other => return self.error(format!("attempt to index a {} value", other.type_name())),
            };
        }
    }

    fn table(&mut self) -> Result<Table> {
        let mut table = Table::default();
        while !self.is("}") {
            let entry = if self.is("[") {
                self.advance()?;
                let key = self.expr()?;
                self.expect("]")?;
                self.expect("=")?;
                Some((self.key(key)?, self.expr()?))
            } else if let Token::Name(name) = &self.token
                && !is_keyword(name)
                && matches!(self.lexer_peek_is_assign(), Ok(true))
            {
                let name = self.name()?;
                self.expect("=")?;
                Some((Key::Name(name), self.expr()?))
            } else {
                None
            };
            match entry {
                Some((key, value)) => table.set(key, value),
                None => {
                    let value = self.expr()?;
                    table.array.push(value);
                }
            }
            if self.is(",") || self.is(";") {
                self.advance()?;
            } else if !self.is("}") {
                return self.error(format!("expected `,` or `}}` in a table, found {}", describe(&self.token)));
            }
        }
        self.advance()?;
        Ok(table)
    }

    /// Whether the token after the current name is `=` (and not `==`), which
    /// makes `name = value` a keyed field rather than a positional value.
    fn lexer_peek_is_assign(&self) -> Result<bool> {
        let mut lexer = Lexer { src: self.lexer.src, pos: self.lexer.pos, line: self.lexer.line };
        Ok(lexer.next()?.0 == Token::Sym("="))
    }
}

fn to_text(value: &Lua) -> Option<String> {
    match value {
        Lua::Str(s) => Some(s.clone()),
        Lua::Number(n) if n.fract() == 0.0 && n.abs() < 1e15 => Some(format!("{}", *n as i64)),
        Lua::Number(n) => Some(n.to_string()),
        _ => None,
    }
}

fn describe(token: &Token) -> String {
    match token {
        Token::Name(n) => format!("`{n}`"),
        Token::Str(_) => "a string".to_owned(),
        Token::Number(_) => "a number".to_owned(),
        Token::Sym(s) => format!("`{s}`"),
        Token::Eof => "the end of the file".to_owned(),
    }
}

fn unsupported(what: &str) -> String {
    format!("{what} is not supported: Carrack reads rockspecs without running them, so they may only assign values")
}

fn is_keyword(name: &str) -> bool {
    matches!(
        name,
        "and"
            | "break"
            | "do"
            | "else"
            | "elseif"
            | "end"
            | "false"
            | "for"
            | "function"
            | "goto"
            | "if"
            | "in"
            | "local"
            | "nil"
            | "not"
            | "or"
            | "repeat"
            | "return"
            | "then"
            | "true"
            | "until"
            | "while"
    )
}

/// A Lua string literal for `text`.
pub fn quote(text: &str) -> String {
    let mut out = String::with_capacity(text.len() + 2);
    out.push('"');
    for c in text.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\{:03}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn eval_ok(src: &str) -> Table {
        eval(src.as_bytes()).unwrap_or_else(|err| panic!("{err}"))
    }

    #[test]
    fn reads_a_rockspec() {
        let spec = eval_ok(
            r#"#!/usr/bin/env lua
-- a comment
--[==[ a long
comment ]==]
local base = "3.1"
package = "Inspect"
version = base .. ".3-0"
source = { url = "git+https://github.com/kikito/inspect.lua.git", tag = 'v' .. base }
description = {
   summary = "Lua table visualizer, ideal for debugging",
   detailed = [[
multi
line]],
   license = "MIT <http://opensource.org/licenses/MIT>";
}
dependencies = { "lua >= 5.1", [2] = "dep ~> 1.0", }
build = { type = "builtin", modules = { inspect = "inspect.lua" } }
build.modules["inspect.extra"] = "extra.lua"
x = -0x10
"#,
        );
        assert_eq!(spec.get("package"), Some(&Lua::Str("Inspect".into())));
        assert_eq!(spec.get("version"), Some(&Lua::Str("3.1.3-0".into())));
        let source = spec.get("source").and_then(Lua::as_table).unwrap();
        assert_eq!(source.get("tag"), Some(&Lua::Str("v3.1".into())));
        let description = spec.get("description").and_then(Lua::as_table).unwrap();
        assert_eq!(description.get("detailed"), Some(&Lua::Str("multi\nline".into())));
        let deps = spec.get("dependencies").and_then(Lua::as_table).unwrap();
        assert_eq!(deps.array, [Lua::Str("lua >= 5.1".into()), Lua::Str("dep ~> 1.0".into())]);
        let modules = spec.get("build").and_then(Lua::as_table).and_then(|b| b.get("modules")).and_then(Lua::as_table);
        assert_eq!(modules.unwrap().get("inspect.extra"), Some(&Lua::Str("extra.lua".into())));
        assert_eq!(spec.get("x"), Some(&Lua::Number(-16.0)));
    }

    #[test]
    fn escapes() {
        let spec = eval_ok("a = \"q\\\"\\\\\\n\\65\\x42\\u{e9}\\z\n   end\" b = 'it\\'s'");
        assert_eq!(spec.get("a"), Some(&Lua::Str("q\"\\\nABéend".to_owned())));
        assert_eq!(spec.get("b"), Some(&Lua::Str("it's".to_owned())));
    }

    #[test]
    fn refuses_code() {
        for (src, line) in [
            ("package = 'x'\nos.execute('rm -rf /')", 2),
            ("x = print 'hi'", 1),
            ("x = f{1}", 1),
            ("if true then x = 1 end", 1),
            ("local function f() end", 1),
            ("x = 1 + 2", 1),
            ("x = { 1 }\nx.y.z = 1", 2),
            ("x = \"unterminated", 1),
            ("x = [[ never closed", 1),
            ("x = (1", 1),
        ] {
            let err = eval(src.as_bytes()).unwrap_err();
            assert_eq!(err.line, line, "{src}: {err}");
        }
        let deep = format!("x = {}{}", "{".repeat(100), "}".repeat(100));
        assert!(eval(deep.as_bytes()).is_err());
        let nested = format!("x = {}1{}", "(".repeat(100), ")".repeat(100));
        assert!(eval(nested.as_bytes()).is_err());
    }

    #[test]
    fn quotes() {
        assert_eq!(quote("a\"b\\c\n"), r#""a\"b\\c\n""#);
        let back = eval(format!("x = {}", quote("tab\tand \"q\"")).as_bytes()).unwrap();
        assert_eq!(back.get("x"), Some(&Lua::Str("tab\tand \"q\"".into())));
    }
}
