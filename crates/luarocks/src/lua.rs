//! Reading rockspecs, which are Lua source: the declarative part of Lua that
//! rockspecs use (assignments, `local`s, table constructors, strings,
//! numbers, booleans, `..`, and reading names and fields), evaluated without
//! running any code. A rockspec that calls a function or uses control flow is
//! refused with the line it was found on.

use std::{
    collections::HashMap,
    time::{Duration, Instant},
};

/// A rockspec larger than this is refused before it is read.
pub const MAX_SOURCE: usize = 1024 * 1024;
/// How deeply expressions and tables may nest, counted over every recursive
/// path of the parser.
const MAX_DEPTH: usize = 200;
/// The most values an evaluation may create or copy, counting a copy of a
/// table by everything in it.
const MAX_NODES: usize = 100_000;
/// The most string bytes an evaluation may create or copy.
const MAX_BYTES: usize = 8 * 1024 * 1024;
/// How long one evaluation may run.
const TIME_LIMIT: Duration = Duration::from_secs(1);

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
    /// Keyed entries in the order their keys first appeared; a later
    /// assignment replaces the value in place.
    pub fields: Vec<(String, Lua)>,
    index: HashMap<String, usize>,
}

impl Table {
    pub fn get(&self, key: &str) -> Option<&Lua> {
        self.index.get(key).map(|at| &self.fields[*at].1)
    }

    fn get_mut(&mut self, key: &str) -> Option<&mut Lua> {
        self.index.get(key).map(|at| &mut self.fields[*at].1)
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
        match self.index.get(&key) {
            Some(at) => self.fields[*at].1 = value,
            None => {
                self.index.insert(key.clone(), self.fields.len());
                self.fields.push((key, value));
            }
        }
    }

    fn lookup(&self, key: &Key) -> Option<&Lua> {
        match key {
            Key::Index(i) if *i >= 1 && (*i as usize) <= self.array.len() => Some(&self.array[*i as usize - 1]),
            Key::Index(i) => self.get(&i.to_string()),
            Key::Name(name) => self.get(name),
        }
    }
}

/// A copy of `value` with its cost as (values, string bytes), or `None` when
/// it would pass `left`. The cost is counted before anything is copied, and
/// the count stops at the limit.
fn copy_within(value: &Lua, (limit, bytes): (usize, usize)) -> Option<(Lua, usize, usize)> {
    let (mut n, mut b) = (0usize, 0usize);
    let mut stack = vec![value];
    while let Some(next) = stack.pop() {
        n += 1;
        match next {
            Lua::Str(s) => b += s.len(),
            Lua::Table(t) => {
                stack.extend(t.array.iter());
                for (key, value) in &t.fields {
                    b += key.len();
                    stack.push(value);
                }
            }
            _ => {}
        }
        if n > limit || b > bytes {
            return None;
        }
    }
    Some((value.clone(), n, b))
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
                            // Exactly two hex digits, as Lua reads them (no sign).
                            let hex = [self.bump(), self.bump()];
                            if !hex.iter().all(u8::is_ascii_hexdigit) {
                                return self.error("hexadecimal digit expected in \\x escape");
                            }
                            let digit = |b: u8| (b as char).to_digit(16).unwrap_or_default() as u8;
                            out.push(digit(hex[0]) * 16 + digit(hex[1]));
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
    nodes: usize,
    bytes: usize,
    deadline: Instant,
}

/// Evaluates a rockspec's source and returns its globals.
pub fn eval(source: &[u8]) -> Result<Table> {
    if source.len() > MAX_SOURCE {
        return Err(LuaError { line: 0, message: format!("larger than {} KiB", MAX_SOURCE >> 10) });
    }
    let mut lexer = Lexer { src: source, pos: 0, line: 1 };
    let (token, line) = lexer.next()?;
    let mut parser = Parser {
        lexer,
        token,
        line,
        globals: Table::default(),
        locals: HashMap::new(),
        depth: 0,
        nodes: 0,
        bytes: 0,
        deadline: Instant::now() + TIME_LIMIT,
    };
    parser.chunk()?;
    Ok(parser.globals)
}

impl Parser<'_> {
    fn error<T>(&self, message: impl Into<String>) -> Result<T> {
        Err(LuaError { line: self.line, message: message.into() })
    }

    /// Counts what an evaluation creates or copies against its budget.
    fn charge(&mut self, nodes: usize, bytes: usize) -> Result<()> {
        self.nodes += nodes;
        self.bytes += bytes;
        if self.nodes > MAX_NODES || self.bytes > MAX_BYTES {
            return self.over_budget();
        }
        Ok(())
    }

    fn over_budget<T>(&self) -> Result<T> {
        self.error(format!("the rockspec builds more than {MAX_NODES} values or {} MiB of strings", MAX_BYTES >> 20))
    }

    /// Takes a copy `copy_within` made, charging for it.
    fn copied(&mut self, copy: Option<(Lua, usize, usize)>) -> Result<Lua> {
        let Some((value, nodes, bytes)) = copy else {
            return self.over_budget();
        };
        self.charge(nodes, bytes)?;
        Ok(value)
    }

    fn budget_left(&self) -> (usize, usize) {
        (MAX_NODES.saturating_sub(self.nodes), MAX_BYTES.saturating_sub(self.bytes))
    }

    fn enter(&mut self) -> Result<()> {
        self.depth += 1;
        if self.depth > MAX_DEPTH {
            return self.error("nested too deeply");
        }
        Ok(())
    }

    fn advance(&mut self) -> Result<Token> {
        if Instant::now() > self.deadline {
            return self.error("took too long to read");
        }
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
                let Some(global) = self.globals.get_mut(&name) else {
                    return Err(LuaError { line, message: format!("`{name}` is not a table") });
                };
                global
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
                    let Some(field) = table.get_mut(&name) else {
                        return Err(LuaError { line, message: format!("indexing a nil field `{name}`") });
                    };
                    field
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
        self.enter()?;
        let value = self.concatenation();
        self.depth -= 1;
        value
    }

    fn concatenation(&mut self) -> Result<Lua> {
        let left = self.simple()?;
        let value = if self.is("..") {
            self.advance()?;
            let right = self.expr()?;
            match (to_text(&left), to_text(&right)) {
                (Some(a), Some(b)) => {
                    self.charge(1, a.len() + b.len())?;
                    Lua::Str(a + &b)
                }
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
        Ok(value)
    }

    fn simple(&mut self) -> Result<Lua> {
        self.enter()?;
        let value = self.primary();
        self.depth -= 1;
        value
    }

    fn primary(&mut self) -> Result<Lua> {
        let token = self.advance()?;
        let mut value = match token {
            Token::Str(s) => {
                self.charge(1, s.len())?;
                Lua::Str(s)
            }
            Token::Number(n) => {
                self.charge(1, 0)?;
                Lua::Number(n)
            }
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
                n => {
                    match self.locals.get(n).or_else(|| self.globals.get(n)).map(|v| copy_within(v, self.budget_left()))
                    {
                        Some(copy) => self.copied(copy)?,
                        // Standard library functions (`os`, `io`, `string`) do not exist here.
                        None if self.is(".") || self.is(":") || self.is("(") || self.is("[") => {
                            return self.error(unsupported(&format!("`{n}`")));
                        }
                        None => Lua::Nil,
                    }
                }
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
                Lua::Table(table) => match table.lookup(&key).map(|found| copy_within(found, self.budget_left())) {
                    Some(copy) => self.copied(copy)?,
                    None => Lua::Nil,
                },
                other => return self.error(format!("attempt to index a {} value", other.type_name())),
            };
        }
    }

    fn table(&mut self) -> Result<Table> {
        self.enter()?;
        let table = self.constructor();
        self.depth -= 1;
        table
    }

    fn constructor(&mut self) -> Result<Table> {
        self.charge(1, 0)?;
        let mut table = Table::default();
        while !self.is("}") {
            self.charge(1, 0)?;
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
    fn hex_escapes_take_two_digits() {
        for src in ["a = \"\\xg1\"", "a = \"\\x4\"", "a = \"\\x\"", "a = \"\\x+1\""] {
            let err = eval(src.as_bytes()).unwrap_err();
            assert!(err.message.contains("hexadecimal digit"), "{src}: {err}");
        }
    }

    #[test]
    fn keys_keep_their_first_position() {
        let spec = eval_ok("t = { a = 1, b = 2, a = 3 }\nt.c = 4\nt.a = 5\nt.b = nil");
        let t = spec.get("t").and_then(Lua::as_table).unwrap();
        let keys: Vec<_> = t.fields.iter().map(|(k, _)| k.as_str()).collect();
        assert_eq!(keys, ["a", "b", "c"]);
        assert_eq!((t.get("a"), t.get("b")), (Some(&Lua::Number(5.0)), Some(&Lua::Nil)));
    }

    /// Hostile rockspecs are refused quickly, without building what they describe.
    fn refused_fast(src: &str, message: &str) {
        let started = Instant::now();
        let err = eval(src.as_bytes()).unwrap_err();
        assert!(err.message.contains(message), "{err}");
        assert!(started.elapsed() < Duration::from_secs(2), "took {:?}", started.elapsed());
    }

    #[test]
    fn refuses_deep_unary_minus() {
        refused_fast(&format!("x = {}1", "- ".repeat(4000)), "nested too deeply");
        refused_fast(&format!("x = {}1", "- (".repeat(1000)), "nested too deeply");
    }

    #[test]
    fn refuses_nested_local_bombs() {
        let mut src = String::from("local a0 = { 1, 1, 1, 1, 1, 1, 1, 1 }\n");
        for i in 1..12 {
            let p = format!("a{}", i - 1);
            src.push_str(&format!("local a{i} = {{ {p}, {p}, {p}, {p}, {p}, {p}, {p}, {p} }}\n"));
        }
        src.push_str("x = a11\n");
        refused_fast(&src, "more than");
    }

    #[test]
    fn refuses_repeated_large_strings() {
        let mut src = format!("local s = \"{}\"\nx = {{", "a".repeat(64 * 1024));
        src.push_str(&" s,".repeat(2000));
        src.push('}');
        refused_fast(&src, "more than");
        let mut concat = format!("local s = \"{}\"\nx = s", "a".repeat(64 * 1024));
        concat.push_str(&" .. s".repeat(2000));
        refused_fast(&concat, "more than");
    }

    #[test]
    fn refuses_huge_tables() {
        let mut src = String::from("x = {");
        for i in 0..100_000 {
            src.push_str(&format!("k{i}=1,"));
        }
        src.push('}');
        assert!(src.len() < MAX_SOURCE);
        refused_fast(&src, "more than");
    }

    #[test]
    fn quotes() {
        assert_eq!(quote("a\"b\\c\n"), r#""a\"b\\c\n""#);
        let back = eval(format!("x = {}", quote("tab\tand \"q\"")).as_bytes()).unwrap();
        assert_eq!(back.get("x"), Some(&Lua::Str("tab\tand \"q\"".into())));
    }
}
