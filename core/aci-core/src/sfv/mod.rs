//! Minimal RFC 8941 Structured Field Values parser/serializer.
//!
//! Supports what HTTP Message Signatures (RFC 9421) and Content-Digest
//! (RFC 9530) need: dictionaries (recording each member's raw text), items,
//! inner lists and parameters. Parsing never panics on untrusted input.

use crate::b64;

mod ser;
pub use ser::{serialize_bare, serialize_params, serialize_string};

#[derive(Debug, Clone, PartialEq)]
pub enum BareItem {
    Integer(i64),
    Decimal(f64),
    String(String),
    Token(String),
    Bytes(Vec<u8>),
    Boolean(bool),
}

pub type Params = Vec<(String, BareItem)>;

#[derive(Debug, Clone, PartialEq)]
pub struct Item {
    pub bare: BareItem,
    pub params: Params,
}

#[derive(Debug, Clone, PartialEq)]
pub enum Member {
    Item(Item),
    InnerList(Vec<Item>, Params),
}

/// One dictionary member. `raw` is the exact member-value text (inner list or
/// item, including parameters) as it appeared in the field value.
#[derive(Debug, Clone, PartialEq)]
pub struct DictEntry {
    pub key: String,
    pub member: Member,
    pub raw: String,
}

pub type ParseResult<T> = std::result::Result<T, String>;

/// Look up a parameter by name.
pub fn param<'a>(params: &'a Params, name: &str) -> Option<&'a BareItem> {
    params.iter().find(|(k, _)| k == name).map(|(_, v)| v)
}

/// Parse an SF dictionary. Duplicate keys: the last occurrence wins, keeping
/// the position of the first (RFC 8941 §4.2.2).
pub fn parse_dictionary(input: &str) -> ParseResult<Vec<DictEntry>> {
    parse_dict(input, false)
}

/// Parse an SF dictionary, rejecting duplicate keys (used where a repeated
/// signature label would otherwise silently shadow an earlier member).
pub fn parse_dictionary_unique(input: &str) -> ParseResult<Vec<DictEntry>> {
    parse_dict(input, true)
}

fn parse_dict(input: &str, reject_duplicates: bool) -> ParseResult<Vec<DictEntry>> {
    let mut p = Parser::new(input);
    p.skip_sp();
    let mut out: Vec<DictEntry> = Vec::new();
    if p.eof() {
        return Ok(out);
    }
    loop {
        let key = p.parse_key()?;
        let start = p.pos;
        let member = if p.peek() == Some(b'=') {
            p.pos += 1;
            let start_value = p.pos;
            let member = p.parse_item_or_inner_list()?;
            let raw = p.slice(start_value);
            (member, raw)
        } else {
            let params = p.parse_params()?;
            let item = Item {
                bare: BareItem::Boolean(true),
                params,
            };
            (Member::Item(item), format!("?1{}", p.slice(start)))
        };
        let entry = DictEntry {
            key,
            member: member.0,
            raw: member.1,
        };
        match out.iter_mut().find(|e| e.key == entry.key) {
            Some(_) if reject_duplicates => {
                return Err(format!("duplicate dictionary key '{}'", entry.key))
            }
            Some(existing) => *existing = entry,
            None => out.push(entry),
        }
        p.skip_ows();
        if p.eof() {
            return Ok(out);
        }
        p.expect(b',')?;
        p.skip_ows();
        if p.eof() {
            return Err("trailing comma in dictionary".into());
        }
    }
}

/// Parse a single SF item (bare item + parameters), whole input.
pub fn parse_item(input: &str) -> ParseResult<Item> {
    let mut p = Parser::new(input);
    p.skip_sp();
    let item = p.parse_item()?;
    p.skip_sp();
    if !p.eof() {
        return Err("trailing characters after item".into());
    }
    Ok(item)
}

struct Parser<'a> {
    src: &'a str,
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Parser<'a> {
    fn new(src: &'a str) -> Self {
        Self {
            src,
            bytes: src.as_bytes(),
            pos: 0,
        }
    }

    fn eof(&self) -> bool {
        self.pos >= self.bytes.len()
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    /// Raw text from `start` to the current position (always on ASCII boundaries).
    fn slice(&self, start: usize) -> String {
        self.src
            .get(start..self.pos)
            .unwrap_or_default()
            .to_string()
    }

    fn expect(&mut self, c: u8) -> ParseResult<()> {
        if self.peek() == Some(c) {
            self.pos += 1;
            Ok(())
        } else {
            Err(format!("expected '{}' at offset {}", c as char, self.pos))
        }
    }

    fn skip_sp(&mut self) {
        while self.peek() == Some(b' ') {
            self.pos += 1;
        }
    }

    fn skip_ows(&mut self) {
        while matches!(self.peek(), Some(b' ') | Some(b'\t')) {
            self.pos += 1;
        }
    }

    fn parse_key(&mut self) -> ParseResult<String> {
        let start = self.pos;
        match self.peek() {
            Some(c) if c.is_ascii_lowercase() || c == b'*' => self.pos += 1,
            _ => return Err(format!("invalid key at offset {start}")),
        }
        while let Some(c) = self.peek() {
            if c.is_ascii_lowercase()
                || c.is_ascii_digit()
                || matches!(c, b'_' | b'-' | b'.' | b'*')
            {
                self.pos += 1;
            } else {
                break;
            }
        }
        Ok(self.slice(start))
    }

    fn parse_item_or_inner_list(&mut self) -> ParseResult<Member> {
        if self.peek() == Some(b'(') {
            self.parse_inner_list()
        } else {
            Ok(Member::Item(self.parse_item()?))
        }
    }

    fn parse_inner_list(&mut self) -> ParseResult<Member> {
        self.expect(b'(')?;
        let mut items = Vec::new();
        loop {
            self.skip_sp();
            if self.peek() == Some(b')') {
                self.pos += 1;
                let params = self.parse_params()?;
                return Ok(Member::InnerList(items, params));
            }
            items.push(self.parse_item()?);
            match self.peek() {
                Some(b' ') | Some(b')') => {}
                _ => return Err(format!("bad inner list at offset {}", self.pos)),
            }
        }
    }

    fn parse_item(&mut self) -> ParseResult<Item> {
        let bare = self.parse_bare()?;
        let params = self.parse_params()?;
        Ok(Item { bare, params })
    }

    fn parse_params(&mut self) -> ParseResult<Params> {
        let mut params: Params = Vec::new();
        while self.peek() == Some(b';') {
            self.pos += 1;
            self.skip_sp();
            let key = self.parse_key()?;
            let value = if self.peek() == Some(b'=') {
                self.pos += 1;
                self.parse_bare()?
            } else {
                BareItem::Boolean(true)
            };
            match params.iter_mut().find(|(k, _)| *k == key) {
                Some(existing) => existing.1 = value,
                None => params.push((key, value)),
            }
        }
        Ok(params)
    }

    fn parse_bare(&mut self) -> ParseResult<BareItem> {
        match self.peek() {
            Some(b'-') | Some(b'0'..=b'9') => self.parse_number(),
            Some(b'"') => self.parse_string().map(BareItem::String),
            Some(b':') => self.parse_bytes().map(BareItem::Bytes),
            Some(b'?') => self.parse_bool().map(BareItem::Boolean),
            Some(c) if c.is_ascii_alphabetic() || c == b'*' => {
                Ok(BareItem::Token(self.parse_token()))
            }
            _ => Err(format!("unexpected character at offset {}", self.pos)),
        }
    }

    fn parse_number(&mut self) -> ParseResult<BareItem> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        let digits_start = self.pos;
        while matches!(self.peek(), Some(b'0'..=b'9')) {
            self.pos += 1;
        }
        let int_len = self.pos - digits_start;
        if int_len == 0 {
            return Err(format!("expected digit at offset {}", self.pos));
        }
        if self.peek() != Some(b'.') {
            if int_len > 15 {
                return Err("integer too long".into());
            }
            return self
                .slice(start)
                .parse::<i64>()
                .map(BareItem::Integer)
                .map_err(|e| e.to_string());
        }
        self.pos += 1;
        let frac_start = self.pos;
        while matches!(self.peek(), Some(b'0'..=b'9')) {
            self.pos += 1;
        }
        let frac_len = self.pos - frac_start;
        if int_len > 12 || frac_len == 0 || frac_len > 3 {
            return Err("invalid decimal".into());
        }
        self.slice(start)
            .parse::<f64>()
            .map(BareItem::Decimal)
            .map_err(|e| e.to_string())
    }

    fn parse_string(&mut self) -> ParseResult<String> {
        self.expect(b'"')?;
        let mut out = String::new();
        loop {
            match self.peek() {
                None => return Err("unterminated string".into()),
                Some(b'"') => {
                    self.pos += 1;
                    return Ok(out);
                }
                Some(b'\\') => {
                    self.pos += 1;
                    match self.peek() {
                        Some(c @ (b'"' | b'\\')) => {
                            out.push(c as char);
                            self.pos += 1;
                        }
                        _ => return Err("invalid escape in string".into()),
                    }
                }
                Some(c) if (0x20..=0x7e).contains(&c) => {
                    out.push(c as char);
                    self.pos += 1;
                }
                Some(_) => return Err("invalid character in string".into()),
            }
        }
    }

    fn parse_token(&mut self) -> String {
        let start = self.pos;
        self.pos += 1;
        while let Some(c) = self.peek() {
            let tchar = c.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~:/".contains(&c);
            if !tchar {
                break;
            }
            self.pos += 1;
        }
        self.slice(start)
    }

    fn parse_bytes(&mut self) -> ParseResult<Vec<u8>> {
        self.expect(b':')?;
        let start = self.pos;
        while let Some(c) = self.peek() {
            if c == b':' {
                break;
            }
            if !(c.is_ascii_alphanumeric() || matches!(c, b'+' | b'/' | b'=')) {
                return Err("invalid character in byte sequence".into());
            }
            self.pos += 1;
        }
        let text = self.slice(start);
        self.expect(b':')?;
        b64::std_decode(&text).ok_or_else(|| "invalid base64 in byte sequence".to_string())
    }

    fn parse_bool(&mut self) -> ParseResult<bool> {
        self.expect(b'?')?;
        let value = match self.peek() {
            Some(b'1') => true,
            Some(b'0') => false,
            _ => return Err("invalid boolean".into()),
        };
        self.pos += 1;
        Ok(value)
    }
}

#[cfg(test)]
mod tests;
