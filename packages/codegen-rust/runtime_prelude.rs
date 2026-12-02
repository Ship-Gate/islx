use std::cell::RefCell;
use std::collections::{BTreeMap, HashMap};
use std::io::{self, BufRead, BufReader, BufWriter, StdinLock, StdoutLock, Write};
use std::rc::Rc;

// ============================================================================
// Dynamic Value Model (std-only, interior mutability via Rc<RefCell<...>>)
// ============================================================================

#[derive(Clone, Debug)]
enum Val {
    Null,
    Bool(bool),
    Int(i64),
    Float(f64),
    Bytes(Rc<RefCell<Vec<u8>>>),
    Str(String),
    Arr(Rc<RefCell<Vec<Val>>>),
    Obj(Rc<RefCell<BTreeMap<String, Val>>>),
}

impl PartialEq for Val {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Val::Null, Val::Null) => true,
            (Val::Bool(a), Val::Bool(b)) => a == b,
            (Val::Int(a), Val::Int(b)) => a == b,
            (Val::Float(a), Val::Float(b)) => a == b,
            (Val::Int(a), Val::Float(b)) => {
                b.is_finite()
                    && b.fract() == 0.0
                    && *b >= (i64::MIN as f64)
                    && *b <= (i64::MAX as f64)
                    && *a == (*b as i64)
            }
            (Val::Float(a), Val::Int(b)) => {
                a.is_finite()
                    && a.fract() == 0.0
                    && *a >= (i64::MIN as f64)
                    && *a <= (i64::MAX as f64)
                    && (*a as i64) == *b
            }
            (Val::Str(a), Val::Str(b)) => a == b,
            (Val::Bytes(a), Val::Bytes(b)) => Rc::ptr_eq(a, b),
            (Val::Arr(a), Val::Arr(b)) => Rc::ptr_eq(a, b),
            (Val::Obj(a), Val::Obj(b)) => Rc::ptr_eq(a, b),
            _ => false,
        }
    }
}

impl Val {
    fn new_bytes(data: Vec<u8>) -> Self {
        Val::Bytes(Rc::new(RefCell::new(data)))
    }

    fn new_arr(items: Vec<Val>) -> Self {
        Val::Arr(Rc::new(RefCell::new(items)))
    }

    fn new_obj(map: BTreeMap<String, Val>) -> Self {
        Val::Obj(Rc::new(RefCell::new(map)))
    }

    fn is_truthy(&self) -> bool {
        match self {
            Val::Null => false,
            Val::Bool(b) => *b,
            Val::Int(n) => *n != 0,
            Val::Float(f) => *f != 0.0 && !f.is_nan(),
            Val::Str(s) => !s.is_empty(),
            Val::Bytes(_) | Val::Arr(_) | Val::Obj(_) => true,
        }
    }

    fn is_null(&self) -> bool {
        matches!(self, Val::Null)
    }

    fn as_i64(&self) -> Result<i64, String> {
        match self {
            Val::Int(n) => Ok(*n),
            Val::Float(f) => {
                if f.is_finite() {
                    Ok(*f as i64)
                } else {
                    Err("cannot convert non-finite float to i64".to_string())
                }
            }
            Val::Bool(b) => Ok(if *b { 1 } else { 0 }),
            _ => Err(format!("expected integer, got {:?}", self)),
        }
    }

    fn as_f64(&self) -> Result<f64, String> {
        match self {
            Val::Int(n) => Ok(*n as f64),
            Val::Float(f) => Ok(*f),
            Val::Bool(b) => Ok(if *b { 1.0 } else { 0.0 }),
            _ => Err(format!("expected number, got {:?}", self)),
        }
    }

    fn as_str(&self) -> Result<&str, String> {
        match self {
            Val::Str(s) => Ok(s.as_str()),
            _ => Err(format!("expected string, got {:?}", self)),
        }
    }

    fn as_bytes_rc(&self) -> Result<&Rc<RefCell<Vec<u8>>>, String> {
        match self {
            Val::Bytes(rc) => Ok(rc),
            _ => Err(format!("expected bytes, got {:?}", self)),
        }
    }

    fn as_arr_rc(&self) -> Result<&Rc<RefCell<Vec<Val>>>, String> {
        match self {
            Val::Arr(rc) => Ok(rc),
            _ => Err(format!("expected array, got {:?}", self)),
        }
    }

    fn as_obj_rc(&self) -> Result<&Rc<RefCell<BTreeMap<String, Val>>>, String> {
        match self {
            Val::Obj(rc) => Ok(rc),
            _ => Err(format!("expected object, got {:?}", self)),
        }
    }

    fn to_display_string(&self) -> String {
        match self {
            Val::Null => "null".to_string(),
            Val::Bool(b) => if *b { "true" } else { "false" }.to_string(),
            Val::Int(n) => n.to_string(),
            Val::Float(f) => f.to_string(),
            Val::Str(s) => s.clone(),
            Val::Bytes(_) | Val::Arr(_) | Val::Obj(_) => self.to_json_string(),
        }
    }

    fn deep_clone(&self) -> Self {
        match self {
            Val::Null => Val::Null,
            Val::Bool(b) => Val::Bool(*b),
            Val::Int(n) => Val::Int(*n),
            Val::Float(f) => Val::Float(*f),
            Val::Str(s) => Val::Str(s.clone()),
            Val::Bytes(rc) => Val::new_bytes(rc.borrow().clone()),
            Val::Arr(rc) => {
                let items = rc.borrow().iter().map(|v| v.deep_clone()).collect();
                Val::new_arr(items)
            }
            Val::Obj(rc) => {
                let mut map = BTreeMap::new();
                for (k, v) in rc.borrow().iter() {
                    map.insert(k.clone(), v.deep_clone());
                }
                Val::new_obj(map)
            }
        }
    }

    fn get_prop(&self, key: &str) -> Result<Val, String> {
        match self {
            Val::Obj(rc) => Ok(rc.borrow().get(key).cloned().unwrap_or(Val::Null)),
            Val::Arr(rc) if key == "length" => Ok(Val::Int(rc.borrow().len() as i64)),
            Val::Str(s) if key == "length" => Ok(Val::Int(s.encode_utf16().count() as i64)),
            Val::Bytes(rc) if key == "length" => Ok(Val::Int(rc.borrow().len() as i64)),
            Val::Null => Err(format!("cannot read property '{}' of null", key)),
            _ => Ok(Val::Null),
        }
    }

    fn set_prop(&self, key: &str, val: Val) -> Result<(), String> {
        match self {
            Val::Obj(rc) => {
                rc.borrow_mut().insert(key.to_string(), val);
                Ok(())
            }
            _ => Err(format!("cannot set property '{}' on non-object", key)),
        }
    }

    fn get_index(&self, idx: &Val) -> Result<Val, String> {
        match self {
            Val::Obj(rc) => {
                let key = match idx {
                    Val::Str(s) => s.clone(),
                    _ => idx.to_display_string(),
                };
                Ok(rc.borrow().get(&key).cloned().unwrap_or(Val::Null))
            }
            Val::Arr(rc) => {
                let i = idx.as_i64()?;
                let arr = rc.borrow();
                if i >= 0 && (i as usize) < arr.len() {
                    Ok(arr[i as usize].clone())
                } else {
                    Ok(Val::Null)
                }
            }
            Val::Bytes(rc) => {
                let i = idx.as_i64()?;
                let buf = rc.borrow();
                if i >= 0 && (i as usize) < buf.len() {
                    Ok(Val::Int(buf[i as usize] as i64))
                } else {
                    Ok(Val::Null)
                }
            }
            Val::Str(s) => {
                let i = idx.as_i64()?;
                if i >= 0 {
                    if let Some(ch) = s.chars().nth(i as usize) {
                        return Ok(Val::Str(ch.to_string()));
                    }
                }
                Ok(Val::Null)
            }
            _ => Err(format!("cannot index into {:?}", self)),
        }
    }

    fn set_index(&self, idx: &Val, val: Val) -> Result<(), String> {
        match self {
            Val::Obj(rc) => {
                let key = match idx {
                    Val::Str(s) => s.clone(),
                    _ => idx.to_display_string(),
                };
                rc.borrow_mut().insert(key, val);
                Ok(())
            }
            Val::Arr(rc) => {
                let i = idx.as_i64()?;
                if i < 0 {
                    return Err(format!("negative array index {}", i));
                }
                let u = i as usize;
                let mut arr = rc.borrow_mut();
                if u < arr.len() {
                    arr[u] = val;
                    Ok(())
                } else if u == arr.len() {
                    arr.push(val);
                    Ok(())
                } else {
                    Err(format!(
                        "array index {} out of bounds (len {})",
                        u,
                        arr.len()
                    ))
                }
            }
            Val::Bytes(rc) => {
                let i = idx.as_i64()?;
                let v = val.as_i64()?;
                let mut buf = rc.borrow_mut();
                if i < 0 || (i as usize) >= buf.len() {
                    return Err(format!("bytes index {} out of bounds (len {})", i, buf.len()));
                }
                buf[i as usize] = (v & 0xFF) as u8;
                Ok(())
            }
            _ => Err(format!("cannot set index on {:?}", self)),
        }
    }

    fn to_json_string(&self) -> String {
        let mut out = String::new();
        self.write_json(&mut out);
        out
    }

    fn write_json(&self, out: &mut String) {
        match self {
            Val::Null => out.push_str("null"),
            Val::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
            Val::Int(n) => out.push_str(&n.to_string()),
            Val::Float(f) => {
                if f.is_finite() {
                    out.push_str(&f.to_string());
                } else {
                    out.push_str("null");
                }
            }
            Val::Str(s) => write_json_str(s, out),
            Val::Bytes(rc) => {
                let b64 = base64_encode(&rc.borrow());
                write_json_str(&b64, out);
            }
            Val::Arr(rc) => {
                out.push('[');
                let arr = rc.borrow();
                for (i, item) in arr.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    item.write_json(out);
                }
                out.push(']');
            }
            Val::Obj(rc) => {
                out.push('{');
                let map = rc.borrow();
                for (i, (k, v)) in map.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    write_json_str(k, out);
                    out.push(':');
                    v.write_json(out);
                }
                out.push('}');
            }
        }
    }
}

fn write_json_str(s: &str, out: &mut String) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\x08' => out.push_str("\\b"),
            '\x0c' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                use std::fmt::Write;
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

// ============================================================================
// Strict RFC 8259 JSON Parser (std-only)
// ============================================================================

struct JsonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> JsonParser<'a> {
    fn parse(input: &'a str) -> Result<Val, String> {
        let mut p = JsonParser {
            bytes: input.as_bytes(),
            pos: 0,
        };
        p.skip_ws();
        let val = p.parse_value()?;
        p.skip_ws();
        if p.pos != p.bytes.len() {
            return Err(format!("trailing bytes at {}", p.pos));
        }
        Ok(val)
    }

    fn skip_ws(&mut self) {
        while self.pos < self.bytes.len() {
            match self.bytes[self.pos] {
                b' ' | b'\t' | b'\r' | b'\n' => self.pos += 1,
                _ => break,
            }
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn parse_value(&mut self) -> Result<Val, String> {
        self.skip_ws();
        match self.peek() {
            Some(b'n') => self.parse_null(),
            Some(b't') | Some(b'f') => self.parse_bool(),
            Some(b'"') => self.parse_string().map(Val::Str),
            Some(b'[') => self.parse_array(),
            Some(b'{') => self.parse_object(),
            Some(b'-') | Some(b'0'..=b'9') => self.parse_number(),
            Some(c) => Err(format!("unexpected byte {} at {}", c, self.pos)),
            None => Err("unexpected EOF".to_string()),
        }
    }

    fn parse_null(&mut self) -> Result<Val, String> {
        if self.bytes[self.pos..].starts_with(b"null") {
            self.pos += 4;
            Ok(Val::Null)
        } else {
            Err("invalid null".to_string())
        }
    }

    fn parse_bool(&mut self) -> Result<Val, String> {
        if self.bytes[self.pos..].starts_with(b"true") {
            self.pos += 4;
            Ok(Val::Bool(true))
        } else if self.bytes[self.pos..].starts_with(b"false") {
            self.pos += 5;
            Ok(Val::Bool(false))
        } else {
            Err("invalid bool".to_string())
        }
    }

    fn parse_string(&mut self) -> Result<String, String> {
        if self.peek() != Some(b'"') {
            return Err("expected '\"'".to_string());
        }
        self.pos += 1;
        let mut out = String::new();
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            if b == b'"' {
                self.pos += 1;
                return Ok(out);
            }
            if b == b'\\' {
                self.pos += 1;
                if self.pos >= self.bytes.len() {
                    return Err("unterminated escape".to_string());
                }
                let esc = self.bytes[self.pos];
                self.pos += 1;
                match esc {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'/' => out.push('/'),
                    b'b' => out.push('\x08'),
                    b'f' => out.push('\x0c'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    b'u' => {
                        let code = self.parse_hex4()?;
                        if (0xD800..=0xDBFF).contains(&code) {
                            if self.pos + 2 <= self.bytes.len()
                                && self.bytes[self.pos] == b'\\'
                                && self.bytes[self.pos + 1] == b'u'
                            {
                                self.pos += 2;
                                let low = self.parse_hex4()?;
                                if (0xDC00..=0xDFFF).contains(&low) {
                                    let combined = 0x10000
                                        + (((code as u32 - 0xD800) << 10) | (low as u32 - 0xDC00));
                                    let ch = char::from_u32(combined)
                                        .ok_or_else(|| "invalid unicode scalar".to_string())?;
                                    out.push(ch);
                                } else {
                                    return Err("invalid low surrogate".to_string());
                                }
                            } else {
                                return Err("unpaired high surrogate".to_string());
                            }
                        } else {
                            let ch = char::from_u32(code as u32)
                                .ok_or_else(|| "invalid unicode codepoint".to_string())?;
                            out.push(ch);
                        }
                    }
                    _ => return Err("invalid escape".to_string()),
                }
            } else if b < 0x20 {
                return Err("unescaped control character".to_string());
            } else {
                let rest = std::str::from_utf8(&self.bytes[self.pos..])
                    .map_err(|_| "invalid utf-8".to_string())?;
                let ch = rest.chars().next().unwrap();
                out.push(ch);
                self.pos += ch.len_utf8();
            }
        }
        Err("unterminated string".to_string())
    }

    fn parse_hex4(&mut self) -> Result<u16, String> {
        if self.pos + 4 > self.bytes.len() {
            return Err("truncated unicode escape".to_string());
        }
        let hex = std::str::from_utf8(&self.bytes[self.pos..self.pos + 4])
            .map_err(|_| "invalid hex".to_string())?;
        let val = u16::from_str_radix(hex, 16).map_err(|_| "invalid hex".to_string())?;
        self.pos += 4;
        Ok(val)
    }

    fn parse_number(&mut self) -> Result<Val, String> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        match self.peek() {
            Some(b'0') => {
                self.pos += 1;
            }
            Some(b'1'..=b'9') => {
                while matches!(self.peek(), Some(b'0'..=b'9')) {
                    self.pos += 1;
                }
            }
            _ => return Err("invalid number".to_string()),
        }
        let mut is_float = false;
        if self.peek() == Some(b'.') {
            is_float = true;
            self.pos += 1;
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err("invalid fraction".to_string());
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        if matches!(self.peek(), Some(b'e') | Some(b'E')) {
            is_float = true;
            self.pos += 1;
            if matches!(self.peek(), Some(b'+') | Some(b'-')) {
                self.pos += 1;
            }
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err("invalid exponent".to_string());
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        let s = std::str::from_utf8(&self.bytes[start..self.pos])
            .map_err(|_| "invalid number utf8".to_string())?;
        if !is_float {
            if let Ok(n) = s.parse::<i64>() {
                return Ok(Val::Int(n));
            }
        }
        let f = s.parse::<f64>().map_err(|_| "invalid float".to_string())?;
        Ok(Val::Float(f))
    }

    fn parse_array(&mut self) -> Result<Val, String> {
        self.pos += 1;
        let mut items = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(Val::new_arr(items));
        }
        loop {
            items.push(self.parse_value()?);
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b']') => {
                    self.pos += 1;
                    return Ok(Val::new_arr(items));
                }
                _ => return Err("expected ',' or ']'".to_string()),
            }
        }
    }

    fn parse_object(&mut self) -> Result<Val, String> {
        self.pos += 1;
        let mut map = BTreeMap::new();
        self.skip_ws();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(Val::new_obj(map));
        }
        loop {
            self.skip_ws();
            let key = self.parse_string()?;
            self.skip_ws();
            if self.peek() != Some(b':') {
                return Err("expected ':'".to_string());
            }
            self.pos += 1;
            let val = self.parse_value()?;
            map.insert(key, val);
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b'}') => {
                    self.pos += 1;
                    return Ok(Val::new_obj(map));
                }
                _ => return Err("expected ',' or '}'".to_string()),
            }
        }
    }
}

fn val_obj(entries: Vec<(&str, Val)>) -> Val {
    let mut map = BTreeMap::new();
    for (k, v) in entries {
        map.insert(k.to_string(), v);
    }
    Val::new_obj(map)
}

// ============================================================================
// Operators
// ============================================================================

fn op_neg(a: &Val) -> Result<Val, String> {
    match a {
        Val::Int(n) => Ok(Val::Int(n.wrapping_neg())),
        Val::Float(f) => Ok(Val::Float(-*f)),
        _ => Ok(Val::Int(a.as_i64()?.wrapping_neg())),
    }
}

fn op_pos(a: &Val) -> Result<Val, String> {
    match a {
        Val::Int(n) => Ok(Val::Int(*n)),
        Val::Float(f) => Ok(Val::Float(*f)),
        _ => Ok(Val::Int(a.as_i64()?)),
    }
}

fn op_bitnot(a: &Val) -> Result<Val, String> {
    Ok(Val::Int(!a.as_i64()?))
}

fn op_add(a: &Val, b: &Val) -> Result<Val, String> {
    if matches!(a, Val::Str(_)) || matches!(b, Val::Str(_)) {
        return Ok(Val::Str(format!(
            "{}{}",
            a.to_display_string(),
            b.to_display_string()
        )));
    }
    match (a, b) {
        (Val::Int(x), Val::Int(y)) => Ok(Val::Int(x.wrapping_add(*y))),
        _ => Ok(Val::Float(a.as_f64()? + b.as_f64()?)),
    }
}

fn op_sub(a: &Val, b: &Val) -> Result<Val, String> {
    match (a, b) {
        (Val::Int(x), Val::Int(y)) => Ok(Val::Int(x.wrapping_sub(*y))),
        _ => Ok(Val::Float(a.as_f64()? - b.as_f64()?)),
    }
}

fn op_mul(a: &Val, b: &Val) -> Result<Val, String> {
    match (a, b) {
        (Val::Int(x), Val::Int(y)) => Ok(Val::Int(x.wrapping_mul(*y))),
        _ => Ok(Val::Float(a.as_f64()? * b.as_f64()?)),
    }
}

fn op_div(a: &Val, b: &Val) -> Result<Val, String> {
    match (a, b) {
        (Val::Int(x), Val::Int(y)) => {
            if *y == 0 {
                Err("division by zero".to_string())
            } else {
                Ok(Val::Int(x.wrapping_div(*y)))
            }
        }
        _ => {
            let y = b.as_f64()?;
            if y == 0.0 {
                Err("division by zero".to_string())
            } else {
                Ok(Val::Float(a.as_f64()? / y))
            }
        }
    }
}

fn op_mod(a: &Val, b: &Val) -> Result<Val, String> {
    let x = a.as_i64()?;
    let y = b.as_i64()?;
    if y == 0 {
        Err("modulo by zero".to_string())
    } else {
        Ok(Val::Int(x.wrapping_rem(y)))
    }
}

fn op_lt(a: &Val, b: &Val) -> Result<Val, String> {
    match (a, b) {
        (Val::Int(x), Val::Int(y)) => Ok(Val::Bool(*x < *y)),
        (Val::Str(x), Val::Str(y)) => Ok(Val::Bool(x < y)),
        _ => Ok(Val::Bool(a.as_f64()? < b.as_f64()?)),
    }
}

fn op_lte(a: &Val, b: &Val) -> Result<Val, String> {
    match (a, b) {
        (Val::Int(x), Val::Int(y)) => Ok(Val::Bool(*x <= *y)),
        (Val::Str(x), Val::Str(y)) => Ok(Val::Bool(x <= y)),
        _ => Ok(Val::Bool(a.as_f64()? <= b.as_f64()?)),
    }
}

fn op_gt(a: &Val, b: &Val) -> Result<Val, String> {
    match (a, b) {
        (Val::Int(x), Val::Int(y)) => Ok(Val::Bool(*x > *y)),
        (Val::Str(x), Val::Str(y)) => Ok(Val::Bool(x > y)),
        _ => Ok(Val::Bool(a.as_f64()? > b.as_f64()?)),
    }
}

fn op_gte(a: &Val, b: &Val) -> Result<Val, String> {
    match (a, b) {
        (Val::Int(x), Val::Int(y)) => Ok(Val::Bool(*x >= *y)),
        (Val::Str(x), Val::Str(y)) => Ok(Val::Bool(x >= y)),
        _ => Ok(Val::Bool(a.as_f64()? >= b.as_f64()?)),
    }
}

fn op_bitand(a: &Val, b: &Val) -> Result<Val, String> {
    Ok(Val::Int(a.as_i64()? & b.as_i64()?))
}

fn op_bitor(a: &Val, b: &Val) -> Result<Val, String> {
    Ok(Val::Int(a.as_i64()? | b.as_i64()?))
}

fn op_bitxor(a: &Val, b: &Val) -> Result<Val, String> {
    Ok(Val::Int(a.as_i64()? ^ b.as_i64()?))
}

fn op_shl(a: &Val, b: &Val) -> Result<Val, String> {
    let x = a.as_i64()?;
    let s = b.as_i64()?;
    if s < 0 {
        return Err(format!("negative shift {}", s));
    }
    if s >= 64 {
        Ok(Val::Int(0))
    } else {
        Ok(Val::Int(x.wrapping_shl(s as u32)))
    }
}

fn op_shr(a: &Val, b: &Val) -> Result<Val, String> {
    let x = a.as_i64()?;
    let s = b.as_i64()?;
    if s < 0 {
        return Err(format!("negative shift {}", s));
    }
    if s >= 64 {
        Ok(Val::Int(if x < 0 { -1 } else { 0 }))
    } else {
        Ok(Val::Int(x >> (s as u32)))
    }
}

fn op_ushr(a: &Val, b: &Val) -> Result<Val, String> {
    let x = a.as_i64()?;
    let s = b.as_i64()?;
    let shift = (s as u32) & 31;
    Ok(Val::Int(((x as u32) >> shift) as i64))
}

// ============================================================================
// Base64 (Strict RFC 4648) & IEEE 802.3 CRC-32
// ============================================================================

const B64_ENC: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

fn base64_encode(data: &[u8]) -> String {
    if data.is_empty() {
        return String::new();
    }
    let mut out = String::with_capacity(((data.len() + 2) / 3) * 4);
    let mut i = 0;
    while i < data.len() {
        let b0 = data[i] as u32;
        let has1 = i + 1 < data.len();
        let has2 = i + 2 < data.len();
        let b1 = if has1 { data[i + 1] as u32 } else { 0 };
        let b2 = if has2 { data[i + 2] as u32 } else { 0 };
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(B64_ENC[((triple >> 18) & 0x3F) as usize] as char);
        out.push(B64_ENC[((triple >> 12) & 0x3F) as usize] as char);
        out.push(if has1 {
            B64_ENC[((triple >> 6) & 0x3F) as usize] as char
        } else {
            '='
        });
        out.push(if has2 {
            B64_ENC[(triple & 0x3F) as usize] as char
        } else {
            '='
        });
        i += 3;
    }
    out
}

fn b64_val(b: u8) -> Option<u8> {
    match b {
        b'A'..=b'Z' => Some(b - b'A'),
        b'a'..=b'z' => Some(b - b'a' + 26),
        b'0'..=b'9' => Some(b - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

fn base64_decode_strict(s: &str) -> Result<Vec<u8>, ()> {
    let bytes = s.as_bytes();
    if bytes.is_empty() {
        return Ok(Vec::new());
    }
    if bytes.len() % 4 != 0 {
        return Err(());
    }
    let n = bytes.len();
    let mut out = Vec::with_capacity((n / 4) * 3);
    let mut i = 0;
    while i < n {
        let c0 = bytes[i];
        let c1 = bytes[i + 1];
        let c2 = bytes[i + 2];
        let c3 = bytes[i + 3];
        let is_last = i + 4 == n;

        let v0 = b64_val(c0).ok_or(())? as u32;
        let v1 = b64_val(c1).ok_or(())? as u32;

        if c2 == b'=' {
            if !is_last || c3 != b'=' || (v1 & 0x0F) != 0 {
                return Err(());
            }
            let triple = (v0 << 18) | (v1 << 12);
            out.push(((triple >> 16) & 0xFF) as u8);
        } else if c3 == b'=' {
            if !is_last {
                return Err(());
            }
            let v2 = b64_val(c2).ok_or(())? as u32;
            if (v2 & 0x03) != 0 {
                return Err(());
            }
            let triple = (v0 << 18) | (v1 << 12) | (v2 << 6);
            out.push(((triple >> 16) & 0xFF) as u8);
            out.push(((triple >> 8) & 0xFF) as u8);
        } else {
            let v2 = b64_val(c2).ok_or(())? as u32;
            let v3 = b64_val(c3).ok_or(())? as u32;
            let triple = (v0 << 18) | (v1 << 12) | (v2 << 6) | v3;
            out.push(((triple >> 16) & 0xFF) as u8);
            out.push(((triple >> 8) & 0xFF) as u8);
            out.push((triple & 0xFF) as u8);
        }
        i += 4;
    }
    Ok(out)
}

const fn build_crc32_table() -> [u32; 256] {
    let mut table = [0u32; 256];
    let mut i = 0usize;
    while i < 256 {
        let mut c = i as u32;
        let mut k = 0;
        while k < 8 {
            if (c & 1) != 0 {
                c = 0xEDB8_8320 ^ (c >> 1);
            } else {
                c >>= 1;
            }
            k += 1;
        }
        table[i] = c;
        i += 1;
    }
    table
}

static CRC32_TABLE: [u32; 256] = build_crc32_table();

fn compute_crc32_ieee(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &b in data {
        let idx = ((crc ^ (b as u32)) & 0xFF) as usize;
        crc = CRC32_TABLE[idx] ^ (crc >> 8);
    }
    crc ^ 0xFFFF_FFFFu32
}

// ============================================================================
// Standard Built-in Intrinsics
// ============================================================================

fn parse_i64_str(s: &str) -> Result<i64, String> {
    let t = s.trim();
    if let Some(hex) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        i64::from_str_radix(hex, 16).map_err(|e| format!("invalid hex i64 '{}': {}", s, e))
    } else if let Some(hex) = t.strip_prefix("-0x").or_else(|| t.strip_prefix("-0X")) {
        let v = u64::from_str_radix(hex, 16)
            .map_err(|e| format!("invalid hex i64 '{}': {}", s, e))?;
        Ok((v.wrapping_neg()) as i64)
    } else {
        t.parse::<i64>()
            .map_err(|e| format!("invalid decimal i64 '{}': {}", s, e))
    }
}

fn checked_res(res: Option<i64>) -> Val {
    match res {
        Some(v) => val_obj(vec![("ok", Val::Bool(true)), ("value", Val::Int(v))]),
        None => val_obj(vec![("ok", Val::Bool(false)), ("value", Val::Int(0))]),
    }
}

fn intr_i64(x: &Val) -> Result<Val, String> {
    match x {
        Val::Int(n) => Ok(Val::Int(*n)),
        Val::Float(f) => {
            if f.is_finite() {
                Ok(Val::Int(*f as i64))
            } else {
                Err("i64: non-finite float".to_string())
            }
        }
        Val::Bool(b) => Ok(Val::Int(if *b { 1 } else { 0 })),
        Val::Str(s) => Ok(Val::Int(parse_i64_str(s)?)),
        _ => Err(format!("i64: unsupported value {:?}", x)),
    }
}

fn intr_i64_str(x: &Val) -> Result<Val, String> {
    Ok(Val::Str(x.as_i64()?.to_string()))
}

fn intr_i64_to_num(x: &Val) -> Result<Val, String> {
    Ok(Val::Int(x.as_i64()?))
}

fn intr_i64_checked_add(a: &Val, b: &Val) -> Result<Val, String> {
    Ok(checked_res(a.as_i64()?.checked_add(b.as_i64()?)))
}

fn intr_i64_checked_sub(a: &Val, b: &Val) -> Result<Val, String> {
    Ok(checked_res(a.as_i64()?.checked_sub(b.as_i64()?)))
}

fn intr_i64_checked_mul(a: &Val, b: &Val) -> Result<Val, String> {
    Ok(checked_res(a.as_i64()?.checked_mul(b.as_i64()?)))
}

fn intr_i64_checked_div(a: &Val, b: &Val) -> Result<Val, String> {
    Ok(checked_res(a.as_i64()?.checked_div(b.as_i64()?)))
}

fn intr_i64_checked_mod(a: &Val, b: &Val) -> Result<Val, String> {
    Ok(checked_res(a.as_i64()?.checked_rem(b.as_i64()?)))
}

fn intr_i64_parse(x: &Val) -> Result<Val, String> {
    let parsed = match x {
        Val::Int(n) => Some(*n),
        Val::Float(f) => {
            if f.is_finite() && f.fract() == 0.0 && *f >= -9223372036854775808.0 && *f < 9223372036854775808.0 {
                Some(*f as i64)
            } else {
                None
            }
        }
        Val::Str(s) => {
            let digits = s.strip_prefix('+').or_else(|| s.strip_prefix('-')).unwrap_or(s);
            if !digits.is_empty() && digits.bytes().all(|c| c.is_ascii_digit()) {
                s.strip_prefix('+').unwrap_or(s).parse::<i64>().ok()
            } else {
                None
            }
        }
        _ => None,
    };
    Ok(checked_res(parsed))
}

fn intr_i64_checked_neg(a: &Val) -> Result<Val, String> {
    Ok(checked_res(a.as_i64()?.checked_neg()))
}

fn intr_i64_wrap_add(a: &Val, b: &Val) -> Result<Val, String> {
    Ok(Val::Int(a.as_i64()?.wrapping_add(b.as_i64()?)))
}

fn intr_i64_wrap_sub(a: &Val, b: &Val) -> Result<Val, String> {
    Ok(Val::Int(a.as_i64()?.wrapping_sub(b.as_i64()?)))
}

fn intr_i64_wrap_mul(a: &Val, b: &Val) -> Result<Val, String> {
    Ok(Val::Int(a.as_i64()?.wrapping_mul(b.as_i64()?)))
}

fn intr_i64_wrap_div(a: &Val, b: &Val) -> Result<Val, String> {
    let av = a.as_i64()?;
    let bv = b.as_i64()?;
    if bv == 0 {
        return Err("i64_wrap_div: division by zero".to_string());
    }
    Ok(Val::Int(av.wrapping_div(bv)))
}

fn intr_i64_wrap_mod(a: &Val, b: &Val) -> Result<Val, String> {
    let av = a.as_i64()?;
    let bv = b.as_i64()?;
    if bv == 0 {
        return Err("i64_wrap_mod: division by zero".to_string());
    }
    Ok(Val::Int(av.wrapping_rem(bv)))
}

fn intr_i64_wrap_neg(a: &Val) -> Result<Val, String> {
    Ok(Val::Int(a.as_i64()?.wrapping_neg()))
}

fn intr_i64_and(a: &Val, b: &Val) -> Result<Val, String> {
    Ok(Val::Int(a.as_i64()? & b.as_i64()?))
}

fn intr_i64_or(a: &Val, b: &Val) -> Result<Val, String> {
    Ok(Val::Int(a.as_i64()? | b.as_i64()?))
}

fn intr_i64_xor(a: &Val, b: &Val) -> Result<Val, String> {
    Ok(Val::Int(a.as_i64()? ^ b.as_i64()?))
}

fn intr_i64_shl(a: &Val, s: &Val) -> Result<Val, String> {
    let av = a.as_i64()?;
    let sv = s.as_i64()?;
    Ok(Val::Int(av.wrapping_shl((sv as u32) & 63)))
}

fn intr_i64_shr(a: &Val, s: &Val) -> Result<Val, String> {
    let av = a.as_i64()?;
    let sv = s.as_i64()?;
    Ok(Val::Int(av >> ((sv as u32) & 63)))
}

fn intr_i64_ushr(a: &Val, s: &Val) -> Result<Val, String> {
    let av = a.as_i64()?;
    let sv = s.as_i64()?;
    Ok(Val::Int(((av as u64) >> ((sv as u32) & 63)) as i64))
}

fn intr_i64_eq(a: &Val, b: &Val) -> Result<Val, String> {
    Ok(Val::Bool(a.as_i64()? == b.as_i64()?))
}

fn intr_i64_lt(a: &Val, b: &Val) -> Result<Val, String> {
    Ok(Val::Bool(a.as_i64()? < b.as_i64()?))
}

fn intr_i64_lte(a: &Val, b: &Val) -> Result<Val, String> {
    Ok(Val::Bool(a.as_i64()? <= b.as_i64()?))
}

fn intr_i64_gt(a: &Val, b: &Val) -> Result<Val, String> {
    Ok(Val::Bool(a.as_i64()? > b.as_i64()?))
}

fn intr_i64_gte(a: &Val, b: &Val) -> Result<Val, String> {
    Ok(Val::Bool(a.as_i64()? >= b.as_i64()?))
}

// Byte buffer intrinsics

fn intr_bytes_new(len: &Val) -> Result<Val, String> {
    let n = len.as_i64()?;
    if n < 0 || n > 256 * 1024 * 1024 {
        return Err(format!("bytes_new: invalid length {}", n));
    }
    Ok(Val::new_bytes(vec![0u8; n as usize]))
}

fn intr_bytes_empty() -> Result<Val, String> {
    Ok(Val::new_bytes(Vec::new()))
}

fn intr_bytes_from_b64(s: &Val) -> Result<Val, String> {
    match s {
        Val::Str(text) => match base64_decode_strict(text) {
            Ok(data) => Ok(val_obj(vec![
                ("data", Val::new_bytes(data)),
                ("ok", Val::Bool(true)),
            ])),
            Err(()) => Ok(val_obj(vec![
                ("data", Val::new_bytes(Vec::new())),
                ("ok", Val::Bool(false)),
            ])),
        },
        _ => Ok(val_obj(vec![
            ("data", Val::new_bytes(Vec::new())),
            ("ok", Val::Bool(false)),
        ])),
    }
}

fn intr_bytes_to_b64(b: &Val) -> Result<Val, String> {
    let rc = b.as_bytes_rc()?;
    Ok(Val::Str(base64_encode(&rc.borrow())))
}

fn intr_bytes_len(b: &Val) -> Result<Val, String> {
    let rc = b.as_bytes_rc()?;
    Ok(Val::Int(rc.borrow().len() as i64))
}

fn intr_bytes_get(b: &Val, idx: &Val) -> Result<Val, String> {
    let rc = b.as_bytes_rc()?;
    let i = idx.as_i64()?;
    let buf = rc.borrow();
    if i < 0 || (i as usize) >= buf.len() {
        return Err(format!("bytes_get: index {} out of bounds (len {})", i, buf.len()));
    }
    Ok(Val::Int(buf[i as usize] as i64))
}

fn intr_bytes_set(b: &Val, idx: &Val, val: &Val) -> Result<Val, String> {
    let rc = b.as_bytes_rc()?;
    let i = idx.as_i64()?;
    let v = val.as_i64()?;
    let mut buf = rc.borrow_mut();
    if i < 0 || (i as usize) >= buf.len() {
        return Err(format!("bytes_set: index {} out of bounds (len {})", i, buf.len()));
    }
    buf[i as usize] = (v & 0xFF) as u8;
    Ok(Val::Null)
}

fn intr_bytes_push(b: &Val, val: &Val) -> Result<Val, String> {
    let rc = b.as_bytes_rc()?;
    let v = val.as_i64()?;
    rc.borrow_mut().push((v & 0xFF) as u8);
    Ok(Val::Null)
}

fn clamp_slice_bounds(len: usize, start: i64, end: i64) -> (usize, usize) {
    let l = len as i64;
    let s = start.clamp(0, l) as usize;
    let e = end.clamp(s as i64, l) as usize;
    (s, e)
}

fn intr_bytes_slice(b: &Val, start: &Val, end: &Val) -> Result<Val, String> {
    let rc = b.as_bytes_rc()?;
    let sv = start.as_i64()?;
    let ev = end.as_i64()?;
    let buf = rc.borrow();
    let (s, e) = clamp_slice_bounds(buf.len(), sv, ev);
    Ok(Val::new_bytes(buf[s..e].to_vec()))
}

fn intr_bytes_concat(a: &Val, b: &Val) -> Result<Val, String> {
    let rca = a.as_bytes_rc()?;
    let rcb = b.as_bytes_rc()?;
    let ba = rca.borrow();
    let bb = rcb.borrow();
    let mut out = Vec::with_capacity(ba.len() + bb.len());
    out.extend_from_slice(&ba);
    out.extend_from_slice(&bb);
    Ok(Val::new_bytes(out))
}

fn intr_bytes_ascii(b: &Val, start: &Val, end: &Val) -> Result<Val, String> {
    let rc = b.as_bytes_rc()?;
    let sv = start.as_i64()?;
    let ev = end.as_i64()?;
    let buf = rc.borrow();
    let (s, e) = clamp_slice_bounds(buf.len(), sv, ev);
    let mut out = String::with_capacity(e - s);
    for &byte in &buf[s..e] {
        out.push(byte as char);
    }
    Ok(Val::Str(out))
}

fn intr_bytes_u16_be(b: &Val, off: &Val) -> Result<Val, String> {
    let rc = b.as_bytes_rc()?;
    let o = off.as_i64()?;
    let buf = rc.borrow();
    if o < 0 || (o as usize) + 2 > buf.len() {
        return Err(format!("bytes_u16_be: offset {} out of bounds (len {})", o, buf.len()));
    }
    let u = o as usize;
    Ok(Val::Int(u16::from_be_bytes([buf[u], buf[u + 1]]) as i64))
}

fn intr_bytes_u32_be(b: &Val, off: &Val) -> Result<Val, String> {
    let rc = b.as_bytes_rc()?;
    let o = off.as_i64()?;
    let buf = rc.borrow();
    if o < 0 || (o as usize) + 4 > buf.len() {
        return Err(format!("bytes_u32_be: offset {} out of bounds (len {})", o, buf.len()));
    }
    let u = o as usize;
    Ok(Val::Int(u32::from_be_bytes([
        buf[u],
        buf[u + 1],
        buf[u + 2],
        buf[u + 3],
    ]) as i64))
}

fn intr_bytes_write_u32_be(b: &Val, off: &Val, val: &Val) -> Result<Val, String> {
    let rc = b.as_bytes_rc()?;
    let o = off.as_i64()?;
    let v = val.as_i64()?;
    let mut buf = rc.borrow_mut();
    if o < 0 || (o as usize) + 4 > buf.len() {
        return Err(format!(
            "bytes_write_u32_be: offset {} out of bounds (len {})",
            o,
            buf.len()
        ));
    }
    let u = o as usize;
    let bytes = (v as u32).to_be_bytes();
    buf[u..u + 4].copy_from_slice(&bytes);
    Ok(Val::Null)
}

fn intr_bytes_i64_be(b: &Val, off: &Val) -> Result<Val, String> {
    let rc = b.as_bytes_rc()?;
    let o = off.as_i64()?;
    let buf = rc.borrow();
    if o < 0 || (o as usize) + 8 > buf.len() {
        return Err(format!("bytes_i64_be: offset {} out of bounds (len {})", o, buf.len()));
    }
    let u = o as usize;
    let mut arr = [0u8; 8];
    arr.copy_from_slice(&buf[u..u + 8]);
    Ok(Val::Int(i64::from_be_bytes(arr)))
}

fn intr_bytes_i64_le(b: &Val, off: &Val) -> Result<Val, String> {
    let rc = b.as_bytes_rc()?;
    let o = off.as_i64()?;
    let buf = rc.borrow();
    if o < 0 || (o as usize) + 8 > buf.len() {
        return Err(format!("bytes_i64_le: offset {} out of bounds (len {})", o, buf.len()));
    }
    let u = o as usize;
    let mut arr = [0u8; 8];
    arr.copy_from_slice(&buf[u..u + 8]);
    Ok(Val::Int(i64::from_le_bytes(arr)))
}

fn intr_bytes_write_i64_le(b: &Val, off: &Val, val: &Val) -> Result<Val, String> {
    let rc = b.as_bytes_rc()?;
    let o = off.as_i64()?;
    let v = val.as_i64()?;
    let mut buf = rc.borrow_mut();
    if o < 0 || (o as usize) + 8 > buf.len() {
        return Err(format!(
            "bytes_write_i64_le: offset {} out of bounds (len {})",
            o,
            buf.len()
        ));
    }
    let u = o as usize;
    buf[u..u + 8].copy_from_slice(&v.to_le_bytes());
    Ok(Val::Null)
}

fn intr_crc32_ieee(b: &Val) -> Result<Val, String> {
    let rc = b.as_bytes_rc()?;
    let crc = compute_crc32_ieee(&rc.borrow());
    Ok(Val::Int(crc as i64))
}

// Value / collection intrinsics

fn intr_len(v: &Val) -> Result<Val, String> {
    match v {
        Val::Arr(rc) => Ok(Val::Int(rc.borrow().len() as i64)),
        Val::Bytes(rc) => Ok(Val::Int(rc.borrow().len() as i64)),
        Val::Str(s) => Ok(Val::Int(s.encode_utf16().count() as i64)),
        Val::Obj(rc) => Ok(Val::Int(rc.borrow().len() as i64)),
        _ => Err(format!("len: unsupported value {:?}", v)),
    }
}

fn intr_push(arr: &Val, v: &Val) -> Result<Val, String> {
    let rc = arr.as_arr_rc()?;
    let mut a = rc.borrow_mut();
    a.push(v.clone());
    Ok(Val::Int(a.len() as i64))
}

fn intr_pop(arr: &Val) -> Result<Val, String> {
    let rc = arr.as_arr_rc()?;
    Ok(rc.borrow_mut().pop().unwrap_or(Val::Null))
}

fn intr_has_key(obj: &Val, k: &Val) -> Result<Val, String> {
    match obj {
        Val::Obj(rc) => {
            let key = match k {
                Val::Str(s) => s.clone(),
                _ => k.to_display_string(),
            };
            Ok(Val::Bool(rc.borrow().contains_key(&key)))
        }
        _ => Ok(Val::Bool(false)),
    }
}

fn intr_keys(obj: &Val) -> Result<Val, String> {
    match obj {
        Val::Obj(rc) => {
            let list = rc.borrow().keys().map(|k| Val::Str(k.clone())).collect();
            Ok(Val::new_arr(list))
        }
        _ => Ok(Val::new_arr(Vec::new())),
    }
}

fn intr_delete_key(obj: &Val, k: &Val) -> Result<Val, String> {
    if let Val::Obj(rc) = obj {
        let key = match k {
            Val::Str(s) => s.clone(),
            _ => k.to_display_string(),
        };
        rc.borrow_mut().remove(&key);
    }
    Ok(Val::Null)
}

fn intr_clone(v: &Val) -> Result<Val, String> {
    Ok(v.deep_clone())
}

fn intr_is_int(v: &Val) -> Result<Val, String> {
    Ok(Val::Bool(matches!(v, Val::Int(_))))
}

fn intr_is_str(v: &Val) -> Result<Val, String> {
    Ok(Val::Bool(matches!(v, Val::Str(_))))
}

fn intr_is_obj(v: &Val) -> Result<Val, String> {
    Ok(Val::Bool(matches!(v, Val::Obj(_))))
}

fn intr_to_int(v: &Val) -> Result<Val, String> {
    intr_i64(v)
}

fn intr_str_len(s: &Val) -> Result<Val, String> {
    Ok(Val::Int(s.as_str()?.encode_utf16().count() as i64))
}

fn intr_wasm_load8_u(rt: &mut Runtime<'_>, addr: &Val) -> Result<Val, String> {
    let a = addr.as_i64()?;
    if a < 0 || a >= 65536 {
        return Err(format!("wasm_load8_u: out of bounds addr {}", a));
    }
    Ok(Val::Int(rt.wasm_memory[a as usize] as i64))
}

fn intr_wasm_store8(rt: &mut Runtime<'_>, addr: &Val, val: &Val) -> Result<Val, String> {
    let a = addr.as_i64()?;
    let v = val.as_i64()?;
    if a < 0 || a >= 65536 {
        return Err(format!("wasm_store8: out of bounds addr {}", a));
    }
    rt.wasm_memory[a as usize] = (v & 0xFF) as u8;
    Ok(Val::Int(0))
}

fn intr_wasm_load64(rt: &mut Runtime<'_>, addr: &Val) -> Result<Val, String> {
    let a = addr.as_i64()?;
    if a < 0 || a + 8 > 65536 {
        return Err(format!("wasm_load64: out of bounds addr {}", a));
    }
    let u = a as usize;
    let mut arr = [0u8; 8];
    arr.copy_from_slice(&rt.wasm_memory[u..u + 8]);
    Ok(Val::Int(i64::from_le_bytes(arr)))
}

fn intr_wasm_store64(rt: &mut Runtime<'_>, addr: &Val, val: &Val) -> Result<Val, String> {
    let a = addr.as_i64()?;
    let v = val.as_i64()?;
    if a < 0 || a + 8 > 65536 {
        return Err(format!("wasm_store64: out of bounds addr {}", a));
    }
    let u = a as usize;
    rt.wasm_memory[u..u + 8].copy_from_slice(&v.to_le_bytes());
    Ok(Val::Int(0))
}

fn extract_single_arg(params: &Val, name: &str) -> Val {
    match params {
        Val::Arr(rc) => rc.borrow().first().cloned().unwrap_or(Val::Null),
        Val::Obj(rc) => {
            if let Some(v) = rc.borrow().get(name) {
                v.clone()
            } else {
                params.clone()
            }
        }
        _ => params.clone(),
    }
}

fn extract_call_arg(params: &Val, idx: usize, name: &str) -> Val {
    match params {
        Val::Arr(rc) => rc.borrow().get(idx).cloned().unwrap_or(Val::Null),
        Val::Obj(rc) => rc.borrow().get(name).cloned().unwrap_or(Val::Null),
        _ => {
            if idx == 0 {
                params.clone()
            } else {
                Val::Null
            }
        }
    }
}

// ============================================================================
// islx-stdio/v1 RPC Runtime with Re-Entrant Call Dispatch
// ============================================================================

struct IoCtx<'a> {
    reader: BufReader<StdinLock<'a>>,
    writer: BufWriter<StdoutLock<'a>>,
}

impl<'a> IoCtx<'a> {
    fn send_frame(&mut self, frame: &Val) -> io::Result<()> {
        let line = frame.to_json_string();
        self.writer.write_all(line.as_bytes())?;
        self.writer.write_all(b"\n")?;
        self.writer.flush()
    }

    fn read_next_frame(&mut self) -> io::Result<Option<Val>> {
        let mut line = String::new();
        loop {
            line.clear();
            let n = self.reader.read_line(&mut line)?;
            if n == 0 {
                return Ok(None);
            }
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            match JsonParser::parse(trimmed) {
                Ok(v) => return Ok(Some(v)),
                Err(e) => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("invalid JSON frame: {e}"),
                    ));
                }
            }
        }
    }
}

struct Runtime<'a> {
    io_ctx: IoCtx<'a>,
    state: AppState,
    wasm_memory: Vec<u8>,
    current_call_id: i64,
    next_effect_id: i64,
    pending_effect_results: HashMap<(i64, i64), Val>,
}

impl<'a> Runtime<'a> {
    fn perform_effect(&mut self, effect: &str, args: Val) -> Result<Val, String> {
        let call_id = self.current_call_id;
        let effect_id = self.next_effect_id;
        self.next_effect_id += 1;

        let req = val_obj(vec![
            ("args", args),
            ("callId", Val::Int(call_id)),
            ("effect", Val::Str(effect.to_string())),
            ("effectId", Val::Int(effect_id)),
            ("type", Val::Str("effect".to_string())),
        ]);
        self.io_ctx
            .send_frame(&req)
            .map_err(|e| format!("effect send error: {}", e))?;

        if let Some(res) = self.pending_effect_results.remove(&(call_id, effect_id)) {
            return Ok(res);
        }

        loop {
            let frame = match self
                .io_ctx
                .read_next_frame()
                .map_err(|e| format!("effect read error: {}", e))?
            {
                Some(f) => f,
                None => {
                    return Err("stdin closed while awaiting effect_result".to_string());
                }
            };
            let ftype = frame
                .get_prop("type")
                .ok()
                .and_then(|v| match v {
                    Val::Str(s) => Some(s),
                    _ => None,
                })
                .unwrap_or_default();

            match ftype.as_str() {
                "call" => {
                    self.dispatch_call(&frame)
                        .map_err(|e| format!("re-entrant call io error: {}", e))?;
                }
                "effect_result" => {
                    let cid = frame
                        .get_prop("callId")
                        .ok()
                        .and_then(|v| v.as_i64().ok())
                        .unwrap_or(-1);
                    let eid = frame
                        .get_prop("effectId")
                        .ok()
                        .and_then(|v| v.as_i64().ok())
                        .unwrap_or(-1);
                    let res = frame.get_prop("result").unwrap_or(Val::Null);
                    if cid == call_id && eid == effect_id {
                        return Ok(res);
                    }
                    self.pending_effect_results.insert((cid, eid), res);
                }
                _ => {}
            }
        }
    }

    fn dispatch_call(&mut self, frame: &Val) -> io::Result<()> {
        let call_id = frame
            .get_prop("callId")
            .ok()
            .and_then(|v| v.as_i64().ok())
            .unwrap_or(0);
        let method = frame
            .get_prop("method")
            .ok()
            .and_then(|v| match v {
                Val::Str(s) => Some(s),
                _ => None,
            })
            .unwrap_or_default();
        let params = frame
            .get_prop("params")
            .unwrap_or_else(|_| Val::new_obj(BTreeMap::new()));

        let prev_call_id = self.current_call_id;
        self.current_call_id = call_id;

        let outcome: Result<Val, String> = match method.as_str() {
            "ping" => Ok(val_obj(vec![
                ("domain", Val::Str(ISLX_DOMAIN.to_string())),
                ("language", Val::Str("rust".to_string())),
                ("ok", Val::Bool(true)),
                ("protocol", Val::Str("islx-stdio/v1".to_string())),
            ])),
            "reset" => {
                self.pending_effect_results.clear();
                self.wasm_memory.fill(0);
                match AppState::new() {
                    Ok(fresh) => {
                        self.state = fresh;
                        if HAS_USER_RESET {
                            dispatch_method(self, "reset", params)
                        } else {
                            Ok(val_obj(vec![("ok", Val::Bool(true))]))
                        }
                    }
                    Err(e) => Err(e),
                }
            }
            _ => dispatch_method(self, method.as_str(), params),
        };

        self.current_call_id = prev_call_id;

        let reply = match outcome {
            Ok(result) => val_obj(vec![
                ("callId", Val::Int(call_id)),
                ("result", result),
                ("type", Val::Str("result".to_string())),
            ]),
            Err(err_msg) => val_obj(vec![
                ("callId", Val::Int(call_id)),
                ("error", Val::Str(err_msg)),
                ("type", Val::Str("error".to_string())),
            ]),
        };
        self.io_ctx.send_frame(&reply)
    }
}

fn main() {
    let stdin = io::stdin();
    let stdout = io::stdout();
    let initial_state = match AppState::new() {
        Ok(s) => s,
        Err(e) => {
            eprintln!("islx rust runtime init failed: {e}");
            std::process::exit(1);
        }
    };
    let mut rt = Runtime {
        io_ctx: IoCtx {
            reader: BufReader::new(stdin.lock()),
            writer: BufWriter::new(stdout.lock()),
        },
        state: initial_state,
        wasm_memory: vec![0u8; 65536],
        current_call_id: 0,
        next_effect_id: 1,
        pending_effect_results: HashMap::new(),
    };

    loop {
        match rt.io_ctx.read_next_frame() {
            Ok(Some(frame)) => {
                let ftype = frame
                    .get_prop("type")
                    .ok()
                    .and_then(|v| match v {
                        Val::Str(s) => Some(s),
                        _ => None,
                    })
                    .unwrap_or_default();
                if ftype == "call" {
                    if let Err(e) = rt.dispatch_call(&frame) {
                        eprintln!("islx rust runtime io error: {e}");
                        std::process::exit(1);
                    }
                }
            }
            Ok(None) => break,
            Err(e) => {
                let reply = val_obj(vec![
                    ("callId", Val::Int(0)),
                    ("error", Val::Str(format!("frame parse error: {e}"))),
                    ("type", Val::Str("error".to_string())),
                ]);
                let _ = rt.io_ctx.send_frame(&reply);
            }
        }
    }
}
