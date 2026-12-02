use std::collections::{BTreeMap, HashMap};
use std::io::{self, BufRead, BufReader, BufWriter, StdinLock, StdoutLock, Write};

// ============================================================================
// Minimal zero-dependency JSON parser & serializer (deterministic BTreeMap keys)
// ============================================================================

#[derive(Clone, Debug, PartialEq)]
enum Json {
    Null,
    Bool(bool),
    Int(i64),
    Float(f64),
    Str(String),
    Arr(Vec<Json>),
    Obj(BTreeMap<String, Json>),
}

impl Json {
    fn as_str(&self) -> Option<&str> {
        match self {
            Json::Str(s) => Some(s.as_str()),
            _ => None,
        }
    }

    fn as_i64(&self) -> Option<i64> {
        match self {
            Json::Int(n) => Some(*n),
            Json::Float(f)
                if f.fract() == 0.0 && *f >= i64::MIN as f64 && *f <= i64::MAX as f64 =>
            {
                Some(*f as i64)
            }
            _ => None,
        }
    }

    fn as_bool(&self) -> Option<bool> {
        match self {
            Json::Bool(b) => Some(*b),
            _ => None,
        }
    }

    fn as_obj(&self) -> Option<&BTreeMap<String, Json>> {
        match self {
            Json::Obj(m) => Some(m),
            _ => None,
        }
    }

    fn get(&self, key: &str) -> Option<&Json> {
        self.as_obj().and_then(|m| m.get(key))
    }

    fn to_json_string(&self) -> String {
        let mut out = String::new();
        self.write_to(&mut out);
        out
    }

    fn write_to(&self, out: &mut String) {
        match self {
            Json::Null => out.push_str("null"),
            Json::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
            Json::Int(n) => out.push_str(&n.to_string()),
            Json::Float(f) => {
                if f.is_finite() {
                    out.push_str(&f.to_string());
                } else {
                    out.push_str("null");
                }
            }
            Json::Str(s) => {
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
                            out.push_str(&format!("\\u{:04x}", c as u32));
                        }
                        c => out.push(c),
                    }
                }
                out.push('"');
            }
            Json::Arr(arr) => {
                out.push('[');
                for (i, item) in arr.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    item.write_to(out);
                }
                out.push(']');
            }
            Json::Obj(map) => {
                out.push('{');
                for (i, (k, v)) in map.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    Json::Str(k.clone()).write_to(out);
                    out.push(':');
                    v.write_to(out);
                }
                out.push('}');
            }
        }
    }
}

struct Parser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Parser<'a> {
    fn parse(input: &'a str) -> Result<Json, String> {
        let mut p = Parser {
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

    fn next(&mut self) -> Result<u8, String> {
        if self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            self.pos += 1;
            Ok(b)
        } else {
            Err("unexpected EOF".to_string())
        }
    }

    fn parse_value(&mut self) -> Result<Json, String> {
        self.skip_ws();
        match self.peek() {
            Some(b'n') => self.parse_null(),
            Some(b't') | Some(b'f') => self.parse_bool(),
            Some(b'"') => self.parse_string().map(Json::Str),
            Some(b'[') => self.parse_array(),
            Some(b'{') => self.parse_object(),
            Some(b'-') | Some(b'0'..=b'9') => self.parse_number(),
            Some(c) => Err(format!("unexpected char '{}' at {}", c as char, self.pos)),
            None => Err("unexpected EOF".to_string()),
        }
    }

    fn parse_null(&mut self) -> Result<Json, String> {
        if self.bytes[self.pos..].starts_with(b"null") {
            self.pos += 4;
            Ok(Json::Null)
        } else {
            Err("invalid null".to_string())
        }
    }

    fn parse_bool(&mut self) -> Result<Json, String> {
        if self.bytes[self.pos..].starts_with(b"true") {
            self.pos += 4;
            Ok(Json::Bool(true))
        } else if self.bytes[self.pos..].starts_with(b"false") {
            self.pos += 5;
            Ok(Json::Bool(false))
        } else {
            Err("invalid bool".to_string())
        }
    }

    fn parse_string(&mut self) -> Result<String, String> {
        if self.next()? != b'"' {
            return Err("expected '\"'".to_string());
        }
        let mut out = String::new();
        loop {
            let b = self.next()?;
            match b {
                b'"' => return Ok(out),
                b'\\' => {
                    let esc = self.next()?;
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
                                if self.pos + 1 < self.bytes.len()
                                    && self.bytes[self.pos] == b'\\'
                                    && self.bytes[self.pos + 1] == b'u'
                                {
                                    self.pos += 2;
                                    let low = self.parse_hex4()?;
                                    let cp = 0x10000
                                        + (((code as u32 - 0xD800) << 10) | (low as u32 - 0xDC00));
                                    if let Some(c) = char::from_u32(cp) {
                                        out.push(c);
                                    }
                                }
                            } else if let Some(c) = char::from_u32(code as u32) {
                                out.push(c);
                            }
                        }
                        _ => return Err("invalid escape".to_string()),
                    }
                }
                _ if b < 0x80 => out.push(b as char),
                _ => {
                    let start = self.pos - 1;
                    let width = if b & 0xE0 == 0xC0 {
                        2
                    } else if b & 0xF0 == 0xE0 {
                        3
                    } else if b & 0xF8 == 0xF0 {
                        4
                    } else {
                        return Err("invalid utf8".to_string());
                    };
                    if start + width > self.bytes.len() {
                        return Err("truncated utf8".to_string());
                    }
                    let s = std::str::from_utf8(&self.bytes[start..start + width])
                        .map_err(|e| e.to_string())?;
                    out.push_str(s);
                    self.pos = start + width;
                }
            }
        }
    }

    fn parse_hex4(&mut self) -> Result<u16, String> {
        if self.pos + 4 > self.bytes.len() {
            return Err("truncated unicode escape".to_string());
        }
        let s = std::str::from_utf8(&self.bytes[self.pos..self.pos + 4])
            .map_err(|e| e.to_string())?;
        self.pos += 4;
        u16::from_str_radix(s, 16).map_err(|e| e.to_string())
    }

    fn parse_number(&mut self) -> Result<Json, String> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        let mut is_float = false;
        while let Some(b) = self.peek() {
            match b {
                b'0'..=b'9' => self.pos += 1,
                b'.' | b'e' | b'E' | b'+' | b'-' => {
                    is_float = true;
                    self.pos += 1;
                }
                _ => break,
            }
        }
        let s = std::str::from_utf8(&self.bytes[start..self.pos]).map_err(|e| e.to_string())?;
        if !is_float {
            if let Ok(n) = s.parse::<i64>() {
                return Ok(Json::Int(n));
            }
        }
        s.parse::<f64>()
            .map(Json::Float)
            .map_err(|e| format!("invalid number '{}': {}", s, e))
    }

    fn parse_array(&mut self) -> Result<Json, String> {
        self.next()?;
        self.skip_ws();
        let mut items = Vec::new();
        if self.peek() == Some(b']') {
            self.next()?;
            return Ok(Json::Arr(items));
        }
        loop {
            items.push(self.parse_value()?);
            self.skip_ws();
            match self.next()? {
                b',' => continue,
                b']' => return Ok(Json::Arr(items)),
                c => return Err(format!("expected ',' or ']', got '{}'", c as char)),
            }
        }
    }

    fn parse_object(&mut self) -> Result<Json, String> {
        self.next()?;
        self.skip_ws();
        let mut map = BTreeMap::new();
        if self.peek() == Some(b'}') {
            self.next()?;
            return Ok(Json::Obj(map));
        }
        loop {
            self.skip_ws();
            let key = self.parse_string()?;
            self.skip_ws();
            if self.next()? != b':' {
                return Err("expected ':'".to_string());
            }
            let val = self.parse_value()?;
            map.insert(key, val);
            self.skip_ws();
            match self.next()? {
                b',' => continue,
                b'}' => return Ok(Json::Obj(map)),
                c => return Err(format!("expected ',' or '}}', got '{}'", c as char)),
            }
        }
    }
}

// ============================================================================
// Domain Model (Balances, Transfers, State Serialization)
// ============================================================================

#[derive(Clone, Debug)]
struct AccountBalance {
    available: i64,
    reserved: i64,
}

#[derive(Clone, Debug)]
struct Transfer {
    status: String,
    sender: String,
    recipient: String,
    amount: i64,
    provider_confirmed: bool,
}

#[derive(Clone, Debug)]
struct LedgerInstance {
    balances: BTreeMap<String, AccountBalance>,
    transfers: BTreeMap<String, Transfer>,
}

impl LedgerInstance {
    fn from_initial_json(val: Option<&Json>) -> Self {
        let mut balances = BTreeMap::new();
        if let Some(obj) = val.and_then(|v| v.as_obj()) {
            for (acct, bval) in obj {
                if let Some(n) = bval.as_i64() {
                    balances.insert(
                        acct.clone(),
                        AccountBalance {
                            available: n,
                            reserved: 0,
                        },
                    );
                } else if let Some(bobj) = bval.as_obj() {
                    let avail = bobj.get("available").and_then(|v| v.as_i64()).unwrap_or(0);
                    let res = bobj.get("reserved").and_then(|v| v.as_i64()).unwrap_or(0);
                    balances.insert(
                        acct.clone(),
                        AccountBalance {
                            available: avail,
                            reserved: res,
                        },
                    );
                }
            }
        } else {
            balances.insert(
                "alice".to_string(),
                AccountBalance {
                    available: 100,
                    reserved: 0,
                },
            );
            balances.insert(
                "bob".to_string(),
                AccountBalance {
                    available: 0,
                    reserved: 0,
                },
            );
            balances.insert(
                "carol".to_string(),
                AccountBalance {
                    available: 0,
                    reserved: 0,
                },
            );
        }
        LedgerInstance {
            balances,
            transfers: BTreeMap::new(),
        }
    }

    fn to_state_json(&self) -> Json {
        let mut b_map = BTreeMap::new();
        for (acct, bal) in &self.balances {
            let mut m = BTreeMap::new();
            m.insert("available".to_string(), Json::Int(bal.available));
            m.insert("reserved".to_string(), Json::Int(bal.reserved));
            b_map.insert(acct.clone(), Json::Obj(m));
        }

        let mut t_map = BTreeMap::new();
        for (key, t) in &self.transfers {
            let mut m = BTreeMap::new();
            m.insert("amount".to_string(), Json::Int(t.amount));
            m.insert(
                "providerConfirmed".to_string(),
                Json::Bool(t.provider_confirmed),
            );
            m.insert("recipient".to_string(), Json::Str(t.recipient.clone()));
            m.insert("sender".to_string(), Json::Str(t.sender.clone()));
            m.insert("status".to_string(), Json::Str(t.status.clone()));
            t_map.insert(key.clone(), Json::Obj(m));
        }

        let mut root = BTreeMap::new();
        root.insert("balances".to_string(), Json::Obj(b_map));
        root.insert("transfers".to_string(), Json::Obj(t_map));
        Json::Obj(root)
    }

    fn to_journal_json(&self) -> Json {
        let state = self.to_state_json();
        let mut map = match state {
            Json::Obj(m) => m,
            _ => BTreeMap::new(),
        };
        map.insert("kind".to_string(), Json::Str("rust-v1".to_string()));
        Json::Obj(map)
    }

    fn restore_from_journal(&mut self, data: &Json) {
        if let Some(b_obj) = data.get("balances").and_then(|v| v.as_obj()) {
            let mut next_balances = BTreeMap::new();
            for (acct, bval) in b_obj {
                let avail = bval.get("available").and_then(|v| v.as_i64()).unwrap_or(0);
                let res = bval.get("reserved").and_then(|v| v.as_i64()).unwrap_or(0);
                next_balances.insert(
                    acct.clone(),
                    AccountBalance {
                        available: avail,
                        reserved: res,
                    },
                );
            }
            self.balances = next_balances;
        }
        if let Some(t_obj) = data.get("transfers").and_then(|v| v.as_obj()) {
            let mut next_transfers = BTreeMap::new();
            for (key, tval) in t_obj {
                let status = tval
                    .get("status")
                    .and_then(|v| v.as_str())
                    .unwrap_or("reserved")
                    .to_string();
                let sender = tval
                    .get("sender")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string();
                let recipient = tval
                    .get("recipient")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string();
                let amount = tval.get("amount").and_then(|v| v.as_i64()).unwrap_or(0);
                let provider_confirmed = tval
                    .get("providerConfirmed")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                next_transfers.insert(
                    key.clone(),
                    Transfer {
                        status,
                        sender,
                        recipient,
                        amount,
                        provider_confirmed,
                    },
                );
            }
            self.transfers = next_transfers;
        }
    }
}

fn json_obj(pairs: Vec<(&str, Json)>) -> Json {
    let mut m = BTreeMap::new();
    for (k, v) in pairs {
        m.insert(k.to_string(), v);
    }
    Json::Obj(m)
}

fn rejected_resp(code: &str, key: &str) -> Json {
    json_obj(vec![
        ("ok", Json::Bool(false)),
        ("status", Json::Str("rejected".to_string())),
        ("code", Json::Str(code.to_string())),
        ("key", Json::Str(key.to_string())),
    ])
}

fn transfer_status_resp(ok: bool, status: &str, code: Option<&str>, key: &str, t: &Transfer) -> Json {
    let mut pairs = vec![
        ("ok", Json::Bool(ok)),
        ("status", Json::Str(status.to_string())),
        ("key", Json::Str(key.to_string())),
        ("sender", Json::Str(t.sender.clone())),
        ("recipient", Json::Str(t.recipient.clone())),
        ("amount", Json::Int(t.amount)),
    ];
    if let Some(c) = code {
        pairs.push(("code", Json::Str(c.to_string())));
    }
    json_obj(pairs)
}

// ============================================================================
// Re-entrant Bidirectional Stdio RPC Runtime
// ============================================================================

struct RpcRuntime<'a> {
    reader: BufReader<StdinLock<'a>>,
    writer: BufWriter<StdoutLock<'a>>,
    instances: HashMap<i64, LedgerInstance>,
    pending_effect_results: HashMap<i64, Json>,
}

impl<'a> RpcRuntime<'a> {
    fn write_json(&mut self, msg: &Json) {
        let _ = writeln!(self.writer, "{}", msg.to_json_string());
        let _ = self.writer.flush();
    }

    fn call_effect(&mut self, call_id: i64, effect: &str, args: Json) -> Result<Json, String> {
        let req = json_obj(vec![
            ("id", Json::Int(call_id)),
            ("type", Json::Str("effect".to_string())),
            ("effect", Json::Str(effect.to_string())),
            ("args", args),
        ]);
        self.write_json(&req);

        loop {
            if let Some(msg) = self.pending_effect_results.remove(&call_id) {
                return Self::unwrap_effect_result(msg);
            }

            let mut line = String::new();
            let n = self
                .reader
                .read_line(&mut line)
                .map_err(|e| format!("stdin read error: {}", e))?;
            if n == 0 {
                return Err("EOF while waiting for effect result".to_string());
            }
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let msg = Parser::parse(trimmed)?;
            let msg_type = msg.get("type").and_then(|v| v.as_str()).unwrap_or("");
            if msg_type == "effect_result" {
                let id = msg.get("id").and_then(|v| v.as_i64()).unwrap_or(0);
                if id == call_id {
                    return Self::unwrap_effect_result(msg);
                } else {
                    self.pending_effect_results.insert(id, msg);
                }
            } else if msg.get("op").is_some() {
                // Re-entrant operation (e.g. live webhook arriving while submit is in-flight!)
                self.dispatch_command(&msg);
            }
        }
    }

    fn unwrap_effect_result(msg: Json) -> Result<Json, String> {
        let ok = msg.get("ok").and_then(|v| v.as_bool()).unwrap_or(false);
        if ok {
            Ok(msg.get("value").cloned().unwrap_or(Json::Null))
        } else {
            let err = msg
                .get("error")
                .and_then(|v| v.as_str())
                .unwrap_or("effect error")
                .to_string();
            Err(err)
        }
    }

    fn persist_journal(&mut self, call_id: i64, instance_id: i64) -> Result<(), String> {
        let journal = {
            let inst = self
                .instances
                .get(&instance_id)
                .ok_or_else(|| "unknown instance".to_string())?;
            inst.to_journal_json()
        };
        let _ = self.call_effect(call_id, "writeJournal", Json::Arr(vec![journal]))?;
        Ok(())
    }

    fn settle_transfer(
        &mut self,
        call_id: i64,
        instance_id: i64,
        key: &str,
        resolution_status: &str,
        source: &str,
    ) -> Json {
        let snapshot_t = {
            let inst = match self.instances.get(&instance_id) {
                Some(i) => i,
                None => return rejected_resp("unknown-instance", key),
            };
            match inst.transfers.get(key) {
                Some(t) => t.clone(),
                None => return rejected_resp("unknown-transfer", key),
            }
        };

        if snapshot_t.status == "completed" {
            return transfer_status_resp(true, "completed", None, key, &snapshot_t);
        }
        if snapshot_t.status == "failed" {
            return transfer_status_resp(
                false,
                "failed",
                Some("provider-failed"),
                key,
                &snapshot_t,
            );
        }

        let settle_payload = json_obj(vec![
            ("status", Json::Str(resolution_status.to_string())),
            ("sender", Json::Str(snapshot_t.sender.clone())),
            ("recipient", Json::Str(snapshot_t.recipient.clone())),
            ("amount", Json::Int(snapshot_t.amount)),
            ("source", Json::Str(source.to_string())),
        ]);

        let settle_res = match self.call_effect(
            call_id,
            "settle",
            Json::Arr(vec![Json::Str(key.to_string()), settle_payload]),
        ) {
            Ok(v) => v,
            Err(e) => return rejected_resp(&e, key),
        };

        let latest_t = {
            let inst = match self.instances.get(&instance_id) {
                Some(i) => i,
                None => return rejected_resp("unknown-instance", key),
            };
            match inst.transfers.get(key) {
                Some(t) => t.clone(),
                None => return rejected_resp("unknown-transfer", key),
            }
        };

        if latest_t.status == "completed" {
            return transfer_status_resp(true, "completed", None, key, &latest_t);
        }
        if latest_t.status == "failed" {
            return transfer_status_resp(false, "failed", Some("provider-failed"), key, &latest_t);
        }

        let res_ok = settle_res.get("ok").and_then(|v| v.as_bool()).unwrap_or(false);
        let res_status = settle_res.get("status").and_then(|v| v.as_str()).unwrap_or("");
        if !res_ok || res_status == "crashed" {
            let code = settle_res
                .get("code")
                .and_then(|v| v.as_str())
                .unwrap_or("crash-before-settlement");
            return json_obj(vec![
                ("ok", Json::Bool(false)),
                ("status", Json::Str("crashed".to_string())),
                ("code", Json::Str(code.to_string())),
                ("key", Json::Str(key.to_string())),
            ]);
        }

        let updated_t = {
            let inst = self.instances.get_mut(&instance_id).unwrap();
            if resolution_status == "completed" {
                if let Some(sb) = inst.balances.get_mut(&latest_t.sender) {
                    sb.reserved -= latest_t.amount;
                }
                if let Some(rb) = inst.balances.get_mut(&latest_t.recipient) {
                    rb.available += latest_t.amount;
                }
                let tr = inst.transfers.get_mut(key).unwrap();
                tr.status = "completed".to_string();
                tr.provider_confirmed = true;
                tr.clone()
            } else {
                if let Some(sb) = inst.balances.get_mut(&latest_t.sender) {
                    sb.reserved -= latest_t.amount;
                    sb.available += latest_t.amount;
                }
                let tr = inst.transfers.get_mut(key).unwrap();
                tr.status = "failed".to_string();
                tr.provider_confirmed = false;
                tr.clone()
            }
        };

        let _ = self.persist_journal(call_id, instance_id);

        if resolution_status == "completed" {
            transfer_status_resp(true, "completed", None, key, &updated_t)
        } else {
            transfer_status_resp(false, "failed", Some("provider-failed"), key, &updated_t)
        }
    }

    fn submit_and_resolve(&mut self, call_id: i64, instance_id: i64, key: &str) -> Json {
        let snapshot_t = {
            let inst = match self.instances.get(&instance_id) {
                Some(i) => i,
                None => return rejected_resp("unknown-instance", key),
            };
            match inst.transfers.get(key) {
                Some(t) => t.clone(),
                None => return rejected_resp("unknown-transfer", key),
            }
        };

        if snapshot_t.status == "completed" {
            return transfer_status_resp(true, "completed", None, key, &snapshot_t);
        }
        if snapshot_t.status == "failed" {
            return transfer_status_resp(
                false,
                "failed",
                Some("provider-failed"),
                key,
                &snapshot_t,
            );
        }
        if snapshot_t.status == "confirmed" {
            return self.settle_transfer(call_id, instance_id, key, "completed", "recovery");
        }

        let submit_payload = json_obj(vec![
            ("sender", Json::Str(snapshot_t.sender.clone())),
            ("recipient", Json::Str(snapshot_t.recipient.clone())),
            ("amount", Json::Int(snapshot_t.amount)),
        ]);

        let submit_res = match self.call_effect(
            call_id,
            "submit",
            Json::Arr(vec![Json::Str(key.to_string()), submit_payload]),
        ) {
            Ok(v) => v,
            Err(e) => return rejected_resp(&e, key),
        };

        // Re-check state in case a re-entrant webhook settled/failed while submit was in flight.
        let latest_t = {
            let inst = match self.instances.get(&instance_id) {
                Some(i) => i,
                None => return rejected_resp("unknown-instance", key),
            };
            match inst.transfers.get(key) {
                Some(t) => t.clone(),
                None => return rejected_resp("unknown-transfer", key),
            }
        };

        if latest_t.status == "completed" {
            return transfer_status_resp(true, "completed", None, key, &latest_t);
        }
        if latest_t.status == "failed" {
            return transfer_status_resp(false, "failed", Some("provider-failed"), key, &latest_t);
        }
        if latest_t.status == "confirmed" {
            return self.settle_transfer(call_id, instance_id, key, "completed", "webhook");
        }

        let sub_ok = submit_res.get("ok").and_then(|v| v.as_bool()).unwrap_or(false);
        let sub_status = submit_res.get("status").and_then(|v| v.as_str()).unwrap_or("");

        if sub_ok && sub_status == "confirmed" {
            if let Some(inst) = self.instances.get_mut(&instance_id) {
                if let Some(tr) = inst.transfers.get_mut(key) {
                    tr.status = "confirmed".to_string();
                    tr.provider_confirmed = true;
                }
            }
            let _ = self.persist_journal(call_id, instance_id);
            return self.settle_transfer(call_id, instance_id, key, "completed", "submit");
        }

        if sub_status == "failed" {
            return self.settle_transfer(call_id, instance_id, key, "failed", "submit");
        }

        let updated_t = {
            let inst = self.instances.get_mut(&instance_id).unwrap();
            let tr = inst.transfers.get_mut(key).unwrap();
            tr.status = "unknown".to_string();
            tr.clone()
        };
        let _ = self.persist_journal(call_id, instance_id);
        transfer_status_resp(
            false,
            "pending",
            Some("provider-unknown"),
            key,
            &updated_t,
        )
    }

    fn handle_transfer(&mut self, call_id: i64, instance_id: i64, req: &Json) -> Json {
        let key = match req.get("key").and_then(|v| v.as_str()) {
            Some(k) if !k.is_empty() => k.to_string(),
            _ => return rejected_resp("invalid", ""),
        };

        let actor = req.get("actor").and_then(|v| v.as_str()).unwrap_or("");
        let sender = req.get("sender").and_then(|v| v.as_str()).unwrap_or("");
        let reviewed_recipient = req
            .get("reviewedRecipient")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        let requested_recipient = req.get("requestedRecipient").and_then(|v| v.as_str());
        let amount = req.get("amount").and_then(|v| v.as_i64());

        if actor != sender {
            return rejected_resp("unauthorized", &key);
        }

        if let Some(req_rec) = requested_recipient {
            if !req_rec.is_empty() && req_rec != reviewed_recipient {
                return rejected_resp("recipient-mismatch", &key);
            }
        }

        let amt = match amount {
            Some(a) if a > 0 => a,
            _ => return rejected_resp("invalid", &key),
        };

        let (sender_exists, recipient_exists, existing_opt, sender_avail) = {
            let inst = match self.instances.get(&instance_id) {
                Some(i) => i,
                None => return rejected_resp("unknown-instance", &key),
            };
            let se = inst.balances.contains_key(sender);
            let re = inst.balances.contains_key(reviewed_recipient);
            let ex = inst.transfers.get(&key).cloned();
            let av = inst.balances.get(sender).map(|b| b.available).unwrap_or(0);
            (se, re, ex, av)
        };

        if !sender_exists || !recipient_exists || sender == reviewed_recipient {
            return rejected_resp("invalid", &key);
        }

        if let Some(existing) = existing_opt {
            if existing.sender != sender
                || existing.recipient != reviewed_recipient
                || existing.amount != amt
            {
                return rejected_resp("key-conflict", &key);
            }
            if existing.status == "completed" {
                return transfer_status_resp(true, "completed", None, &key, &existing);
            }
            if existing.status == "failed" {
                return transfer_status_resp(
                    false,
                    "failed",
                    Some("provider-failed"),
                    &key,
                    &existing,
                );
            }
            if existing.status == "confirmed" {
                return self.settle_transfer(call_id, instance_id, &key, "completed", "retry");
            }
            if existing.status == "unknown" {
                let lookup_res = match self.call_effect(
                    call_id,
                    "lookup",
                    Json::Arr(vec![Json::Str(key.clone())]),
                ) {
                    Ok(v) => v,
                    Err(e) => return rejected_resp(&e, &key),
                };

                let latest = {
                    let inst = self.instances.get(&instance_id).unwrap();
                    inst.transfers.get(&key).unwrap().clone()
                };
                if latest.status == "completed" {
                    return transfer_status_resp(true, "completed", None, &key, &latest);
                }
                if latest.status == "failed" {
                    return transfer_status_resp(
                        false,
                        "failed",
                        Some("provider-failed"),
                        &key,
                        &latest,
                    );
                }
                if latest.status == "confirmed" {
                    return self.settle_transfer(
                        call_id,
                        instance_id,
                        &key,
                        "completed",
                        "webhook",
                    );
                }

                let lk_ok = lookup_res
                    .get("ok")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                let lk_status = lookup_res
                    .get("status")
                    .and_then(|v| v.as_str())
                    .unwrap_or("");

                if !lk_ok || lk_status == "timeout" {
                    let _ = self.persist_journal(call_id, instance_id);
                    return transfer_status_resp(
                        false,
                        "pending",
                        Some("lookup-timeout"),
                        &key,
                        &latest,
                    );
                }
                if lk_status == "confirmed" {
                    if let Some(inst) = self.instances.get_mut(&instance_id) {
                        if let Some(tr) = inst.transfers.get_mut(&key) {
                            tr.status = "confirmed".to_string();
                            tr.provider_confirmed = true;
                        }
                    }
                    let _ = self.persist_journal(call_id, instance_id);
                    return self.settle_transfer(
                        call_id,
                        instance_id,
                        &key,
                        "completed",
                        "lookup",
                    );
                }
                if lk_status == "failed" {
                    return self.settle_transfer(call_id, instance_id, &key, "failed", "lookup");
                }

                // not_found -> safe to retry submit
                if let Some(inst) = self.instances.get_mut(&instance_id) {
                    if let Some(tr) = inst.transfers.get_mut(&key) {
                        tr.status = "reserved".to_string();
                    }
                }
                let _ = self.persist_journal(call_id, instance_id);
                return self.submit_and_resolve(call_id, instance_id, &key);
            }

            // existing.status == "reserved"
            return self.submit_and_resolve(call_id, instance_id, &key);
        }

        if sender_avail < amt {
            return rejected_resp("insufficient-funds", &key);
        }

        let reserve_arg = json_obj(vec![
            ("key", Json::Str(key.clone())),
            ("actor", Json::Str(actor.to_string())),
            ("sender", Json::Str(sender.to_string())),
            ("recipient", Json::Str(reviewed_recipient.to_string())),
            (
                "reviewedRecipient",
                Json::Str(reviewed_recipient.to_string()),
            ),
            (
                "requestedRecipient",
                Json::Str(requested_recipient.unwrap_or(reviewed_recipient).to_string()),
            ),
            ("amount", Json::Int(amt)),
        ]);

        let reserve_res = match self.call_effect(call_id, "reserve", Json::Arr(vec![reserve_arg]))
        {
            Ok(v) => v,
            Err(e) => return rejected_resp(&e, &key),
        };

        let r_ok = reserve_res
            .get("ok")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        if !r_ok {
            let code = reserve_res
                .get("code")
                .and_then(|v| v.as_str())
                .unwrap_or("insufficient-funds");
            return rejected_resp(code, &key);
        }

        let already_created = {
            let inst = self.instances.get(&instance_id).unwrap();
            inst.transfers.contains_key(&key)
        };
        if already_created {
            return self.handle_transfer(call_id, instance_id, req);
        }

        {
            let inst = self.instances.get_mut(&instance_id).unwrap();
            if let Some(sb) = inst.balances.get_mut(sender) {
                sb.available -= amt;
                sb.reserved += amt;
            }
            inst.transfers.insert(
                key.clone(),
                Transfer {
                    status: "reserved".to_string(),
                    sender: sender.to_string(),
                    recipient: reviewed_recipient.to_string(),
                    amount: amt,
                    provider_confirmed: false,
                },
            );
        }
        let _ = self.persist_journal(call_id, instance_id);

        self.submit_and_resolve(call_id, instance_id, &key)
    }

    fn handle_webhook(&mut self, call_id: i64, instance_id: i64, event: &Json) -> Json {
        let key = match event.get("key").and_then(|v| v.as_str()) {
            Some(k) => k.to_string(),
            None => return rejected_resp("invalid", ""),
        };

        let t_opt = {
            let inst = match self.instances.get(&instance_id) {
                Some(i) => i,
                None => return rejected_resp("unknown-instance", &key),
            };
            inst.transfers.get(&key).cloned()
        };

        let t = match t_opt {
            Some(tr) => tr,
            None => {
                return json_obj(vec![
                    ("ok", Json::Bool(true)),
                    ("status", Json::Str("ignored".to_string())),
                    ("key", Json::Str(key)),
                    ("ignored", Json::Bool(true)),
                    ("code", Json::Str("unknown-transfer".to_string())),
                ])
            }
        };

        if let Some(rec) = event.get("recipient").and_then(|v| v.as_str()) {
            if rec != t.recipient {
                return rejected_resp("webhook-payload-mismatch", &key);
            }
        }
        if let Some(amt) = event.get("amount").and_then(|v| v.as_i64()) {
            if amt != t.amount {
                return rejected_resp("webhook-payload-mismatch", &key);
            }
        }

        if t.status == "completed" {
            return json_obj(vec![
                ("ok", Json::Bool(true)),
                ("status", Json::Str("completed".to_string())),
                ("key", Json::Str(key)),
                ("ignored", Json::Bool(true)),
                ("duplicate", Json::Bool(true)),
            ]);
        }

        if t.status == "failed" {
            return json_obj(vec![
                ("ok", Json::Bool(true)),
                ("status", Json::Str("failed".to_string())),
                ("key", Json::Str(key)),
                ("ignored", Json::Bool(true)),
                ("duplicate", Json::Bool(true)),
            ]);
        }

        let provider_status = event
            .get("providerStatus")
            .and_then(|v| v.as_str())
            .unwrap_or("");

        if provider_status == "confirmed" {
            if let Some(inst) = self.instances.get_mut(&instance_id) {
                if let Some(tr) = inst.transfers.get_mut(&key) {
                    tr.status = "confirmed".to_string();
                    tr.provider_confirmed = true;
                }
            }
            let _ = self.persist_journal(call_id, instance_id);
            let res = self.settle_transfer(call_id, instance_id, &key, "completed", "webhook");
            if res.get("status").and_then(|v| v.as_str()) == Some("crashed") {
                return res;
            }
            return json_obj(vec![
                ("ok", Json::Bool(true)),
                ("status", Json::Str("completed".to_string())),
                ("key", Json::Str(key)),
            ]);
        }

        if provider_status == "failed" {
            if t.status == "confirmed" && t.provider_confirmed {
                return json_obj(vec![
                    ("ok", Json::Bool(true)),
                    ("status", Json::Str("ignored".to_string())),
                    ("key", Json::Str(key)),
                    ("ignored", Json::Bool(true)),
                    ("code", Json::Str("already-confirmed".to_string())),
                ]);
            }
            let res = self.settle_transfer(call_id, instance_id, &key, "failed", "webhook");
            if res.get("status").and_then(|v| v.as_str()) == Some("crashed") {
                return res;
            }
            return json_obj(vec![
                ("ok", Json::Bool(true)),
                ("status", Json::Str("failed".to_string())),
                ("key", Json::Str(key)),
            ]);
        }

        rejected_resp("invalid-provider-status", &key)
    }

    fn handle_recover(&mut self, call_id: i64, instance_id: i64) -> Json {
        match self.call_effect(call_id, "readJournal", Json::Arr(vec![])) {
            Ok(data) => {
                if data != Json::Null {
                    if let Some(inst) = self.instances.get_mut(&instance_id) {
                        inst.restore_from_journal(&data);
                    }
                }
                json_obj(vec![("ok", Json::Bool(true))])
            }
            Err(e) => json_obj(vec![
                ("ok", Json::Bool(false)),
                ("error", Json::Str(e)),
            ]),
        }
    }

    fn dispatch_command(&mut self, cmd: &Json) {
        let id = cmd.get("id").and_then(|v| v.as_i64()).unwrap_or(0);
        let op = cmd.get("op").and_then(|v| v.as_str()).unwrap_or("");
        let instance_id = cmd.get("instanceId").and_then(|v| v.as_i64()).unwrap_or(1);

        let result = match op {
            "create" | "reset" => {
                let inst = LedgerInstance::from_initial_json(cmd.get("initialBalances"));
                self.instances.insert(instance_id, inst);
                json_obj(vec![("ok", Json::Bool(true))])
            }
            "destroy" => {
                self.instances.remove(&instance_id);
                json_obj(vec![("ok", Json::Bool(true))])
            }
            "transfer" => {
                let req = cmd.get("req").cloned().unwrap_or(Json::Null);
                self.handle_transfer(id, instance_id, &req)
            }
            "onWebhook" => {
                let ev = cmd.get("event").cloned().unwrap_or(Json::Null);
                self.handle_webhook(id, instance_id, &ev)
            }
            "recover" => self.handle_recover(id, instance_id),
            "inspectState" => match self.instances.get(&instance_id) {
                Some(inst) => inst.to_state_json(),
                None => json_obj(vec![
                    ("balances", Json::Obj(BTreeMap::new())),
                    ("transfers", Json::Obj(BTreeMap::new())),
                ]),
            },
            _ => json_obj(vec![
                ("ok", Json::Bool(false)),
                ("error", Json::Str(format!("unknown op: {}", op))),
            ]),
        };

        let resp = json_obj(vec![
            ("id", Json::Int(id)),
            ("type", Json::Str("response".to_string())),
            ("ok", Json::Bool(true)),
            ("result", result),
        ]);
        self.write_json(&resp);
    }

    fn run(&mut self) {
        loop {
            let mut line = String::new();
            match self.reader.read_line(&mut line) {
                Ok(0) | Err(_) => break,
                Ok(_) => {
                    let trimmed = line.trim();
                    if trimmed.is_empty() {
                        continue;
                    }
                    if let Ok(cmd) = Parser::parse(trimmed) {
                        self.dispatch_command(&cmd);
                    }
                }
            }
        }
    }
}

fn main() {
    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut rt = RpcRuntime {
        reader: BufReader::new(stdin.lock()),
        writer: BufWriter::new(stdout.lock()),
        instances: HashMap::new(),
        pending_effect_results: HashMap::new(),
    };
    rt.run();
}
