/**
 * Declarative HTTP/1.1 + SQLite WAL + ISLX Law Constitution Compiler
 * (`packages/crux-engine/src/http-constitution-codegen.mjs`).
 *
 * Domain-independent, zero-LLM-token compiler (`compileDeclarativeHttpConstitution`) taking
 * a compact declarative JSON constitution (`islx.declarative-http-constitution/v1`) and
 * deterministically emitting BOTH:
 *   1. Standalone **Python 3** `ThreadingHTTPServer` + `sqlite3` WAL server source
 *      (linking `@islx/codegen-targets` Python kernels; `0` hand-authored `.py` files).
 *   2. Standalone **Native Rust** `std::net::TcpListener` HTTP/1.1 + SQLite WAL + pure-Rust
 *      FIPS 180-4 SHA-256 server source (linking `@islx/codegen-rust` Rust kernels; `0` external
 *      crates, `0` hand-authored `.rs` files).
 */

import { emitRustSource } from '../../codegen-rust/index.mjs';
import { emitPythonSource } from '../../codegen-targets/index.mjs';

export const HTTP_CONSTITUTION_SCHEMA = 'islx.declarative-http-constitution/v1';

const SAFE_IDENT_RE = /^[A-Za-z_][A-Za-z0-9_]*$/;
const SAFE_PATH_RE = /^\/[A-Za-z0-9_./-]*$/;

function assertIdent(val, label) {
  if (typeof val !== 'string' || !SAFE_IDENT_RE.test(val)) {
    throw new Error(`Invalid identifier for ${label}: ${JSON.stringify(val)}`);
  }
  return val;
}

function assertRoutePath(val, label) {
  if (typeof val !== 'string' || !SAFE_PATH_RE.test(val)) {
    throw new Error(`Invalid HTTP route path for ${label}: ${JSON.stringify(val)}`);
  }
  return val;
}

function litStr(val) {
  const s = String(val ?? '');
  let out = '"';
  for (let i = 0; i < s.length; i++) {
    const ch = s[i];
    const code = s.charCodeAt(i);
    if (ch === '\\') out += '\\\\';
    else if (ch === '"') out += '\\"';
    else if (ch === '\n') out += '\\n';
    else if (ch === '\r') out += '\\r';
    else if (ch === '\t') out += '\\t';
    else if (code < 0x20 || code === 0x7f) out += `\\u{${code.toString(16)}}`;
    else out += ch;
  }
  return `${out}"`;
}

function pyLitStr(val) {
  return JSON.stringify(String(val ?? ''));
}

export function validateHttpConstitutionManifest(manifest) {
  if (!manifest || typeof manifest !== 'object') {
    throw new Error('HTTP constitution manifest must be a non-null JSON object.');
  }
  if (manifest.schema !== HTTP_CONSTITUTION_SCHEMA) {
    throw new Error(
      `Unsupported HTTP constitution schema "${manifest.schema}"; expected "${HTTP_CONSTITUTION_SCHEMA}".`,
    );
  }
  if (!manifest.serviceName || typeof manifest.serviceName !== 'string') {
    throw new Error('HTTP constitution manifest requires a string "serviceName".');
  }
  if (!manifest.tables || typeof manifest.tables !== 'object' || Object.keys(manifest.tables).length === 0) {
    throw new Error('HTTP constitution manifest requires at least one SQLite table in "tables".');
  }
  for (const [tName, cols] of Object.entries(manifest.tables)) {
    assertIdent(tName, 'table name');
    if (!Array.isArray(cols) || cols.length === 0) {
      throw new Error(`Table "${tName}" must declare a non-empty array of SQLite column clauses.`);
    }
  }
  if (!Array.isArray(manifest.routes) || manifest.routes.length === 0) {
    throw new Error('HTTP constitution manifest requires a non-empty "routes" array.');
  }
  for (let i = 0; i < manifest.routes.length; i++) {
    const r = manifest.routes[i];
    if (!r || typeof r !== 'object') throw new Error(`Route[${i}] must be an object.`);
    if (r.method !== 'GET' && r.method !== 'POST') {
      throw new Error(`Route[${i}] unsupported HTTP method "${r.method}" (expected GET or POST).`);
    }
    assertRoutePath(r.path, `routes[${i}].path`);
    if (!r.kind || typeof r.kind !== 'string') {
      throw new Error(`Route[${i}] missing "kind".`);
    }
  }
  return true;
}

function buildDdlString(tables) {
  const stmts = ['PRAGMA foreign_keys = ON;'];
  for (const [tName, cols] of Object.entries(tables)) {
    assertIdent(tName, 'table');
    stmts.push(`CREATE TABLE IF NOT EXISTS ${tName} (\n${cols.map((c) => `  ${String(c).trim()}`).join(',\n')}\n);`);
  }
  return stmts.join('\n');
}

// ============================================================================
// 1. Python 3 HTTP/1.1 + SQLite WAL Code Generator
// ============================================================================

function emitPythonRouteBranch(route, idx, manifest) {
  const condPrefix = idx === 0 ? 'if' : 'elif';
  const laws = manifest.lawBindings || {};
  const header = `        ${condPrefix} method == ${pyLitStr(route.method)} and path == ${pyLitStr(route.path)}:`;

  switch (route.kind) {
    case 'health':
      return `${header}
            return 200, {"ok": True, "implGeneration": cfg["impl_id"], "version": cfg["version"]}`;

    case 'account_create': {
      const tbl = assertIdent(route.table || 'accounts', 'account_create.table');
      return `${header}
            acc_id = body.get("accountId")
            if not isinstance(acc_id, str) or not acc_id or len(acc_id) > 256 or "\\x00" in acc_id:
                return 400, {"ok": False, "errorCode": "INVALID_INPUT"}
            init_dep = _req_int(body, "initialDepositCents", 0)
            if init_dep < 0:
                return 400, {"ok": False, "errorCode": "INVALID_DEPOSIT"}
            plan_code = _req_int(body, "planCode", 0)
            status_act = _req_int(body, "statusActive", 1)
            grace_sec = _req_int(body, "graceExpiresSec", 0)
            extra_seats = _req_int(body, "extraSeats", 0)
            admin_ov = _req_int(body, "adminOverride", -1)
            with db_lock:
                cur = conn.execute("SELECT 1 FROM ${tbl} WHERE account_id = ?", (acc_id,))
                if cur.fetchone() is not None:
                    return 409, {"ok": False, "errorCode": "ACCOUNT_EXISTS"}
                conn.execute(
                    "INSERT INTO ${tbl}(account_id, banned_at_sec, plan_code, status_active, grace_expires_sec, extra_seats, admin_override, wallet_cents, held_escrow_cents, settled_revenue_cents, total_deposited_cents) VALUES (?, 0, ?, ?, ?, ?, ?, ?, 0, 0, ?)",
                    (acc_id, plan_code, status_act, grace_sec, extra_seats, admin_ov, init_dep, init_dep),
                )
                conn.commit()
            return 201, {"ok": True, "accountId": acc_id, "walletCents": init_dep}`;
    }

    case 'token_create': {
      const aTbl = assertIdent(route.accountsTable || 'accounts', 'token_create.accountsTable');
      const tTbl = assertIdent(route.tokensTable || 'api_tokens', 'token_create.tokensTable');
      return `${header}
            tok_id = body.get("tokenId")
            acc_id = body.get("accountId")
            if not isinstance(tok_id, str) or not tok_id or len(tok_id) > 256 or "\\x00" in tok_id or not isinstance(acc_id, str) or not acc_id or len(acc_id) > 256 or "\\x00" in acc_id:
                return 400, {"ok": False, "errorCode": "INVALID_INPUT"}
            role_rank = _req_int(body, "roleRank", 0)
            caller_scope = _req_int(body, "callerHasScope", 0)
            exp_sec = _req_int(body, "expiresAtSec", 0)
            with db_lock:
                if conn.execute("SELECT 1 FROM ${aTbl} WHERE account_id = ?", (acc_id,)).fetchone() is None:
                    return 404, {"ok": False, "errorCode": "ACCOUNT_NOT_FOUND"}
                if conn.execute("SELECT 1 FROM ${tTbl} WHERE token_id = ?", (tok_id,)).fetchone() is not None:
                    return 409, {"ok": False, "errorCode": "TOKEN_EXISTS"}
                conn.execute(
                    "INSERT INTO ${tTbl}(token_id, account_id, role_rank, caller_has_scope, revoked_at_sec, expires_at_sec) VALUES (?, ?, ?, ?, 0, ?)",
                    (tok_id, acc_id, role_rank, caller_scope, exp_sec),
                )
                conn.commit()
            return 201, {"ok": True, "tokenId": tok_id}`;
    }

    case 'record_update': {
      const tbl = assertIdent(route.table, 'record_update.table');
      const idCol = assertIdent(route.idColumn, 'record_update.idColumn');
      const valCol = assertIdent(route.valueColumn, 'record_update.valueColumn');
      const idKey = String(route.idBodyKey);
      const valKey = String(route.valueBodyKey);
      const nfErr = String(route.notFoundError || 'NOT_FOUND');
      return `${header}
            rec_id = body.get(${pyLitStr(idKey)})
            if not isinstance(rec_id, str) or not rec_id:
                return 400, {"ok": False, "errorCode": "INVALID_INPUT"}
            new_val = _req_int(body, ${pyLitStr(valKey)}, 0)
            with db_lock:
                if conn.execute("SELECT 1 FROM ${tbl} WHERE ${idCol} = ?", (rec_id,)).fetchone() is None:
                    return 404, {"ok": False, "errorCode": ${pyLitStr(nfErr)}}
                conn.execute("UPDATE ${tbl} SET ${valCol} = ? WHERE ${idCol} = ?", (new_val, rec_id))
                conn.commit()
            return 200, {"ok": True, ${pyLitStr(idKey)}: rec_id, ${pyLitStr(valKey)}: new_val}`;
    }

    case 'auth_check': {
      const aTbl = assertIdent(route.accountsTable || 'accounts', 'auth_check.accountsTable');
      const tTbl = assertIdent(route.tokensTable || 'api_tokens', 'auth_check.tokensTable');
      const liveFn = assertIdent(route.livenessLaw || laws.liveness || 'evaluate_credential_liveness', 'livenessLaw');
      const permFn = assertIdent(route.permissionLaw || laws.permission || 'evaluate_rbac_permission', 'permissionLaw');
      return `${header}
            tok_id = body.get("tokenId")
            target_acc = body.get("targetAccountId")
            req_rank = _req_int(body, "requiredRank", 0)
            now_sec = _req_int(body, "nowSec", 1)
            with db_lock:
                t_row = conn.execute("SELECT token_id, account_id, role_rank, caller_has_scope, revoked_at_sec, expires_at_sec FROM ${tTbl} WHERE token_id = ?", (tok_id,)).fetchone()
                if t_row is None:
                    return 404, {"ok": False, "errorCode": "TOKEN_NOT_FOUND"}
                a_row = conn.execute("SELECT account_id, banned_at_sec FROM ${aTbl} WHERE account_id = ?", (t_row[1],)).fetchone()
                if a_row is None:
                    return 404, {"ok": False, "errorCode": "ACCOUNT_NOT_FOUND"}
            is_cross = 0 if t_row[1] == target_acc else 1
            actor_banned = 1 if int(a_row[1]) > 0 else 0
            liveness = _eval_law(app, ${pyLitStr(liveFn)}, [int(a_row[1]), int(t_row[4]), int(t_row[5]), now_sec])
            permission = _eval_law(app, ${pyLitStr(permFn)}, [actor_banned, int(t_row[3]), int(t_row[2]), req_rank, is_cross])
            granted = (liveness == 1) and (permission == 1)
            return (200 if granted else 403), {"ok": granted, "granted": granted, "liveness": liveness, "permission": permission}`;
    }

    case 'entitlement_check': {
      const aTbl = assertIdent(route.accountsTable || 'accounts', 'entitlement_check.accountsTable');
      const seatFn = assertIdent(route.seatLaw || laws.seatEntitlement || 'compute_seat_entitlement', 'seatLaw');
      return `${header}
            acc_id = body.get("accountId")
            active_seats = _req_int(body, "activeSeats", 0)
            now_sec = _req_int(body, "nowSec", 1)
            with db_lock:
                a_row = conn.execute("SELECT plan_code, status_active, grace_expires_sec, extra_seats, admin_override FROM ${aTbl} WHERE account_id = ?", (acc_id,)).fetchone()
                if a_row is None:
                    return 404, {"ok": False, "errorCode": "ACCOUNT_NOT_FOUND"}
            seat_limit = _eval_law(app, ${pyLitStr(seatFn)}, [int(a_row[0]), int(a_row[1]), int(a_row[2]), now_sec, int(a_row[3]), int(a_row[4])])
            allowed = active_seats < seat_limit
            return 200, {"ok": True, "seatLimit": seat_limit, "activeSeats": active_seats, "allowed": allowed}`;
    }

    case 'law_quote': {
      const lawFn = assertIdent(route.lawFn, 'law_quote.lawFn');
      const argFields = Array.isArray(route.argFields) ? route.argFields : [];
      const outField = String(route.outputField || 'result');
      const includeVer = route.includeVersion !== false;
      const argReads = argFields.map((f) => `_req_int(body, ${pyLitStr(f)}, 0)`).join(', ');
      const verPair = includeVer ? `, "version": cfg["version"]` : '';
      return `${header}
            val = _eval_law(app, ${pyLitStr(lawFn)}, [${argReads}])
            return 200, {"ok": True, ${pyLitStr(outField)}: val${verPair}}`;
    }

    case 'escrow_hold': {
      const aTbl = assertIdent(route.accountsTable || 'accounts', 'escrow_hold.accountsTable');
      const holdFn = assertIdent(route.holdLaw || laws.escrowHold || 'compute_escrow_hold_cents', 'holdLaw');
      const argFields = Array.isArray(route.argFields) ? route.argFields : ['units', 'unitRateCents', 'marginBps'];
      const argReads = argFields.map((f) => `_req_int(body, ${pyLitStr(f)}, 0)`).join(', ');
      return `${header}
            acc_id = body.get("accountId")
            hold_cents = _eval_law(app, ${pyLitStr(holdFn)}, [${argReads}])
            with db_lock:
                a_row = conn.execute("SELECT wallet_cents, held_escrow_cents FROM ${aTbl} WHERE account_id = ?", (acc_id,)).fetchone()
                if a_row is None:
                    return 404, {"ok": False, "errorCode": "ACCOUNT_NOT_FOUND"}
                if hold_cents <= 0:
                    return 400, {"ok": False, "errorCode": "INVALID_HOLD_AMOUNT"}
                if int(a_row[1]) > 0:
                    return 409, {"ok": False, "errorCode": "ESCROW_ALREADY_HELD"}
                if int(a_row[0]) < hold_cents:
                    return 402, {"ok": False, "errorCode": "INSUFFICIENT_WALLET_FUNDS"}
                new_wallet = int(a_row[0]) - hold_cents
                new_held = int(a_row[1]) + hold_cents
                conn.execute("UPDATE ${aTbl} SET wallet_cents = ?, held_escrow_cents = ? WHERE account_id = ?", (new_wallet, new_held, acc_id))
                conn.commit()
            return 200, {"ok": True, "holdCents": hold_cents, "walletCents": new_wallet, "heldEscrowCents": new_held}`;
    }

    case 'escrow_settle': {
      const aTbl = assertIdent(route.accountsTable || 'accounts', 'escrow_settle.accountsTable');
      const settleFn = assertIdent(route.settleLaw || laws.escrowSettle || 'settle_escrow_refund_cents', 'settleLaw');
      const argFields = Array.isArray(route.argFields) ? route.argFields : ['actualChargeCents', 'slaBreach'];
      const argReads = argFields.map((f) => `_req_int(body, ${pyLitStr(f)}, 0)`).join(', ');
      return `${header}
            acc_id = body.get("accountId")
            with db_lock:
                a_row = conn.execute("SELECT wallet_cents, held_escrow_cents, settled_revenue_cents FROM ${aTbl} WHERE account_id = ?", (acc_id,)).fetchone()
                if a_row is None:
                    return 404, {"ok": False, "errorCode": "ACCOUNT_NOT_FOUND"}
                held = int(a_row[1])
                if held <= 0:
                    return 409, {"ok": False, "errorCode": "NO_ACTIVE_ESCROW"}
                refund_cents = _eval_law(app, ${pyLitStr(settleFn)}, [held, ${argReads}])
                settled_charge = held - refund_cents
                new_wallet = int(a_row[0]) + refund_cents
                new_settled = int(a_row[2]) + settled_charge
                conn.execute("UPDATE ${aTbl} SET wallet_cents = ?, held_escrow_cents = 0, settled_revenue_cents = ? WHERE account_id = ?", (new_wallet, new_settled, acc_id))
                conn.commit()
            return 200, {"ok": True, "refundCents": refund_cents, "settledChargeCents": settled_charge, "walletCents": new_wallet, "heldEscrowCents": 0, "settledRevenueCents": new_settled}`;
    }

    case 'state_digest': {
      const aTbl = assertIdent(route.accountsTable || 'accounts', 'state_digest.accountsTable');
      const tTbl = assertIdent(route.tokensTable || 'api_tokens', 'state_digest.tokensTable');
      return `${header}
            with db_lock:
                acc_rows = conn.execute("SELECT account_id, banned_at_sec, plan_code, status_active, grace_expires_sec, extra_seats, admin_override, wallet_cents, held_escrow_cents, settled_revenue_cents, total_deposited_cents FROM ${aTbl} ORDER BY account_id ASC").fetchall()
                tok_rows = conn.execute("SELECT token_id, account_id, role_rank, caller_has_scope, revoked_at_sec, expires_at_sec FROM ${tTbl} ORDER BY token_id ASC").fetchall()
            accounts = [{
                "accountId": r[0], "bannedAtSec": int(r[1]), "planCode": int(r[2]), "statusActive": int(r[3]),
                "graceExpiresSec": int(r[4]), "extraSeats": int(r[5]), "adminOverride": int(r[6]),
                "walletCents": int(r[7]), "heldEscrowCents": int(r[8]), "settledRevenueCents": int(r[9]), "totalDepositedCents": int(r[10]),
            } for r in acc_rows]
            tokens = [{
                "tokenId": r[0], "accountId": r[1], "roleRank": int(r[2]),
                "callerHasScope": int(r[3]), "revokedAtSec": int(r[4]), "expiresAtSec": int(r[5]),
            } for r in tok_rows]
            conservation_valid = all(
                a["walletCents"] >= 0 and a["heldEscrowCents"] >= 0 and a["settledRevenueCents"] >= 0
                and (a["walletCents"] + a["heldEscrowCents"] + a["settledRevenueCents"] == a["totalDepositedCents"])
                for a in accounts
            )
            canonical_bytes = json.dumps({"accounts": accounts, "tokens": tokens}, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
            canonical_sha = hashlib.sha256(canonical_bytes).hexdigest()
            return 200, {
                "ok": True,
                "implGeneration": cfg["impl_id"],
                "version": cfg["version"],
                "accountCount": len(accounts),
                "tokenCount": len(tokens),
                "conservationValid": conservation_valid,
                "canonicalStateSha256": canonical_sha,
                "accounts": accounts,
                "tokens": tokens,
            }`;
    }

    default:
      throw new Error(`Unsupported HTTP constitution route kind "${route.kind}".`);
  }
}

function generatePythonHttpBridge(manifest) {
  const ddl = buildDdlString(manifest.tables);
  const routeBranches = manifest.routes
    .map((r, idx) => emitPythonRouteBranch(r, idx, manifest))
    .join('\n');

  return `# @generated by @ship-gate/crux-engine/http-constitution-codegen (0 LLM tokens)
import hashlib
import sqlite3
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

_GENERATED_SCHEMA_DDL = ${pyLitStr(ddl)}


def _req_int(body: dict[str, Any], key: str, default: int = 0) -> int:
    v = body.get(key, default)
    if v is None:
        return default
    if isinstance(v, bool):
        return 1 if v else 0
    return int(v)


def _eval_law(app: IslxApp, method: str, args_list: list[Any]) -> int:
    payload = args_list[0] if len(args_list) == 1 else args_list
    return _to_i64(app._dispatch_call(0, method, payload))


def _run_http_server(port: int, db_path: str, impl_id: str, version: str) -> None:
    conn = sqlite3.connect(db_path, timeout=30.0, check_same_thread=False)
    conn.execute("PRAGMA journal_mode=WAL;")
    conn.execute("PRAGMA synchronous=NORMAL;")
    conn.execute("PRAGMA busy_timeout=10000;")
    conn.executescript(_GENERATED_SCHEMA_DDL)
    conn.commit()
    db_lock = threading.Lock()
    app = IslxApp()
    cfg = {"impl_id": impl_id, "version": version}

    def handle_route(method: str, path: str, body: dict[str, Any]) -> tuple[int, dict[str, Any]]:
${routeBranches}
        return 404, {"ok": False, "errorCode": "ROUTE_NOT_FOUND"}

    class ConstitutionHandler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, format: str, *args: Any) -> None:
            return

        def _send_json(self, status: int, payload: dict[str, Any]) -> None:
            raw = json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(raw)

        def _dispatch(self, method: str) -> None:
            path = self.path.split("?", 1)[0]
            body: dict[str, Any] = {}
            if method == "POST":
                try:
                    clen = int(self.headers.get("Content-Length", "0"))
                except ValueError:
                    self._send_json(400, {"ok": False, "errorCode": "INVALID_CONTENT_LENGTH"})
                    return
                if clen > 1048576:
                    self._send_json(413, {"ok": False, "errorCode": "PAYLOAD_TOO_LARGE"})
                    return
                raw_body = self.rfile.read(clen) if clen > 0 else b"{}"
                try:
                    parsed = json.loads(raw_body.decode("utf-8") or "{}")
                    if not isinstance(parsed, dict):
                        raise ValueError("JSON body must be an object")
                    body = parsed
                except Exception:
                    self._send_json(400, {"ok": False, "errorCode": "INVALID_JSON"})
                    return
            try:
                status, out = handle_route(method, path, body)
                self._send_json(status, out)
            except Exception as exc:
                self._send_json(500, {"ok": False, "errorCode": "INTERNAL_ERROR", "message": str(exc)})

        def do_GET(self) -> None:
            self._dispatch("GET")

        def do_POST(self) -> None:
            self._dispatch("POST")

    class ReusableServer(ThreadingHTTPServer):
        allow_reuse_address = True
        daemon_threads = True

    server = ReusableServer(("127.0.0.1", port), ConstitutionHandler)
    actual_port = server.server_address[1]
    sys.stdout.write(f"LISTENING http://127.0.0.1:{actual_port}\\n")
    sys.stdout.flush()
    server.serve_forever()


def _parse_cli_and_run() -> None:
    argv = sys.argv[1:]
    if "--port" not in argv:
        main()
        return
    def _flag(name: str, default: str) -> str:
        if name in argv:
            i = argv.index(name)
            if i + 1 < len(argv):
                return argv[i + 1]
        return default
    port = int(_flag("--port", "0"))
    db_path = _flag("--db", "theseus.sqlite")
    impl_id = _flag("--impl-id", "phase4-python-generated")
    version = _flag("--version", "1.0.0")
    _run_http_server(port, db_path, impl_id, version)


if __name__ == "__main__":
    _parse_cli_and_run()
`;
}

// ============================================================================
// 2. Native Rust (`std::net::TcpListener` + SQLite WAL + Pure SHA-256) Codegen
// ============================================================================

function emitRustRouteArm(route, manifest) {
  const laws = manifest.lawBindings || {};

  switch (route.kind) {
    case 'health':
      return `
        ("GET", ${litStr(route.path)}) => Ok((200, format!("{{\\"ok\\":true,\\"implGeneration\\":{},\\"version\\":{}}}", gen_json_str(&cfg.impl_id), gen_json_str(&cfg.version)))),`;

    case 'account_create': {
      const tbl = assertIdent(route.table || 'accounts', 'account_create.table');
      return `
        ("POST", ${litStr(route.path)}) => {
            let acc_id = gen_opt_str(&body, "accountId").filter(|s| !s.is_empty() && s.len() <= 256 && !s.contains('\\0'));
            let Some(acc_id) = acc_id else {
                return Ok((400, "{\\"ok\\":false,\\"errorCode\\":\\"INVALID_INPUT\\"}".to_string()));
            };
            let init_dep = gen_i64_or(&body, "initialDepositCents", 0);
            if init_dep < 0 {
                return Ok((400, "{\\"ok\\":false,\\"errorCode\\":\\"INVALID_DEPOSIT\\"}".to_string()));
            }
            let plan_code = gen_i64_or(&body, "planCode", 0);
            let status_act = gen_i64_or(&body, "statusActive", 1);
            let grace_sec = gen_i64_or(&body, "graceExpiresSec", 0);
            let extra_seats = gen_i64_or(&body, "extraSeats", 0);
            let admin_ov = gen_i64_or(&body, "adminOverride", -1);
            let _guard = cfg.db_lock.lock().map_err(|_| "mutex poisoned".to_string())?;
            let existing = gen_sqlite_rows(&cfg.sqlite_bin, &cfg.db_path, &format!("SELECT 1 AS x FROM ${tbl} WHERE account_id = {};", gen_sql_str(&acc_id)))?;
            if !existing.is_empty() {
                return Ok((409, "{\\"ok\\":false,\\"errorCode\\":\\"ACCOUNT_EXISTS\\"}".to_string()));
            }
            let sql = format!(
                "BEGIN IMMEDIATE; INSERT INTO ${tbl}(account_id, banned_at_sec, plan_code, status_active, grace_expires_sec, extra_seats, admin_override, wallet_cents, held_escrow_cents, settled_revenue_cents, total_deposited_cents) VALUES ({}, 0, {plan_code}, {status_act}, {grace_sec}, {extra_seats}, {admin_ov}, {init_dep}, 0, 0, {init_dep}); COMMIT;",
                gen_sql_str(&acc_id)
            );
            gen_sqlite_exec(&cfg.sqlite_bin, &cfg.db_path, &sql)?;
            Ok((201, format!("{{\\"ok\\":true,\\"accountId\\":{},\\"walletCents\\":{init_dep}}}", gen_json_str(&acc_id))))
        }`;
    }

    case 'token_create': {
      const aTbl = assertIdent(route.accountsTable || 'accounts', 'token_create.accountsTable');
      const tTbl = assertIdent(route.tokensTable || 'api_tokens', 'token_create.tokensTable');
      return `
        ("POST", ${litStr(route.path)}) => {
            let Some(tok_id) = gen_opt_str(&body, "tokenId").filter(|s| !s.is_empty() && s.len() <= 256 && !s.contains('\\0')) else {
                return Ok((400, "{\\"ok\\":false,\\"errorCode\\":\\"INVALID_INPUT\\"}".to_string()));
            };
            let Some(acc_id) = gen_opt_str(&body, "accountId").filter(|s| !s.is_empty() && s.len() <= 256 && !s.contains('\\0')) else {
                return Ok((400, "{\\"ok\\":false,\\"errorCode\\":\\"INVALID_INPUT\\"}".to_string()));
            };
            let role_rank = gen_i64_or(&body, "roleRank", 0);
            let caller_scope = gen_i64_or(&body, "callerHasScope", 0);
            let exp_sec = gen_i64_or(&body, "expiresAtSec", 0);
            let _guard = cfg.db_lock.lock().map_err(|_| "mutex poisoned".to_string())?;
            let acc_rows = gen_sqlite_rows(&cfg.sqlite_bin, &cfg.db_path, &format!("SELECT 1 AS x FROM ${aTbl} WHERE account_id = {};", gen_sql_str(&acc_id)))?;
            if acc_rows.is_empty() {
                return Ok((404, "{\\"ok\\":false,\\"errorCode\\":\\"ACCOUNT_NOT_FOUND\\"}".to_string()));
            }
            let tok_rows = gen_sqlite_rows(&cfg.sqlite_bin, &cfg.db_path, &format!("SELECT 1 AS x FROM ${tTbl} WHERE token_id = {};", gen_sql_str(&tok_id)))?;
            if !tok_rows.is_empty() {
                return Ok((409, "{\\"ok\\":false,\\"errorCode\\":\\"TOKEN_EXISTS\\"}".to_string()));
            }
            let sql = format!(
                "BEGIN IMMEDIATE; INSERT INTO ${tTbl}(token_id, account_id, role_rank, caller_has_scope, revoked_at_sec, expires_at_sec) VALUES ({}, {}, {role_rank}, {caller_scope}, 0, {exp_sec}); COMMIT;",
                gen_sql_str(&tok_id), gen_sql_str(&acc_id)
            );
            gen_sqlite_exec(&cfg.sqlite_bin, &cfg.db_path, &sql)?;
            Ok((201, format!("{{\\"ok\\":true,\\"tokenId\\":{}}}", gen_json_str(&tok_id))))
        }`;
    }

    case 'record_update': {
      const tbl = assertIdent(route.table, 'record_update.table');
      const idCol = assertIdent(route.idColumn, 'record_update.idColumn');
      const valCol = assertIdent(route.valueColumn, 'record_update.valueColumn');
      const idKey = String(route.idBodyKey);
      const valKey = String(route.valueBodyKey);
      const nfErr = String(route.notFoundError || 'NOT_FOUND');
      return `
        ("POST", ${litStr(route.path)}) => {
            let Some(rec_id) = gen_opt_str(&body, ${litStr(idKey)}).filter(|s| !s.is_empty()) else {
                return Ok((400, "{\\"ok\\":false,\\"errorCode\\":\\"INVALID_INPUT\\"}".to_string()));
            };
            let new_val = gen_i64_or(&body, ${litStr(valKey)}, 0);
            let _guard = cfg.db_lock.lock().map_err(|_| "mutex poisoned".to_string())?;
            let found = gen_sqlite_rows(&cfg.sqlite_bin, &cfg.db_path, &format!("SELECT 1 AS x FROM ${tbl} WHERE ${idCol} = {};", gen_sql_str(&rec_id)))?;
            if found.is_empty() {
                return Ok((404, format!("{{\\"ok\\":false,\\"errorCode\\":{}}}", gen_json_str(${litStr(nfErr)}))));
            }
            let sql = format!("BEGIN IMMEDIATE; UPDATE ${tbl} SET ${valCol} = {new_val} WHERE ${idCol} = {}; COMMIT;", gen_sql_str(&rec_id));
            gen_sqlite_exec(&cfg.sqlite_bin, &cfg.db_path, &sql)?;
            Ok((200, format!("{{\\"ok\\":true,{}:{},{}:{new_val}}}", gen_json_str(${litStr(idKey)}), gen_json_str(&rec_id), gen_json_str(${litStr(valKey)}))))
        }`;
    }

    case 'auth_check': {
      const aTbl = assertIdent(route.accountsTable || 'accounts', 'auth_check.accountsTable');
      const tTbl = assertIdent(route.tokensTable || 'api_tokens', 'auth_check.tokensTable');
      const liveFn = assertIdent(route.livenessLaw || laws.liveness || 'evaluate_credential_liveness', 'livenessLaw');
      const permFn = assertIdent(route.permissionLaw || laws.permission || 'evaluate_rbac_permission', 'permissionLaw');
      return `
        ("POST", ${litStr(route.path)}) => {
            let tok_id = gen_str_or(&body, "tokenId", "");
            let target_acc = gen_str_or(&body, "targetAccountId", "");
            let req_rank = gen_i64_or(&body, "requiredRank", 0);
            let now_sec = gen_i64_or(&body, "nowSec", 1);
            let (tok_row, acc_row) = {
                let _guard = cfg.db_lock.lock().map_err(|_| "mutex poisoned".to_string())?;
                let t_rows = gen_sqlite_rows(&cfg.sqlite_bin, &cfg.db_path, &format!("SELECT token_id, account_id, role_rank, caller_has_scope, revoked_at_sec, expires_at_sec FROM ${tTbl} WHERE token_id = {};", gen_sql_str(&tok_id)))?;
                let Some(t_row) = t_rows.into_iter().next() else {
                    return Ok((404, "{\\"ok\\":false,\\"errorCode\\":\\"TOKEN_NOT_FOUND\\"}".to_string()));
                };
                let owner_id = gen_str_or(&t_row, "account_id", "");
                let a_rows = gen_sqlite_rows(&cfg.sqlite_bin, &cfg.db_path, &format!("SELECT account_id, banned_at_sec FROM ${aTbl} WHERE account_id = {};", gen_sql_str(&owner_id)))?;
                let Some(a_row) = a_rows.into_iter().next() else {
                    return Ok((404, "{\\"ok\\":false,\\"errorCode\\":\\"ACCOUNT_NOT_FOUND\\"}".to_string()));
                };
                (t_row, a_row)
            };
            let owner_acc_id = gen_str_or(&tok_row, "account_id", "");
            let banned_sec = gen_i64_or(&acc_row, "banned_at_sec", 0);
            let revoked_sec = gen_i64_or(&tok_row, "revoked_at_sec", 0);
            let expires_sec = gen_i64_or(&tok_row, "expires_at_sec", 0);
            let role_rank = gen_i64_or(&tok_row, "role_rank", 0);
            let caller_scope = gen_i64_or(&tok_row, "caller_has_scope", 0);
            let is_cross = if owner_acc_id == target_acc { 0_i64 } else { 1_i64 };
            let actor_banned = if banned_sec > 0 { 1_i64 } else { 0_i64 };
            let liveness = gen_eval_law(rt, ${litStr(liveFn)}, &[banned_sec, revoked_sec, expires_sec, now_sec])?;
            let permission = gen_eval_law(rt, ${litStr(permFn)}, &[actor_banned, caller_scope, role_rank, req_rank, is_cross])?;
            let granted = liveness == 1 && permission == 1;
            let status_code = if granted { 200 } else { 403 };
            Ok((status_code, format!("{{\\"ok\\":{granted},\\"granted\\":{granted},\\"liveness\\":{liveness},\\"permission\\":{permission}}}")))
        }`;
    }

    case 'entitlement_check': {
      const aTbl = assertIdent(route.accountsTable || 'accounts', 'entitlement_check.accountsTable');
      const seatFn = assertIdent(route.seatLaw || laws.seatEntitlement || 'compute_seat_entitlement', 'seatLaw');
      return `
        ("POST", ${litStr(route.path)}) => {
            let acc_id = gen_str_or(&body, "accountId", "");
            let active_seats = gen_i64_or(&body, "activeSeats", 0);
            let now_sec = gen_i64_or(&body, "nowSec", 1);
            let acc_row = {
                let _guard = cfg.db_lock.lock().map_err(|_| "mutex poisoned".to_string())?;
                let rows = gen_sqlite_rows(&cfg.sqlite_bin, &cfg.db_path, &format!("SELECT plan_code, status_active, grace_expires_sec, extra_seats, admin_override FROM ${aTbl} WHERE account_id = {};", gen_sql_str(&acc_id)))?;
                let Some(row) = rows.into_iter().next() else {
                    return Ok((404, "{\\"ok\\":false,\\"errorCode\\":\\"ACCOUNT_NOT_FOUND\\"}".to_string()));
                };
                row
            };
            let seat_limit = gen_eval_law(
                rt,
                ${litStr(seatFn)},
                &[
                    gen_i64_or(&acc_row, "plan_code", 0),
                    gen_i64_or(&acc_row, "status_active", 0),
                    gen_i64_or(&acc_row, "grace_expires_sec", 0),
                    now_sec,
                    gen_i64_or(&acc_row, "extra_seats", 0),
                    gen_i64_or(&acc_row, "admin_override", -1),
                ],
            )?;
            let allowed = active_seats < seat_limit;
            Ok((200, format!("{{\\"ok\\":true,\\"seatLimit\\":{seat_limit},\\"activeSeats\\":{active_seats},\\"allowed\\":{allowed}}}")))
        }`;
    }

    case 'law_quote': {
      const lawFn = assertIdent(route.lawFn, 'law_quote.lawFn');
      const argFields = Array.isArray(route.argFields) ? route.argFields : [];
      const outField = String(route.outputField || 'result');
      const includeVer = route.includeVersion !== false;
      const argExprs = argFields.map((f) => `gen_i64_or(&body, ${litStr(f)}, 0)`).join(', ');
      const verSuffix = includeVer
        ? `, format!(",\\"version\\":{}", gen_json_str(&cfg.version))`
        : ', ""';
      return `
        ("POST", ${litStr(route.path)}) => {
            let val = gen_eval_law(rt, ${litStr(lawFn)}, &[${argExprs}])?;
            Ok((200, format!("{{\\"ok\\":true,{}:{val}{}}}", gen_json_str(${litStr(outField)})${verSuffix})))
        }`;
    }

    case 'escrow_hold': {
      const aTbl = assertIdent(route.accountsTable || 'accounts', 'escrow_hold.accountsTable');
      const holdFn = assertIdent(route.holdLaw || laws.escrowHold || 'compute_escrow_hold_cents', 'holdLaw');
      const argFields = Array.isArray(route.argFields) ? route.argFields : ['units', 'unitRateCents', 'marginBps'];
      const argExprs = argFields.map((f) => `gen_i64_or(&body, ${litStr(f)}, 0)`).join(', ');
      return `
        ("POST", ${litStr(route.path)}) => {
            let acc_id = gen_str_or(&body, "accountId", "");
            let hold_cents = gen_eval_law(rt, ${litStr(holdFn)}, &[${argExprs}])?;
            let _guard = cfg.db_lock.lock().map_err(|_| "mutex poisoned".to_string())?;
            let rows = gen_sqlite_rows(&cfg.sqlite_bin, &cfg.db_path, &format!("SELECT wallet_cents, held_escrow_cents FROM ${aTbl} WHERE account_id = {};", gen_sql_str(&acc_id)))?;
            let Some(row) = rows.into_iter().next() else {
                return Ok((404, "{\\"ok\\":false,\\"errorCode\\":\\"ACCOUNT_NOT_FOUND\\"}".to_string()));
            };
            if hold_cents <= 0 {
                return Ok((400, "{\\"ok\\":false,\\"errorCode\\":\\"INVALID_HOLD_AMOUNT\\"}".to_string()));
            }
            let cur_wallet = gen_i64_or(&row, "wallet_cents", 0);
            let cur_held = gen_i64_or(&row, "held_escrow_cents", 0);
            if cur_held > 0 {
                return Ok((409, "{\\"ok\\":false,\\"errorCode\\":\\"ESCROW_ALREADY_HELD\\"}".to_string()));
            }
            if cur_wallet < hold_cents {
                return Ok((402, "{\\"ok\\":false,\\"errorCode\\":\\"INSUFFICIENT_WALLET_FUNDS\\"}".to_string()));
            }
            let new_wallet = cur_wallet - hold_cents;
            let new_held = cur_held + hold_cents;
            let sql = format!("BEGIN IMMEDIATE; UPDATE ${aTbl} SET wallet_cents = {new_wallet}, held_escrow_cents = {new_held} WHERE account_id = {}; COMMIT;", gen_sql_str(&acc_id));
            gen_sqlite_exec(&cfg.sqlite_bin, &cfg.db_path, &sql)?;
            Ok((200, format!("{{\\"ok\\":true,\\"holdCents\\":{hold_cents},\\"walletCents\\":{new_wallet},\\"heldEscrowCents\\":{new_held}}}")))
        }`;
    }

    case 'escrow_settle': {
      const aTbl = assertIdent(route.accountsTable || 'accounts', 'escrow_settle.accountsTable');
      const settleFn = assertIdent(route.settleLaw || laws.escrowSettle || 'settle_escrow_refund_cents', 'settleLaw');
      const argFields = Array.isArray(route.argFields) ? route.argFields : ['actualChargeCents', 'slaBreach'];
      const argExprs = argFields.map((f) => `gen_i64_or(&body, ${litStr(f)}, 0)`).join(', ');
      return `
        ("POST", ${litStr(route.path)}) => {
            let acc_id = gen_str_or(&body, "accountId", "");
            let _guard = cfg.db_lock.lock().map_err(|_| "mutex poisoned".to_string())?;
            let rows = gen_sqlite_rows(&cfg.sqlite_bin, &cfg.db_path, &format!("SELECT wallet_cents, held_escrow_cents, settled_revenue_cents FROM ${aTbl} WHERE account_id = {};", gen_sql_str(&acc_id)))?;
            let Some(row) = rows.into_iter().next() else {
                return Ok((404, "{\\"ok\\":false,\\"errorCode\\":\\"ACCOUNT_NOT_FOUND\\"}".to_string()));
            };
            let cur_wallet = gen_i64_or(&row, "wallet_cents", 0);
            let held = gen_i64_or(&row, "held_escrow_cents", 0);
            let cur_settled = gen_i64_or(&row, "settled_revenue_cents", 0);
            if held <= 0 {
                return Ok((409, "{\\"ok\\":false,\\"errorCode\\":\\"NO_ACTIVE_ESCROW\\"}".to_string()));
            }
            let refund_cents = gen_eval_law(rt, ${litStr(settleFn)}, &[held, ${argExprs}])?;
            let settled_charge = held - refund_cents;
            let new_wallet = cur_wallet + refund_cents;
            let new_settled = cur_settled + settled_charge;
            let sql = format!("BEGIN IMMEDIATE; UPDATE ${aTbl} SET wallet_cents = {new_wallet}, held_escrow_cents = 0, settled_revenue_cents = {new_settled} WHERE account_id = {}; COMMIT;", gen_sql_str(&acc_id));
            gen_sqlite_exec(&cfg.sqlite_bin, &cfg.db_path, &sql)?;
            Ok((200, format!("{{\\"ok\\":true,\\"refundCents\\":{refund_cents},\\"settledChargeCents\\":{settled_charge},\\"walletCents\\":{new_wallet},\\"heldEscrowCents\\":0,\\"settledRevenueCents\\":{new_settled}}}")))
        }`;
    }

    case 'state_digest': {
      const aTbl = assertIdent(route.accountsTable || 'accounts', 'state_digest.accountsTable');
      const tTbl = assertIdent(route.tokensTable || 'api_tokens', 'state_digest.tokensTable');
      return `
        ("GET", ${litStr(route.path)}) => {
            let (acc_rows, tok_rows) = {
                let _guard = cfg.db_lock.lock().map_err(|_| "mutex poisoned".to_string())?;
                let a = gen_sqlite_rows(&cfg.sqlite_bin, &cfg.db_path, "SELECT account_id, banned_at_sec, plan_code, status_active, grace_expires_sec, extra_seats, admin_override, wallet_cents, held_escrow_cents, settled_revenue_cents, total_deposited_cents FROM ${aTbl} ORDER BY account_id ASC;")?;
                let t = gen_sqlite_rows(&cfg.sqlite_bin, &cfg.db_path, "SELECT token_id, account_id, role_rank, caller_has_scope, revoked_at_sec, expires_at_sec FROM ${tTbl} ORDER BY token_id ASC;")?;
                (a, t)
            };
            let mut conservation_valid = true;
            let mut acc_json_items: Vec<String> = Vec::with_capacity(acc_rows.len());
            for r in &acc_rows {
                let account_id = gen_str_or(r, "account_id", "");
                let banned_at_sec = gen_i64_or(r, "banned_at_sec", 0);
                let plan_code = gen_i64_or(r, "plan_code", 0);
                let status_active = gen_i64_or(r, "status_active", 0);
                let grace_expires_sec = gen_i64_or(r, "grace_expires_sec", 0);
                let extra_seats = gen_i64_or(r, "extra_seats", 0);
                let admin_override = gen_i64_or(r, "admin_override", -1);
                let wallet_cents = gen_i64_or(r, "wallet_cents", 0);
                let held_escrow_cents = gen_i64_or(r, "held_escrow_cents", 0);
                let settled_revenue_cents = gen_i64_or(r, "settled_revenue_cents", 0);
                let total_deposited_cents = gen_i64_or(r, "total_deposited_cents", 0);
                if wallet_cents < 0 || held_escrow_cents < 0 || settled_revenue_cents < 0 || (wallet_cents + held_escrow_cents + settled_revenue_cents != total_deposited_cents) {
                    conservation_valid = false;
                }
                acc_json_items.push(format!(
                    "{{\\"accountId\\":{},\\"bannedAtSec\\":{banned_at_sec},\\"planCode\\":{plan_code},\\"statusActive\\":{status_active},\\"graceExpiresSec\\":{grace_expires_sec},\\"extraSeats\\":{extra_seats},\\"adminOverride\\":{admin_override},\\"walletCents\\":{wallet_cents},\\"heldEscrowCents\\":{held_escrow_cents},\\"settledRevenueCents\\":{settled_revenue_cents},\\"totalDepositedCents\\":{total_deposited_cents}}}",
                    gen_json_str(&account_id)
                ));
            }
            let mut tok_json_items: Vec<String> = Vec::with_capacity(tok_rows.len());
            for r in &tok_rows {
                let token_id = gen_str_or(r, "token_id", "");
                let account_id = gen_str_or(r, "account_id", "");
                let role_rank = gen_i64_or(r, "role_rank", 0);
                let caller_has_scope = gen_i64_or(r, "caller_has_scope", 0);
                let revoked_at_sec = gen_i64_or(r, "revoked_at_sec", 0);
                let expires_at_sec = gen_i64_or(r, "expires_at_sec", 0);
                tok_json_items.push(format!(
                    "{{\\"tokenId\\":{},\\"accountId\\":{},\\"roleRank\\":{role_rank},\\"callerHasScope\\":{caller_has_scope},\\"revokedAtSec\\":{revoked_at_sec},\\"expiresAtSec\\":{expires_at_sec}}}",
                    gen_json_str(&token_id), gen_json_str(&account_id)
                ));
            }
            let acc_arr = format!("[{}]", acc_json_items.join(","));
            let tok_arr = format!("[{}]", tok_json_items.join(","));
            let canonical_json = format!("{{\\"accounts\\":{acc_arr},\\"tokens\\":{tok_arr}}}");
            let canonical_sha = gen_sha256_hex(canonical_json.as_bytes());
            let resp = format!(
                "{{\\"ok\\":true,\\"implGeneration\\":{},\\"version\\":{},\\"accountCount\\":{},\\"tokenCount\\":{},\\"conservationValid\\":{conservation_valid},\\"canonicalStateSha256\\":{},\\"accounts\\":{acc_arr},\\"tokens\\":{tok_arr}}}",
                gen_json_str(&cfg.impl_id), gen_json_str(&cfg.version), acc_json_items.len(), tok_json_items.len(), gen_json_str(&canonical_sha)
            );
            Ok((200, resp))
        }`;
    }

    default:
      throw new Error(`Unsupported HTTP constitution route kind "${route.kind}".`);
  }
}

function generateRustHttpBridge(manifest) {
  const ddl = buildDdlString(manifest.tables);
  const sqliteBin = String(manifest.sqliteBinary || '/usr/bin/sqlite3');
  const routeArms = manifest.routes.map((r) => emitRustRouteArm(r, manifest)).join('\n');

  return `// @generated by @ship-gate/crux-engine/http-constitution-codegen (0 LLM tokens, std-only)
const GENERATED_HTTP_SQLITE_BIN: &str = ${litStr(sqliteBin)};
const GENERATED_HTTP_SCHEMA_DDL: &str = ${litStr(ddl)};

fn gen_sql_str(s: &str) -> String {
    format!("'{}'", s.replace('\\'', "''"))
}

fn gen_json_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\\\\""),
            '\\\\' => out.push_str("\\\\\\\\"),
            '\\n' => out.push_str("\\\\n"),
            '\\r' => out.push_str("\\\\r"),
            '\\t' => out.push_str("\\\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn gen_sha256_hex(data: &[u8]) -> String {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
        0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
        0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
        0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
        0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
        0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
        0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
    ];
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
        0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
    ];
    let bit_len = (data.len() as u64) * 8;
    let mut msg = data.to_vec();
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());
    for chunk in msg.chunks_exact(64) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([chunk[i * 4], chunk[i * 4 + 1], chunk[i * 4 + 2], chunk[i * 4 + 3]]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16].wrapping_add(s0).wrapping_add(w[i - 7]).wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = hh.wrapping_add(s1).wrapping_add(ch).wrapping_add(K[i]).wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }
    let mut hex = String::with_capacity(64);
    for word in h {
        hex.push_str(&format!("{word:08x}"));
    }
    hex
}

fn gen_sqlite_exec(sqlite_bin: &str, db_path: &str, sql: &str) -> Result<(), String> {
    let out = std::process::Command::new(sqlite_bin)
        .arg("-cmd")
        .arg(".timeout 10000")
        .arg(db_path)
        .arg(sql)
        .output()
        .map_err(|e| format!("sqlite3 spawn error: {e}"))?;
    if !out.status.success() {
        return Err(format!("sqlite3 exec error: {}", String::from_utf8_lossy(&out.stderr).trim()));
    }
    Ok(())
}

fn gen_sqlite_rows(sqlite_bin: &str, db_path: &str, sql: &str) -> Result<Vec<Val>, String> {
    let out = std::process::Command::new(sqlite_bin)
        .arg("-cmd")
        .arg(".timeout 10000")
        .arg("-json")
        .arg(db_path)
        .arg(sql)
        .output()
        .map_err(|e| format!("sqlite3 spawn error: {e}"))?;
    if !out.status.success() {
        return Err(format!("sqlite3 query error: {}", String::from_utf8_lossy(&out.stderr).trim()));
    }
    let txt = String::from_utf8_lossy(&out.stdout);
    let trimmed = txt.trim();
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }
    match JsonParser::parse(trimmed)? {
        Val::Arr(rc) => Ok(rc.borrow().clone()),
        _ => Ok(Vec::new()),
    }
}

fn gen_opt_str(obj: &Val, k: &str) -> Option<String> {
    match obj.get_prop(k).ok()? {
        Val::Str(s) => Some(s),
        _ => None,
    }
}

fn gen_str_or(obj: &Val, k: &str, d: &str) -> String {
    gen_opt_str(obj, k).unwrap_or_else(|| d.to_string())
}

fn gen_opt_i64(obj: &Val, k: &str) -> Option<i64> {
    match obj.get_prop(k).ok()? {
        Val::Null => None,
        Val::Int(n) => Some(n),
        Val::Bool(b) => Some(if b { 1 } else { 0 }),
        Val::Float(f) if f.is_finite() => Some(f.trunc() as i64),
        Val::Str(s) => s.parse::<i64>().ok(),
        _ => None,
    }
}

fn gen_i64_or(obj: &Val, k: &str, d: i64) -> i64 {
    gen_opt_i64(obj, k).unwrap_or(d)
}

fn gen_eval_law(rt: &mut Runtime<'_>, method: &str, args: &[i64]) -> Result<i64, String> {
    dispatch_method(rt, method, Val::new_arr(args.iter().map(|&n| Val::Int(n)).collect()))?.as_i64()
}

struct HttpConstConfig {
    sqlite_bin: String,
    db_path: String,
    impl_id: String,
    version: String,
    db_lock: std::sync::Mutex<()>,
}

fn gen_dispatch_http_route(
    rt: &mut Runtime<'_>,
    cfg: &HttpConstConfig,
    method: &str,
    path: &str,
    body: Val,
) -> Result<(u16, String), String> {
    match (method, path) {
${routeArms}
        _ => Ok((404, "{\\"ok\\":false,\\"errorCode\\":\\"ROUTE_NOT_FOUND\\"}".to_string())),
    }
}

fn http_status_reason(code: u16) -> &'static str {
    match code {
        200 => "OK",
        201 => "Created",
        400 => "Bad Request",
        402 => "Payment Required",
        403 => "Forbidden",
        404 => "Not Found",
        409 => "Conflict",
        413 => "Payload Too Large",
        _ => "Internal Server Error",
    }
}

fn send_http_json_response(stream: &mut std::net::TcpStream, status: u16, json_body: &str) {
    let reason = http_status_reason(status);
    let resp = format!(
        "HTTP/1.1 {status} {reason}\\r\\nContent-Type: application/json\\r\\nContent-Length: {}\\r\\nConnection: close\\r\\n\\r\\n{json_body}",
        json_body.len()
    );
    let _ = stream.write_all(resp.as_bytes());
    let _ = stream.flush();
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\\r\\n\\r\\n")
}

fn handle_http_connection(mut stream: std::net::TcpStream, cfg: std::sync::Arc<HttpConstConfig>) {
    use std::io::Read;
    let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(5)));
    let _ = stream.set_write_timeout(Some(std::time::Duration::from_secs(5)));

    let mut buf: Vec<u8> = Vec::with_capacity(4096);
    let mut tmp = [0u8; 4096];
    let header_end = loop {
        if let Some(pos) = find_header_end(&buf) {
            break pos;
        }
        if buf.len() > 65536 {
            send_http_json_response(&mut stream, 413, "{\\"ok\\":false,\\"errorCode\\":\\"HEADERS_TOO_LARGE\\"}");
            return;
        }
        match stream.read(&mut tmp) {
            Ok(0) => return,
            Ok(n) => buf.extend_from_slice(&tmp[..n]),
            Err(_) => return,
        }
    };

    let header_str = String::from_utf8_lossy(&buf[..header_end]);
    let mut lines = header_str.split("\\r\\n");
    let req_line = lines.next().unwrap_or("");
    let mut req_parts = req_line.split_whitespace();
    let method = req_parts.next().unwrap_or("").to_string();
    let raw_target = req_parts.next().unwrap_or("/");
    let path = raw_target.split('?').next().unwrap_or("/").to_string();

    let mut content_len: usize = 0;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case("content-length") {
                match v.trim().parse::<usize>() {
                    Ok(n) => content_len = n,
                    Err(_) => {
                        send_http_json_response(&mut stream, 400, "{\\"ok\\":false,\\"errorCode\\":\\"INVALID_CONTENT_LENGTH\\"}");
                        return;
                    }
                }
            }
        }
    }
    drop(header_str);
    if content_len > 1_048_576 {
        send_http_json_response(&mut stream, 413, "{\\"ok\\":false,\\"errorCode\\":\\"PAYLOAD_TOO_LARGE\\"}");
        return;
    }

    let body_start = header_end + 4;
    while buf.len() - body_start < content_len {
        match stream.read(&mut tmp) {
            Ok(0) => break,
            Ok(n) => buf.extend_from_slice(&tmp[..n]),
            Err(_) => break,
        }
    }
    if buf.len() - body_start < content_len {
        send_http_json_response(&mut stream, 400, "{\\"ok\\":false,\\"errorCode\\":\\"TRUNCATED_BODY\\"}");
        return;
    }

    let body_val = if method == "POST" {
        let raw_body = std::str::from_utf8(&buf[body_start..body_start + content_len]).unwrap_or("");
        let trimmed = raw_body.trim();
        if trimmed.is_empty() {
            Val::new_obj(BTreeMap::new())
        } else {
            match JsonParser::parse(trimmed) {
                Ok(v @ Val::Obj(_)) => v,
                _ => {
                    send_http_json_response(&mut stream, 400, "{\\"ok\\":false,\\"errorCode\\":\\"INVALID_JSON\\"}");
                    return;
                }
            }
        }
    } else {
        Val::new_obj(BTreeMap::new())
    };

    let Ok(initial_state) = AppState::new() else {
        send_http_json_response(&mut stream, 500, "{\\"ok\\":false,\\"errorCode\\":\\"STATE_INIT_ERROR\\"}");
        return;
    };
    let mut sink_out: Vec<u8> = Vec::new();
    let empty_in: &[u8] = &[];
    let stdin_ref = io::stdin();
    let stdout_ref = io::stdout();
    let mut rt = Runtime {
        io_ctx: IoCtx {
            reader: BufReader::new(stdin_ref.lock()),
            writer: BufWriter::new(stdout_ref.lock()),
        },
        state: initial_state,
        wasm_memory: Vec::new(),
        current_call_id: 0,
        next_effect_id: 1,
        pending_effect_results: HashMap::new(),
    };
    let _ = (&mut sink_out, empty_in);
    let outcome = gen_dispatch_http_route(&mut rt, &cfg, &method, &path, body_val);
    drop(rt);
    match outcome {
        Ok((status, resp_body)) => send_http_json_response(&mut stream, status, &resp_body),
        Err(msg) => {
            let err_json = format!("{{\\"ok\\":false,\\"errorCode\\":\\"INTERNAL_ERROR\\",\\"message\\":{}}}", gen_json_str(&msg));
            send_http_json_response(&mut stream, 500, &err_json);
        }
    }
}

fn try_run_http_constitution_server() -> Option<i32> {
    let args: Vec<String> = std::env::args().collect();
    let mut port: Option<u16> = None;
    let mut db_path = "theseus.sqlite".to_string();
    let mut impl_id = "phase5-rust-arm64".to_string();
    let mut version = "1.0.0".to_string();

    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--port" if i + 1 < args.len() => {
                port = args[i + 1].parse::<u16>().ok();
                i += 2;
            }
            "--db" if i + 1 < args.len() => {
                db_path = args[i + 1].clone();
                i += 2;
            }
            "--impl-id" if i + 1 < args.len() => {
                impl_id = args[i + 1].clone();
                i += 2;
            }
            "--version" if i + 1 < args.len() => {
                version = args[i + 1].clone();
                i += 2;
            }
            _ => i += 1,
        }
    }

    let bind_port = port?;
    if let Err(e) = gen_sqlite_exec(
        GENERATED_HTTP_SQLITE_BIN,
        &db_path,
        &format!("PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL; {GENERATED_HTTP_SCHEMA_DDL}"),
    ) {
        eprintln!("SQLite init error: {e}");
        return Some(1);
    }

    let listener = match std::net::TcpListener::bind(format!("127.0.0.1:{bind_port}")) {
        Ok(l) => l,
        Err(e) => {
            eprintln!("TCP bind failed on 127.0.0.1:{bind_port}: {e}");
            return Some(1);
        }
    };
    let actual_port = listener.local_addr().map(|a| a.port()).unwrap_or(bind_port);
    let cfg = std::sync::Arc::new(HttpConstConfig {
        sqlite_bin: GENERATED_HTTP_SQLITE_BIN.to_string(),
        db_path,
        impl_id,
        version,
        db_lock: std::sync::Mutex::new(()),
    });

    println!("LISTENING http://127.0.0.1:{actual_port}");
    let _ = io::stdout().flush();

    for incoming in listener.incoming() {
        match incoming {
            Ok(stream) => {
                let cfg_clone = std::sync::Arc::clone(&cfg);
                std::thread::spawn(move || handle_http_connection(stream, cfg_clone));
            }
            Err(_) => continue,
        }
    }
    Some(0)
}
`;
}

/**
 * Deterministically compiles a declarative HTTP+SQLite constitution manifest (`0` LLM tokens)
 * into Python 3 and Native Rust HTTP/1.1 + SQLite WAL server sources, optionally linking `programIr`.
 */
export function compileDeclarativeHttpConstitution(manifest, { programIr = null } = {}) {
  validateHttpConstitutionManifest(manifest);
  const pythonHttpBridgeSource = generatePythonHttpBridge(manifest);
  const rustHttpBridgeSource = generateRustHttpBridge(manifest);

  let pythonCombinedSource = null;
  let rustCombinedSource = null;
  let pythonKernelLoc = 0;
  let rustKernelLoc = 0;

  if (programIr) {
    const pyRes = emitPythonSource(programIr);
    if (!pyRes.ok || !pyRes.pySource) {
      throw new Error('Failed to emit Python kernel source from ProgramIR.');
    }
    pythonKernelLoc = pyRes.pySource.split('\n').length;
    const pyMainRe = /if __name__ == "__main__":\s*\n\s*main\(\)\s*$/;
    if (!pyMainRe.test(pyRes.pySource.trimEnd())) {
      throw new Error('Expected main guard at end of @islx/codegen-targets Python source.');
    }
    pythonCombinedSource =
      pyRes.pySource.trimEnd().replace(pyMainRe, '') + '\n' + pythonHttpBridgeSource;

    const rsRes = emitRustSource(programIr);
    if (!rsRes.ok || !rsRes.rustSource) {
      throw new Error(`Failed to emit Rust kernel source: ${(rsRes.errors || []).join('; ')}`);
    }
    rustKernelLoc = rsRes.rustSource.split('\n').length;
    if (!rsRes.rustSource.includes('fn main() {')) {
      throw new Error('Expected fn main() in @islx/codegen-rust Rust source.');
    }
    rustCombinedSource =
      rsRes.rustSource.replace(
        'fn main() {',
        'fn main() {\n    if let Some(code) = try_run_http_constitution_server() {\n        std::process::exit(code);\n    }',
      ) +
      '\n' +
      rustHttpBridgeSource;
  }

  return {
    ok: true,
    schema: HTTP_CONSTITUTION_SCHEMA,
    serviceName: manifest.serviceName,
    tableCount: Object.keys(manifest.tables).length,
    routeCount: manifest.routes.length,
    pythonHttpBridgeSource,
    rustHttpBridgeSource,
    pythonBridgeLoc: pythonHttpBridgeSource.split('\n').length,
    rustBridgeLoc: rustHttpBridgeSource.split('\n').length,
    pythonKernelLoc,
    rustKernelLoc,
    pythonCombinedSource,
    rustCombinedSource,
    pythonCombinedLoc: pythonCombinedSource ? pythonCombinedSource.split('\n').length : 0,
    rustCombinedLoc: rustCombinedSource ? rustCombinedSource.split('\n').length : 0,
    targetCodegenLlmTokens: 0,
  };
}
