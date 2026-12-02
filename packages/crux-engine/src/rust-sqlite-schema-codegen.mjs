/**
 * Declarative SQLite + ISLX Law Stdio Bridge Compiler (`packages/crux-engine/src/rust-sqlite-schema-codegen.mjs`).
 *
 * Deterministically compiles a compact declarative JSON schema (`islx.declarative-sqlite-bridge/v1`)
 * declaring SQLite tables, domain catalogs, and JSON-op -> ISLX `usr_fn_*` kernel bindings into
 * standalone `std`-only Rust source (`0` LLM tokens, `0` external Cargo crates).
 *
 * Eliminates hand-authored stateful Rust glue: 100% of table DDL, catalog match arms, parameterized
 * SQLite queries, and `dispatch_method` ISLX law invocations are synthesized directly from the schema.
 */

export const DECLARATIVE_SQLITE_BRIDGE_SCHEMA = 'islx.declarative-sqlite-bridge/v1';

const SAFE_SQL_IDENT_RE = /^[A-Za-z_][A-Za-z0-9_]*$/;

function assertSafeIdent(ident, label) {
  if (typeof ident !== 'string' || !SAFE_SQL_IDENT_RE.test(ident)) {
    throw new Error(`Invalid SQL/schema identifier for ${label}: ${JSON.stringify(ident)}`);
  }
  return ident;
}

function rustStr(val) {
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

export function validateDeclarativeSqliteBridgeSchema(spec) {
  if (!spec || typeof spec !== 'object') {
    throw new Error('Declarative bridge schema must be a non-null JSON object.');
  }
  if (spec.schema !== DECLARATIVE_SQLITE_BRIDGE_SCHEMA) {
    throw new Error(
      `Unsupported bridge schema "${spec.schema}"; expected "${DECLARATIVE_SQLITE_BRIDGE_SCHEMA}".`,
    );
  }
  if (!spec.tables || typeof spec.tables !== 'object' || Object.keys(spec.tables).length === 0) {
    throw new Error('Declarative bridge schema requires at least one SQLite table in "tables".');
  }
  for (const [tName, cols] of Object.entries(spec.tables)) {
    assertSafeIdent(tName, 'table name');
    if (!Array.isArray(cols) || cols.length === 0) {
      throw new Error(`Table "${tName}" must declare a non-empty array of column/constraint DDL strings.`);
    }
  }
  if (!spec.operations || typeof spec.operations !== 'object' || Object.keys(spec.operations).length === 0) {
    throw new Error('Declarative bridge schema requires at least one entry in "operations".');
  }
  return true;
}

function emitSchemaDdlConst(tables) {
  const statements = ['PRAGMA foreign_keys = ON;'];
  for (const [tableName, columnSpecs] of Object.entries(tables)) {
    assertSafeIdent(tableName, 'table');
    const body = columnSpecs.map((c) => `  ${String(c).trim()}`).join(',\n');
    statements.push(`CREATE TABLE IF NOT EXISTS ${tableName} (\n${body}\n);`);
  }
  return `const GENERATED_SCHEMA_DDL: &str = ${rustStr(statements.join('\n'))};`;
}

function emitScopeClassifierFn(scopesMap = {}) {
  const arms = Object.entries(scopesMap).map(([scopeName, flags]) => {
    const [isAdmin = 0, isAccountOnly = 0, isDcrDenied = 0] = Array.isArray(flags) ? flags : [0, 0, 0];
    return `        ${rustStr(scopeName)} => Some((${Number(isAdmin)}_i64, ${Number(isAccountOnly)}_i64, ${Number(isDcrDenied)}_i64)),`;
  });
  return [
    'fn gen_classify_scope(scope: &str) -> Option<(i64, i64, i64)> {',
    '    match scope {',
    ...arms,
    '        _ => None,',
    '    }',
    '}',
  ].join('\n');
}

function emitPlanLookupFn(plansMap = {}) {
  const entries = Object.entries(plansMap);
  const fallbackEntry = entries.find(([, v]) => v.isFree) || entries[0] || [
    'default',
    { code: 0, monthlyCents: 0, projects: 1, isFree: true, hasHigher: false },
  ];
  const arms = entries
    .filter(([k]) => k !== fallbackEntry[0])
    .map(
      ([planId, p]) =>
        `        ${rustStr(planId)} => (${rustStr(planId)}.to_string(), ${Number(p.code)}_i64, ${Number(p.monthlyCents)}_i64, ${Number(p.projects)}_i64, ${Boolean(p.isFree)}, ${Boolean(p.hasHigher)}),`,
    );
  const [fbId, fb] = fallbackEntry;
  return [
    'fn gen_lookup_plan(raw_id: &str) -> (String, i64, i64, i64, bool, bool) {',
    '    match raw_id {',
    ...arms,
    `        _ => (${rustStr(fbId)}.to_string(), ${Number(fb.code)}_i64, ${Number(fb.monthlyCents)}_i64, ${Number(fb.projects)}_i64, ${Boolean(fb.isFree)}, ${Boolean(fb.hasHigher)}),`,
    '    }',
    '}',
  ].join('\n');
}

function emitStrSetMatcherFn(fnName, values = []) {
  if (!Array.isArray(values) || values.length === 0) {
    return `fn ${fnName}(_v: Option<&str>) -> bool { false }`;
  }
  const pat = values.map((v) => `Some(${rustStr(v)})`).join(' | ');
  return `fn ${fnName}(v: Option<&str>) -> bool { matches!(v, ${pat}) }`;
}

function emitCardActionMapperFn(actions = []) {
  const arms = [];
  for (let i = 1; i < actions.length; i++) {
    arms.push(`        ${i} => ${rustStr(actions[i])},`);
  }
  const zeroAction = actions[0] || 'none';
  return [
    "fn gen_map_card_action(code: i64) -> &'static str {",
    '    match code {',
    ...arms,
    `        _ => ${rustStr(zeroAction)},`,
    '    }',
    '}',
  ].join('\n');
}

function emitEntitlementHelper(spec) {
  const catalogs = spec.catalogs || {};
  const laws = spec.lawBindings || {};
  const seatBounds = catalogs.overrideBounds?.seats || [1, 50];
  const projBounds = catalogs.overrideBounds?.projects || [0, 10000];
  const freeProjects = Number(
    Object.values(catalogs.plans || {}).find((p) => p.isFree)?.projects ?? 1,
  );
  const addonMaxQty = Number(catalogs.addonMaxQty ?? 20);
  const noticeBySource = catalogs.noticeBySource || {};
  const noticeByRemedy = catalogs.noticeByRemedy || {};

  const customNotice = noticeBySource.custom || ['custom', false];
  const hiddenNotice = noticeBySource.hidden_custom || ['contact', false];
  const upgNotice = noticeByRemedy.upgrade || ['upgrade', true];
  const extNotice = noticeByRemedy.extra_seats || ['extra_seats', false];
  const cntNotice = noticeByRemedy.contact || ['contact', false];

  return `
struct GenEntitlements {
    plan_id: String,
    is_active: bool,
    seats_limit: i64,
    projects_limit: i64,
    limit_source: &'static str,
    plan_remedy: &'static str,
    notice_key: &'static str,
    offers_upgrade: bool,
}

fn gen_parse_overrides_checked(raw: Option<&str>) -> (Option<i64>, Option<i64>, bool, bool) {
    let Some(s) = raw.filter(|x| !x.is_empty()) else { return (None, None, false, false); };
    let Ok(Val::Obj(root_rc)) = JsonParser::parse(s) else { return (None, None, false, true); };
    let root_map = root_rc.borrow();
    let mut rejected = 0_usize;
    for k in root_map.keys() {
        if k != "limits" && k != "hideFromCustomer" { rejected += 1; }
    }
    let hide_valid = match root_map.get("hideFromCustomer") {
        None | Some(Val::Bool(_)) => true,
        _ => false,
    };
    if !hide_valid { rejected += 1; }
    let mut seats: Option<i64> = None;
    let mut projects: Option<i64> = None;
    match root_map.get("limits") {
        None => {}
        Some(Val::Obj(lim_rc)) => {
            for (lk, lv) in lim_rc.borrow().iter() {
                if lk == "seats" {
                    match lv {
                        Val::Int(n) if (${Number(seatBounds[0])}..=${Number(seatBounds[1])}).contains(n) => seats = Some(*n),
                        _ => rejected += 1,
                    }
                } else if lk == "projects" {
                    match lv {
                        Val::Int(n) if (${Number(projBounds[0])}..=${Number(projBounds[1])}).contains(n) => projects = Some(*n),
                        _ => rejected += 1,
                    }
                } else {
                    rejected += 1;
                }
            }
        }
        Some(_) => rejected += 1,
    }
    let hide = matches!(root_map.get("hideFromCustomer"), Some(Val::Bool(true))) && (seats.is_some() || projects.is_some());
    (seats, projects, hide, rejected > 0)
}

fn gen_parse_overrides(raw: Option<&str>) -> (Option<i64>, Option<i64>, bool) {
    let (s, p, h, _) = gen_parse_overrides_checked(raw);
    (s, p, h)
}

fn gen_serialize_overrides(seats: Option<i64>, projects: Option<i64>, hide: bool) -> Option<String> {
    let mut entries: Vec<(&str, Val)> = Vec::new();
    if let Some(p) = projects { entries.push(("projects", Val::Int(p))); }
    if let Some(s) = seats { entries.push(("seats", Val::Int(s))); }
    if entries.is_empty() { return None; }
    let mut root: Vec<(&str, Val)> = Vec::new();
    if hide { root.push(("hideFromCustomer", Val::Bool(true))); }
    root.push(("limits", val_obj(entries)));
    Some(val_obj(root).to_json_string())
}

fn gen_overrides_val(seats: Option<i64>, projects: Option<i64>) -> Val {
    let mut entries: Vec<(&str, Val)> = Vec::new();
    if let Some(p) = projects { entries.push(("projects", Val::Int(p))); }
    if let Some(s) = seats { entries.push(("seats", Val::Int(s))); }
    val_obj(entries)
}

fn gen_compute_entitlements(rt: &mut Runtime<'_>, team_row: &Val, now_sec: i64) -> Result<GenEntitlements, String> {
    let raw_plan = gen_str_or(team_row, "subscription_plan_id", "");
    let (plan_id, plan_code, _monthly_cents, base_projects, is_free, has_higher) = gen_lookup_plan(&raw_plan);
    let status_opt = gen_opt_str(team_row, "subscription_status");
    let grants_paid = if gen_is_paid_status(status_opt.as_deref()) { 1_i64 } else { 0_i64 };
    let plan_exp = gen_i64_or(team_row, "plan_expires_at_sec", 0).max(0);
    let extra_qty = gen_i64_or(team_row, "extra_seats_qty", 0).clamp(0, ${addonMaxQty});
    let clamped_now = now_sec.max(1);
    let (ov_seats, ov_projects, hide_ov) = gen_parse_overrides(gen_opt_str(team_row, "limit_overrides_json").as_deref());

    let seats_limit = gen_eval_law(
        rt,
        ${rustStr(laws.seatLimit || '')},
        &[plan_code, grants_paid, plan_exp, clamped_now, extra_qty, ov_seats.unwrap_or(-1)],
    )?;
    let is_active = if is_free {
        true
    } else {
        gen_eval_law(rt, ${rustStr(laws.seatLimit || '')}, &[plan_code, grants_paid, plan_exp, clamped_now, 0, -1])? > 1
    };
    let projects_limit = if is_active {
        ov_projects.unwrap_or(base_projects)
    } else {
        match ov_projects { Some(p) if p < ${freeProjects} => p, _ => ${freeProjects} }
    };
    let has_applied_seat_ov = if is_active { ov_seats.is_some() } else { matches!(ov_seats, Some(s) if s < 1) };
    let limit_source = if !has_applied_seat_ov { "plan" } else if hide_ov { "hidden_custom" } else { "custom" };
    let plan_remedy = if !is_active || has_higher {
        "upgrade"
    } else if !is_free && extra_qty < ${addonMaxQty} {
        "extra_seats"
    } else {
        "contact"
    };
    let (notice_key, offers_upgrade) = match limit_source {
        "custom" => (${rustStr(customNotice[0])}, ${Boolean(customNotice[1])}),
        "hidden_custom" => (${rustStr(hiddenNotice[0])}, ${Boolean(hiddenNotice[1])}),
        _ => match plan_remedy {
            "upgrade" => (${rustStr(upgNotice[0])}, ${Boolean(upgNotice[1])}),
            "extra_seats" => (${rustStr(extNotice[0])}, ${Boolean(extNotice[1])}),
            _ => (${rustStr(cntNotice[0])}, ${Boolean(cntNotice[1])}),
        },
    };
    Ok(GenEntitlements { plan_id, is_active, seats_limit, projects_limit, limit_source, plan_remedy, notice_key, offers_upgrade })
}
`.trim();
}

function emitOperationArm(opName, opSpec, rootSpec) {
  const laws = rootSpec.lawBindings || {};
  const catalogs = rootSpec.catalogs || {};
  const maxKeysCap = Number(catalogs.maxLiveKeysCap ?? 20);
  const addonUnitCents = Number(catalogs.addonUnitCents ?? 500);
  const addonMaxQty = Number(catalogs.addonMaxQty ?? 20);

  switch (opSpec.kind) {
    case 'ddl_init':
      return `
        ${rustStr(opName)} => {
            gen_sqlite_exec(db_path, GENERATED_SCHEMA_DDL)?;
            Ok(val_obj(vec![("ok", Val::Bool(true))]))
        }`;

    case 'user_upsert': {
      const tbl = assertSafeIdent(opSpec.table, `${opName}.table`);
      return `
        ${rustStr(opName)} => {
            let uid = gen_str_or(cmd, "userId", "");
            let email = gen_str_or(cmd, "email", "").trim().to_ascii_lowercase();
            let is_adm = gen_flag01(cmd, "isAdmin");
            let banned = gen_i64_or(cmd, "bannedAtSec", 0);
            gen_sqlite_exec(
                db_path,
                &format!(
                    "INSERT INTO ${tbl}(id, email, is_admin, banned_at_sec) VALUES ({}, {}, {}, {}) ON CONFLICT(id) DO UPDATE SET email = excluded.email, is_admin = excluded.is_admin, banned_at_sec = excluded.banned_at_sec;",
                    gen_sql_str(&uid), gen_sql_str(&email), is_adm, gen_sql_pos_or_null(banned)
                ),
            )?;
            Ok(val_obj(vec![("ok", Val::Bool(true))]))
        }`;
    }

    case 'team_upsert': {
      const tbl = assertSafeIdent(opSpec.table, `${opName}.table`);
      const memTbl = assertSafeIdent(opSpec.membershipTable, `${opName}.membershipTable`);
      const ownerRole = String(opSpec.ownerRole || 'owner');
      return `
        ${rustStr(opName)} => {
            let tid = gen_str_or(cmd, "teamId", "");
            let oid = gen_str_or(cmd, "ownerUserId", "");
            let pid = gen_str_or(cmd, "planId", "");
            let status = gen_opt_str(cmd, "subscriptionStatus");
            let exp = gen_i64_or(cmd, "planExpiresAtSec", 0);
            let qty = gen_i64_or(cmd, "extraSeatsAddonQty", 0);
            let stored = gen_serialize_overrides(gen_opt_i64(cmd, "limitOverrideSeats"), gen_opt_i64(cmd, "limitOverrideProjects"), gen_flag01(cmd, "hideOverrides") == 1);
            let mem_id = format!("tm_owner_{tid}");
            gen_sqlite_exec(
                db_path,
                &format!(
                    "INSERT INTO ${tbl}(id, owner_user_id, subscription_plan_id, subscription_status, plan_expires_at_sec, extra_seats_qty, limit_overrides_json) VALUES ({}, {}, {}, {}, {}, {}, {}) ON CONFLICT(id) DO UPDATE SET subscription_plan_id = excluded.subscription_plan_id, subscription_status = excluded.subscription_status, plan_expires_at_sec = excluded.plan_expires_at_sec, extra_seats_qty = excluded.extra_seats_qty, limit_overrides_json = excluded.limit_overrides_json; INSERT OR IGNORE INTO ${memTbl}(id, team_id, user_id, role_id, is_system_role, is_active, expires_at_sec) VALUES ({}, {}, {}, {}, 1, 1, NULL);",
                    gen_sql_str(&tid), gen_sql_str(&oid), gen_sql_str(&pid), gen_sql_opt_str(status.as_deref()), gen_sql_pos_or_null(exp), qty, gen_sql_opt_str(stored.as_deref()), gen_sql_str(&mem_id), gen_sql_str(&tid), gen_sql_str(&oid), gen_sql_str(${rustStr(ownerRole)})
                ),
            )?;
            Ok(val_obj(vec![("ok", Val::Bool(true))]))
        }`;
    }

    case 'scoped_credential_issue': {
      const uTbl = assertSafeIdent(opSpec.usersTable, `${opName}.usersTable`);
      const kTbl = assertSafeIdent(opSpec.keysTable, `${opName}.keysTable`);
      const errs = opSpec.errors || {};
      return `
        ${rustStr(opName)} => {
            let actor_id = gen_str_or(cmd, "actorUserId", "");
            let now_sec = gen_i64_or(cmd, "nowSec", 1).max(1);
            let users = gen_sqlite_rows(db_path, &format!("SELECT * FROM ${uTbl} WHERE id = {};", gen_sql_str(&actor_id)))?;
            let Some(actor) = users.first() else {
                return Ok(gen_err_obj(${rustStr(errs.missingUser || 'USER_NOT_FOUND')}));
            };
            let banned_sec = gen_i64_or(actor, "banned_at_sec", 0).max(0);
            if gen_eval_law(rt, ${rustStr(laws.liveness)}, &[banned_sec, 0, 0, now_sec])? == -1 {
                return Ok(gen_err_obj(${rustStr(errs.suspended || 'ACCOUNT_SUSPENDED')}));
            }
            let is_adm = if gen_i64_or(actor, "is_admin", 0) != 0 { 1 } else { 0 };
            let is_ver = gen_flag01(cmd, "actorVerifiedClient");
            let caller_scopes = gen_str_vec(cmd, "callerScopes");
            let req_scopes = gen_str_vec(cmd, "requestedScopes");
            let team_id = gen_opt_str(cmd, "targetTeamId").filter(|s| !s.is_empty());
            let is_team = if team_id.is_some() { 1 } else { 0 };

            let mut granted: Vec<Val> = Vec::new();
            for sc in &req_scopes {
                let Some((sc_adm, sc_acct, sc_dcr)) = gen_classify_scope(sc) else { continue; };
                let has_sc = if caller_scopes.iter().any(|c| c == sc) { 1 } else { 0 };
                let dec = gen_eval_law(rt, ${rustStr(laws.scopeGrant)}, &[0, has_sc, is_adm, is_ver, sc_adm, sc_dcr, sc_acct, is_team])?;
                if dec == -2 { return Ok(gen_err_obj(${rustStr(errs.suspended || 'ACCOUNT_SUSPENDED')})); }
                if dec == -1 { return Ok(gen_err_obj(${rustStr(errs.escalation || 'SCOPE_ESCALATION_FORBIDDEN')})); }
                if dec == 1 { granted.push(Val::Str(sc.clone())); }
            }
            let owner_where = match team_id.as_deref() {
                Some(t) => format!("team_id = {}", gen_sql_str(t)),
                None => format!("user_id = {} AND team_id IS NULL", gen_sql_str(&actor_id)),
            };
            let live_cnt = gen_query_count(db_path, &format!("SELECT COUNT(*) AS cnt FROM ${kTbl} WHERE {owner_where} AND revoked_at_sec IS NULL AND (expires_at_sec IS NULL OR expires_at_sec > {now_sec});"))?;
            if live_cnt >= ${maxKeysCap} {
                return Ok(gen_err_obj(${rustStr(errs.cap || 'API_KEY_CAP_REACHED')}));
            }
            let granted_val = Val::new_arr(granted);
            let scopes_json = granted_val.to_json_string();
            gen_sqlite_exec(
                db_path,
                &format!(
                    "INSERT INTO ${kTbl}(id, user_id, team_id, key_hash, scopes_json, expires_at_sec, revoked_at_sec) VALUES ({}, {}, {}, {}, {}, {}, NULL);",
                    gen_sql_str(&gen_str_or(cmd, "keyId", "")), gen_sql_str(&actor_id), gen_sql_opt_str(team_id.as_deref()), gen_sql_str(&gen_str_or(cmd, "secretHash", "")), gen_sql_str(&scopes_json), gen_sql_pos_or_null(gen_i64_or(cmd, "expiresAtSec", 0))
                ),
            )?;
            Ok(val_obj(vec![("grantedScopes", granted_val), ("ok", Val::Bool(true))]))
        }`;
    }

    case 'scoped_credential_auth': {
      const uTbl = assertSafeIdent(opSpec.usersTable, `${opName}.usersTable`);
      const kTbl = assertSafeIdent(opSpec.keysTable, `${opName}.keysTable`);
      const errs = opSpec.errors || {};
      return `
        ${rustStr(opName)} => {
            let kid = gen_str_or(cmd, "keyId", "");
            let now_sec = gen_i64_or(cmd, "nowSec", 1).max(1);
            let rows = gen_sqlite_rows(db_path, &format!("SELECT k.*, u.banned_at_sec FROM ${kTbl} k JOIN ${uTbl} u ON u.id = k.user_id WHERE k.id = {};", gen_sql_str(&kid)))?;
            let Some(row) = rows.first() else { return Ok(gen_err_obj(${rustStr(errs.invalid || 'INVALID_CREDENTIAL')})); };
            if gen_str_or(row, "key_hash", "") != gen_str_or(cmd, "secretHash", "") {
                return Ok(gen_err_obj(${rustStr(errs.invalid || 'INVALID_CREDENTIAL')}));
            }
            let live = gen_eval_law(
                rt,
                ${rustStr(laws.liveness)},
                &[gen_i64_or(row, "banned_at_sec", 0).max(0), gen_i64_or(row, "revoked_at_sec", 0).max(0), gen_i64_or(row, "expires_at_sec", 0).max(0), now_sec],
            )?;
            if live == -1 { return Ok(gen_err_obj(${rustStr(errs.suspended || 'ACCOUNT_SUSPENDED')})); }
            if live == 0 { return Ok(gen_err_obj(${rustStr(errs.expired || 'KEY_EXPIRED_OR_REVOKED')})); }

            let stored_team = gen_opt_str(row, "team_id").filter(|s| !s.is_empty());
            let target_team = gen_opt_str(cmd, "targetTeamId").filter(|s| !s.is_empty());
            if stored_team.is_some() && stored_team != target_team {
                return Ok(gen_err_obj(${rustStr(errs.audience || 'AUDIENCE_MISMATCH')}));
            }
            let raw_scopes = match JsonParser::parse(&gen_str_or(row, "scopes_json", "[]")) {
                Ok(Val::Arr(rc)) => rc.borrow().iter().filter_map(|v| if let Val::Str(s) = v { Some(s.clone()) } else { None }).collect::<Vec<_>>(),
                _ => Vec::new(),
            };
            let mut eff: Vec<String> = Vec::new();
            for s in raw_scopes {
                let Some((_adm, acct, _dcr)) = gen_classify_scope(&s) else { continue; };
                if stored_team.is_some() && acct == 1 { continue; }
                eff.push(s);
            }
            if let Some(req) = gen_opt_str(cmd, "requiredScope").filter(|s| !s.is_empty()) {
                if !eff.iter().any(|s| s == &req) { return Ok(gen_err_obj(${rustStr(errs.scope || 'MISSING_SCOPE')})); }
            }
            let aud = if stored_team.is_some() { "team" } else { "personal" };
            Ok(val_obj(vec![
                ("audienceType", Val::Str(aud.to_string())),
                ("grantedScopes", Val::new_arr(eff.into_iter().map(Val::Str).collect())),
                ("ok", Val::Bool(true)),
                ("userId", Val::Str(gen_str_or(row, "user_id", ""))),
            ]))
        }`;
    }

    case 'credential_revoke': {
      const tbl = assertSafeIdent(opSpec.table, `${opName}.table`);
      return `
        ${rustStr(opName)} => {
            let kid = gen_str_or(cmd, "keyId", "");
            let rev = gen_i64_or(cmd, "revokedAtSec", 1);
            gen_sqlite_exec(db_path, &format!("UPDATE ${tbl} SET revoked_at_sec = {rev} WHERE id = {};", gen_sql_str(&kid)))?;
            Ok(val_obj(vec![("ok", Val::Bool(true))]))
        }`;
    }

    case 'entitlement_projection': {
      const tTbl = assertSafeIdent(opSpec.teamsTable, `${opName}.teamsTable`);
      const mTbl = assertSafeIdent(opSpec.membershipsTable, `${opName}.membershipsTable`);
      const iTbl = assertSafeIdent(opSpec.invitationsTable, `${opName}.invitationsTable`);
      return `
        ${rustStr(opName)} => {
            let tid = gen_str_or(cmd, "teamId", "");
            let now_sec = gen_i64_or(cmd, "nowSec", 1);
            let teams = gen_sqlite_rows(db_path, &format!("SELECT * FROM ${tTbl} WHERE id = {};", gen_sql_str(&tid)))?;
            let Some(team_row) = teams.first() else { return Ok(gen_err_obj(${rustStr(opSpec.notFoundError || 'TEAM_NOT_FOUND')})); };
            let ent = gen_compute_entitlements(rt, team_row, now_sec)?;
            let active_mem = gen_query_count(db_path, &format!("SELECT COUNT(*) AS cnt FROM ${mTbl} WHERE team_id = {} AND is_active = 1 AND (expires_at_sec IS NULL OR expires_at_sec > {now_sec});", gen_sql_str(&tid)))?;
            let pending_inv = gen_query_count(db_path, &format!("SELECT COUNT(*) AS cnt FROM ${iTbl} WHERE team_id = {} AND accepted_at_sec IS NULL AND expires_at_sec > {now_sec};", gen_sql_str(&tid)))?;
            let used = active_mem + pending_inv;
            Ok(val_obj(vec![
                ("activeMembers", Val::Int(active_mem)),
                ("isActive", Val::Bool(ent.is_active)),
                ("isFull", Val::Bool(used >= ent.seats_limit)),
                ("limitSource", Val::Str(ent.limit_source.to_string())),
                ("noticeKey", Val::Str(ent.notice_key.to_string())),
                ("offersUpgrade", Val::Bool(ent.offers_upgrade)),
                ("ok", Val::Bool(true)),
                ("pendingInvitations", Val::Int(pending_inv)),
                ("planId", Val::Str(ent.plan_id)),
                ("planRemedy", Val::Str(ent.plan_remedy.to_string())),
                ("projectsLimit", Val::Int(ent.projects_limit)),
                ("seatsLimit", Val::Int(ent.seats_limit)),
                ("usedSeats", Val::Int(used)),
            ]))
        }`;
    }

    case 'admission_guarded_invite': {
      const uTbl = assertSafeIdent(opSpec.usersTable, `${opName}.usersTable`);
      const tTbl = assertSafeIdent(opSpec.teamsTable, `${opName}.teamsTable`);
      const mTbl = assertSafeIdent(opSpec.membershipsTable, `${opName}.membershipsTable`);
      const iTbl = assertSafeIdent(opSpec.invitationsTable, `${opName}.invitationsTable`);
      const ownerRole = String(opSpec.ownerRole || 'owner');
      const admErrs = opSpec.admissionErrors || {};
      const errArms = Object.entries(admErrs)
        .map(([code, errStr]) => `                ${Number(code)} => Ok(gen_err_obj(${rustStr(errStr)})),`)
        .join('\n');
      return `
        ${rustStr(opName)} => {
            let actor_id = gen_str_or(cmd, "actorUserId", "");
            let tid = gen_str_or(cmd, "teamId", "");
            let now_sec = gen_i64_or(cmd, "nowSec", 1).max(1);
            let users = gen_sqlite_rows(db_path, &format!("SELECT * FROM ${uTbl} WHERE id = {};", gen_sql_str(&actor_id)))?;
            let Some(actor) = users.first() else { return Ok(gen_err_obj("ACCOUNT_SUSPENDED")); };
            if gen_eval_law(rt, ${rustStr(laws.liveness)}, &[gen_i64_or(actor, "banned_at_sec", 0).max(0), 0, 0, now_sec])? == -1 {
                return Ok(gen_err_obj("ACCOUNT_SUSPENDED"));
            }
            let mems = gen_sqlite_rows(db_path, &format!("SELECT * FROM ${mTbl} WHERE team_id = {} AND user_id = {} AND is_active = 1;", gen_sql_str(&tid), gen_sql_str(&actor_id)))?;
            let actor_owner = match mems.first() {
                Some(m) if gen_i64_or(m, "is_system_role", 0) != 0 && gen_str_or(m, "role_id", "") == ${rustStr(ownerRole)} => 1_i64,
                _ => 0_i64,
            };
            let role_id = gen_str_or(cmd, "roleId", "member");
            let is_sys = gen_flag01(cmd, "isSystemRole");
            let inv_owner = if is_sys == 1 && role_id == ${rustStr(ownerRole)} { 1 } else { 0 };
            let email = gen_str_or(cmd, "email", "").trim().to_ascii_lowercase();
            let dup = gen_query_count(db_path, &format!("SELECT COUNT(*) AS cnt FROM ${iTbl} WHERE team_id = {} AND email = {} AND accepted_at_sec IS NULL AND expires_at_sec > {now_sec};", gen_sql_str(&tid), gen_sql_str(&email)))?;
            let teams = gen_sqlite_rows(db_path, &format!("SELECT * FROM ${tTbl} WHERE id = {};", gen_sql_str(&tid)))?;
            let Some(team_row) = teams.first() else { return Ok(gen_err_obj("TEAM_NOT_FOUND")); };
            let ent = gen_compute_entitlements(rt, team_row, now_sec)?;
            let active_mem = gen_query_count(db_path, &format!("SELECT COUNT(*) AS cnt FROM ${mTbl} WHERE team_id = {} AND is_active = 1 AND (expires_at_sec IS NULL OR expires_at_sec > {now_sec});", gen_sql_str(&tid)))?;
            let pending_inv = gen_query_count(db_path, &format!("SELECT COUNT(*) AS cnt FROM ${iTbl} WHERE team_id = {} AND accepted_at_sec IS NULL AND expires_at_sec > {now_sec};", gen_sql_str(&tid)))?;

            let adm = if ent.seats_limit <= 0 && actor_owner == 1 && inv_owner == 0 && dup == 0 {
                0
            } else {
                gen_eval_law(rt, ${rustStr(laws.seatAdmission)}, &[actor_owner, inv_owner, if dup > 0 { 1 } else { 0 }, active_mem.max(1), pending_inv.max(0), ent.seats_limit.max(1)])?
            };
            match adm {
${errArms}
                _ => {
                    gen_sqlite_exec(
                        db_path,
                        &format!(
                            "INSERT INTO ${iTbl}(id, team_id, email, role_id, is_system_role, invited_by, expires_at_sec, accepted_at_sec) VALUES ({}, {}, {}, {}, {}, {}, {}, NULL);",
                            gen_sql_str(&gen_str_or(cmd, "invitationId", "")), gen_sql_str(&tid), gen_sql_str(&email), gen_sql_str(&role_id), is_sys, gen_sql_str(&actor_id), gen_i64_or(cmd, "expiresAtSec", now_sec + 3600)
                        ),
                    )?;
                    Ok(val_obj(vec![("ok", Val::Bool(true)), ("seatsLimit", Val::Int(ent.seats_limit)), ("usedSeatsAfter", Val::Int(active_mem + pending_inv + 1))]))
                }
            }
        }`;
    }

    case 'plan_quote_and_selector':
      return `
        ${rustStr(opName)} => {
            let (_pid, _pcode, monthly_cents, _proj, is_free_bool, _higher) = gen_lookup_plan(&gen_str_or(cmd, "planId", ""));
            let is_free = if gen_opt_str(cmd, "planId").is_some() { if is_free_bool { 1 } else { 0 } } else { gen_flag01(cmd, "isFree") };
            let is_yearly = if gen_str_or(cmd, "interval", "month") == "year" { 1 } else { 0 };
            let qty = gen_i64_or(cmd, "addonExtraSeatsQty", 0).clamp(0, ${addonMaxQty});
            let plan_amt = gen_eval_law(rt, ${rustStr(laws.planCharge)}, &[monthly_cents, is_yearly, 0, 0])?;
            let total_amt = gen_eval_law(rt, ${rustStr(laws.planCharge)}, &[monthly_cents, is_yearly, ${addonUnitCents}, qty])?;
            let status = gen_opt_str(cmd, "status");
            let must_pay = gen_is_must_pay_status(status.as_deref());
            let inv_cancel = !gen_is_no_cancel_invoice_status(status.as_deref());
            let act_code = gen_eval_law(
                rt,
                ${rustStr(laws.cardAction)},
                &[gen_flag01(cmd, "canManage"), is_free, gen_flag01(cmd, "isCurrent"), if must_pay { 1 } else { 0 }, gen_flag01(cmd, "hasActiveSubscription"), gen_flag01(cmd, "cancelAtPeriodEnd"), gen_flag01(cmd, "matchesCurrentInterval"), gen_flag01(cmd, "offersTrial")],
            )?;
            Ok(val_obj(vec![
                ("addonAmountCents", Val::Int(total_amt - plan_amt)),
                ("cardAction", Val::Str(gen_map_card_action(act_code).to_string())),
                ("invoiceOnCancel", Val::Bool(inv_cancel)),
                ("mustPayOrCancel", Val::Bool(must_pay)),
                ("ok", Val::Bool(true)),
                ("planAmountCents", Val::Int(plan_amt)),
                ("totalAmountCents", Val::Int(total_amt)),
            ]))
        }`;

    case 'stateless_scope_and_role_guard': {
      const ownerRole = String(opSpec.ownerRole || 'owner');
      return `
        ${rustStr(opName)} => {
            let mode = gen_str_or(cmd, "mode", "");
            if mode == "is_owner_role" {
                let role_id = gen_str_or(cmd, "roleId", "");
                let is_sys = gen_flag01(cmd, "isSystemRole");
                let flag = if is_sys == 1 && role_id == ${rustStr(ownerRole)} { 1 } else { 0 };
                let adm = gen_eval_law(rt, ${rustStr(laws.seatAdmission)}, &[1, flag, 0, 1, 0, 5])?;
                return Ok(val_obj(vec![("isOwnerRole", Val::Bool(adm == -2)), ("ok", Val::Bool(true))]));
            }
            if mode == "is_account_only" {
                let sc = gen_str_or(cmd, "scope", "");
                let acct = match gen_classify_scope(&sc) { Some((_adm, a, _dcr)) => a, None => 1 };
                let dec = gen_eval_law(rt, ${rustStr(laws.scopeGrant)}, &[0, 1, 1, 1, 0, 0, acct, 1])?;
                return Ok(val_obj(vec![("isAccountOnly", Val::Bool(dec == 0)), ("ok", Val::Bool(true))]));
            }
            let req_scopes = gen_str_vec(cmd, "scopes");
            let is_adm = gen_flag01(cmd, "isAdmin");
            let is_ver = gen_flag01(cmd, "isVerified");
            let is_team = gen_flag01(cmd, "isTeamBound");
            let mut out: Vec<Val> = Vec::new();
            for sc in req_scopes {
                match mode.as_str() {
                    "clamp_public" => {
                        let Some((sc_adm, _acct, sc_dcr)) = gen_classify_scope(&sc) else { continue; };
                        if sc_adm == 1 { continue; }
                        if gen_eval_law(rt, ${rustStr(laws.scopeGrant)}, &[0, 1, 0, is_ver, 0, sc_dcr, 0, 0])? == 1 {
                            out.push(Val::Str(sc));
                        }
                    }
                    "clamp_admin" => {
                        let Some((sc_adm, _acct, _dcr)) = gen_classify_scope(&sc) else { continue; };
                        if sc_adm == 0 { continue; }
                        if gen_eval_law(rt, ${rustStr(laws.scopeGrant)}, &[0, 1, is_adm, is_ver, 1, 0, 1, 0])? == 1 {
                            out.push(Val::Str(sc));
                        }
                    }
                    "audience" => {
                        let (sc_adm, sc_acct) = match gen_classify_scope(&sc) { Some((a, b, _)) => (a, b), None => (0, 1) };
                        if gen_eval_law(rt, ${rustStr(laws.scopeGrant)}, &[0, 1, 1, 1, sc_adm, 0, sc_acct, is_team])? == 1 {
                            out.push(Val::Str(sc));
                        }
                    }
                    _ => {
                        if gen_classify_scope(&sc).is_some() { out.push(Val::Str(sc)); }
                    }
                }
            }
            Ok(val_obj(vec![("grantedScopes", Val::new_arr(out)), ("ok", Val::Bool(true))]))
        }`;
    }

    case 'stateless_entitlement_and_override_eval': {
      const freeEntry = Object.values(catalogs.plans || {}).find((p) => p.isFree) || { projects: 1 };
      const freeSeats = 1;
      const freeProjects = Number(freeEntry.projects ?? 1);
      return `
        ${rustStr(opName)} => {
            let sub_op = gen_str_or(cmd, "subOp", "compute");
            if sub_op == "serialize_overrides" {
                let st = gen_serialize_overrides(gen_opt_i64(cmd, "seats"), gen_opt_i64(cmd, "projects"), gen_flag01(cmd, "hideFromCustomer") == 1);
                return Ok(val_obj(vec![("ok", Val::Bool(true)), ("stored", match st { Some(s) => Val::Str(s), None => Val::Null })]));
            }
            if sub_op == "select_limit_source" {
                let k = gen_str_or(cmd, "key", "seats");
                let has_app = cmd.get_prop("appliedLimitOverrides").ok().and_then(|v| v.get_prop(&k).ok()).filter(|v| !matches!(v, Val::Null)).is_some();
                let has_cust = cmd.get_prop("customerLimitOverrides").ok().and_then(|v| v.get_prop(&k).ok()).filter(|v| !matches!(v, Val::Null)).is_some();
                let src = if !has_app { "plan" } else if !has_cust { "hidden_custom" } else { "custom" };
                return Ok(val_obj(vec![("limitSource", Val::Str(src.to_string())), ("ok", Val::Bool(true))]));
            }
            let (plan_id, plan_code, _mc, base_proj, is_free, _hh) = gen_lookup_plan(&gen_str_or(cmd, "planId", ""));
            let raw_ov = gen_opt_str(cmd, "limitOverrides");
            let (ov_seats, ov_proj, hide_ov, warn) = gen_parse_overrides_checked(raw_ov.as_deref());
            if sub_op == "reset_overrides" {
                if is_free {
                    return Ok(val_obj(vec![("ok", Val::Bool(true)), ("resetRequired", Val::Bool(false)), ("validationWarning", Val::Bool(warn))]));
                }
                let kept_s = ov_seats.filter(|&s| s < ${freeSeats});
                let kept_p = ov_proj.filter(|&p| p < ${freeProjects});
                let prev_cnt = usize::from(ov_seats.is_some()) + usize::from(ov_proj.is_some());
                let kept_cnt = usize::from(kept_s.is_some()) + usize::from(kept_p.is_some());
                if prev_cnt == kept_cnt {
                    return Ok(val_obj(vec![("ok", Val::Bool(true)), ("resetRequired", Val::Bool(false)), ("validationWarning", Val::Bool(warn))]));
                }
                let next_stored = gen_serialize_overrides(kept_s, kept_p, hide_ov);
                return Ok(val_obj(vec![
                    ("limitOverrides", match next_stored { Some(s) => Val::Str(s), None => Val::Null }),
                    ("ok", Val::Bool(true)),
                    ("previousHideFromCustomer", Val::Bool(hide_ov)),
                    ("previousLimits", gen_overrides_val(ov_seats, ov_proj)),
                    ("resetRequired", Val::Bool(true)),
                    ("validationWarning", Val::Bool(warn)),
                ]));
            }
            let status_opt = gen_opt_str(cmd, "subscriptionStatus");
            let grants_paid = if gen_is_paid_status(status_opt.as_deref()) { 1_i64 } else { 0_i64 };
            let plan_exp = gen_i64_or(cmd, "planExpiresAtSec", 0).max(0);
            let clamped_now = gen_i64_or(cmd, "nowSec", 1).max(1);
            let extra_seats = gen_i64_or(cmd, "extraSeats", 0).max(0);
            let extra_proj = gen_i64_or(cmd, "extraProjects", 0).max(0);
            let is_active = if is_free {
                true
            } else {
                gen_eval_law(rt, ${rustStr(laws.seatLimit || '')}, &[plan_code, grants_paid, plan_exp, clamped_now, 0, -1])? > 1
            };
            let app_seats = if is_active { ov_seats } else { ov_seats.filter(|&s| s < ${freeSeats}) };
            let app_proj = if is_active { ov_proj } else { ov_proj.filter(|&p| p < ${freeProjects}) };
            let seats_lim = gen_eval_law(
                rt,
                ${rustStr(laws.seatLimit || '')},
                &[plan_code, grants_paid, plan_exp, clamped_now, if is_active { extra_seats } else { 0 }, ov_seats.unwrap_or(-1)],
            )?;
            let proj_lim = app_proj.unwrap_or_else(|| if is_active { base_proj + extra_proj } else { ${freeProjects} });
            let app_val = gen_overrides_val(app_seats, app_proj);
            let cust_val = if hide_ov { val_obj(Vec::new()) } else { gen_overrides_val(app_seats, app_proj) };
            Ok(val_obj(vec![
                ("appliedLimitOverrides", app_val),
                ("customerLimitOverrides", cust_val),
                ("isActive", Val::Bool(is_active)),
                ("limits", val_obj(vec![("projects", Val::Int(proj_lim)), ("seats", Val::Int(seats_lim))])),
                ("ok", Val::Bool(true)),
                ("planId", Val::Str(plan_id)),
                ("validationWarning", Val::Bool(warn)),
            ]))
        }`;
    }

    case 'windowed_refund_and_record': {
      const tbl = assertSafeIdent(opSpec.table, `${opName}.table`);
      const reasons = opSpec.ineligibleReasons || {};
      return `
        ${rustStr(opName)} => {
            let start_sec = gen_i64_or(cmd, "contractStartSec", 0);
            let paid_sec = gen_i64_or(cmd, "firstInvoicePaidAtSec", 0).max(0);
            let eff_start = if paid_sec > start_sec { paid_sec } else { start_sec };
            let now_sec = gen_i64_or(cmd, "nowSec", eff_start);
            let status_wd = if gen_is_withdrawable_status(gen_opt_str(cmd, "status").as_deref()) { 1 } else { 0 };
            let is_cons = gen_flag01(cmd, "isConsumer");
            let already_wd = gen_flag01(cmd, "alreadyWithdrawn");
            let consent = gen_flag01(cmd, "consentImmediateStart");
            let amt_paid = gen_i64_or(cmd, "amountPaidCents", 0).max(0);
            let used_days = gen_i64_or(cmd, "usedDays", 0).clamp(0, 30);
            let extra = gen_i64_or(cmd, "extraChargesCents", 0).max(0);
            let credited = gen_i64_or(cmd, "alreadyCreditedCents", 0).max(0);

            let mut lo = eff_start;
            let mut hi = eff_start + 400 * 86_400;
            while lo < hi {
                let mid = lo + (hi - lo) / 2;
                if gen_eval_law(rt, ${rustStr(laws.withdrawalRefund)}, &[100, start_sec, paid_sec, mid, 1, 1, 0, 0, 0, 0, 0])? >= 0 {
                    lo = mid + 1;
                } else {
                    hi = mid;
                }
            }
            let win_end = lo;
            let total_ref = gen_eval_law(rt, ${rustStr(laws.withdrawalRefund)}, &[amt_paid, start_sec, paid_sec, now_sec, status_wd, is_cons, already_wd, consent, used_days, extra, 0])?;
            if total_ref < 0 {
                let r = if status_wd == 0 { ${rustStr(reasons.status || 'status')} } else if is_cons == 0 { ${rustStr(reasons.consumer || 'not_consumer')} } else { ${rustStr(reasons.window || 'window_closed')} };
                return Ok(val_obj(vec![("effectiveStartSec", Val::Int(eff_start)), ("eligible", Val::Bool(false)), ("ok", Val::Bool(false)), ("reason", Val::Str(r.to_string())), ("windowEndSec", Val::Int(win_end))]));
            }
            let ref_now = gen_eval_law(rt, ${rustStr(laws.withdrawalRefund)}, &[amt_paid, start_sec, paid_sec, now_sec, status_wd, is_cons, already_wd, consent, used_days, extra, credited])?;
            let kind = if amt_paid == 0 { "none" } else if consent == 1 { "prorated" } else { "full" };
            gen_sqlite_exec(
                db_path,
                &format!(
                    "INSERT OR REPLACE INTO ${tbl}(id, team_id, contract_start_sec, withdrawn_at_sec, refund_cents, refund_now_cents, refund_kind) VALUES ({}, {}, {eff_start}, {now_sec}, {total_ref}, {ref_now}, {});",
                    gen_sql_str(&gen_str_or(cmd, "withdrawalId", "")), gen_sql_str(&gen_str_or(cmd, "teamId", "")), gen_sql_str(kind)
                ),
            )?;
            Ok(val_obj(vec![("effectiveStartSec", Val::Int(eff_start)), ("eligible", Val::Bool(true)), ("ok", Val::Bool(true)), ("refundCents", Val::Int(total_ref)), ("refundKind", Val::Str(kind.to_string())), ("refundNowCents", Val::Int(ref_now)), ("windowEndSec", Val::Int(win_end))]))
        }`;
    }

    case 'multi_table_counts': {
      const metrics = opSpec.metrics || {};
      const metricLines = [];
      const outFields = ['("ok", Val::Bool(true))'];
      for (const [mName, rawSql] of Object.entries(metrics)) {
        assertSafeIdent(mName, `metric ${mName}`);
        const fmtSql = String(rawSql).replaceAll('{nowSec}', '{now_sec}');
        metricLines.push(`            let m_${mName} = gen_query_count(db_path, &format!(${rustStr(fmtSql)}))?;`);
        outFields.push(`(${rustStr(mName)}, Val::Int(m_${mName}))`);
      }
      return `
        ${rustStr(opName)} => {
            let now_sec = gen_i64_or(cmd, "nowSec", 1);
${metricLines.join('\n')}
            Ok(val_obj(vec![${outFields.join(', ')}]))
        }`;
    }

    default:
      throw new Error(`Unsupported declarative operation kind "${opSpec.kind}" on op "${opName}".`);
  }
}

/**
 * Deterministically emits standalone `std`-only Rust SQLite + JSON stdio bridge code from `bridgeSchema`.
 */
export function compileDeclarativeSqliteBridgeToRust(bridgeSchema) {
  validateDeclarativeSqliteBridgeSchema(bridgeSchema);
  const sqliteBin = String(bridgeSchema.sqliteBinary || '/usr/bin/sqlite3');
  const catalogs = bridgeSchema.catalogs || {};
  const opArms = Object.entries(bridgeSchema.operations).map(([name, spec]) =>
    emitOperationArm(name, spec, bridgeSchema),
  );

  const rustSource = [
    '// @generated by @ship-gate/crux-engine/rust-sqlite-schema-codegen (0 LLM tokens)',
    `const GENERATED_SQLITE_BIN: &str = ${rustStr(sqliteBin)};`,
    emitSchemaDdlConst(bridgeSchema.tables),
    '',
    `fn gen_sql_str(s: &str) -> String { format!("'{}'", s.replace('\\'', "''")) }`,
    `fn gen_sql_opt_str(opt: Option<&str>) -> String { match opt { Some(s) => gen_sql_str(s), None => "NULL".to_string() } }`,
    `fn gen_sql_pos_or_null(v: i64) -> String { if v > 0 { v.to_string() } else { "NULL".to_string() } }`,
    `fn gen_err_obj(code: &str) -> Val { val_obj(vec![("errorCode", Val::Str(code.to_string())), ("ok", Val::Bool(false))]) }`,
    '',
    'fn gen_sqlite_exec(db_path: &str, sql: &str) -> Result<(), String> {',
    '    let out = std::process::Command::new(GENERATED_SQLITE_BIN).arg(db_path).arg(sql).output().map_err(|e| format!("sqlite3 spawn error: {e}"))?;',
    '    if !out.status.success() { return Err(format!("sqlite3 exec error: {}", String::from_utf8_lossy(&out.stderr).trim())); }',
    '    Ok(())',
    '}',
    '',
    'fn gen_sqlite_rows(db_path: &str, sql: &str) -> Result<Vec<Val>, String> {',
    '    let out = std::process::Command::new(GENERATED_SQLITE_BIN).arg("-json").arg(db_path).arg(sql).output().map_err(|e| format!("sqlite3 spawn error: {e}"))?;',
    '    if !out.status.success() { return Err(format!("sqlite3 query error: {}", String::from_utf8_lossy(&out.stderr).trim())); }',
    '    let txt = String::from_utf8_lossy(&out.stdout);',
    '    let trimmed = txt.trim();',
    '    if trimmed.is_empty() { return Ok(Vec::new()); }',
    '    match JsonParser::parse(trimmed)? { Val::Arr(rc) => Ok(rc.borrow().clone()), _ => Ok(Vec::new()) }',
    '}',
    '',
    'fn gen_opt_str(obj: &Val, k: &str) -> Option<String> { match obj.get_prop(k).ok()? { Val::Str(s) => Some(s), _ => None } }',
    'fn gen_str_or(obj: &Val, k: &str, d: &str) -> String { gen_opt_str(obj, k).unwrap_or_else(|| d.to_string()) }',
    'fn gen_opt_i64(obj: &Val, k: &str) -> Option<i64> {',
    '    match obj.get_prop(k).ok()? {',
    '        Val::Null => None,',
    '        Val::Int(n) => Some(n),',
    '        Val::Bool(b) => Some(if b { 1 } else { 0 }),',
    '        Val::Float(f) if f.is_finite() => Some(f.trunc() as i64),',
    '        Val::Str(s) => s.parse::<i64>().ok(),',
    '        _ => None,',
    '    }',
    '}',
    'fn gen_i64_or(obj: &Val, k: &str, d: i64) -> i64 { gen_opt_i64(obj, k).unwrap_or(d) }',
    'fn gen_flag01(obj: &Val, k: &str) -> i64 { match obj.get_prop(k).ok() { Some(Val::Bool(b)) => if b { 1 } else { 0 }, Some(Val::Int(n)) => if n != 0 { 1 } else { 0 }, _ => 0 } }',
    'fn gen_str_vec(obj: &Val, k: &str) -> Vec<String> { match obj.get_prop(k).ok() { Some(Val::Arr(rc)) => rc.borrow().iter().filter_map(|v| if let Val::Str(s) = v { Some(s.clone()) } else { None }).collect(), _ => Vec::new() } }',
    'fn gen_query_count(db_path: &str, sql: &str) -> Result<i64, String> { Ok(gen_sqlite_rows(db_path, sql)?.first().and_then(|r| gen_opt_i64(r, "cnt")).unwrap_or(0)) }',
    'fn gen_eval_law(rt: &mut Runtime<\'_>, method: &str, args: &[i64]) -> Result<i64, String> { dispatch_method(rt, method, Val::new_arr(args.iter().map(|&n| Val::Int(n)).collect()))?.as_i64() }',
    '',
    emitScopeClassifierFn(catalogs.scopes),
    emitPlanLookupFn(catalogs.plans),
    emitStrSetMatcherFn('gen_is_paid_status', catalogs.paidStatuses),
    emitStrSetMatcherFn('gen_is_withdrawable_status', catalogs.withdrawableStatuses),
    emitStrSetMatcherFn('gen_is_must_pay_status', catalogs.mustPayStatuses),
    emitStrSetMatcherFn('gen_is_no_cancel_invoice_status', catalogs.noCancelInvoiceStatuses),
    emitCardActionMapperFn(catalogs.cardActions),
    emitEntitlementHelper(bridgeSchema),
    '',
    'fn gen_dispatch_sqlite_op(rt: &mut Runtime<\'_>, db_path: &str, cmd: &Val) -> Result<Val, String> {',
    '    let op = gen_str_or(cmd, "op", "");',
    '    match op.as_str() {',
    '        "eval_law" => {',
    '            let m = gen_str_or(cmd, "method", "");',
    '            let args = match cmd.get_prop("args").ok() { Some(v @ Val::Arr(_)) => v, _ => Val::new_arr(Vec::new()) };',
    '            let res = dispatch_method(rt, &m, args)?;',
    '            Ok(val_obj(vec![("ok", Val::Bool(true)), ("result", res)]))',
    '        }',
    ...opArms,
    '        _ => Err(format!("Unknown subsystem command op \\"{op}\\"")),',
    '    }',
    '}',
    '',
    'fn try_run_sqlite_cli_mode() -> Option<i32> {',
    '    let args: Vec<String> = std::env::args().collect();',
    '    let mut db_path: Option<String> = None;',
    '    let mut i = 1;',
    '    while i < args.len() {',
    '        if args[i] == "--db" && i + 1 < args.len() { db_path = Some(args[i + 1].clone()); break; }',
    '        i += 1;',
    '    }',
    '    let db = db_path?;',
    '    let mut raw_input = String::new();',
    '    if let Err(e) = std::io::Read::read_to_string(&mut std::io::stdin(), &mut raw_input) {',
    '        eprintln!("stdin read error: {e}");',
    '        return Some(1);',
    '    }',
    '    let cmd = match JsonParser::parse(raw_input.trim()) {',
    '        Ok(v) => v,',
    '        Err(e) => {',
    '            println!("{}", val_obj(vec![("errorCode", Val::Str("INVALID_JSON_COMMAND".to_string())), ("errorMessage", Val::Str(e)), ("ok", Val::Bool(false))]).to_json_string());',
    '            return Some(0);',
    '        }',
    '    };',
    '    let stdin = io::stdin();',
    '    let stdout = io::stdout();',
    '    let Ok(initial_state) = AppState::new() else { return Some(1); };',
    '    let mut rt = Runtime {',
    '        io_ctx: IoCtx { reader: BufReader::new(stdin.lock()), writer: BufWriter::new(stdout.lock()) },',
    '        state: initial_state,',
    '        wasm_memory: Vec::new(),',
    '        current_call_id: 0,',
    '        next_effect_id: 1,',
    '        pending_effect_results: HashMap::new(),',
    '    };',
    '    let response = match gen_dispatch_sqlite_op(&mut rt, &db, &cmd) {',
    '        Ok(val) => val,',
    '        Err(msg) => val_obj(vec![("errorCode", Val::Str("SUBSYSTEM_RUNTIME_ERROR".to_string())), ("errorMessage", Val::Str(msg)), ("ok", Val::Bool(false))]),',
    '    };',
    '    drop(rt);',
    '    println!("{}", response.to_json_string());',
    '    Some(0)',
    '}',
    '',
  ].join('\n');

  const countLines = (txt) => (txt.length === 0 ? 0 : txt.replace(/\n$/, '').split('\n').length);

  return {
    ok: true,
    rustSource,
    generatedRustLoc: countLines(rustSource),
    tableCount: Object.keys(bridgeSchema.tables).length,
    operationCount: Object.keys(bridgeSchema.operations).length,
    targetCodegenLlmTokens: 0,
  };
}
