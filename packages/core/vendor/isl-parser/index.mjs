import * as fs from 'fs/promises';
import { readdir, readFile } from 'fs/promises';
import { join, extname } from 'path';

// src/index.ts

// src/declared-owner-role.ts
var PRINCIPAL_ENTITY_NAMES = /* @__PURE__ */ new Set(["user", "account", "actor", "principal", "person", "identity"]);
var compact = (name) => name.replace(/_/g, "").toLowerCase();
function referencedEntity(field2) {
  for (const annotation of field2.annotations ?? []) {
    const raw = annotation.name;
    const name = typeof raw === "string" ? raw : raw?.name ?? "";
    if (name.toLowerCase() !== "references") continue;
    const value = annotation.value;
    const text = typeof value === "string" ? value : typeof value?.value === "string" ? value.value : typeof value?.name === "string" ? value.name : Array.isArray(value?.parts) ? value.parts.map((p) => p.name ?? "").filter(Boolean).join(".") : void 0;
    const entity = text?.trim().split(".")[0]?.trim();
    if (entity) return entity;
  }
  return void 0;
}
function hasOwnerColumn(entity) {
  const entityName = compact(entity.name.name);
  if (entityName === "user" || entityName === "users") return true;
  return (entity.fields ?? []).some((field2) => {
    const name = compact(field2.name.name);
    if (name === "owneruserid") return true;
    if (name !== "ownerid" && name !== "userid") return false;
    const target = referencedEntity(field2);
    return target !== void 0 && PRINCIPAL_ENTITY_NAMES.has(target.toLowerCase());
  });
}
function resolveDeclaredOwnerRole(domain) {
  if (!domain) return;
  const ownerRole = (domain.roles?.roles ?? []).find((role) => role.name.name === "owner");
  if (!ownerRole) return;
  for (const entity of domain.entities ?? []) {
    const rules = entity.permissions?.rules ?? [];
    if (!rules.some((rule) => rule.allow.owner) || hasOwnerColumn(entity)) continue;
    for (const rule of rules) {
      if (!rule.allow.owner) continue;
      rule.allow.owner = false;
      if (!rule.allow.roles.some((role) => role.name === "owner")) {
        rule.allow.roles.push({ ...ownerRole.name, location: rule.allow.location ?? ownerRole.name.location });
      }
    }
  }
}

// src/errors.ts
var LEXER_ERRORS = {
  UNEXPECTED_CHARACTER: { code: "L001" },
  UNTERMINATED_STRING: { code: "L002" },
  UNTERMINATED_REGEX: { code: "L003" },
  INVALID_ESCAPE: { code: "L004" },
  INVALID_NUMBER: { code: "L005" },
  UNTERMINATED_COMMENT: { code: "L006" }
};
var PARSER_ERRORS = {
  UNEXPECTED_TOKEN: { code: "P001" },
  EXPECTED_TOKEN: { code: "P002" },
  EXPECTED_IDENTIFIER: { code: "P003" },
  EXPECTED_TYPE: { code: "P004" },
  EXPECTED_EXPRESSION: { code: "P005" },
  MISSING_CLOSING_BRACE: { code: "P006" },
  MISSING_CLOSING_PAREN: { code: "P007" },
  MISSING_CLOSING_BRACKET: { code: "P008" },
  DUPLICATE_FIELD: { code: "P009" },
  DUPLICATE_ENTITY: { code: "P010" },
  DUPLICATE_BEHAVIOR: { code: "P011" },
  DUPLICATE_TYPE: { code: "P012" },
  MISSING_VERSION: { code: "P013" },
  INVALID_CONSTRAINT: { code: "P014" },
  INVALID_ANNOTATION: { code: "P015" },
  INVALID_LIFECYCLE: { code: "P016" },
  EXPECTED_STATEMENT: { code: "P017" },
  INVALID_OPERATOR: { code: "P018" },
  UNCLOSED_BLOCK: { code: "P019" }
};
var ISL_KEYWORDS = [
  "domain",
  "entity",
  "behavior",
  "type",
  "enum",
  "view",
  "policy",
  "invariants",
  "scenarios",
  "chaos",
  "input",
  "output",
  "success",
  "errors",
  "preconditions",
  "postconditions",
  "temporal",
  "security",
  "version",
  "owner",
  "use",
  "imports",
  "from",
  "lifecycle",
  "actors",
  "description",
  "when",
  "retriable",
  "retry_after",
  "eventually",
  "always",
  "within",
  "never",
  "immediately",
  "requires",
  "rate_limit",
  "compliance",
  "given",
  "then",
  "inject",
  // Full-stack keywords
  "api",
  "endpoint",
  "storage",
  "workflow",
  "event",
  "handler",
  "screen",
  "config",
  "middleware",
  "auth",
  "params",
  "headers",
  "body",
  "engine",
  "table",
  "indexes",
  "form",
  "component",
  "navigation",
  "env",
  "secret",
  "emits",
  "subscribes",
  "step",
  "parallel",
  "await",
  "retry",
  "rollback",
  "submit",
  "layout"
];
function findSimilar(target, candidates, options = {}) {
  const maxDistance = options.maxDistance ?? 3;
  const results = [];
  for (const candidate of candidates) {
    const distance = levenshteinDistance(target.toLowerCase(), candidate.toLowerCase());
    if (distance <= maxDistance) {
      results.push({ value: candidate, distance });
    }
  }
  return results.sort((a, b) => a.distance - b.distance);
}
function levenshteinDistance(a, b) {
  const matrix = [];
  for (let i = 0; i <= b.length; i++) {
    matrix[i] = [i];
  }
  for (let j = 0; j <= a.length; j++) {
    matrix[0][j] = j;
  }
  for (let i = 1; i <= b.length; i++) {
    for (let j = 1; j <= a.length; j++) {
      const cost = a[j - 1] === b[i - 1] ? 0 : 1;
      matrix[i][j] = Math.min(
        matrix[i - 1][j] + 1,
        // deletion
        matrix[i][j - 1] + 1,
        // insertion
        matrix[i - 1][j - 1] + cost
        // substitution
      );
    }
  }
  return matrix[b.length][a.length];
}
var ErrorCode = {
  // Lexer errors (E0001-E0099)
  UNEXPECTED_CHARACTER: LEXER_ERRORS.UNEXPECTED_CHARACTER.code,
  UNTERMINATED_STRING: LEXER_ERRORS.UNTERMINATED_STRING.code,
  UNTERMINATED_REGEX: LEXER_ERRORS.UNTERMINATED_REGEX.code,
  INVALID_ESCAPE: LEXER_ERRORS.INVALID_ESCAPE.code,
  INVALID_NUMBER: LEXER_ERRORS.INVALID_NUMBER.code,
  UNTERMINATED_COMMENT: LEXER_ERRORS.UNTERMINATED_COMMENT.code,
  // Parser errors (E0100-E0199)
  UNEXPECTED_TOKEN: PARSER_ERRORS.UNEXPECTED_TOKEN.code,
  EXPECTED_TOKEN: PARSER_ERRORS.EXPECTED_TOKEN.code,
  EXPECTED_IDENTIFIER: PARSER_ERRORS.EXPECTED_IDENTIFIER.code,
  EXPECTED_TYPE: PARSER_ERRORS.EXPECTED_TYPE.code,
  EXPECTED_EXPRESSION: PARSER_ERRORS.EXPECTED_EXPRESSION.code,
  MISSING_CLOSING_BRACE: PARSER_ERRORS.MISSING_CLOSING_BRACE.code,
  MISSING_CLOSING_PAREN: PARSER_ERRORS.MISSING_CLOSING_PAREN.code,
  MISSING_CLOSING_BRACKET: PARSER_ERRORS.MISSING_CLOSING_BRACKET.code,
  DUPLICATE_FIELD: PARSER_ERRORS.DUPLICATE_FIELD.code,
  DUPLICATE_ENTITY: PARSER_ERRORS.DUPLICATE_ENTITY.code,
  DUPLICATE_BEHAVIOR: PARSER_ERRORS.DUPLICATE_BEHAVIOR.code,
  DUPLICATE_TYPE: PARSER_ERRORS.DUPLICATE_TYPE.code,
  MISSING_VERSION: PARSER_ERRORS.MISSING_VERSION.code,
  INVALID_CONSTRAINT: PARSER_ERRORS.INVALID_CONSTRAINT.code,
  INVALID_ANNOTATION: PARSER_ERRORS.INVALID_ANNOTATION.code,
  INVALID_LIFECYCLE: PARSER_ERRORS.INVALID_LIFECYCLE.code,
  EXPECTED_STATEMENT: PARSER_ERRORS.EXPECTED_STATEMENT.code,
  INVALID_OPERATOR: PARSER_ERRORS.INVALID_OPERATOR.code,
  UNCLOSED_BLOCK: PARSER_ERRORS.UNCLOSED_BLOCK.code,
  // Legacy semantic codes (deprecated - use typechecker)
  UNDEFINED_TYPE: "E0201",
  UNDEFINED_REFERENCE: "E0300",
  TYPE_MISMATCH: "E0200",
  INVALID_FIELD_REFERENCE: "E0202"
};
var ParseError = class extends Error {
  code;
  location;
  related;
  notes;
  help;
  constructor(message, code, location, related = [], notes = [], help = []) {
    super(message);
    this.name = "ParseError";
    this.code = code;
    this.location = location;
    this.related = related;
    this.notes = notes;
    this.help = help;
  }
  toDiagnostic() {
    return {
      severity: "error",
      code: this.code,
      message: this.message,
      location: this.location,
      source: "parser",
      relatedInformation: this.related.length > 0 ? this.related : void 0,
      notes: this.notes.length > 0 ? this.notes : void 0,
      help: this.help.length > 0 ? this.help : void 0
    };
  }
};
var ErrorCollector = class {
  diagnostics = [];
  maxErrors;
  constructor(maxErrors = 100) {
    this.maxErrors = maxErrors;
  }
  add(diagnostic) {
    if (this.diagnostics.length < this.maxErrors) {
      this.diagnostics.push(diagnostic);
    }
  }
  addError(message, code, location, related, notes, help) {
    this.add({
      severity: "error",
      code,
      message,
      location,
      source: "parser",
      relatedInformation: related,
      notes,
      help
    });
  }
  addWarning(message, code, location, help) {
    this.add({
      severity: "warning",
      code,
      message,
      location,
      source: "parser",
      help
    });
  }
  hasErrors() {
    return this.diagnostics.some((d) => d.severity === "error");
  }
  getErrors() {
    return this.diagnostics.filter((d) => d.severity === "error");
  }
  getWarnings() {
    return this.diagnostics.filter((d) => d.severity === "warning");
  }
  getAll() {
    return [...this.diagnostics];
  }
  clear() {
    this.diagnostics = [];
  }
  count() {
    return this.diagnostics.length;
  }
  isFull() {
    return this.diagnostics.length >= this.maxErrors;
  }
};
function createErrorMessage(template, values) {
  let message = template;
  for (const [key, value] of Object.entries(values)) {
    message = message.replace(`{${key}}`, String(value));
  }
  return message;
}
function formatLocation(location) {
  return `${location.file}:${location.line}:${location.column}`;
}
function unexpectedToken(token, expected) {
  const message = expected ? `Unexpected token '${token.value}', expected ${expected}` : `Unexpected token '${token.value}'`;
  const help = [];
  if (token.type === "IDENTIFIER") {
    const suggestions = findSimilar(token.value, ISL_KEYWORDS, { maxDistance: 2 });
    if (suggestions.length > 0) {
      help.push(`Did you mean '${suggestions[0].value}'?`);
    }
  }
  return new ParseError(message, ErrorCode.UNEXPECTED_TOKEN, token.location, [], [], help);
}
function expectedToken(expected, got, location) {
  return new ParseError(
    `Expected ${expected}, got '${got.value}'`,
    ErrorCode.EXPECTED_TOKEN,
    location ?? got.location
  );
}
function missingClosingDelimiter(delimiter, openLocation, currentLocation) {
  const codes = {
    "{": ErrorCode.MISSING_CLOSING_BRACE,
    ")": ErrorCode.MISSING_CLOSING_PAREN,
    "]": ErrorCode.MISSING_CLOSING_BRACKET
  };
  const names = {
    "{": "'}'",
    ")": "')'",
    "]": "']'"
  };
  const openNames = {
    "{": "brace",
    ")": "parenthesis",
    "]": "bracket"
  };
  return new ParseError(
    `Expected ${names[delimiter]} to close block`,
    codes[delimiter] ?? ErrorCode.UNEXPECTED_TOKEN,
    currentLocation,
    [{ message: `Opening ${openNames[delimiter]} here`, location: openLocation }],
    [],
    [`Use an editor with bracket matching to find unmatched ${openNames[delimiter]}s`]
  );
}
function duplicateDefinition(kind, name, newLocation, originalLocation) {
  const codes = {
    entity: ErrorCode.DUPLICATE_ENTITY,
    behavior: ErrorCode.DUPLICATE_BEHAVIOR,
    type: ErrorCode.DUPLICATE_TYPE,
    field: ErrorCode.DUPLICATE_FIELD
  };
  return new ParseError(
    `Duplicate ${kind} '${name}'`,
    codes[kind] ?? ErrorCode.UNEXPECTED_TOKEN,
    newLocation,
    [{ message: "Previously defined here", location: originalLocation }],
    [`Each ${kind} must have a unique name within its scope`],
    [`Rename one of the ${kind}s or remove the duplicate`]
  );
}
function unclosedBlock(blockKind, openLocation, currentLocation) {
  return new ParseError(
    `Unclosed ${blockKind} block`,
    ErrorCode.UNCLOSED_BLOCK,
    currentLocation,
    [{ message: `Block opened here`, location: openLocation }],
    [`Every '{' must have a matching '}'`],
    [`Add a closing '}' to close the ${blockKind} block`]
  );
}
function unknownKeyword(token, context) {
  const suggestions = findSimilar(token.value, ISL_KEYWORDS, { maxDistance: 3 });
  const help = [];
  if (suggestions.length > 0) {
    const suggestionList = suggestions.map((s) => `'${s.value}'`).join(", ");
    help.push(`Did you mean ${suggestionList}?`);
  }
  return new ParseError(
    `Unknown keyword '${token.value}' in ${context}`,
    ErrorCode.UNEXPECTED_TOKEN,
    token.location,
    [],
    [],
    help
  );
}
var SYNC_TOKENS = /* @__PURE__ */ new Set([
  "DOMAIN",
  "ENTITY",
  "BEHAVIOR",
  "TYPE",
  "ENUM",
  "VIEW",
  "POLICY",
  "INVARIANTS",
  "SCENARIOS",
  "CHAOS",
  "INPUT",
  "OUTPUT",
  "PRECONDITIONS",
  "POSTCONDITIONS",
  "TEMPORAL",
  "SECURITY",
  "RBRACE",
  "EOF"
]);
var SECONDARY_SYNC_TOKENS = /* @__PURE__ */ new Set(["NEWLINE", "SEMICOLON", "COMMA"]);

// src/parser-limits.ts
var DEFAULT_PARSER_LIMITS = {
  maxFileSize: 10 * 1024 * 1024,
  // 10MB (more lenient for normal use)
  maxTokens: 1e6,
  maxDepth: 1e4,
  maxStringLength: 1e6,
  maxIdentifierLength: 1e5,
  enabled: true
};
var ParserLimitError = class extends Error {
  constructor(limit, value, max, message) {
    super(message ?? `Parser limit exceeded: ${limit} = ${value} (max: ${max})`);
    this.limit = limit;
    this.value = value;
    this.max = max;
    this.name = "ParserLimitError";
  }
  limit;
  value;
  max;
};
function checkParserLimits(input, limits = DEFAULT_PARSER_LIMITS) {
  if (!limits.enabled) {
    return;
  }
  const size = new TextEncoder().encode(input).length;
  if (size > limits.maxFileSize) {
    throw new ParserLimitError(
      "maxFileSize",
      size,
      limits.maxFileSize,
      `Input size ${size} bytes exceeds maximum ${limits.maxFileSize} bytes`
    );
  }
  const stringRegex = /(["'])(?:(?=(\\?))\2.)*?\1/g;
  let match;
  while ((match = stringRegex.exec(input)) !== null) {
    const strLength = match[0].length - 2;
    if (strLength > limits.maxStringLength) {
      throw new ParserLimitError(
        "maxStringLength",
        strLength,
        limits.maxStringLength,
        `String literal length ${strLength} exceeds maximum ${limits.maxStringLength}`
      );
    }
  }
  const identifierRegex = /\b[a-zA-Z_][a-zA-Z0-9_]{1000,}\b/g;
  if (identifierRegex.test(input)) {
    throw new ParserLimitError(
      "maxIdentifierLength",
      -1,
      limits.maxIdentifierLength,
      "Identifier length exceeds maximum"
    );
  }
}

// src/base-parser.ts
var Parser = class {
  tokens = [];
  current = 0;
  filename;
  errors;
  _panicMode = false;
  limits;
  parseDepth = 0;
  /**
   * >0 while parsing a `-`-bulleted obligation list (preconditions / invariants /
   * postcondition predicates / …). In that context parseAdditive treats a `-` that
   * BEGINS a new line and is followed by an expression-start token as the NEXT
   * bullet rather than a subtraction, so each bulleted line parses as its own
   * clause instead of folding into one `a > 0 - b > 0` chain.
   * See parseBulletedExpression / parseAdditive / isObligationBulletFollower.
   */
  bulletedListDepth = 0;
  /**
   * Tokens that can start an obligation after a bullet `-`.
   * Must stay aligned with skipOptionalBullet — unparse parenthesizes
   * BinaryExpr, so the common form is `- (expr)` (LPAREN), not `- ident`.
   */
  isObligationBulletFollower(token) {
    if (!token) return false;
    return token.type === "IDENTIFIER" || token.type === "KEYWORD" || token.kind === "LPAREN" || token.kind === "NOT";
  }
  get inPanicMode() {
    return this._panicMode;
  }
  constructor(filename = "<input>", limits) {
    this.filename = filename;
    this.errors = new ErrorCollector();
    this.limits = limits ?? DEFAULT_PARSER_LIMITS;
  }
  incrementDepth() {
    this.parseDepth++;
  }
  decrementDepth() {
    this.parseDepth--;
  }
  checkDepth() {
    if (this.limits.enabled && this.parseDepth >= this.limits.maxDepth) {
      throw new Error("Max parse depth exceeded");
    }
    this.incrementDepth();
  }
  currentToken() {
    return this.tokens[this.current] ?? this.eofToken();
  }
  previousToken() {
    return this.tokens[this.current - 1] ?? this.eofToken();
  }
  peekNextToken() {
    return this.tokens[this.current + 1];
  }
  eofToken() {
    return {
      type: "EOF",
      kind: "EOF",
      value: "",
      location: {
        file: this.filename,
        line: 1,
        column: 1,
        endLine: 1,
        endColumn: 1
      }
    };
  }
  currentLocation() {
    return this.currentToken().location;
  }
  isAtEnd() {
    return this.currentToken().kind === "EOF";
  }
  check(kind) {
    if (this.isAtEnd()) return false;
    return this.currentToken().kind === kind;
  }
  match(kind) {
    if (this.check(kind)) {
      this.advance();
      return true;
    }
    return false;
  }
  advance() {
    if (!this.isAtEnd()) {
      this.current++;
    }
    return this.tokens[this.current - 1] ?? this.eofToken();
  }
  expect(kind, message) {
    if (this.check(kind)) {
      return this.advance();
    }
    throw expectedToken(message, this.currentToken());
  }
  synchronize() {
    this._panicMode = true;
    this.advance();
    while (!this.isAtEnd()) {
      if (SYNC_TOKENS.has(this.currentToken().kind)) {
        this._panicMode = false;
        return;
      }
      this.advance();
    }
    this._panicMode = false;
  }
};

// src/ast.ts
function createLocation(file, line, column, endLine, endColumn) {
  return { file, line, column, endLine, endColumn };
}
function mergeLocations(start, end) {
  return {
    file: start.file,
    line: start.line,
    column: start.column,
    endLine: end.endLine,
    endColumn: end.endColumn
  };
}

// src/expression-parser.ts
var DOT_DURATION_UNITS = {
  ms: "ms",
  s: "seconds",
  second: "seconds",
  seconds: "seconds",
  m: "minutes",
  minute: "minutes",
  minutes: "minutes",
  h: "hours",
  hour: "hours",
  hours: "hours",
  d: "days",
  day: "days",
  days: "days"
};
var ExpressionParser = class extends Parser {
  parseExpression() {
    this.checkDepth();
    try {
      return this.parseTernary();
    } finally {
      this.decrementDepth();
    }
  }
  /** C-style ternary `cond ? a : b`, lower precedence than everything else. */
  parseTernary() {
    const condition = this.parseOr();
    if (this.check("QUESTION")) {
      this.advance();
      const thenBranch = this.parseTernary();
      this.expect("COLON", "Expected ':'");
      const elseBranch = this.parseTernary();
      return {
        kind: "ConditionalExpr",
        condition,
        thenBranch,
        elseBranch,
        location: mergeLocations(condition.location, elseBranch.location)
      };
    }
    return condition;
  }
  parseOr() {
    let left = this.parseAnd();
    while (this.check("OR") || this.currentToken().value === "or") {
      this.advance();
      const right = this.parseAnd();
      left = {
        kind: "BinaryExpr",
        operator: "or",
        left,
        right,
        location: mergeLocations(left.location, right.location)
      };
    }
    return left;
  }
  parseAnd() {
    let left = this.parseImplies();
    while (this.check("AND") || this.currentToken().value === "and") {
      this.advance();
      const right = this.parseImplies();
      left = {
        kind: "BinaryExpr",
        operator: "and",
        left,
        right,
        location: mergeLocations(left.location, right.location)
      };
    }
    return left;
  }
  parseImplies() {
    let left = this.parseEquality();
    while (this.check("IMPLIES") || this.currentToken().value === "implies" || this.check("IFF") || this.currentToken().value === "iff") {
      const op = this.currentToken().value === "iff" ? "iff" : "implies";
      this.advance();
      const right = this.parseEquality();
      left = {
        kind: "BinaryExpr",
        operator: op,
        left,
        right,
        location: mergeLocations(left.location, right.location)
      };
    }
    return left;
  }
  parseEquality() {
    let left = this.parseComparison();
    while (this.check("EQUALS") || this.check("NOT_EQUALS") || this.currentToken().value === "is") {
      const op = this.currentToken().kind === "NOT_EQUALS" ? "!=" : "==";
      this.advance();
      const right = this.parseComparison();
      left = {
        kind: "BinaryExpr",
        operator: op,
        left,
        right,
        location: mergeLocations(left.location, right.location)
      };
    }
    return left;
  }
  parseComparison() {
    let left = this.parseAdditive();
    while (this.check("LT") || this.check("GT") || this.check("LTE") || this.check("GTE") || this.check("IN") || this.currentToken().value === "in") {
      let op;
      switch (this.currentToken().kind) {
        case "LT":
          op = "<";
          break;
        case "GT":
          op = ">";
          break;
        case "LTE":
          op = "<=";
          break;
        case "GTE":
          op = ">=";
          break;
        default:
          op = "in";
          break;
      }
      this.advance();
      const right = this.parseAdditive();
      left = {
        kind: "BinaryExpr",
        operator: op,
        left,
        right,
        location: mergeLocations(left.location, right.location)
      };
    }
    return left;
  }
  parseAdditive() {
    let left = this.parseMultiplicative();
    while (this.check("PLUS") || this.check("MINUS")) {
      if (this.check("MINUS") && this.bulletedListDepth > 0) {
        const newlineLed = this.currentToken().location.line > this.previousToken().location.line;
        if (newlineLed && this.isObligationBulletFollower(this.peekNextToken())) {
          break;
        }
      }
      const op = this.currentToken().kind === "PLUS" ? "+" : "-";
      this.advance();
      const right = this.parseMultiplicative();
      left = {
        kind: "BinaryExpr",
        operator: op,
        left,
        right,
        location: mergeLocations(left.location, right.location)
      };
    }
    return left;
  }
  parseMultiplicative() {
    let left = this.parseUnary();
    while (this.check("STAR") || this.check("SLASH") || this.check("PERCENT")) {
      let op;
      switch (this.currentToken().kind) {
        case "STAR":
          op = "*";
          break;
        case "SLASH":
          op = "/";
          break;
        default:
          op = "%";
          break;
      }
      this.advance();
      const right = this.parseUnary();
      left = {
        kind: "BinaryExpr",
        operator: op,
        left,
        right,
        location: mergeLocations(left.location, right.location)
      };
    }
    return left;
  }
  parseUnary() {
    if (this.check("NOT") || this.currentToken().value === "not") {
      const start = this.advance();
      const operand = this.parseUnary();
      return {
        kind: "UnaryExpr",
        operator: "not",
        operand,
        location: mergeLocations(start.location, operand.location)
      };
    }
    if (this.check("MINUS")) {
      const start = this.advance();
      const operand = this.parseUnary();
      return {
        kind: "UnaryExpr",
        operator: "-",
        operand,
        location: mergeLocations(start.location, operand.location)
      };
    }
    return this.parsePostfix();
  }
  parsePostfix() {
    let expr2 = this.parsePrimary();
    while (true) {
      if (this.check("QUESTION") && this.peekNextToken()?.kind === "DOT") {
        this.advance();
        this.advance();
        const property = this.parseIdentifier();
        expr2 = {
          kind: "MemberExpr",
          object: expr2,
          property,
          location: mergeLocations(expr2.location, property.location)
        };
      } else if (this.check("DOT")) {
        this.advance();
        const property = this.parseIdentifier();
        expr2 = {
          kind: "MemberExpr",
          object: expr2,
          property,
          location: mergeLocations(expr2.location, property.location)
        };
      } else if (this.check("LPAREN")) {
        this.advance();
        const args = [];
        const argNames = [];
        while (!this.check("RPAREN") && !this.isAtEnd()) {
          const argToken = this.currentToken();
          let argName;
          if ((argToken.type === "IDENTIFIER" || argToken.type === "KEYWORD") && this.peekNextToken()?.kind === "COLON") {
            argName = argToken.value;
            this.advance();
            this.advance();
          }
          argNames.push(argName);
          if ((argToken.type === "IDENTIFIER" || argToken.type === "KEYWORD") && this.peekNextToken()?.kind === "FAT_ARROW") {
            const param = this.parseIdentifier();
            this.advance();
            const body = this.parseExpression();
            args.push({
              kind: "LambdaExpr",
              params: [param],
              body,
              location: mergeLocations(param.location, body.location)
            });
          } else {
            args.push(this.parseExpression());
          }
          this.match("COMMA");
        }
        const end = this.expect("RPAREN", "Expected ')'");
        expr2 = {
          kind: "CallExpr",
          callee: expr2,
          arguments: args,
          ...argNames.some((n) => n !== void 0) ? { argumentNames: argNames } : {},
          location: mergeLocations(expr2.location, end.location)
        };
      } else if (this.check("LBRACKET")) {
        this.advance();
        const index = this.parseExpression();
        const end = this.expect("RBRACKET", "Expected ']'");
        expr2 = {
          kind: "IndexExpr",
          object: expr2,
          index,
          location: mergeLocations(expr2.location, end.location)
        };
      } else {
        break;
      }
    }
    return expr2;
  }
  parsePrimary() {
    const token = this.currentToken();
    if (token.value === "if" && (token.type === "IDENTIFIER" || token.type === "KEYWORD")) {
      this.advance();
      const condition = this.parseExpression();
      if (this.check("THEN") || this.currentToken().value === "then") this.advance();
      const thenBranch = this.parseExpression();
      if (this.currentToken().value === "else") this.advance();
      const elseBranch = this.parseExpression();
      return {
        kind: "ConditionalExpr",
        condition,
        thenBranch,
        elseBranch,
        location: mergeLocations(token.location, elseBranch.location)
      };
    }
    if ((token.value === "forall" || token.value === "exists") && (token.type === "IDENTIFIER" || token.type === "KEYWORD")) {
      this.advance();
      const variable = this.parseIdentifier();
      while (this.match("COMMA")) this.parseIdentifier();
      let collection;
      if (this.check("COLON")) {
        this.advance();
        const typeName = this.parseQualifiedName();
        collection = {
          kind: "Identifier",
          name: typeName.parts.map((p) => p.name).join("."),
          location: typeName.location
        };
      } else {
        if (this.currentToken().value === "in") this.advance();
        collection = this.parseExpression();
      }
      if (this.check("PIPE")) this.advance();
      else if (this.check("FAT_ARROW")) this.advance();
      else this.expect("PIPE", "Expected '|' or '=>'");
      const predicate = this.parseExpression();
      return {
        kind: "QuantifierExpr",
        quantifier: token.value === "forall" ? "all" : "any",
        variable,
        collection,
        predicate,
        location: mergeLocations(token.location, predicate.location)
      };
    }
    if (token.kind === "OLD" || token.value === "old") {
      return this.parseOldExpr();
    }
    if (token.kind === "RESULT" || token.value === "result") {
      return this.parseResultExpr();
    }
    if (token.kind === "NOW" || token.value === "now") {
      this.advance();
      let end = token.location;
      if (this.check("LPAREN") && this.peekNextToken()?.kind === "RPAREN") {
        this.advance();
        end = this.advance().location;
      }
      return {
        kind: "CallExpr",
        callee: { kind: "Identifier", name: "now", location: token.location },
        arguments: [],
        location: mergeLocations(token.location, end)
      };
    }
    if (token.kind === "THIS" || token.value === "this") {
      this.advance();
      return { kind: "Identifier", name: "this", location: token.location };
    }
    if ((token.kind === "ALL" || token.kind === "ANY" || token.kind === "NONE" || token.kind === "COUNT" || token.kind === "SUM" || token.kind === "FILTER") && this.peekNextToken()?.kind === "LPAREN") {
      return this.parseQuantifier();
    }
    if (token.type === "STRING") {
      return this.parseStringLiteral();
    }
    if (token.type === "NUMBER") {
      return this.parseNumberLiteral();
    }
    if (token.type === "BOOLEAN") {
      return this.parseBooleanLiteral();
    }
    if (token.type === "DURATION") {
      return this.parseDurationLiteral();
    }
    if (token.type === "REGEX") {
      return this.parseRegexLiteral();
    }
    if (this.check("LBRACKET")) {
      return this.parseListLiteral();
    }
    if (this.check("LPAREN")) {
      return this.parseParenOrLambda();
    }
    if (this.check("LBRACE")) {
      return this.parseMapLiteral();
    }
    if (token.type === "IDENTIFIER" || token.type === "KEYWORD") {
      return this.parseIdentifier();
    }
    throw unexpectedToken(token, "expression");
  }
  parseOldExpr() {
    const start = this.advance();
    this.expect("LPAREN", "Expected '('");
    const expression = this.parseExpression();
    const end = this.expect("RPAREN", "Expected ')'");
    return {
      kind: "OldExpr",
      expression,
      location: mergeLocations(start.location, end.location)
    };
  }
  parseResultExpr() {
    const start = this.advance();
    let property;
    if (this.check("DOT")) {
      this.advance();
      property = this.parseIdentifier();
    }
    return {
      kind: "ResultExpr",
      property,
      location: property ? mergeLocations(start.location, property.location) : start.location
    };
  }
  parseQuantifier() {
    const start = this.currentToken();
    const quantifier = start.value;
    this.advance();
    this.expect("LPAREN", "Expected '('");
    const collection = this.parseExpression();
    let variable;
    let predicate;
    if (this.match("COMMA")) {
      variable = this.parseIdentifier();
      this.expect("FAT_ARROW", "Expected '=>'");
      predicate = this.parseExpression();
    } else {
      variable = { kind: "Identifier", name: "_", location: collection.location };
      predicate = collection;
    }
    const end = this.expect("RPAREN", "Expected ')'");
    return {
      kind: "QuantifierExpr",
      quantifier,
      variable,
      collection,
      predicate,
      location: mergeLocations(start.location, end.location)
    };
  }
  parseListLiteral() {
    const start = this.expect("LBRACKET", "Expected '['");
    const elements = [];
    while (!this.check("RBRACKET") && !this.isAtEnd()) {
      elements.push(this.parseExpression());
      this.match("COMMA");
    }
    const end = this.expect("RBRACKET", "Expected ']'");
    return {
      kind: "ListExpr",
      elements,
      location: mergeLocations(start.location, end.location)
    };
  }
  parseMapLiteral() {
    const start = this.expect("LBRACE", "Expected '{'");
    const entries = [];
    while (!this.check("RBRACE") && !this.isAtEnd()) {
      const key = this.parseExpression();
      this.expect("COLON", "Expected ':'");
      const value = this.parseExpression();
      entries.push({
        kind: "MapEntry",
        key,
        value,
        location: mergeLocations(key.location, value.location)
      });
      this.match("COMMA");
    }
    const end = this.expect("RBRACE", "Expected '}'");
    return {
      kind: "MapExpr",
      entries,
      location: mergeLocations(start.location, end.location)
    };
  }
  parseParenOrLambda() {
    const start = this.expect("LPAREN", "Expected '('");
    if (this.check("RPAREN")) {
      this.advance();
      if (this.check("FAT_ARROW")) {
        this.advance();
        const body = this.parseExpression();
        return {
          kind: "LambdaExpr",
          params: [],
          body,
          location: mergeLocations(start.location, body.location)
        };
      }
      throw unexpectedToken(this.currentToken(), "expression");
    }
    const first = this.parseExpression();
    if (this.check("RPAREN")) {
      this.advance();
      if (this.check("FAT_ARROW")) {
        this.advance();
        const body = this.parseExpression();
        const params = first.kind === "Identifier" ? [first] : [];
        return {
          kind: "LambdaExpr",
          params,
          body,
          location: mergeLocations(start.location, body.location)
        };
      }
      return first;
    }
    if (this.check("COMMA")) {
      const params = first.kind === "Identifier" ? [first] : [];
      while (this.match("COMMA")) {
        if (this.check("RPAREN")) break;
        const param = this.parseIdentifier();
        params.push(param);
      }
      this.expect("RPAREN", "Expected ')'");
      if (this.check("FAT_ARROW")) {
        this.advance();
        const body = this.parseExpression();
        return {
          kind: "LambdaExpr",
          params,
          body,
          location: mergeLocations(start.location, body.location)
        };
      }
    }
    this.expect("RPAREN", "Expected ')'");
    return first;
  }
  // ============================================================================
  // LITERAL PARSING
  // ============================================================================
  parseIdentifier() {
    const token = this.currentToken();
    if (token.type !== "IDENTIFIER" && token.type !== "KEYWORD") {
      throw expectedToken("identifier", token);
    }
    this.advance();
    return {
      kind: "Identifier",
      name: token.value,
      location: token.location
    };
  }
  parseQualifiedName() {
    const parts = [this.parseIdentifier()];
    while (this.check("DOT")) {
      this.advance();
      parts.push(this.parseIdentifier());
    }
    const lastPart = parts[parts.length - 1];
    return {
      kind: "QualifiedName",
      parts,
      location: lastPart ? mergeLocations(parts[0].location, lastPart.location) : parts[0].location
    };
  }
  parseStringLiteral() {
    const token = this.expect("STRING_LITERAL", "string literal");
    return {
      kind: "StringLiteral",
      value: token.value,
      location: token.location
    };
  }
  parseNumberLiteral() {
    const token = this.currentToken();
    if (token.type !== "NUMBER") {
      throw expectedToken("number", token);
    }
    this.advance();
    const value = parseFloat(token.value);
    return {
      kind: "NumberLiteral",
      value,
      isFloat: token.value.includes("."),
      location: token.location
    };
  }
  parseBooleanLiteral() {
    const token = this.currentToken();
    if (token.type !== "BOOLEAN") {
      throw expectedToken("boolean", token);
    }
    this.advance();
    return {
      kind: "BooleanLiteral",
      value: token.value === "true",
      location: token.location
    };
  }
  parseDurationLiteral() {
    const token = this.currentToken();
    if (token.type === "NUMBER") {
      const numToken = this.advance();
      if (this.check("DOT")) {
        this.advance();
        const unitToken = this.currentToken();
        const unit = DOT_DURATION_UNITS[unitToken.value];
        if (!unit) {
          throw expectedToken("duration unit (ms, s, m, h, d, seconds, minutes, hours, days)", unitToken);
        }
        this.advance();
        return {
          kind: "DurationLiteral",
          value: parseFloat(numToken.value),
          unit,
          location: mergeLocations(numToken.location, unitToken.location)
        };
      }
      return {
        kind: "DurationLiteral",
        value: parseFloat(numToken.value),
        unit: "ms",
        location: numToken.location
      };
    }
    if (token.type === "DURATION") {
      this.advance();
      const match = token.value.match(/^(\d+(?:\.\d+)?)(ms|seconds|minutes|hours|days|s|m|h|d)$/);
      if (match) {
        const unitMap = {
          ms: "ms",
          s: "seconds",
          seconds: "seconds",
          m: "minutes",
          minutes: "minutes",
          h: "hours",
          hours: "hours",
          d: "days",
          days: "days"
        };
        const rawUnit = match[2] ?? "ms";
        const unit = unitMap[rawUnit] ?? "ms";
        return {
          kind: "DurationLiteral",
          value: parseFloat(match[1] ?? "0"),
          unit,
          location: token.location
        };
      }
    }
    throw expectedToken("duration", token);
  }
  parseRegexLiteral() {
    const token = this.currentToken();
    if (token.type !== "REGEX") {
      throw expectedToken("regex", token);
    }
    this.advance();
    const match = token.value.match(/^\/(.*)\/([a-z]*)$/);
    return {
      kind: "RegexLiteral",
      pattern: match?.[1] ?? token.value,
      flags: match?.[2] ?? "",
      location: token.location
    };
  }
  parseLiteral() {
    const token = this.currentToken();
    switch (token.type) {
      case "STRING":
        return this.parseStringLiteral();
      case "NUMBER":
        return this.parseNumberLiteral();
      case "BOOLEAN":
        return this.parseBooleanLiteral();
      case "DURATION":
        return this.parseDurationLiteral();
      case "REGEX":
        return this.parseRegexLiteral();
      default:
        throw expectedToken("literal", token);
    }
  }
};

// src/tokens.ts
var KEYWORDS = /* @__PURE__ */ new Map([
  // Top-level
  ["domain", "DOMAIN"],
  ["version", "VERSION"],
  ["owner", "OWNER"],
  ["use", "USE"],
  ["imports", "IMPORTS"],
  ["from", "FROM"],
  ["as", "AS"],
  // Declarations
  ["type", "TYPE"],
  ["enum", "ENUM"],
  ["entity", "ENTITY"],
  ["behavior", "BEHAVIOR"],
  ["view", "VIEW"],
  ["policy", "POLICY"],
  ["invariants", "INVARIANTS"],
  ["scenarios", "SCENARIOS"],
  ["chaos", "CHAOS"],
  ["composition", "COMPOSITION"],
  // Behavior parts
  ["input", "INPUT"],
  ["output", "OUTPUT"],
  ["success", "SUCCESS"],
  ["errors", "ERRORS"],
  ["when", "WHEN"],
  ["retriable", "RETRIABLE"],
  ["retry_after", "RETRY_AFTER"],
  ["returns", "RETURNS"],
  // Shorthand syntax (canonical)
  ["pre", "PRE"],
  ["post", "POST"],
  // Verbose syntax (deprecated, but still supported)
  ["preconditions", "PRECONDITIONS"],
  ["postconditions", "POSTCONDITIONS"],
  ["implies", "IMPLIES"],
  ["description", "DESCRIPTION"],
  ["actors", "ACTORS"],
  ["must", "MUST"],
  ["lifecycle", "LIFECYCLE"],
  // Temporal
  ["temporal", "TEMPORAL"],
  ["eventually", "EVENTUALLY"],
  ["always", "ALWAYS"],
  ["within", "WITHIN"],
  ["never", "NEVER"],
  ["immediately", "IMMEDIATELY"],
  ["response", "TEMPORAL"],
  // contextual
  // Security
  ["security", "SECURITY"],
  ["requires", "REQUIRES"],
  ["rate_limit", "RATE_LIMIT"],
  ["compliance", "COMPLIANCE"],
  ["authentication", "AUTHENTICATED"],
  ["authenticated", "AUTHENTICATED"],
  // Observability
  ["observability", "OBSERVABILITY"],
  ["metrics", "METRICS"],
  ["traces", "TRACES"],
  ["logs", "LOGS"],
  ["span", "SPAN"],
  ["counter", "COUNTER"],
  ["gauge", "GAUGE"],
  ["histogram", "HISTOGRAM"],
  ["by", "BY"],
  ["on", "ON"],
  ["level", "LEVEL"],
  ["include", "INCLUDE"],
  ["exclude", "EXCLUDE"],
  // Scenarios
  ["given", "GIVEN"],
  ["then", "THEN"],
  ["inject", "INJECT"],
  ["scenario", "SCENARIO"],
  ["expect", "EXPECT"],
  ["with", "WITH"],
  // Views
  ["for", "FOR"],
  ["fields", "FIELDS"],
  ["consistency", "CONSISTENCY"],
  ["cache", "CACHE"],
  ["ttl", "TTL"],
  ["invalidate_on", "INVALIDATE_ON"],
  ["eventual", "EVENTUAL"],
  ["strong", "STRONG"],
  ["strongly_consistent", "STRONGLY_CONSISTENT"],
  // Invariants/Policy
  ["scope", "SCOPE"],
  ["global", "GLOBAL"],
  ["transaction", "TRANSACTION"],
  ["applies_to", "APPLIES_TO"],
  ["rules", "RULES"],
  ["default", "DEFAULT"],
  // Composition
  ["step", "STEP"],
  ["compensations", "COMPENSATIONS"],
  ["timeout", "TIMEOUT"],
  ["on_failure", "ON_FAILURE"],
  // API / Endpoints
  ["api", "API"],
  ["endpoint", "ENDPOINT"],
  ["GET", "GET"],
  ["POST", "POST_METHOD"],
  ["PUT", "PUT"],
  ["PATCH", "PATCH"],
  ["DELETE", "DELETE_METHOD"],
  ["websocket", "WEBSOCKET"],
  ["graphql", "GRAPHQL"],
  ["query", "QUERY"],
  ["mutation", "MUTATION"],
  ["subscription", "SUBSCRIPTION"],
  ["middleware", "MIDDLEWARE"],
  ["cors", "CORS"],
  ["auth", "AUTH"],
  ["body", "BODY"],
  ["params", "PARAMS"],
  ["headers", "HEADERS"],
  // Storage / Persistence
  ["storage", "STORAGE"],
  ["engine", "ENGINE"],
  ["table", "TABLE"],
  ["collection", "COLLECTION"],
  ["indexes", "INDEXES"],
  ["migrations", "MIGRATIONS"],
  ["seeds", "SEEDS"],
  // Relationships
  ["owns", "OWNS"],
  ["belongs_to", "BELONGS_TO"],
  ["has_many", "HAS_MANY"],
  ["has_one", "HAS_ONE"],
  ["many_to_many", "MANY_TO_MANY"],
  // Computed
  ["computed", "COMPUTED"],
  // Workflows
  ["workflow", "WORKFLOW"],
  ["parallel", "PARALLEL"],
  ["await", "AWAIT_KW"],
  ["retry", "RETRY"],
  ["rollback", "ROLLBACK"],
  // Events
  ["event", "EVENT"],
  ["emits", "EMITS"],
  ["subscribes", "SUBSCRIBES"],
  ["handler", "HANDLER"],
  ["async", "ASYNC_KW"],
  // Screens / UI
  ["screen", "SCREEN"],
  ["component", "COMPONENT"],
  ["form", "FORM"],
  ["layout", "LAYOUT"],
  ["navigation", "NAVIGATION"],
  ["submit", "SUBMIT"],
  ["validate", "VALIDATE"],
  // Config / Environment
  ["config", "CONFIG"],
  ["env", "ENV"],
  ["secret", "SECRET"],
  ["database", "DATABASE"],
  ["port", "PORT"],
  // Types
  ["String", "STRING_TYPE"],
  ["Int", "INT_TYPE"],
  ["Decimal", "DECIMAL_TYPE"],
  ["Boolean", "BOOLEAN_TYPE"],
  ["Timestamp", "TIMESTAMP_TYPE"],
  ["UUID", "UUID_TYPE"],
  ["Duration", "DURATION_TYPE"],
  ["List", "LIST"],
  ["Map", "MAP"],
  // Boolean
  ["true", "TRUE"],
  ["false", "FALSE"],
  // Logical operators
  ["and", "AND"],
  ["or", "OR"],
  ["not", "NOT"],
  ["in", "IN"],
  ["iff", "IFF"],
  // Quantifiers
  ["all", "ALL"],
  ["any", "ANY"],
  ["none", "NONE"],
  ["count", "COUNT"],
  ["sum", "SUM"],
  ["filter", "FILTER"],
  // Special expressions
  ["old", "OLD"],
  ["result", "RESULT"],
  ["now", "NOW"],
  ["this", "THIS"],
  // Other
  ["per", "PER"],
  ["references", "REFERENCES"],
  ["is", "EQUALS"],
  // contextual equals
  ["error", "ERROR"],
  ["any_error", "ANY"]
]);
var DURATION_UNITS = [
  "seconds",
  "minutes",
  "hours",
  "days",
  "ms",
  "s",
  "m",
  "h",
  "d"
];
var SHORT_UNIT_MAP = {
  s: "seconds",
  m: "minutes",
  h: "hours",
  d: "days",
  ms: "ms",
  seconds: "seconds",
  minutes: "minutes",
  hours: "hours",
  days: "days"
};
var PRECEDENCE = {
  or: 1,
  "||": 1,
  and: 2,
  "&&": 2,
  implies: 2,
  iff: 2,
  "==": 3,
  "!=": 3,
  "<": 4,
  ">": 4,
  "<=": 4,
  ">=": 4,
  in: 4,
  "+": 5,
  "-": 5,
  "*": 6,
  "/": 6,
  "%": 6,
  not: 7
};
function isPrimitiveType(name) {
  return [
    "String",
    "Int",
    "Decimal",
    "Boolean",
    "Timestamp",
    "UUID",
    "Duration",
    "Date",
    "Money",
    "File"
  ].includes(name);
}
function createToken(type, kind, value, file, line, column, endLine, endColumn) {
  return {
    type,
    kind,
    value,
    location: { file, line, column, endLine, endColumn }
  };
}

// src/lexer.ts
var Lexer = class {
  source;
  filename;
  pos = 0;
  line = 1;
  column = 1;
  tokens = [];
  errors;
  constructor(source, filename = "<input>", errors) {
    this.source = source;
    this.filename = filename;
    this.errors = errors ?? new ErrorCollector();
  }
  tokenize() {
    this.tokens = [];
    this.pos = 0;
    this.line = 1;
    this.column = 1;
    if (this.source.charCodeAt(0) === 65279) this.pos = 1;
    while (!this.isAtEnd()) {
      const token = this.scanToken();
      if (token) {
        if (token.type !== "WHITESPACE" && token.type !== "NEWLINE") {
          this.tokens.push(token);
        }
      }
    }
    this.tokens.push(this.makeToken("EOF", "EOF", ""));
    return { tokens: this.tokens, errors: this.errors };
  }
  scanToken() {
    const startLine = this.line;
    const startColumn = this.column;
    const c = this.advance();
    if (this.isWhitespace(c)) {
      this.skipWhitespace();
      return null;
    }
    if (c === "\n") {
      this.line++;
      this.column = 1;
      return null;
    }
    if (c === "\r") {
      if (this.peek() === "\n") {
        this.advance();
      }
      this.line++;
      this.column = 1;
      return null;
    }
    if (c === "/") {
      if (this.peek() === "/") {
        return this.lineComment(startLine, startColumn);
      }
      if (this.peek() === "*") {
        return this.blockComment(startLine, startColumn);
      }
      if (this.regexAllowed()) {
        return this.regex(startLine, startColumn);
      }
      return this.makeTokenAt("OPERATOR", "SLASH", "/", startLine, startColumn);
    }
    if (c === "#") {
      return this.lineComment(startLine, startColumn, "#");
    }
    if (c === '"' || c === "'") {
      return this.string(startLine, startColumn, c);
    }
    if (this.isDigit(c)) {
      return this.number(startLine, startColumn, c);
    }
    if (this.isAlpha(c) || c === "_") {
      return this.identifier(startLine, startColumn, c);
    }
    switch (c) {
      case "{":
        return this.makeTokenAt("PUNCTUATION", "LBRACE", "{", startLine, startColumn);
      case "}":
        return this.makeTokenAt("PUNCTUATION", "RBRACE", "}", startLine, startColumn);
      case "(":
        return this.makeTokenAt("PUNCTUATION", "LPAREN", "(", startLine, startColumn);
      case ")":
        return this.makeTokenAt("PUNCTUATION", "RPAREN", ")", startLine, startColumn);
      case "[":
        return this.makeTokenAt("PUNCTUATION", "LBRACKET", "[", startLine, startColumn);
      case "]":
        return this.makeTokenAt("PUNCTUATION", "RBRACKET", "]", startLine, startColumn);
      case ",":
        return this.makeTokenAt("PUNCTUATION", "COMMA", ",", startLine, startColumn);
      case ":": {
        if (this.peek() === ":") {
          this.advance();
          return this.makeTokenAt("OPERATOR", "DOUBLE_COLON", "::", startLine, startColumn);
        }
        return this.makeTokenAt("PUNCTUATION", "COLON", ":", startLine, startColumn);
      }
      case ";":
        return this.makeTokenAt("PUNCTUATION", "SEMICOLON", ";", startLine, startColumn);
      case ".":
        return this.makeTokenAt("PUNCTUATION", "DOT", ".", startLine, startColumn);
      case "?":
        return this.makeTokenAt("PUNCTUATION", "QUESTION", "?", startLine, startColumn);
      case "|": {
        if (this.peek() === "|") {
          this.advance();
          return this.makeTokenAt("OPERATOR", "OR", "||", startLine, startColumn);
        }
        return this.makeTokenAt("PUNCTUATION", "PIPE", "|", startLine, startColumn);
      }
      case "&": {
        if (this.peek() === "&") {
          this.advance();
          return this.makeTokenAt("OPERATOR", "AND", "&&", startLine, startColumn);
        }
        this.errors.addError(
          `Unexpected character '${c}'`,
          ErrorCode.UNEXPECTED_CHARACTER,
          this.makeLocation(startLine, startColumn, this.line, this.column)
        );
        return null;
      }
      case "@":
        return this.makeTokenAt("PUNCTUATION", "AT", "@", startLine, startColumn);
      case "=": {
        if (this.peek() === "=") {
          this.advance();
          return this.makeTokenAt("OPERATOR", "EQUALS", "==", startLine, startColumn);
        }
        if (this.peek() === ">") {
          this.advance();
          return this.makeTokenAt("OPERATOR", "FAT_ARROW", "=>", startLine, startColumn);
        }
        return this.makeTokenAt("OPERATOR", "ASSIGN", "=", startLine, startColumn);
      }
      case "!": {
        if (this.peek() === "=") {
          this.advance();
          return this.makeTokenAt("OPERATOR", "NOT_EQUALS", "!=", startLine, startColumn);
        }
        return this.makeTokenAt("OPERATOR", "NOT", "!", startLine, startColumn);
      }
      case "<": {
        if (this.peek() === "=") {
          this.advance();
          return this.makeTokenAt("OPERATOR", "LTE", "<=", startLine, startColumn);
        }
        return this.makeTokenAt("OPERATOR", "LT", "<", startLine, startColumn);
      }
      case ">": {
        if (this.peek() === "=") {
          this.advance();
          return this.makeTokenAt("OPERATOR", "GTE", ">=", startLine, startColumn);
        }
        return this.makeTokenAt("OPERATOR", "GT", ">", startLine, startColumn);
      }
      case "+":
        return this.makeTokenAt("OPERATOR", "PLUS", "+", startLine, startColumn);
      case "-": {
        if (this.peek() === ">") {
          this.advance();
          return this.makeTokenAt("OPERATOR", "ARROW", "->", startLine, startColumn);
        }
        return this.makeTokenAt("OPERATOR", "MINUS", "-", startLine, startColumn);
      }
      case "*":
        return this.makeTokenAt("OPERATOR", "STAR", "*", startLine, startColumn);
      case "%":
        return this.makeTokenAt("OPERATOR", "PERCENT", "%", startLine, startColumn);
      default: {
        this.errors.addError(
          `Unexpected character '${c}'`,
          ErrorCode.UNEXPECTED_CHARACTER,
          this.makeLocation(startLine, startColumn, this.line, this.column)
        );
        return null;
      }
    }
  }
  lineComment(startLine, startColumn, prefix = "//") {
    if (prefix === "//") {
      this.advance();
    }
    let value = prefix;
    while (!this.isAtEnd() && this.peek() !== "\n" && this.peek() !== "\r") {
      value += this.advance();
    }
    return this.makeTokenAt("COMMENT", "COMMENT", value, startLine, startColumn);
  }
  blockComment(startLine, startColumn) {
    this.advance();
    let value = "/*";
    while (!this.isAtEnd()) {
      if (this.peek() === "*" && this.peekNext() === "/") {
        value += this.advance();
        value += this.advance();
        break;
      }
      const c = this.advance();
      value += c;
      if (c === "\r" && this.peek() === "\n") {
        value += this.advance();
      }
      if (c === "\n" || c === "\r") {
        this.line++;
        this.column = 1;
      }
    }
    if (!value.endsWith("*/")) {
      this.errors.addError(
        "Unterminated block comment",
        ErrorCode.UNTERMINATED_COMMENT,
        this.makeLocation(startLine, startColumn, this.line, this.column)
      );
    }
    return this.makeTokenAt("COMMENT", "COMMENT", value, startLine, startColumn);
  }
  string(startLine, startColumn, quote = '"') {
    let value = "";
    while (!this.isAtEnd() && this.peek() !== quote) {
      const c = this.peek();
      if (c === "\n" || c === "\r") {
        this.errors.addError(
          "Unterminated string literal",
          ErrorCode.UNTERMINATED_STRING,
          this.makeLocation(startLine, startColumn, this.line, this.column)
        );
        break;
      }
      if (c === "\\") {
        this.advance();
        const escaped = this.advance();
        switch (escaped) {
          case "n":
            value += "\n";
            break;
          case "t":
            value += "	";
            break;
          case "r":
            value += "\r";
            break;
          case "\\":
            value += "\\";
            break;
          case '"':
            value += '"';
            break;
          case "'":
            value += "'";
            break;
          case "/":
            value += "/";
            break;
          default:
            this.errors.addError(
              `Invalid escape sequence '\\${escaped}'`,
              ErrorCode.INVALID_ESCAPE,
              this.makeLocation(this.line, this.column - 2, this.line, this.column)
            );
            value += escaped;
        }
      } else {
        value += this.advance();
      }
    }
    if (this.peek() === quote) {
      this.advance();
    } else {
      this.errors.addError(
        "Unterminated string literal",
        ErrorCode.UNTERMINATED_STRING,
        this.makeLocation(startLine, startColumn, this.line, this.column)
      );
    }
    return this.makeTokenAt("STRING", "STRING_LITERAL", value, startLine, startColumn);
  }
  /**
   * A `/` starts a regex literal only where a value cannot already precede it.
   * After a value-producing token (identifier, number, string, regex, `)`, `]`)
   * a `/` is the division operator; everywhere else it opens a regex. This is
   * the standard JS-lexer heuristic, scoped to the tokens ISL emits.
   */
  regexAllowed() {
    const prev = this.tokens[this.tokens.length - 1];
    if (!prev) return false;
    const REGEX_PRECEDERS = /* @__PURE__ */ new Set([
      "COLON",
      "LPAREN",
      "LBRACKET",
      "LBRACE",
      "COMMA",
      "ASSIGN",
      "FAT_ARROW"
    ]);
    return REGEX_PRECEDERS.has(prev.kind);
  }
  regex(startLine, startColumn) {
    let pattern = "";
    while (!this.isAtEnd() && this.peek() !== "/") {
      const c = this.peek();
      if (c === "\n" || c === "\r") {
        this.errors.addError(
          "Unterminated regex literal",
          ErrorCode.UNTERMINATED_REGEX,
          this.makeLocation(startLine, startColumn, this.line, this.column)
        );
        break;
      }
      if (c === "\\") {
        pattern += this.advance();
        if (!this.isAtEnd()) {
          pattern += this.advance();
        }
      } else {
        pattern += this.advance();
      }
    }
    if (this.peek() === "/") {
      this.advance();
    }
    let flags = "";
    while (this.isAlpha(this.peek())) {
      flags += this.advance();
    }
    const value = `/${pattern}/${flags}`;
    return this.makeTokenAt("REGEX", "REGEX_LITERAL", value, startLine, startColumn);
  }
  number(startLine, startColumn, firstChar) {
    let value = firstChar;
    while (this.isDigit(this.peek())) {
      value += this.advance();
    }
    if (this.peek() === "." && this.isDigit(this.peekNext())) {
      value += this.advance();
      while (this.isDigit(this.peek())) {
        value += this.advance();
      }
    }
    const restOfToken = this.peekWord();
    const sortedUnits = [...DURATION_UNITS].sort((a, b) => b.length - a.length);
    for (const unit of sortedUnits) {
      if (restOfToken.startsWith(unit)) {
        const afterUnit = restOfToken.slice(unit.length);
        const firstCharAfter = afterUnit[0];
        if (afterUnit === "" || firstCharAfter !== void 0 && !this.isAlpha(firstCharAfter) && firstCharAfter !== "_") {
          for (let i = 0; i < unit.length; i++) {
            value += this.advance();
          }
          return this.makeTokenAt("DURATION", "DURATION_LITERAL", value, startLine, startColumn);
        }
      }
    }
    if (this.isAlpha(this.peek()) || this.peek() === "_") {
      while (this.isAlphaNumeric(this.peek()) || this.peek() === "_") {
        value += this.advance();
      }
      this.errors.addError(
        `Invalid numeric literal '${value}'`,
        ErrorCode.INVALID_NUMBER,
        this.makeLocation(startLine, startColumn, this.line, this.column)
      );
    }
    return this.makeTokenAt("NUMBER", "NUMBER_LITERAL", value, startLine, startColumn);
  }
  identifier(startLine, startColumn, firstChar) {
    let value = firstChar;
    while (this.isAlphaNumeric(this.peek()) || this.peek() === "_") {
      value += this.advance();
    }
    const keyword = KEYWORDS.get(value);
    if (keyword) {
      if (value === "true") {
        return this.makeTokenAt("BOOLEAN", "TRUE", value, startLine, startColumn);
      }
      if (value === "false") {
        return this.makeTokenAt("BOOLEAN", "FALSE", value, startLine, startColumn);
      }
      return this.makeTokenAt("KEYWORD", keyword, value, startLine, startColumn);
    }
    return this.makeTokenAt("IDENTIFIER", "IDENTIFIER", value, startLine, startColumn);
  }
  // Helper methods
  isAtEnd() {
    return this.pos >= this.source.length;
  }
  advance() {
    const c = this.source[this.pos] ?? "";
    this.pos++;
    this.column++;
    return c;
  }
  peek() {
    if (this.isAtEnd()) return "\0";
    return this.source[this.pos] ?? "\0";
  }
  peekNext() {
    if (this.pos + 1 >= this.source.length) return "\0";
    return this.source[this.pos + 1] ?? "\0";
  }
  peekWord() {
    let word = "";
    let pos = this.pos;
    while (pos < this.source.length && (this.isAlphaNumeric(this.source[pos] ?? "") || this.source[pos] === "_")) {
      word += this.source[pos];
      pos++;
    }
    return word;
  }
  isWhitespace(c) {
    return c === " " || c === "	";
  }
  skipWhitespace() {
    while (this.isWhitespace(this.peek())) {
      this.advance();
    }
  }
  isDigit(c) {
    return c >= "0" && c <= "9";
  }
  isAlpha(c) {
    return c >= "a" && c <= "z" || c >= "A" && c <= "Z" || c === "_";
  }
  isAlphaNumeric(c) {
    return this.isAlpha(c) || this.isDigit(c);
  }
  makeLocation(startLine, startColumn, endLine, endColumn) {
    return {
      file: this.filename,
      line: startLine,
      column: startColumn,
      endLine,
      endColumn
    };
  }
  makeToken(type, kind, value) {
    return createToken(
      type,
      kind,
      value,
      this.filename,
      this.line,
      this.column,
      this.line,
      this.column
    );
  }
  makeTokenAt(type, kind, value, startLine, startColumn) {
    return createToken(
      type,
      kind,
      value,
      this.filename,
      startLine,
      startColumn,
      this.line,
      this.column
    );
  }
};
function tokenize(source, filename) {
  const lexer = new Lexer(source, filename);
  return lexer.tokenize();
}

// src/statement-parser.ts
var StatementParser = class extends ExpressionParser {
  /** Extra `{` skipped after inner behavior annotations; matching `}` consumed at close. */
  behaviorExtraCloses = 0;
  parse(source) {
    try {
      checkParserLimits(source, this.limits);
    } catch (err) {
      if (err instanceof Error) {
        this.errors.addError(err.message, ErrorCode.UNEXPECTED_TOKEN, {
          file: this.filename,
          line: 1,
          column: 1,
          endLine: 1,
          endColumn: 1
        });
        return { success: false, errors: this.errors.getAll() };
      }
    }
    const islVersion = this.extractISLVersion(source);
    this.parseDepth = 0;
    const lexer = new Lexer(source, this.filename, this.errors);
    const { tokens } = lexer.tokenize();
    if (this.limits.enabled && tokens.length > this.limits.maxTokens) {
      this.errors.addError(
        `Token count ${tokens.length} exceeds maximum ${this.limits.maxTokens}`,
        ErrorCode.UNEXPECTED_TOKEN,
        { file: this.filename, line: 1, column: 1, endLine: 1, endColumn: 1 }
      );
      return { success: false, errors: this.errors.getAll(), tokens, islVersion };
    }
    this.tokens = tokens.filter((t) => t.type !== "COMMENT");
    this.current = 0;
    try {
      this.skipOptionalVersionPragma();
      const domain = this.parseDomain();
      resolveDeclaredOwnerRole(domain);
      return {
        success: !this.errors.hasErrors(),
        domain,
        errors: this.errors.getAll(),
        tokens,
        islVersion
      };
    } catch (e) {
      if (e instanceof Error) {
        this.errors.addError(e.message, ErrorCode.UNEXPECTED_TOKEN, this.currentLocation());
      }
      return {
        success: false,
        errors: this.errors.getAll(),
        tokens,
        islVersion
      };
    }
  }
  extractISLVersion(source) {
    const lines = source.split("\n");
    for (const line of lines) {
      const trimmed = line.trim();
      const hashMatch = trimmed.match(/^#\s*islVersion\s+["']([^"']+)["']/i);
      if (hashMatch) {
        return hashMatch[1];
      }
      const directMatch = trimmed.match(/^islVersion\s+["']([^"']+)["']/i);
      if (directMatch) {
        return directMatch[1];
      }
      if (trimmed.startsWith("domain ")) {
        break;
      }
    }
    return void 0;
  }
  skipOptionalVersionPragma() {
    const t = this.currentToken();
    if (t.type === "IDENTIFIER" && t.value === "islVersion") {
      this.advance();
      if (this.check("STRING_LITERAL")) {
        this.advance();
      }
    }
  }
  parseDomain() {
    const start = this.currentToken();
    this.checkDepth();
    try {
      this.expect("DOMAIN", "Expected 'domain'");
      const name = this.parseDottedDomainName();
      const useBraces = this.check("LBRACE");
      if (useBraces) {
        this.advance();
      }
      const domain = {
        kind: "Domain",
        name,
        version: { kind: "StringLiteral", value: "", location: name.location },
        uses: [],
        imports: [],
        types: [],
        entities: [],
        behaviors: [],
        invariants: [],
        policies: [],
        views: [],
        aggregates: [],
        queries: [],
        jobs: [],
        notifications: [],
        scenarios: [],
        chaos: [],
        // Full-stack constructs
        apis: [],
        storage: [],
        workflows: [],
        events: [],
        handlers: [],
        screens: [],
        relationships: [],
        config: void 0,
        location: start.location
      };
      const shouldContinue = () => useBraces ? !this.check("RBRACE") && !this.isAtEnd() : !this.isAtEnd();
      while (shouldContinue()) {
        try {
          this.parseDomainMember(domain);
        } catch (e) {
          if (e instanceof Error) {
            this.errors.addError(e.message, ErrorCode.UNEXPECTED_TOKEN, this.currentLocation());
          }
          this.synchronize();
        }
      }
      if (useBraces) {
        const endToken = this.expect("RBRACE", "Expected '}'");
        domain.location = mergeLocations(start.location, endToken.location);
      } else {
        const lastLocation = this.previousToken().location;
        domain.location = mergeLocations(start.location, lastLocation);
      }
      if (domain.version.value === "") {
        this.errors.addError(
          "Missing required field: version",
          ErrorCode.MISSING_VERSION,
          domain.location
        );
      }
      return domain;
    } finally {
      this.decrementDepth();
    }
  }
  /**
   * Parse a (possibly dotted) domain name like `Auth.Session` and collapse it
   * to one Identifier whose `name` is the full dotted string. Keeps the AST
   * `Domain.name: Identifier` contract while accepting namespaced domains.
   */
  parseDottedDomainName() {
    const first = this.parseIdentifier();
    let name = first.name;
    let lastLoc = first.location;
    while (this.check("DOT")) {
      this.advance();
      const seg = this.parseIdentifier();
      name += "." + seg.name;
      lastLoc = seg.location;
    }
    return {
      kind: "Identifier",
      name,
      location: mergeLocations(first.location, lastLoc)
    };
  }
  parseDomainMember(domain) {
    const token = this.currentToken();
    switch (token.kind) {
      case "VERSION":
        domain.version = this.parseVersionField();
        break;
      case "OWNER":
        domain.owner = this.parseOwnerField();
        break;
      case "DESCRIPTION":
        domain.description = this.parseDescriptionField();
        break;
      case "USE":
        domain.uses.push(this.parseUseStatement());
        break;
      case "IMPORTS":
        domain.imports.push(...this.parseImports());
        break;
      case "TYPE":
        domain.types.push(this.parseTypeDeclaration());
        break;
      case "ENUM":
        domain.types.push(this.parseEnumDeclaration());
        break;
      case "ENTITY":
        domain.entities.push(this.parseEntity());
        break;
      case "BEHAVIOR":
        domain.behaviors.push(this.parseBehavior());
        break;
      case "INVARIANTS":
        domain.invariants.push(this.parseInvariantBlock());
        break;
      case "POLICY":
        domain.policies.push(this.parsePolicy());
        break;
      case "VIEW":
        domain.views.push(this.parseView());
        break;
      case "QUERY":
        (domain.queries ??= []).push(this.parseQuery());
        break;
      case "SCENARIOS":
        domain.scenarios.push(this.parseScenarioBlock());
        break;
      case "SCENARIO":
        domain.scenarios.push(this.parseStandaloneScenario());
        break;
      case "CHAOS":
        domain.chaos.push(this.parseChaosBlock());
        break;
      // Full-stack constructs
      case "API":
        domain.apis.push(this.parseApiBlock());
        break;
      case "STORAGE":
        domain.storage.push(this.parseStorageDecl());
        break;
      case "WORKFLOW":
        domain.workflows.push(this.parseWorkflowDecl());
        break;
      case "EVENT":
        domain.events.push(this.parseEventDecl());
        break;
      case "HANDLER":
        domain.handlers.push(this.parseHandlerDecl());
        break;
      case "SCREEN":
        domain.screens.push(this.parseScreenDecl());
        break;
      case "CONFIG":
        domain.config = this.parseConfigBlock();
        break;
      case "AUTH": {
        const decl = this.parseAuthDecl();
        if (domain.auth) domain.auth.providers.push(...decl.providers);
        else domain.auth = decl;
        break;
      }
      default:
        if (token.type === "IDENTIFIER" && token.value === "import") {
          domain.imports.push(this.parseSingularImport());
          break;
        }
        if (token.type === "IDENTIFIER" && token.value === "aggregate") {
          (domain.aggregates ??= []).push(this.parseAggregate());
          break;
        }
        if (token.type === "IDENTIFIER" && token.value === "design" && this.tokens[this.current + 2]?.kind === "LBRACE") {
          (domain.designs ??= []).push(this.parseDesignDecl());
          break;
        }
        if (token.type === "IDENTIFIER" && token.value === "query") {
          (domain.queries ??= []).push(this.parseQuery());
          break;
        }
        if (token.type === "IDENTIFIER" && token.value === "job") {
          (domain.jobs ??= []).push(this.parseJob());
          break;
        }
        if (token.type === "IDENTIFIER" && token.value === "notification") {
          (domain.notifications ??= []).push(this.parseNotification());
          break;
        }
        if (token.type === "IDENTIFIER" && token.value === "roles" && this.peekNextToken()?.kind === "LBRACE") {
          const decl = this.parseRolesDecl();
          if (domain.roles) domain.roles.roles.push(...decl.roles);
          else domain.roles = decl;
          break;
        }
        if (token.type === "IDENTIFIER" && token.value === "integrations" && this.peekNextToken()?.kind === "LBRACE") {
          const decl = this.parseIntegrationsDecl();
          if (domain.integrations) domain.integrations.services.push(...decl.services);
          else domain.integrations = decl;
          break;
        }
        if (token.type === "IDENTIFIER" && token.value === "relationship" && this.peekNextToken()?.kind === "IDENTIFIER") {
          (domain.relationships ??= []).push(this.parseRelationshipDecl());
          break;
        }
        if (token.type === "IDENTIFIER" && token.value === "ledger" && this.peekNextToken()?.kind === "IDENTIFIER") {
          (domain.ledgers ??= []).push(this.parseLedger());
          break;
        }
        if (token.type === "IDENTIFIER" && token.value === "title" && this.peekNextToken()?.kind === "COLON") {
          this.advance();
          this.match("COLON");
          domain.title = this.parseStringLiteral();
          break;
        }
        if (token.type === "IDENTIFIER" && token.value === "tenancy" && this.peekNextToken()?.kind === "COLON") {
          domain.tenancy = this.parseTenancyField();
          break;
        }
        throw unexpectedToken(token, "domain member");
    }
  }
  /** Parse singular import: import Identifier from "path" */
  parseSingularImport() {
    const start = this.advance();
    const name = this.parseIdentifier();
    this.expect("FROM", "Expected 'from'");
    const from = this.parseStringLiteral();
    return {
      kind: "Import",
      items: [{ kind: "ImportItem", name, alias: void 0, location: name.location }],
      from,
      location: mergeLocations(start.location, from.location)
    };
  }
  parseVersionField() {
    this.advance();
    this.match("COLON");
    return this.parseStringLiteral();
  }
  parseOwnerField() {
    this.advance();
    this.match("COLON");
    return this.parseStringLiteral();
  }
  // ============================================================================
  // USE STATEMENTS
  // ============================================================================
  isIdentifierLike(token) {
    return token?.type === "IDENTIFIER" || token?.type === "KEYWORD";
  }
  parseUseStatement() {
    const start = this.advance();
    let importModule;
    if (this.check("STRING_LITERAL")) {
      importModule = this.parseStringLiteral();
    } else {
      const first = this.parseIdentifier();
      let name = first.name;
      let endLoc = first.location;
      while (this.check("MINUS") && this.isIdentifierLike(this.peekNextToken())) {
        this.advance();
        const next = this.parseIdentifier();
        name += "-" + next.name;
        endLoc = next.location;
      }
      importModule = {
        kind: "Identifier",
        name,
        location: mergeLocations(first.location, endLoc)
      };
    }
    let version;
    if (this.match("AT")) {
      version = this.parseStringLiteral();
    }
    let alias;
    if (this.match("AS")) {
      alias = this.parseIdentifier();
    }
    const end = alias ?? version ?? importModule;
    return {
      kind: "UseStatement",
      module: importModule,
      version,
      alias,
      location: mergeLocations(start.location, end.location)
    };
  }
  // ============================================================================
  // IMPORTS
  // ============================================================================
  parseImports() {
    this.advance();
    this.expect("LBRACE", "Expected '{'");
    if (this.check("LBRACE")) {
      const grouped = [];
      while (!this.check("RBRACE") && !this.isAtEnd()) {
        grouped.push(this.parseImportEntry());
        this.match("COMMA");
      }
      this.expect("RBRACE", "Expected '}'");
      return grouped;
    }
    const firstItem = this.parseImportItem();
    if (this.check("FROM")) {
      const imports = [];
      this.advance();
      const from2 = this.parseStringLiteral();
      imports.push({
        kind: "Import",
        items: [firstItem],
        from: from2,
        location: mergeLocations(firstItem.location, from2.location)
      });
      while (!this.check("RBRACE") && !this.isAtEnd()) {
        this.match("COMMA");
        if (this.check("RBRACE")) break;
        const item = this.parseImportItem();
        this.expect("FROM", "Expected 'from'");
        const nextFrom = this.parseStringLiteral();
        imports.push({
          kind: "Import",
          items: [item],
          from: nextFrom,
          location: mergeLocations(item.location, nextFrom.location)
        });
      }
      this.expect("RBRACE", "Expected '}'");
      return imports;
    }
    const items = [firstItem];
    while (this.match("COMMA") && !this.check("RBRACE")) {
      items.push(this.parseImportItem());
    }
    this.expect("RBRACE", "Expected '}'");
    this.expect("FROM", "Expected 'from'");
    const from = this.parseStringLiteral();
    return [
      {
        kind: "Import",
        items,
        from,
        location: mergeLocations(firstItem.location, from.location)
      }
    ];
  }
  /**
   * One import entry: an item list — braced (`{ A, B }`) or bare (`A, B`) —
   * followed by `from "path"`. Used for the grouped `imports { … }` block form.
   */
  parseImportEntry() {
    const start = this.currentToken();
    const items = [];
    const hasBraces = this.match("LBRACE");
    if (hasBraces) {
      while (!this.check("RBRACE") && !this.isAtEnd()) {
        items.push(this.parseImportItem());
        this.match("COMMA");
      }
      this.expect("RBRACE", "Expected '}'");
    } else {
      const item = this.parseImportItem();
      items.push(item);
      while (this.match("COMMA")) {
        if (this.check("FROM")) break;
        items.push(this.parseImportItem());
      }
    }
    this.expect("FROM", "Expected 'from'");
    const from = this.parseStringLiteral();
    return {
      kind: "Import",
      items,
      from,
      location: mergeLocations(start.location, from.location)
    };
  }
  parseImportItem() {
    const name = this.parseIdentifier();
    let alias;
    if (this.match("AS")) {
      alias = this.parseIdentifier();
    }
    return {
      kind: "ImportItem",
      name,
      alias,
      location: alias ? mergeLocations(name.location, alias.location) : name.location
    };
  }
  // ============================================================================
  // TYPE DECLARATIONS
  // ============================================================================
  parseTypeDeclaration() {
    const start = this.advance();
    const name = this.parseIdentifier();
    if (!this.check("LBRACE")) {
      this.expect("ASSIGN", "Expected '='");
    }
    const definition = this.parseTypeDefinition();
    const bracketAnnotations = this.parseAnnotations();
    const inlineAnnotations = this.parseInlineAnnotations();
    const annotations = bracketAnnotations.length > 0 ? bracketAnnotations : inlineAnnotations;
    return {
      kind: "TypeDeclaration",
      name,
      definition,
      annotations,
      location: mergeLocations(start.location, definition.location)
    };
  }
  /** Parse zero or more @name or @name(expr) annotations (e.g. @format("email")). */
  parseInlineAnnotations() {
    const annotations = [];
    while (this.check("AT")) {
      this.advance();
      const name = this.parseIdentifier();
      let value;
      if (this.match("LPAREN")) {
        value = this.parseExpression();
        this.expect("RPAREN", "Expected ')'");
      }
      annotations.push({
        kind: "Annotation",
        name,
        value,
        location: value ? mergeLocations(name.location, value.location) : name.location
      });
    }
    return annotations;
  }
  parseEnumDeclaration() {
    const start = this.advance();
    const name = this.parseIdentifier();
    this.expect("LBRACE", "Expected '{'");
    const variants = [];
    while (!this.check("RBRACE") && !this.isAtEnd()) {
      variants.push(this.parseEnumVariant());
      this.match("COMMA");
    }
    const end = this.expect("RBRACE", "Expected '}'");
    const enumType = {
      kind: "EnumType",
      variants,
      location: mergeLocations(start.location, end.location)
    };
    return {
      kind: "TypeDeclaration",
      name,
      definition: enumType,
      annotations: [],
      location: enumType.location
    };
  }
  parseEnumVariant() {
    const name = this.parseIdentifier();
    let value;
    if (this.match("ASSIGN")) {
      value = this.parseLiteral();
    }
    return {
      kind: "EnumVariant",
      name,
      value,
      location: value ? mergeLocations(name.location, value.location) : name.location
    };
  }
  parseTypeDefinition() {
    if (this.check("PIPE")) {
      return this.parseUnionType();
    }
    const first = this.parsePostfixType();
    if (!this.check("PIPE")) {
      return first;
    }
    const variants = [this.typeToUnionVariant(first)];
    while (this.match("PIPE")) {
      variants.push(this.parseUnionArm());
    }
    return {
      kind: "UnionType",
      variants,
      location: mergeLocations(variants[0].location, variants[variants.length - 1].location)
    };
  }
  /**
   * One arm of a union: either `VariantName { field: Type, ... }` or any postfix type (String | List<...>).
   */
  parseUnionArm() {
    const cur = this.currentToken();
    const next = this.peekNextToken();
    const canBeNamedVariant = (cur.type === "IDENTIFIER" || cur.type === "KEYWORD") && next?.kind === "LBRACE" && cur.value !== "List" && cur.value !== "Map" && !isPrimitiveType(cur.value);
    if (canBeNamedVariant) {
      const name = this.parseIdentifier();
      this.expect("LBRACE", "Expected '{'");
      const fields = [];
      while (!this.check("RBRACE") && !this.isAtEnd()) {
        fields.push(this.parseField());
        this.match("COMMA");
      }
      const end = this.expect("RBRACE", "Expected '}'");
      const struct = {
        kind: "StructType",
        fields,
        location: mergeLocations(name.location, end.location)
      };
      return {
        kind: "UnionVariant",
        name,
        fields,
        memberType: struct,
        location: struct.location
      };
    }
    return this.typeToUnionVariant(this.parsePostfixType());
  }
  /** Parse struct, collection, primitive/ref, then optional `?` and/or constraint `{ ... }`. */
  parsePostfixType() {
    if (this.check("LBRACE")) {
      return this.parseStructType();
    }
    if (this.check("STRING_LITERAL")) {
      const lit = this.advance();
      return {
        kind: "ReferenceType",
        name: {
          kind: "QualifiedName",
          parts: [{ kind: "Identifier", name: lit.value, location: lit.location }],
          location: lit.location
        },
        location: lit.location
      };
    }
    let baseType;
    const token = this.currentToken();
    if (token.kind === "LPAREN") {
      this.advance();
      while (!this.check("RPAREN") && !this.isAtEnd()) {
        this.parseTypeDefinition();
        if (!this.match("COMMA")) break;
      }
      this.expect("RPAREN", "Expected ')'");
      this.expect("ARROW", "Expected '->'");
      const ret = this.parseTypeDefinition();
      baseType = {
        kind: "ReferenceType",
        name: {
          kind: "QualifiedName",
          parts: [{ kind: "Identifier", name: "Function", location: token.location }],
          location: token.location
        },
        location: mergeLocations(token.location, ret.location)
      };
    } else if (token.kind === "LIST") {
      baseType = this.parseListType();
    } else if (token.kind === "MAP") {
      baseType = this.parseMapType();
    } else {
      baseType = this.parseBaseType();
    }
    while (this.check("LBRACKET") && this.peekNextToken()?.kind === "RBRACKET") {
      this.advance();
      const close = this.advance();
      baseType = {
        kind: "ListType",
        element: baseType,
        location: mergeLocations(baseType.location, close.location)
      };
    }
    if (this.check("QUESTION")) {
      this.advance();
      baseType = {
        kind: "OptionalType",
        inner: baseType,
        location: baseType.location
      };
    }
    if (this.check("LBRACE")) {
      return this.parseConstrainedType(baseType);
    }
    return baseType;
  }
  typeToUnionVariant(t) {
    const name = this.syntheticUnionVariantName(t);
    const fields = t.kind === "StructType" ? t.fields : [];
    return {
      kind: "UnionVariant",
      name,
      fields,
      memberType: t,
      location: t.location
    };
  }
  syntheticUnionVariantName(t) {
    switch (t.kind) {
      case "PrimitiveType":
        return { kind: "Identifier", name: t.name, location: t.location };
      case "ReferenceType": {
        const p0 = t.name.parts[0];
        return p0 ?? { kind: "Identifier", name: "unknown", location: t.location };
      }
      case "StructType":
        return { kind: "Identifier", name: "_", location: t.location };
      default:
        return { kind: "Identifier", name: "_", location: t.location };
    }
  }
  parseBaseType() {
    const token = this.currentToken();
    if (isPrimitiveType(token.value)) {
      this.advance();
      return {
        kind: "PrimitiveType",
        name: token.value,
        location: token.location
      };
    }
    const name = this.parseQualifiedName();
    if (this.check("LT")) {
      this.advance();
      while (true) {
        this.parseTypeDefinition();
        if (this.match("COMMA")) continue;
        break;
      }
      this.expect("GT", "Expected '>'");
    }
    return {
      kind: "ReferenceType",
      name,
      location: name.location
    };
  }
  parseListType() {
    const start = this.advance();
    this.expect("LT", "Expected '<'");
    const element = this.parseTypeDefinition();
    const end = this.expect("GT", "Expected '>'");
    return {
      kind: "ListType",
      element,
      location: mergeLocations(start.location, end.location)
    };
  }
  parseMapType() {
    const start = this.advance();
    this.expect("LT", "Expected '<'");
    const key = this.parseTypeDefinition();
    this.expect("COMMA", "Expected ','");
    const value = this.parseTypeDefinition();
    const end = this.expect("GT", "Expected '>'");
    return {
      kind: "MapType",
      key,
      value,
      location: mergeLocations(start.location, end.location)
    };
  }
  parseStructType() {
    const start = this.expect("LBRACE", "Expected '{'");
    const fields = [];
    while (!this.check("RBRACE") && !this.isAtEnd()) {
      if (this.check("INVARIANTS")) {
        this.parseEntityInvariants();
        this.match("COMMA");
        continue;
      }
      fields.push(this.parseField());
      this.match("COMMA");
    }
    const end = this.expect("RBRACE", "Expected '}'");
    return {
      kind: "StructType",
      fields,
      location: mergeLocations(start.location, end.location)
    };
  }
  parseUnionType() {
    const start = this.currentToken();
    const variants = [];
    while (this.match("PIPE")) {
      variants.push(this.parseUnionArm());
    }
    if (variants.length === 0) {
      this.errors.addError("Expected type after '|'", ErrorCode.UNEXPECTED_TOKEN, start.location);
      return {
        kind: "UnionType",
        variants: [],
        location: start.location
      };
    }
    return {
      kind: "UnionType",
      variants,
      location: mergeLocations(start.location, variants[variants.length - 1].location)
    };
  }
  parseConstrainedType(base) {
    this.expect("LBRACE", "Expected '{'");
    const constraints = [];
    while (!this.check("RBRACE") && !this.isAtEnd()) {
      constraints.push(this.parseConstraint());
      this.match("COMMA");
    }
    const end = this.expect("RBRACE", "Expected '}'");
    return {
      kind: "ConstrainedType",
      base,
      constraints,
      location: mergeLocations(base.location, end.location)
    };
  }
  parseConstraint() {
    const name = this.parseIdentifier();
    if (this.check("COLON")) {
      this.advance();
      const value2 = this.parseExpression();
      return {
        kind: "Constraint",
        name: name.name,
        value: value2,
        location: mergeLocations(name.location, value2.location)
      };
    }
    const opTok = this.currentToken();
    this.advance();
    const rhs = this.parseExpression();
    const value = {
      kind: "BinaryExpr",
      operator: opTok.value,
      left: { kind: "Identifier", name: name.name, location: name.location },
      right: rhs,
      location: mergeLocations(name.location, rhs.location)
    };
    return {
      kind: "Constraint",
      name: name.name,
      value,
      location: mergeLocations(name.location, rhs.location)
    };
  }
  // ============================================================================
  // ENTITIES
  // ============================================================================
  /**
   * Skip an optional generic type-parameter list `<T>` / `<K, V>` after a
   * declaration name. The params are parsed and discarded (the MVP type system
   * is monomorphic), so `entity QueueItem<T> { ... }` is accepted structurally.
   */
  skipOptionalTypeParams() {
    if (!this.check("LT")) return;
    this.advance();
    let depth = 1;
    while (depth > 0 && !this.isAtEnd()) {
      if (this.check("LT")) depth++;
      else if (this.check("GT")) depth--;
      this.advance();
    }
  }
  parseEntity() {
    const start = this.advance();
    const name = this.parseIdentifier();
    this.skipOptionalTypeParams();
    const annotations = this.parseAnnotations();
    this.expect("LBRACE", "Expected '{'");
    const fields = [];
    const invariants = [];
    let lifecycle;
    let permissions;
    while (!this.check("RBRACE") && !this.isAtEnd()) {
      if (this.check("INVARIANTS")) {
        invariants.push(...this.parseEntityInvariants());
      } else if (this.check("LIFECYCLE")) {
        lifecycle = this.parseLifecycle();
      } else if (
        // Entity-level RBAC `permissions { read: …, write: …, delete: … }`.
        // Dispatched on the identifier value followed by `{` — additive, so a
        // field literally named `permissions` (with a `:` type) is unaffected.
        this.currentToken().type === "IDENTIFIER" && this.currentToken().value === "permissions" && this.peekNextToken()?.kind === "LBRACE"
      ) {
        permissions = this.parseEntityPermissions();
      } else {
        fields.push(this.parseField());
      }
    }
    const end = this.expect("RBRACE", "Expected '}'");
    return {
      kind: "Entity",
      name,
      annotations,
      fields,
      invariants,
      lifecycle,
      permissions,
      location: mergeLocations(start.location, end.location)
    };
  }
  /**
   * Parse a domain-level `roles { admin, manager, clerk }` block. Comma- and/or
   * newline-separated identifiers. Strictly additive sugar; the role names become
   * the closed RBAC set used by per-role RLS lowering and the per-role proof.
   */
  parseRolesDecl() {
    const start = this.advance();
    this.expect("LBRACE", "Expected '{'");
    const roles = [];
    while (!this.check("RBRACE") && !this.isAtEnd()) {
      const name = this.parseIdentifier();
      roles.push({ kind: "RoleDecl", name, location: name.location });
      this.match("COMMA");
    }
    const end = this.expect("RBRACE", "Expected '}'");
    return {
      kind: "RolesDecl",
      roles,
      location: mergeLocations(start.location, end.location)
    };
  }
  /**
   * Parse a domain-level `auth { google, github }` block — a brace list of
   * OAuth provider identifiers (comma or newline separated). Strictly additive
   * sugar; each provider lowers to its `oauth-<name>` recipe at codegen time.
   */
  parseAuthDecl() {
    const start = this.advance();
    this.expect("LBRACE", "Expected '{'");
    const providers = [];
    while (!this.check("RBRACE") && !this.isAtEnd()) {
      const name = this.parseIdentifier();
      providers.push({ kind: "ProviderDecl", name, location: name.location });
      this.match("COMMA");
    }
    const end = this.expect("RBRACE", "Expected '}'");
    return {
      kind: "AuthDecl",
      providers,
      location: mergeLocations(start.location, end.location)
    };
  }
  /**
   * Parse a domain-level `integrations { posthog }` block — a brace list of
   * third-party service identifiers, optionally with a configuration body:
   *
   *   QuickBooks {
   *     type: accounting
   *     direction: inbound
   *     capability: "payment event"
   *     requires { endpoint_url, signing_secret }
   *     event: "invoice.paid"
   *   }
   *
   * Name-only members remain valid. Strictly additive.
   */
  parseIntegrationsDecl() {
    const start = this.advance();
    this.expect("LBRACE", "Expected '{'");
    const services = [];
    while (!this.check("RBRACE") && !this.isAtEnd()) {
      const name = this.parseIdentifier();
      if (this.check("LBRACE")) {
        services.push(this.parseProviderBody(name));
      } else {
        services.push({ kind: "ProviderDecl", name, location: name.location });
      }
      this.match("COMMA");
    }
    const end = this.expect("RBRACE", "Expected '}'");
    return {
      kind: "IntegrationsDecl",
      services,
      location: mergeLocations(start.location, end.location)
    };
  }
  parseProviderBody(name) {
    this.expect("LBRACE", "Expected '{'");
    let type;
    let direction;
    let capability;
    let requires;
    let event;
    let action;
    while (!this.check("RBRACE") && !this.isAtEnd()) {
      const key = this.parseIdentifier();
      this.expect("COLON", "Expected ':'");
      if (key.name === "type") {
        type = this.parseIdentifier();
      } else if (key.name === "direction") {
        direction = this.parseIdentifier();
      } else if (key.name === "capability") {
        capability = this.parseStringLiteral();
      } else if (key.name === "requires") {
        requires = this.parseIdentifierSet();
      } else if (key.name === "event") {
        event = this.parseStringLiteral();
      } else if (key.name === "action") {
        action = this.parseIdentifier();
      } else {
        this.parseExpression();
      }
      this.match("COMMA");
    }
    const end = this.expect("RBRACE", "Expected '}'");
    return {
      kind: "ProviderDecl",
      name,
      ...type === void 0 ? {} : { type },
      ...direction === void 0 ? {} : { direction },
      ...capability === void 0 ? {} : { capability },
      ...requires === void 0 || requires.length === 0 ? {} : { requires },
      ...event === void 0 ? {} : { event },
      ...action === void 0 ? {} : { action },
      location: mergeLocations(name.location, end.location)
    };
  }
  /** `{ a, b }` or `[a, b]` identifier sets. */
  parseIdentifierSet() {
    const items = [];
    const opening = this.check("LBRACE") ? "LBRACE" : this.check("LBRACKET") ? "LBRACKET" : void 0;
    if (opening === void 0) {
      items.push(this.parseIdentifier());
      return items;
    }
    this.advance();
    const closing = opening === "LBRACE" ? "RBRACE" : "RBRACKET";
    while (!this.check(closing) && !this.isAtEnd()) {
      items.push(this.parseIdentifier());
      this.match("COMMA");
    }
    this.expect(closing, opening === "LBRACE" ? "Expected '}'" : "Expected ']'");
    return items;
  }
  /**
   * `relationship name { source: A  target: B  cardinality: many_to_many }`
   */
  parseRelationshipDecl() {
    const start = this.advance();
    const name = this.parseIdentifier();
    this.expect("LBRACE", "Expected '{'");
    let source;
    let target;
    let cardinality = "many_to_many";
    let optional = false;
    let sourceField;
    let targetField;
    let associationEntity;
    while (!this.check("RBRACE") && !this.isAtEnd()) {
      const key = this.parseIdentifier();
      this.expect("COLON", "Expected ':'");
      if (key.name === "source") source = this.parseIdentifier();
      else if (key.name === "target") target = this.parseIdentifier();
      else if (key.name === "cardinality") {
        const value = this.parseIdentifier();
        if (value.name === "one_to_one" || value.name === "one_to_many" || value.name === "many_to_one" || value.name === "many_to_many") {
          cardinality = value.name;
        }
      } else if (key.name === "optional") {
        const value = this.advance();
        optional = value.value === "true" || value.kind === "TRUE";
      } else if (key.name === "source_field" || key.name === "sourceField") {
        sourceField = this.parseIdentifier();
      } else if (key.name === "target_field" || key.name === "targetField") {
        targetField = this.parseIdentifier();
      } else if (key.name === "association" || key.name === "association_entity" || key.name === "associationEntity") {
        associationEntity = this.parseIdentifier();
      } else {
        this.parseExpression();
      }
      this.match("COMMA");
    }
    const end = this.expect("RBRACE", "Expected '}'");
    if (source === void 0 || target === void 0) {
      throw unexpectedToken(this.previousToken(), "relationship source and target");
    }
    return {
      kind: "RelationshipDecl",
      name,
      source,
      target,
      cardinality,
      optional,
      ...sourceField === void 0 ? {} : { sourceField },
      ...targetField === void 0 ? {} : { targetField },
      ...associationEntity === void 0 ? {} : { associationEntity },
      location: mergeLocations(start.location, end.location)
    };
  }
  /**
   * Parse an entity-level `permissions { read: <roleExpr>, write: …, delete: … }`
   * block. Each key is one of read|write|delete; each RHS is a `|`-separated role
   * expression over declared role names plus the literal `owner`. Lowers to
   * per-role RESTRICTIVE RLS + per-action server-action role guards.
   */
  parseEntityPermissions() {
    const start = this.advance();
    this.expect("LBRACE", "Expected '{'");
    const rules = [];
    const VALID = /* @__PURE__ */ new Set(["read", "write", "delete"]);
    while (!this.check("RBRACE") && !this.isAtEnd()) {
      const keyTok = this.parseIdentifier();
      const action = keyTok.name;
      if (!VALID.has(action)) {
        throw unexpectedToken(this.previousToken(), "permission action (read|write|delete)");
      }
      this.expect("COLON", "Expected ':'");
      const allow = this.parseRoleExpr();
      rules.push({
        kind: "PermissionRule",
        action,
        allow,
        location: mergeLocations(keyTok.location, allow.location)
      });
      this.match("COMMA");
    }
    const end = this.expect("RBRACE", "Expected '}'");
    return {
      kind: "PermissionsBlock",
      rules,
      location: mergeLocations(start.location, end.location)
    };
  }
  /** Parse `admin | owner | tenant | related(buyerId) | none`. */
  parseRoleExpr() {
    const roles = [];
    const related = [];
    let owner = false;
    let tenant = false;
    let none = false;
    const first = this.parseRoleExprTerm(roles, related, {
      setOwner: (isOwner) => {
        if (isOwner) owner = true;
      },
      setTenant: (isTenant) => {
        if (isTenant) tenant = true;
      },
      setNone: (isNone) => {
        if (isNone) none = true;
      }
    });
    let lastLoc = first;
    while (this.match("PIPE")) {
      lastLoc = this.parseRoleExprTerm(roles, related, {
        setOwner: (isOwner) => {
          if (isOwner) owner = true;
        },
        setTenant: (isTenant) => {
          if (isTenant) tenant = true;
        },
        setNone: (isNone) => {
          if (isNone) none = true;
        }
      });
    }
    return {
      kind: "RoleExpr",
      roles,
      owner,
      related: related.length > 0 ? related : void 0,
      ...tenant ? { tenant: true } : {},
      ...none ? { none: true } : {},
      location: mergeLocations(first, lastLoc)
    };
  }
  /** One RoleExpr atom. `related(` starts a counterparty; bare `related` stays a role name. */
  parseRoleExprTerm(roles, related, flags) {
    const tok = this.parseIdentifier();
    if (tok.name === "owner") {
      flags.setOwner(true);
      return tok.location;
    }
    if (tok.name === "tenant") {
      flags.setTenant(true);
      return tok.location;
    }
    if (tok.name === "none") {
      flags.setNone(true);
      return tok.location;
    }
    if (tok.name === "related" && this.check("LPAREN")) {
      this.advance();
      let field2 = this.parseIdentifier();
      if (this.check("DOT")) {
        this.advance();
        const column = this.parseIdentifier();
        field2 = { ...field2, name: `${field2.name}.${column.name}`, location: mergeLocations(field2.location, column.location) };
      }
      this.expect("RPAREN", "Expected ')' after related(");
      related.push(field2);
      return mergeLocations(tok.location, field2.location);
    }
    roles.push(tok);
    return tok.location;
  }
  parseField() {
    if (this.currentToken().value === "computed" && this.peekNextToken()?.kind !== "COLON") {
      this.advance();
    }
    const name = this.parseIdentifier();
    this.expect("COLON", "Expected ':'");
    const type = this.parseTypeDefinition();
    let optional = false;
    if (type.kind === "OptionalType") {
      optional = true;
    }
    const bracketAnnotations = this.parseAnnotations();
    const inlineAnnotations = this.parseInlineAnnotations();
    const annotations = bracketAnnotations.length > 0 ? bracketAnnotations : inlineAnnotations;
    let defaultValue;
    if (this.match("ASSIGN")) {
      defaultValue = this.parseExpression();
    }
    return {
      kind: "Field",
      name,
      type,
      optional,
      annotations,
      defaultValue,
      location: mergeLocations(name.location, type.location)
    };
  }
  parseAnnotations() {
    const annotations = [];
    if (!this.check("LBRACKET")) {
      return annotations;
    }
    this.advance();
    while (!this.check("RBRACKET") && !this.isAtEnd()) {
      const annotation = this.parseAnnotation();
      annotations.push(annotation);
      this.match("COMMA");
    }
    this.expect("RBRACKET", "Expected ']'");
    return annotations;
  }
  parseAnnotation() {
    const name = this.parseIdentifier();
    let value;
    if (this.match("COLON")) {
      value = this.parseExpression();
    }
    return {
      kind: "Annotation",
      name,
      value,
      location: value ? mergeLocations(name.location, value.location) : name.location
    };
  }
  parseEntityInvariants() {
    this.advance();
    this.expect("LBRACE", "Expected '{'");
    const invariants = [];
    while (!this.check("RBRACE") && !this.isAtEnd()) {
      invariants.push(this.parseBulletedExpression());
    }
    this.expect("RBRACE", "Expected '}'");
    return invariants;
  }
  parseLifecycle() {
    const start = this.advance();
    this.expect("LBRACE", "Expected '{'");
    const transitions = [];
    while (!this.check("RBRACE") && !this.isAtEnd()) {
      if ((this.currentToken().type === "IDENTIFIER" || this.currentToken().type === "KEYWORD") && this.peekNextToken()?.kind === "COLON") {
        this.advance();
        this.advance();
        this.parseExpression();
        this.match("COMMA");
        continue;
      }
      if (this.currentToken().value === "transitions" && this.peekNextToken()?.kind === "LBRACE") {
        this.advance();
        this.advance();
        while (!this.check("RBRACE") && !this.isAtEnd()) {
          transitions.push(...this.parseLifecycleTransition());
        }
        this.expect("RBRACE", "Expected '}'");
        continue;
      }
      transitions.push(...this.parseLifecycleTransition());
    }
    const end = this.expect("RBRACE", "Expected '}'");
    return {
      kind: "LifecycleSpec",
      transitions,
      location: mergeLocations(start.location, end.location)
    };
  }
  parseLifecycleTransition() {
    const forbidden = this.currentToken().value === "forbid" || this.currentToken().value === "forbidden";
    if (forbidden) this.advance();
    const from = this.parseIdentifier();
    this.expect("ARROW", "Expected '->'");
    const to = this.parseIdentifier();
    const transitions = [
      {
        kind: "LifecycleTransition",
        from,
        to,
        ...forbidden ? { forbidden: true } : {},
        location: mergeLocations(from.location, to.location)
      }
    ];
    while (this.match("ARROW")) {
      const nextTo = this.parseIdentifier();
      const prevTo = transitions[transitions.length - 1]?.to;
      if (prevTo) {
        transitions.push({
          kind: "LifecycleTransition",
          from: prevTo,
          to: nextTo,
          location: mergeLocations(prevTo.location, nextTo.location)
        });
      }
    }
    return transitions;
  }
  // ============================================================================
  // BEHAVIORS
  // ============================================================================
  parseBehavior() {
    const start = this.advance();
    const name = this.parseIdentifier();
    const annotations = [];
    while (this.check("LBRACKET")) annotations.push(...this.parseAnnotations());
    this.expect("LBRACE", "Expected '{'");
    this.behaviorExtraCloses = 0;
    const behavior = {
      kind: "Behavior",
      name,
      annotations,
      input: { kind: "InputSpec", fields: [], location: name.location },
      output: {
        kind: "OutputSpec",
        success: { kind: "PrimitiveType", name: "Boolean", location: name.location },
        errors: [],
        location: name.location
      },
      preconditions: [],
      postconditions: [],
      invariants: [],
      temporal: [],
      security: [],
      compliance: [],
      location: start.location
    };
    while (!this.check("RBRACE") && !this.isAtEnd()) {
      this.parseBehaviorMember(behavior);
    }
    const end = this.expect("RBRACE", "Expected '}'");
    while (this.behaviorExtraCloses > 0 && this.check("RBRACE")) {
      this.advance();
      this.behaviorExtraCloses--;
    }
    this.behaviorExtraCloses = 0;
    behavior.location = mergeLocations(start.location, end.location);
    return behavior;
  }
  parseBehaviorMember(behavior) {
    const token = this.currentToken();
    switch (token.kind) {
      case "DESCRIPTION":
        behavior.description = this.parseDescriptionField();
        break;
      case "ACTORS":
        behavior.actors = this.parseActors();
        break;
      case "INPUT":
        behavior.input = this.parseInput();
        break;
      case "OUTPUT":
        behavior.output = this.parseOutput();
        break;
      // Shorthand syntax: pre { }
      case "PRE":
        behavior.preconditions = this.parsePreconditions();
        break;
      // Legacy verbose syntax: preconditions { }
      case "PRECONDITIONS":
        behavior.preconditions = this.parsePreconditions();
        break;
      // Shorthand syntax: post success { }, post ErrorName { }
      case "POST":
        behavior.postconditions.push(this.parsePostShorthand());
        break;
      // Legacy verbose syntax: postconditions { success implies { } }
      case "POSTCONDITIONS":
        behavior.postconditions = this.parsePostconditions();
        break;
      case "INVARIANTS":
        behavior.invariants = this.parseInvariants();
        break;
      case "TEMPORAL":
        behavior.temporal = this.parseTemporalSpecs();
        break;
      case "SECURITY": {
        const { specs, approvalPolicy } = this.parseSecuritySpecs();
        behavior.security = specs;
        if (approvalPolicy) behavior.approvalPolicy = approvalPolicy;
        break;
      }
      case "COMPLIANCE":
        behavior.compliance = this.parseComplianceSpecs();
        break;
      case "OBSERVABILITY":
        behavior.observability = this.parseObservability();
        break;
      case "LBRACKET":
        behavior.annotations = behavior.annotations ?? [];
        behavior.annotations.push(...this.parseAnnotations());
        if (this.check("LBRACE")) {
          this.advance();
          this.behaviorExtraCloses++;
        }
        break;
      default:
        if (token.value === "precondition") {
          behavior.preconditions = this.parsePreconditions();
          break;
        }
        if (token.value === "postcondition") {
          behavior.postconditions = this.parsePostconditions();
          break;
        }
        if (token.value === "invariant") {
          behavior.invariants = this.parseInvariants();
          break;
        }
        throw unexpectedToken(token, "behavior member");
    }
  }
  parseDescriptionField() {
    this.advance();
    this.expect("COLON", "Expected ':'");
    return this.parseStringLiteral();
  }
  /**
   * `tenancy: "multi-tenant" | "single-tenant"` — domain-header soft keyword.
   * Unknown values fail-closed to "multi-tenant" (the safe default) rather than
   * throwing, so a typo never breaks a build's data isolation.
   */
  parseTenancyField() {
    this.advance();
    this.expect("COLON", "Expected ':'");
    const lit = this.parseStringLiteral();
    if (lit.value !== "single-tenant" && lit.value !== "multi-tenant") {
      this.errors.addError(
        `tenancy must be "multi-tenant" or "single-tenant", not "${lit.value}" \u2014 failing closed to multi-tenant`,
        ErrorCode.INVALID_CONSTRAINT,
        lit.location
      );
    }
    return lit.value === "single-tenant" ? "single-tenant" : "multi-tenant";
  }
  parseActors() {
    this.advance();
    this.expect("LBRACE", "Expected '{'");
    const actors = [];
    while (!this.check("RBRACE") && !this.isAtEnd()) {
      actors.push(this.parseActorSpec());
    }
    this.expect("RBRACE", "Expected '}'");
    return actors;
  }
  parseActorSpec() {
    const name = this.parseIdentifier();
    this.expect("LBRACE", "Expected '{'");
    const constraints = [];
    while (!this.check("RBRACE") && !this.isAtEnd()) {
      if (this.check("MUST")) {
        this.advance();
        this.expect("COLON", "Expected ':'");
      }
      constraints.push(this.parseExpression());
    }
    const end = this.expect("RBRACE", "Expected '}'");
    return {
      kind: "ActorSpec",
      name,
      constraints,
      location: mergeLocations(name.location, end.location)
    };
  }
  parseInput() {
    const start = this.advance();
    this.expect("LBRACE", "Expected '{'");
    const fields = [];
    while (!this.check("RBRACE") && !this.isAtEnd()) {
      fields.push(this.parseField());
    }
    const end = this.expect("RBRACE", "Expected '}'");
    return {
      kind: "InputSpec",
      fields,
      location: mergeLocations(start.location, end.location)
    };
  }
  parseOutput() {
    const start = this.advance();
    this.expect("LBRACE", "Expected '{'");
    let success = {
      kind: "PrimitiveType",
      name: "Boolean",
      location: start.location
    };
    const errors = [];
    while (!this.check("RBRACE") && !this.isAtEnd()) {
      if (this.check("SUCCESS")) {
        this.advance();
        this.expect("COLON", "Expected ':'");
        success = this.parseTypeDefinition();
      } else if (this.check("ERRORS")) {
        this.advance();
        this.expect("LBRACE", "Expected '{'");
        while (!this.check("RBRACE") && !this.isAtEnd()) {
          errors.push(this.parseErrorSpec());
        }
        this.expect("RBRACE", "Expected '}'");
      } else if (this.check("PIPE")) {
        success = this.parseTypeDefinition();
      } else {
        throw unexpectedToken(this.currentToken(), "output member");
      }
    }
    const end = this.expect("RBRACE", "Expected '}'");
    return {
      kind: "OutputSpec",
      success,
      errors,
      location: mergeLocations(start.location, end.location)
    };
  }
  parseErrorSpec() {
    const name = this.parseIdentifier();
    this.expect("LBRACE", "Expected '{'");
    let when;
    let retriable = false;
    let retryAfter;
    let returns;
    while (!this.check("RBRACE") && !this.isAtEnd()) {
      const token = this.currentToken();
      if (token.kind === "WHEN") {
        this.advance();
        this.expect("COLON", "Expected ':'");
        when = this.parseStringLiteral();
      } else if (token.kind === "RETRIABLE") {
        this.advance();
        this.expect("COLON", "Expected ':'");
        retriable = this.parseBooleanLiteral().value;
      } else if (token.kind === "RETRY_AFTER") {
        this.advance();
        this.expect("COLON", "Expected ':'");
        retryAfter = this.parseExpression();
      } else if (token.kind === "RETURNS") {
        this.advance();
        this.expect("COLON", "Expected ':'");
        returns = this.parseTypeDefinition();
      } else if ((token.type === "IDENTIFIER" || token.type === "KEYWORD") && this.peekNextToken()?.kind === "COLON") {
        const key = token.value;
        this.advance();
        this.advance();
        const value = this.parseExpression();
        if (key === "retryAfter") retryAfter = value;
      } else {
        throw unexpectedToken(token, "error spec member");
      }
    }
    const end = this.expect("RBRACE", "Expected '}'");
    return {
      kind: "ErrorSpec",
      name,
      when,
      retriable,
      retryAfter,
      returns,
      location: mergeLocations(name.location, end.location)
    };
  }
  parsePreconditions() {
    this.advance();
    this.expect("LBRACE", "Expected '{'");
    const preconditions = [];
    while (!this.check("RBRACE") && !this.isAtEnd()) {
      preconditions.push(this.parseBulletedExpression());
    }
    this.expect("RBRACE", "Expected '}'");
    return preconditions;
  }
  /**
   * Skip optional bullet point prefix (- ) before expressions in lists.
   * This supports the shorthand syntax: `- User.exists(id)`
   * instead of just `User.exists(id)`.
   */
  skipOptionalBullet() {
    if (this.check("MINUS") && this.isObligationBulletFollower(this.peekNextToken())) {
      this.advance();
    }
  }
  /**
   * Parse ONE obligation from a `-`-bulleted list: consume the leading bullet, then parse the
   * expression with `bulletedListDepth` raised so parseAdditive won't swallow the NEXT line's
   * bullet `-` as a subtraction. This is what makes each `- expr` line its own clause instead of
   * folding `- a > 0` + `- b > 0` into a single chained expression.
   */
  parseBulletedExpression() {
    this.skipOptionalBullet();
    this.bulletedListDepth++;
    try {
      return this.parseExpression();
    } finally {
      this.bulletedListDepth--;
    }
  }
  parsePostconditions() {
    this.advance();
    this.expect("LBRACE", "Expected '{'");
    const blocks = [];
    const flatPredicates = [];
    while (!this.check("RBRACE") && !this.isAtEnd()) {
      if (this.isPostconditionGuardAhead()) {
        blocks.push(this.parsePostconditionBlock());
      } else {
        flatPredicates.push(this.parseBulletedExpression());
      }
    }
    this.expect("RBRACE", "Expected '}'");
    if (flatPredicates.length > 0) {
      blocks.push({
        kind: "PostconditionBlock",
        condition: "success",
        predicates: flatPredicates,
        location: flatPredicates[0].location
      });
    }
    return blocks;
  }
  /**
   * True if the upcoming tokens form a `<cond> implies {` or `<cond> {` guard
   * block. `implies` is optional — the reference grammar spells the entry
   * `PostconditionCondition _ ("implies" _)? "{"` (see
   * `src/grammar/isl.peggy` → `PostconditionEntry`), so `success { … }` is the
   * same clause as `success implies { … }`.
   */
  isPostconditionGuardAhead() {
    const t0 = this.currentToken();
    const nextKind = this.peekNextToken()?.kind;
    if (t0.kind === "SUCCESS" || t0.value === "success" || t0.value === "any_error") {
      return nextKind === "IMPLIES" || nextKind === "LBRACE";
    }
    if (t0.type === "IDENTIFIER" && (nextKind === "IMPLIES" || nextKind === "LBRACE")) {
      return true;
    }
    return false;
  }
  parsePostconditionBlock() {
    let condition;
    const start = this.currentToken();
    if (this.check("SUCCESS") || this.currentToken().value === "success") {
      condition = "success";
      this.advance();
    } else if (this.check("ANY") || this.currentToken().value === "any_error") {
      condition = "any_error";
      this.advance();
    } else {
      condition = this.parseIdentifier();
    }
    this.match("IMPLIES");
    this.expect("LBRACE", "Expected '{'");
    const predicates = [];
    while (!this.check("RBRACE") && !this.isAtEnd()) {
      predicates.push(this.parseBulletedExpression());
    }
    const end = this.expect("RBRACE", "Expected '}'");
    return {
      kind: "PostconditionBlock",
      condition,
      predicates,
      location: mergeLocations(start.location, end.location)
    };
  }
  /**
   * Parse shorthand postcondition syntax: post success { } or post ErrorName { }
   * This is the canonical syntax (preferred over verbose postconditions { success implies { } })
   */
  parsePostShorthand() {
    const start = this.advance();
    let condition;
    if (this.check("SUCCESS") || this.currentToken().value === "success") {
      condition = "success";
      this.advance();
    } else if (this.check("ANY") || this.currentToken().value === "any_error") {
      condition = "any_error";
      this.advance();
    } else if (this.currentToken().value === "failure") {
      condition = "any_error";
      this.advance();
    } else {
      condition = this.parseIdentifier();
    }
    this.expect("LBRACE", "Expected '{'");
    const predicates = [];
    while (!this.check("RBRACE") && !this.isAtEnd()) {
      predicates.push(this.parseBulletedExpression());
    }
    const end = this.expect("RBRACE", "Expected '}'");
    return {
      kind: "PostconditionBlock",
      condition,
      predicates,
      location: mergeLocations(start.location, end.location)
    };
  }
  parseInvariants() {
    this.advance();
    this.expect("LBRACE", "Expected '{'");
    const invariants = [];
    while (!this.check("RBRACE") && !this.isAtEnd()) {
      invariants.push(this.parseBulletedExpression());
    }
    this.expect("RBRACE", "Expected '}'");
    return invariants;
  }
  parseTemporalSpecs() {
    this.advance();
    this.expect("LBRACE", "Expected '{'");
    const specs = [];
    while (!this.check("RBRACE") && !this.isAtEnd()) {
      specs.push(this.parseTemporalSpec());
    }
    this.expect("RBRACE", "Expected '}'");
    return specs;
  }
  /**
   * One `temporal { … }` line. Accepted shapes (same as the Peggy grammar):
   *
   *   response within 100ms (p99)          -> operator 'response', predicate `true`
   *   within 100ms: cache_warm             -> operator 'within', duration 100ms
   *   eventually within 5m: email_sent     -> operator 'eventually', duration 5m
   *   eventually email_sent within 5m      -> same, trailing form
   *   always x > 0 / immediately: y        -> no duration
   *
   * A `within` must be followed by a duration with a unit (ms, s, m, h, d or
   * the long forms). The old code treated a leading `within` as the operator
   * and then parsed the duration as the predicate, and parsed whatever came
   * on the next line as the predicate of `response within 100ms`.
   */
  parseTemporalSpec() {
    const start = this.currentToken();
    let operator = "eventually";
    let duration2;
    let percentile;
    let predicate;
    if (this.currentToken().value === "response") {
      operator = "response";
      this.advance();
    } else if (this.check("EVENTUALLY")) {
      operator = "eventually";
      this.advance();
    } else if (this.check("ALWAYS")) {
      operator = "always";
      this.advance();
    } else if (this.check("WITHIN")) {
      operator = "within";
      this.advance();
      duration2 = this.parseTemporalDuration();
    } else if (this.check("NEVER")) {
      operator = "never";
      this.advance();
    } else if (this.check("IMMEDIATELY") || this.currentToken().value === "immediately") {
      operator = "immediately";
      this.advance();
    }
    if (!duration2 && this.check("WITHIN")) {
      this.advance();
      duration2 = this.parseTemporalDuration();
    }
    if (duration2) percentile = this.parseTemporalPercentile();
    if (this.check("COLON")) {
      this.advance();
      predicate = this.parseExpression();
    } else if (operator === "response" || operator === "within" && this.endsTemporalLine()) {
      predicate = { kind: "BooleanLiteral", value: true, location: start.location };
    } else {
      predicate = this.parseExpression();
      if (!duration2 && this.check("WITHIN") && this.currentToken().location.line === predicate.location.endLine) {
        this.advance();
        duration2 = this.parseTemporalDuration();
        percentile = this.parseTemporalPercentile();
      }
    }
    return {
      kind: "TemporalSpec",
      operator,
      predicate,
      duration: duration2,
      percentile,
      location: mergeLocations(start.location, this.previousToken().location)
    };
  }
  /** True when the next token starts a new temporal line or closes the block. */
  endsTemporalLine() {
    if (this.check("RBRACE") || this.isAtEnd()) return true;
    return this.currentToken().location.line > this.previousToken().location.endLine;
  }
  /** Optional `(p99)` after a temporal duration. */
  parseTemporalPercentile() {
    if (!this.check("LPAREN")) return void 0;
    const next = this.peekNextToken();
    if (!next || !/^p\d+$/.test(next.value)) return void 0;
    this.advance();
    const value = parseInt(this.advance().value.slice(1), 10);
    this.expect("RPAREN", "Expected ')'");
    return value;
  }
  /**
   * A temporal duration must carry a unit. A bare number (`within 100`) is
   * refused instead of being guessed as milliseconds.
   */
  parseTemporalDuration() {
    const token = this.currentToken();
    if (token.type === "NUMBER" && !(this.peekNextToken()?.kind === "DOT")) {
      throw expectedToken("duration with a unit (ms, s, m, h, d) after 'within'", token);
    }
    if (token.type !== "NUMBER" && token.type !== "DURATION") {
      throw expectedToken("duration (e.g. 100ms, 5s, 15m, 1h, 1d) after 'within'", token);
    }
    return this.parseDurationLiteral();
  }
  parseSecuritySpecs() {
    this.advance();
    this.expect("LBRACE", "Expected '{'");
    const specs = [];
    let approvalPolicy;
    while (!this.check("RBRACE") && !this.isAtEnd()) {
      if (this.currentToken().value === "approval" && this.peekNextToken()?.kind === "LBRACE") {
        if (approvalPolicy) {
          throw expectedToken("at most one approval { \u2026 } block per behavior", this.currentToken());
        }
        approvalPolicy = this.parseApprovalPolicy();
        continue;
      }
      specs.push(this.parseSecuritySpec());
    }
    this.expect("RBRACE", "Expected '}'");
    return approvalPolicy ? { specs, approvalPolicy } : { specs };
  }
  parseApprovalPolicy() {
    const start = this.advance();
    this.expect("LBRACE", "Expected '{' after approval");
    let by;
    let expiresAfter;
    while (!this.check("RBRACE") && !this.isAtEnd()) {
      const key = this.currentToken();
      if (key.value === "by") {
        this.advance();
        this.expect("COLON", "Expected ':' after 'by'");
        by = this.parseIdentifier();
      } else if (key.value === "expires_after") {
        this.advance();
        this.expect("COLON", "Expected ':' after 'expires_after'");
        const token = this.currentToken();
        if (token.type === "NUMBER" && this.peekNextToken()?.kind !== "DOT") {
          throw expectedToken("a duration unit after expires_after (e.g. 24.hours)", token);
        }
        if (token.type !== "NUMBER" && token.type !== "DURATION") {
          throw expectedToken("duration (e.g. 24.hours, 1d) after expires_after", token);
        }
        expiresAfter = this.parseDurationLiteral();
      } else {
        throw expectedToken("'by' or 'expires_after' in approval { \u2026 }", key);
      }
    }
    const end = this.expect("RBRACE", "Expected '}' to close approval");
    if (!by) throw expectedToken("approval { by: <role> } \u2014 the approver role is required", end);
    return {
      kind: "ApprovalPolicySpec",
      by,
      ...expiresAfter ? { expiresAfter } : {},
      location: mergeLocations(start.location, end.location)
    };
  }
  parseSecuritySpec() {
    const start = this.currentToken();
    let type = "requires";
    if (this.check("REQUIRES") || this.currentToken().value === "requires") {
      type = "requires";
      this.advance();
    } else if (this.check("RATE_LIMIT") || this.currentToken().value === "rate_limit") {
      type = "rate_limit";
      this.advance();
    } else if (this.currentToken().value === "fraud_check") {
      type = "fraud_check";
      this.advance();
    }
    const details = this.parseExpression();
    if (type === "requires" && this.check("WHEN")) {
      this.advance();
      const when = this.parseExpression();
      return {
        kind: "SecuritySpec",
        type,
        details,
        when,
        location: mergeLocations(start.location, when.location)
      };
    }
    return {
      kind: "SecuritySpec",
      type,
      details,
      location: mergeLocations(start.location, details.location)
    };
  }
  parseComplianceSpecs() {
    this.advance();
    this.expect("LBRACE", "Expected '{'");
    const specs = [];
    while (!this.check("RBRACE") && !this.isAtEnd()) {
      specs.push(this.parseComplianceSpec());
    }
    this.expect("RBRACE", "Expected '}'");
    return specs;
  }
  parseComplianceSpec() {
    const standard = this.parseIdentifier();
    this.expect("LBRACE", "Expected '{'");
    const requirements = [];
    while (!this.check("RBRACE") && !this.isAtEnd()) {
      requirements.push(this.parseExpression());
    }
    const end = this.expect("RBRACE", "Expected '}'");
    return {
      kind: "ComplianceSpec",
      standard,
      requirements,
      location: mergeLocations(standard.location, end.location)
    };
  }
  parseObservability() {
    const start = this.advance();
    this.expect("LBRACE", "Expected '{'");
    const metrics = [];
    const traces = [];
    const logs = [];
    while (!this.check("RBRACE") && !this.isAtEnd()) {
      const token = this.currentToken();
      if (token.kind === "METRICS") {
        this.advance();
        this.expect("LBRACE", "Expected '{'");
        while (!this.check("RBRACE") && !this.isAtEnd()) {
          metrics.push(this.parseMetricSpec());
        }
        this.expect("RBRACE", "Expected '}'");
      } else if (token.kind === "TRACES") {
        this.advance();
        this.expect("LBRACE", "Expected '{'");
        while (!this.check("RBRACE") && !this.isAtEnd()) {
          traces.push(this.parseTraceSpec());
        }
        this.expect("RBRACE", "Expected '}'");
      } else if (token.kind === "LOGS") {
        this.advance();
        this.expect("LBRACE", "Expected '{'");
        while (!this.check("RBRACE") && !this.isAtEnd()) {
          logs.push(this.parseLogSpec());
        }
        this.expect("RBRACE", "Expected '}'");
      } else {
        throw unexpectedToken(token, "observability member");
      }
    }
    const end = this.expect("RBRACE", "Expected '}'");
    return {
      kind: "ObservabilitySpec",
      metrics,
      traces,
      logs,
      location: mergeLocations(start.location, end.location)
    };
  }
  parseMetricSpec() {
    const name = this.parseIdentifier();
    this.expect("LPAREN", "Expected '('");
    const typeToken = this.currentToken();
    let metricType = "counter";
    if (typeToken.value === "counter" || typeToken.kind === "COUNTER") {
      metricType = "counter";
    } else if (typeToken.value === "gauge" || typeToken.kind === "GAUGE") {
      metricType = "gauge";
    } else if (typeToken.value === "histogram" || typeToken.kind === "HISTOGRAM") {
      metricType = "histogram";
    }
    this.advance();
    this.expect("RPAREN", "Expected ')'");
    const labels = [];
    if (this.check("BY") || this.currentToken().value === "by") {
      this.advance();
      this.expect("LBRACKET", "Expected '['");
      while (!this.check("RBRACKET") && !this.isAtEnd()) {
        labels.push(this.parseIdentifier());
        this.match("COMMA");
      }
      this.expect("RBRACKET", "Expected ']'");
    }
    return {
      kind: "MetricSpec",
      name,
      type: metricType,
      labels,
      location: name.location
    };
  }
  parseTraceSpec() {
    if (this.check("SPAN") || this.currentToken().value === "span") {
      this.advance();
    }
    const name = this.parseStringLiteral();
    return {
      kind: "TraceSpec",
      name,
      location: name.location
    };
  }
  parseLogSpec() {
    let condition = "always";
    let level = "info";
    const include = [];
    const exclude = [];
    if (this.check("ON") || this.currentToken().value === "on") {
      this.advance();
      const condToken = this.currentToken().value;
      if (condToken === "success") {
        condition = "success";
      } else if (condToken === "error") {
        condition = "error";
      }
      this.advance();
    }
    this.expect("COLON", "Expected ':'");
    while (!this.check("ON") && !this.check("RBRACE") && !this.isAtEnd()) {
      const token = this.currentToken();
      if (token.kind === "LEVEL" || token.value === "level") {
        this.advance();
        const levelToken = this.currentToken().value;
        if (["debug", "info", "warn", "error"].includes(levelToken)) {
          level = levelToken;
          this.advance();
        }
      } else if (token.kind === "INCLUDE" || token.value === "include") {
        this.advance();
        this.expect("LBRACKET", "Expected '['");
        while (!this.check("RBRACKET") && !this.isAtEnd()) {
          include.push(this.parseIdentifier());
          this.match("COMMA");
        }
        this.expect("RBRACKET", "Expected ']'");
      } else if (token.kind === "EXCLUDE" || token.value === "exclude") {
        this.advance();
        this.expect("LBRACKET", "Expected '['");
        while (!this.check("RBRACKET") && !this.isAtEnd()) {
          exclude.push(this.parseIdentifier());
          this.match("COMMA");
        }
        this.expect("RBRACKET", "Expected ']'");
      } else if (token.kind === "COMMA") {
        this.advance();
      } else {
        break;
      }
    }
    return {
      kind: "LogSpec",
      condition,
      level,
      include,
      exclude,
      location: this.currentLocation()
    };
  }
  // ============================================================================
  // INVARIANTS, POLICIES, VIEWS
  // ============================================================================
  parseInvariantBlock() {
    const start = this.advance();
    const name = this.check("LBRACE") ? { kind: "Identifier", name: "", location: start.location } : this.parseIdentifier();
    this.expect("LBRACE", "Expected '{'");
    let description;
    let scope = "global";
    const predicates = [];
    while (!this.check("RBRACE") && !this.isAtEnd()) {
      const token = this.currentToken();
      if (token.kind === "DESCRIPTION") {
        description = this.parseDescriptionField();
      } else if (token.kind === "SCOPE") {
        this.advance();
        this.expect("COLON", "Expected ':'");
        const scopeToken = this.currentToken().value;
        if (scopeToken === "global" || scopeToken === "transaction") {
          scope = scopeToken;
        }
        this.advance();
      } else if (token.kind === "ALWAYS" || token.value === "always") {
        this.advance();
        this.expect("LBRACE", "Expected '{'");
        while (!this.check("RBRACE") && !this.isAtEnd()) {
          predicates.push(this.parseBulletedExpression());
        }
        this.expect("RBRACE", "Expected '}'");
      } else {
        predicates.push(this.parseBulletedExpression());
      }
    }
    const end = this.expect("RBRACE", "Expected '}'");
    return {
      kind: "InvariantBlock",
      name,
      description,
      scope,
      predicates,
      location: mergeLocations(start.location, end.location)
    };
  }
  parsePolicy() {
    const start = this.advance();
    const name = this.parseIdentifier();
    this.expect("LBRACE", "Expected '{'");
    const appliesTo = {
      kind: "PolicyTarget",
      target: "all",
      location: name.location
    };
    const rules = [];
    while (!this.check("RBRACE") && !this.isAtEnd()) {
      const token = this.currentToken();
      if (token.kind === "APPLIES_TO" || token.value === "applies_to") {
        this.advance();
        this.expect("COLON", "Expected ':'");
        if (this.currentToken().value === "all") {
          this.advance();
          if (this.currentToken().value === "behaviors") {
            this.advance();
          }
        } else {
          const targets = [];
          while (!this.check("RULES") && !this.check("RBRACE") && !this.isAtEnd()) {
            targets.push(this.parseIdentifier());
            this.match("COMMA");
          }
          appliesTo.target = targets;
        }
      } else if (token.kind === "RULES" || token.value === "rules") {
        this.advance();
        this.expect("LBRACE", "Expected '{'");
        while (!this.check("RBRACE") && !this.isAtEnd()) {
          rules.push(this.parsePolicyRule());
        }
        this.expect("RBRACE", "Expected '}'");
      } else {
        throw unexpectedToken(token, "policy member");
      }
    }
    const end = this.expect("RBRACE", "Expected '}'");
    return {
      kind: "Policy",
      name,
      appliesTo,
      rules,
      location: mergeLocations(start.location, end.location)
    };
  }
  parsePolicyRule() {
    const start = this.currentToken();
    let condition;
    if (this.check("DEFAULT") || this.currentToken().value === "default") {
      this.advance();
    } else {
      condition = this.parseExpression();
    }
    this.expect("COLON", "Expected ':'");
    const action = this.parseExpression();
    return {
      kind: "PolicyRule",
      condition,
      action,
      location: mergeLocations(start.location, action.location)
    };
  }
  parseView() {
    const start = this.advance();
    const name = this.parseIdentifier();
    this.expect("LBRACE", "Expected '{'");
    let forEntity;
    const fields = [];
    let consistency = {
      kind: "ConsistencySpec",
      mode: "eventual",
      location: name.location
    };
    let cache;
    let display;
    let description;
    let params;
    let filter;
    let sort;
    let limit;
    while (!this.check("RBRACE") && !this.isAtEnd()) {
      const token = this.currentToken();
      if (token.value === "display" || token.value === "ui") {
        this.advance();
        this.expect("COLON", "Expected ':'");
        display = this.parseStringLiteral().value;
      } else if (token.value === "description") {
        this.advance();
        this.expect("COLON", "Expected ':'");
        description = this.parseStringLiteral().value;
      } else if (token.value === "params") {
        this.advance();
        this.expect("LBRACE", "Expected '{'");
        params = [];
        while (!this.check("RBRACE") && !this.isAtEnd()) {
          const pname = this.parseIdentifier();
          this.expect("COLON", "Expected ':'");
          const ptype = this.parseIdentifier();
          let required = true;
          if (this.check("QUESTION")) {
            this.advance();
            required = false;
          }
          params.push({
            kind: "ViewParam",
            name: pname,
            type: ptype,
            required,
            location: mergeLocations(pname.location, ptype.location)
          });
        }
        this.expect("RBRACE", "Expected '}'");
      } else if (token.value === "filter") {
        this.advance();
        this.expect("COLON", "Expected ':'");
        filter = this.parseExpression();
      } else if (token.value === "sort") {
        this.advance();
        this.expect("COLON", "Expected ':'");
        sort = [];
        do {
          if (sort.length > 0) this.advance();
          const field2 = this.parseIdentifier();
          let direction = "asc";
          const dir = this.currentToken();
          if (dir.value === "asc" || dir.value === "desc") {
            this.advance();
            direction = dir.value;
          }
          sort.push({ kind: "ViewSort", field: field2, direction, location: field2.location });
        } while (this.check("COMMA"));
      } else if (token.value === "limit") {
        this.advance();
        this.expect("COLON", "Expected ':'");
        limit = this.parseExpression();
      } else if (token.kind === "FOR" || token.value === "for") {
        this.advance();
        this.expect("COLON", "Expected ':'");
        const entityName = this.parseQualifiedName();
        forEntity = {
          kind: "ReferenceType",
          name: entityName,
          location: entityName.location
        };
      } else if (token.kind === "FIELDS" || token.value === "fields") {
        this.advance();
        this.expect("LBRACE", "Expected '{'");
        while (!this.check("RBRACE") && !this.isAtEnd()) {
          fields.push(this.parseViewField());
        }
        this.expect("RBRACE", "Expected '}'");
      } else if (token.kind === "CONSISTENCY" || token.value === "consistency") {
        this.advance();
        this.expect("LBRACE", "Expected '{'");
        consistency = this.parseConsistencySpec();
        this.expect("RBRACE", "Expected '}'");
      } else if (token.kind === "CACHE" || token.value === "cache") {
        this.advance();
        this.expect("LBRACE", "Expected '{'");
        cache = this.parseCacheSpec();
        this.expect("RBRACE", "Expected '}'");
      } else {
        throw unexpectedToken(token, "view member");
      }
    }
    const end = this.expect("RBRACE", "Expected '}'");
    return {
      kind: "View",
      name,
      forEntity: forEntity ?? {
        kind: "ReferenceType",
        name: { kind: "QualifiedName", parts: [], location: name.location },
        location: name.location
      },
      fields,
      consistency,
      cache,
      display,
      ...description !== void 0 ? { description } : {},
      ...params !== void 0 ? { params } : {},
      ...filter !== void 0 ? { filter } : {},
      ...sort !== void 0 ? { sort } : {},
      ...limit !== void 0 ? { limit } : {},
      location: mergeLocations(start.location, end.location)
    };
  }
  parseViewField() {
    const name = this.parseIdentifier();
    this.expect("COLON", "Expected ':'");
    const type = this.parseTypeDefinition();
    this.expect("ASSIGN", "Expected '='");
    const computation = this.parseExpression();
    return {
      kind: "ViewField",
      name,
      type,
      computation,
      location: mergeLocations(name.location, computation.location)
    };
  }
  // ============================================================================
  // AGGREGATES (first-class data-aggregate construct)
  // ============================================================================
  /**
   * Parse a first-class aggregate declaration:
   *
   *   aggregate <Name> {
   *     for: <Entity>
   *     measure: count | sum(<field>) | avg(<field>) | min(<field>) | max(<field>) [, ...]
   *     group_by: <field>?
   *     filter: <expr>?
   *   }
   *
   * `aggregate`, `measure`, `group_by` and `filter` are NOT reserved keywords — this
   * member is reached only via the identifier-valued dispatch in parseDomainMember,
   * so the grammar stays strictly additive.
   */
  parseAggregate() {
    const start = this.advance();
    const name = this.parseIdentifier();
    this.expect("LBRACE", "Expected '{'");
    let forEntity;
    const measures = [];
    let groupBy;
    let filter;
    while (!this.check("RBRACE") && !this.isAtEnd()) {
      const token = this.currentToken();
      if (token.kind === "FOR" || token.value === "for") {
        this.advance();
        this.expect("COLON", "Expected ':'");
        const entityName = this.parseQualifiedName();
        forEntity = {
          kind: "ReferenceType",
          name: entityName,
          location: entityName.location
        };
      } else if (token.value === "measure" || token.value === "measures") {
        this.advance();
        this.expect("COLON", "Expected ':'");
        measures.push(this.parseAggregateMeasure());
        while (this.match("COMMA")) {
          if (this.check("RBRACE")) break;
          measures.push(this.parseAggregateMeasure());
        }
      } else if (token.value === "group_by") {
        this.advance();
        this.expect("COLON", "Expected ':'");
        groupBy = this.parseIdentifier();
      } else if (token.value === "filter") {
        this.advance();
        this.expect("COLON", "Expected ':'");
        filter = this.parseExpression();
      } else {
        throw unexpectedToken(token, "aggregate member");
      }
    }
    const end = this.expect("RBRACE", "Expected '}'");
    if (measures.length === 0) {
      this.errors.addError(
        `Aggregate '${name.name}' requires at least one measure`,
        ErrorCode.UNEXPECTED_TOKEN,
        mergeLocations(start.location, end.location)
      );
    }
    return {
      kind: "Aggregate",
      name,
      forEntity: forEntity ?? {
        kind: "ReferenceType",
        name: { kind: "QualifiedName", parts: [], location: name.location },
        location: name.location
      },
      measures,
      groupBy,
      filter,
      location: mergeLocations(start.location, end.location)
    };
  }
  parseForEntityRef() {
    const entityName = this.parseQualifiedName();
    return {
      kind: "ReferenceType",
      name: entityName,
      location: entityName.location
    };
  }
  /**
   * query Name { for: Entity filter: <expr>? filter_by: field, ... }
   * Soft keyword — only domain-level `query Name {` enters this path.
   */
  parseQuery() {
    const start = this.advance();
    const name = this.parseIdentifier();
    this.expect("LBRACE", "Expected '{'");
    let forEntity;
    let filter;
    const filterBy = [];
    while (!this.check("RBRACE") && !this.isAtEnd()) {
      const token = this.currentToken();
      if (token.kind === "FOR" || token.value === "for") {
        this.advance();
        this.expect("COLON", "Expected ':'");
        forEntity = this.parseForEntityRef();
      } else if (token.value === "filter") {
        this.advance();
        this.expect("COLON", "Expected ':'");
        filter = this.parseExpression();
      } else if (token.value === "filter_by") {
        this.advance();
        this.expect("COLON", "Expected ':'");
        filterBy.push(this.parseIdentifier());
        while (this.match("COMMA")) {
          if (this.check("RBRACE")) break;
          filterBy.push(this.parseIdentifier());
        }
      } else {
        throw unexpectedToken(token, "query member (for, filter, filter_by)");
      }
    }
    const end = this.expect("RBRACE", "Expected '}'");
    if (!forEntity) {
      this.errors.addError(
        `Query '${name.name}' requires for: <Entity>`,
        ErrorCode.UNEXPECTED_TOKEN,
        mergeLocations(start.location, end.location)
      );
    }
    if (!filter && filterBy.length === 0) {
      this.errors.addError(
        `Query '${name.name}' requires filter: or filter_by:`,
        ErrorCode.UNEXPECTED_TOKEN,
        mergeLocations(start.location, end.location)
      );
    }
    return {
      kind: "QueryDecl",
      name,
      forEntity: forEntity ?? {
        kind: "ReferenceType",
        name: { kind: "QualifiedName", parts: [], location: name.location },
        location: name.location
      },
      ...filter === void 0 ? {} : { filter },
      filterBy,
      location: mergeLocations(start.location, end.location)
    };
  }
  /**
   * job Name { for: Entity schedule: recurring cadence: weekly action: Behavior? }
   */
  parseJob() {
    const start = this.advance();
    const name = this.parseIdentifier();
    this.expect("LBRACE", "Expected '{'");
    let forEntity;
    let schedule;
    let cadence;
    let action;
    while (!this.check("RBRACE") && !this.isAtEnd()) {
      const token = this.currentToken();
      if (token.kind === "FOR" || token.value === "for") {
        this.advance();
        this.expect("COLON", "Expected ':'");
        forEntity = this.parseForEntityRef();
      } else if (token.value === "schedule") {
        this.advance();
        this.expect("COLON", "Expected ':'");
        schedule = this.parseIdentifier();
      } else if (token.value === "cadence") {
        this.advance();
        this.expect("COLON", "Expected ':'");
        cadence = this.parseIdentifier();
      } else if (token.value === "action") {
        this.advance();
        this.expect("COLON", "Expected ':'");
        action = this.parseIdentifier();
      } else {
        throw unexpectedToken(token, "job member (for, schedule, cadence, action)");
      }
    }
    const end = this.expect("RBRACE", "Expected '}'");
    if (!forEntity) {
      this.errors.addError(
        `Job '${name.name}' requires for: <Entity>`,
        ErrorCode.UNEXPECTED_TOKEN,
        mergeLocations(start.location, end.location)
      );
    }
    if (!schedule) {
      this.errors.addError(
        `Job '${name.name}' requires schedule: recurring | once`,
        ErrorCode.UNEXPECTED_TOKEN,
        mergeLocations(start.location, end.location)
      );
    }
    return {
      kind: "JobDecl",
      name,
      forEntity: forEntity ?? {
        kind: "ReferenceType",
        name: { kind: "QualifiedName", parts: [], location: name.location },
        location: name.location
      },
      schedule: schedule ?? { kind: "Identifier", name: "recurring", location: name.location },
      ...cadence === void 0 ? {} : { cadence },
      ...action === void 0 ? {} : { action },
      location: mergeLocations(start.location, end.location)
    };
  }
  /**
   * notification Name { for: Entity? to: role event: Event? }
   */
  parseNotification() {
    const start = this.advance();
    const name = this.parseIdentifier();
    this.expect("LBRACE", "Expected '{'");
    let forEntity;
    let to;
    let event;
    while (!this.check("RBRACE") && !this.isAtEnd()) {
      const token = this.currentToken();
      if (token.kind === "FOR" || token.value === "for") {
        this.advance();
        this.expect("COLON", "Expected ':'");
        forEntity = this.parseForEntityRef();
      } else if (token.value === "to") {
        this.advance();
        this.expect("COLON", "Expected ':'");
        to = this.parseIdentifier();
      } else if (token.value === "event") {
        this.advance();
        this.expect("COLON", "Expected ':'");
        event = this.parseIdentifier();
      } else {
        throw unexpectedToken(token, "notification member (for, to, event)");
      }
    }
    const end = this.expect("RBRACE", "Expected '}'");
    if (!to) {
      this.errors.addError(
        `Notification '${name.name}' requires to: <role>`,
        ErrorCode.UNEXPECTED_TOKEN,
        mergeLocations(start.location, end.location)
      );
    }
    return {
      kind: "NotificationDecl",
      name,
      ...forEntity === void 0 ? {} : { forEntity },
      to: to ?? { kind: "Identifier", name: "staff", location: name.location },
      ...event === void 0 ? {} : { event },
      location: mergeLocations(start.location, end.location)
    };
  }
  /**
   * Parse a double-entry money ledger:
   *
   *   ledger Wallet {
   *     account cash, user_balance, fees
   *     movement deposit  { debit: user_balance, credit: cash }
   *     movement withdraw { debit: cash,         credit: user_balance }
   *   }
   *
   * `account a, b, c` declares the named accounts (one or more `account` lines,
   * comma-separated). Each `movement m { debit: x, credit: y }` shifts value FROM
   * `credit` TO `debit`. Both endpoints must be declared accounts (validated in
   * codegen so a re-parse stays lossless).
   */
  parseLedger() {
    const start = this.advance();
    const name = this.parseIdentifier();
    this.expect("LBRACE", "Expected '{'");
    const accounts = [];
    const movements = [];
    while (!this.check("RBRACE") && !this.isAtEnd()) {
      const token = this.currentToken();
      if (token.value === "account" || token.value === "accounts") {
        this.advance();
        accounts.push(this.parseIdentifier());
        while (this.match("COMMA")) {
          if (this.check("RBRACE")) break;
          accounts.push(this.parseIdentifier());
        }
      } else if (token.value === "movement") {
        movements.push(this.parseLedgerMovement());
      } else {
        throw unexpectedToken(token, "ledger member (account, movement)");
      }
    }
    const end = this.expect("RBRACE", "Expected '}'");
    if (accounts.length < 2) {
      this.errors.addError(
        `Ledger '${name.name}' requires at least two accounts`,
        ErrorCode.UNEXPECTED_TOKEN,
        mergeLocations(start.location, end.location)
      );
    }
    if (movements.length === 0) {
      this.errors.addError(
        `Ledger '${name.name}' requires at least one movement`,
        ErrorCode.UNEXPECTED_TOKEN,
        mergeLocations(start.location, end.location)
      );
    }
    return {
      kind: "LedgerDecl",
      name,
      accounts,
      movements,
      location: mergeLocations(start.location, end.location)
    };
  }
  /** Parse one movement: `movement m { debit: a, credit: b }`. */
  parseLedgerMovement() {
    const start = this.advance();
    const name = this.parseIdentifier();
    this.expect("LBRACE", "Expected '{'");
    let debit;
    let credit;
    while (!this.check("RBRACE") && !this.isAtEnd()) {
      const key = this.currentToken().value;
      if (key === "debit") {
        this.advance();
        this.expect("COLON", "Expected ':'");
        debit = this.parseIdentifier();
      } else if (key === "credit") {
        this.advance();
        this.expect("COLON", "Expected ':'");
        credit = this.parseIdentifier();
      } else {
        throw unexpectedToken(this.currentToken(), "movement member (debit, credit)");
      }
      this.match("COMMA");
    }
    const end = this.expect("RBRACE", "Expected '}'");
    if (!debit || !credit) {
      this.errors.addError(
        `Movement '${name.name}' requires both a debit and a credit account`,
        ErrorCode.UNEXPECTED_TOKEN,
        mergeLocations(start.location, end.location)
      );
    }
    const fallback = name;
    return {
      kind: "LedgerMovement",
      name,
      debit: debit ?? fallback,
      credit: credit ?? fallback,
      location: mergeLocations(start.location, end.location)
    };
  }
  /** Parse one measure: `count`, or `sum|avg|min|max(<field>)`. */
  parseAggregateMeasure() {
    const fnToken = this.currentToken();
    const fnName = fnToken.value.toLowerCase();
    const valid = ["count", "sum", "avg", "min", "max"];
    if (!valid.includes(fnName)) {
      throw unexpectedToken(fnToken, "aggregate measure (count, sum, avg, min, max)");
    }
    this.advance();
    const fn = fnName;
    let field2;
    if (this.check("LPAREN")) {
      this.advance();
      const qn = this.parseQualifiedName();
      field2 = qn.parts[qn.parts.length - 1];
      this.expect("RPAREN", "Expected ')'");
    } else if (fn !== "count") {
      throw expectedToken("'(' (measure requires a field)", this.currentToken());
    }
    return {
      kind: "AggregateMeasure",
      fn,
      field: field2,
      location: field2 ? mergeLocations(fnToken.location, field2.location) : fnToken.location
    };
  }
  parseConsistencySpec() {
    const start = this.currentToken();
    let mode = "eventual";
    let maxDelay;
    const strongFields = [];
    while (!this.check("RBRACE") && !this.isAtEnd()) {
      const token = this.currentToken();
      if (token.kind === "EVENTUAL" || token.value === "eventual") {
        mode = "eventual";
        this.advance();
        if (this.check("WITHIN") || this.currentToken().value === "within") {
          this.advance();
          maxDelay = this.parseDurationLiteral();
        }
      } else if (token.kind === "STRONG" || token.value === "strong") {
        mode = "strong";
        this.advance();
      } else if (token.kind === "STRONGLY_CONSISTENT" || token.value === "strongly_consistent") {
        this.advance();
        this.expect("COLON", "Expected ':'");
        this.expect("LBRACKET", "Expected '['");
        while (!this.check("RBRACKET") && !this.isAtEnd()) {
          strongFields.push(this.parseIdentifier());
          this.match("COMMA");
        }
        this.expect("RBRACKET", "Expected ']'");
      } else {
        break;
      }
    }
    return {
      kind: "ConsistencySpec",
      mode,
      maxDelay,
      strongFields: strongFields.length > 0 ? strongFields : void 0,
      location: start.location
    };
  }
  parseCacheSpec() {
    const start = this.currentToken();
    let ttl = {
      kind: "DurationLiteral",
      value: 0,
      unit: "seconds",
      location: start.location
    };
    const invalidateOn = [];
    while (!this.check("RBRACE") && !this.isAtEnd()) {
      const token = this.currentToken();
      if (token.kind === "TTL" || token.value === "ttl") {
        this.advance();
        this.expect("COLON", "Expected ':'");
        ttl = this.parseDurationLiteral();
      } else if (token.kind === "INVALIDATE_ON" || token.value === "invalidate_on") {
        this.advance();
        this.expect("COLON", "Expected ':'");
        this.expect("LBRACKET", "Expected '['");
        while (!this.check("RBRACKET") && !this.isAtEnd()) {
          invalidateOn.push(this.parseExpression());
          this.match("COMMA");
        }
        this.expect("RBRACKET", "Expected ']'");
      } else {
        break;
      }
    }
    return {
      kind: "CacheSpec",
      ttl,
      invalidateOn,
      location: start.location
    };
  }
  // ============================================================================
  // SCENARIOS & CHAOS
  // ============================================================================
  parseScenarioBlock() {
    const start = this.advance();
    const behaviorName = this.parseIdentifier();
    this.expect("LBRACE", "Expected '{'");
    const scenarios = [];
    while (!this.check("RBRACE") && !this.isAtEnd()) {
      scenarios.push(this.parseScenario());
    }
    const end = this.expect("RBRACE", "Expected '}'");
    return {
      kind: "ScenarioBlock",
      behaviorName,
      scenarios,
      location: mergeLocations(start.location, end.location)
    };
  }
  parseScenario() {
    this.expect("SCENARIO", "Expected 'scenario'");
    const name = this.parseStringLiteral();
    this.expect("LBRACE", "Expected '{'");
    const given = [];
    const when = [];
    const then = [];
    while (!this.check("RBRACE") && !this.isAtEnd()) {
      const token = this.currentToken();
      if (token.kind === "GIVEN" || token.value === "given") {
        this.advance();
        this.expect("LBRACE", "Expected '{'");
        while (!this.check("RBRACE") && !this.isAtEnd()) {
          given.push(this.parseStatement());
        }
        this.expect("RBRACE", "Expected '}'");
      } else if (token.kind === "WHEN") {
        this.advance();
        this.expect("LBRACE", "Expected '{'");
        while (!this.check("RBRACE") && !this.isAtEnd()) {
          when.push(this.parseStatement());
        }
        this.expect("RBRACE", "Expected '}'");
      } else if (token.kind === "THEN") {
        this.advance();
        this.expect("LBRACE", "Expected '{'");
        while (!this.check("RBRACE") && !this.isAtEnd()) {
          then.push(this.parseExpression());
        }
        this.expect("RBRACE", "Expected '}'");
      } else {
        throw unexpectedToken(token, "scenario block");
      }
    }
    const end = this.expect("RBRACE", "Expected '}'");
    return {
      kind: "Scenario",
      name,
      given,
      when,
      then,
      location: mergeLocations(name.location, end.location)
    };
  }
  parseStandaloneScenario() {
    const start = this.currentToken();
    const scenario = this.parseScenario();
    return {
      kind: "ScenarioBlock",
      behaviorName: { kind: "Identifier", name: "global", location: start.location },
      scenarios: [scenario],
      location: scenario.location
    };
  }
  parseChaosBlock() {
    const start = this.advance();
    const behaviorName = this.parseIdentifier();
    this.expect("LBRACE", "Expected '{'");
    const scenarios = [];
    while (!this.check("RBRACE") && !this.isAtEnd()) {
      scenarios.push(this.parseChaosScenario());
    }
    const end = this.expect("RBRACE", "Expected '}'");
    return {
      kind: "ChaosBlock",
      behaviorName,
      scenarios,
      location: mergeLocations(start.location, end.location)
    };
  }
  parseChaosScenario() {
    if (this.check("CHAOS")) {
      this.advance();
    } else if (this.check("SCENARIO")) {
      this.advance();
    } else {
      throw expectedToken("'chaos' or 'scenario'", this.currentToken());
    }
    const name = this.parseStringLiteral();
    this.expect("LBRACE", "Expected '{'");
    const inject = [];
    const when = [];
    const then = [];
    const expectBlock = [];
    let withClause;
    while (!this.check("RBRACE") && !this.isAtEnd()) {
      const token = this.currentToken();
      if (token.kind === "INJECT" || token.value === "inject") {
        this.advance();
        if (this.check("LBRACE")) {
          this.advance();
          while (!this.check("RBRACE") && !this.isAtEnd()) {
            inject.push(this.parseInjection());
          }
          this.expect("RBRACE", "Expected '}'");
        } else {
          inject.push(this.parseChaosInlineInjection());
        }
      } else if (token.kind === "EXPECT" || token.value === "expect") {
        this.advance();
        this.expect("LBRACE", "Expected '{'");
        while (!this.check("RBRACE") && !this.isAtEnd()) {
          expectBlock.push(this.parseChaosExpectation());
        }
        this.expect("RBRACE", "Expected '}'");
      } else if (token.kind === "WHEN") {
        this.advance();
        this.expect("LBRACE", "Expected '{'");
        while (!this.check("RBRACE") && !this.isAtEnd()) {
          when.push(this.parseStatement());
        }
        this.expect("RBRACE", "Expected '}'");
      } else if (token.kind === "THEN") {
        this.advance();
        this.expect("LBRACE", "Expected '{'");
        while (!this.check("RBRACE") && !this.isAtEnd()) {
          then.push(this.parseExpression());
        }
        this.expect("RBRACE", "Expected '}'");
      } else if (token.kind === "WITH" || token.value === "with") {
        withClause = this.parseChaosWithClause();
      } else {
        throw unexpectedToken(token, "chaos scenario block");
      }
    }
    const end = this.expect("RBRACE", "Expected '}'");
    const injections = inject.map((inj) => ({
      kind: "ChaosInjection",
      type: {
        kind: "Identifier",
        name: typeof inj.type === "string" ? inj.type : "database_failure",
        location: inj.location
      },
      arguments: inj.parameters.map((p) => ({
        kind: "ChaosArgument",
        name: p.name,
        value: p.value,
        location: p.location
      })),
      location: inj.location
    }));
    const thenExpectations = then.map((expr2) => ({
      kind: "ChaosExpectation",
      condition: expr2,
      expression: expr2,
      location: expr2.location
    }));
    const expectations = [...expectBlock, ...thenExpectations];
    return {
      kind: "ChaosScenario",
      name,
      inject,
      when,
      then,
      injections,
      expectations,
      withClause,
      withClauses: withClause ? [withClause] : [],
      location: mergeLocations(name.location, end.location)
    };
  }
  /**
   * Parse inline chaos injection: inject <type> on <target> [with { key: value, ... }]
   * Called after 'inject' has been consumed.
   */
  parseChaosInlineInjection() {
    const startLoc = this.previousToken().location;
    const typeId = this.parseIdentifier();
    if (this.check("ON") || this.currentToken().value === "on") {
      this.advance();
    } else {
      throw expectedToken("'on'", this.currentToken());
    }
    const target = this.parseExpression();
    const parameters = [];
    if (this.check("WITH") || this.currentToken().value === "with") {
      this.advance();
      this.expect("LBRACE", "Expected '{'");
      while (!this.check("RBRACE") && !this.isAtEnd()) {
        const paramName = this.parseIdentifier();
        this.expect("COLON", "Expected ':'");
        const paramValue = this.parseExpression();
        parameters.push({
          kind: "InjectionParam",
          name: paramName,
          value: paramValue,
          location: mergeLocations(paramName.location, paramValue.location)
        });
        this.match("COMMA");
      }
      this.expect("RBRACE", "Expected '}'");
    }
    return {
      kind: "Injection",
      type: typeId.name,
      target,
      parameters,
      location: mergeLocations(startLoc, this.previousToken().location)
    };
  }
  /**
   * Parse a single expectation expression inside an expect { } block.
   */
  parseChaosExpectation() {
    const condition = this.parseExpression();
    let description;
    if (this.check("STRING_LITERAL")) {
      description = this.parseStringLiteral();
    }
    return {
      kind: "ChaosExpectation",
      condition,
      description,
      expression: condition,
      location: description ? mergeLocations(condition.location, description.location) : condition.location
    };
  }
  /**
   * Parse scenario-level with { key: value, ... } clause → ChaosWithClause.
   */
  parseChaosWithClause() {
    const start = this.advance();
    this.expect("LBRACE", "Expected '{'");
    const args = [];
    while (!this.check("RBRACE") && !this.isAtEnd()) {
      args.push(this.parseChaosArgument());
      this.match("COMMA");
    }
    const end = this.expect("RBRACE", "Expected '}'");
    return {
      kind: "ChaosWithClause",
      args,
      location: mergeLocations(start.location, end.location)
    };
  }
  /**
   * Parse a single key: value argument inside a with { } clause → ChaosArgument.
   */
  parseChaosArgument() {
    const name = this.parseIdentifier();
    this.expect("COLON", "Expected ':'");
    const value = this.parseExpression();
    return {
      kind: "ChaosArgument",
      name,
      value,
      location: mergeLocations(name.location, value.location)
    };
  }
  // ============================================================================
  // FULL-STACK CONSTRUCTS
  // ============================================================================
  // --- API / ENDPOINTS ---
  parseApiBlock() {
    const start = this.advance();
    let name;
    let basePath;
    if (this.check("IDENTIFIER")) {
      name = this.parseIdentifier();
    }
    this.expect("LBRACE", "Expected '{'");
    const endpoints = [];
    const middleware = [];
    while (!this.check("RBRACE") && !this.isAtEnd()) {
      const token = this.currentToken();
      if (token.value === "base" || token.value === "basePath") {
        this.advance();
        this.expect("COLON", "Expected ':'");
        basePath = this.parseStringLiteral();
      } else if (token.kind === "MIDDLEWARE" || token.value === "middleware") {
        this.advance();
        this.expect("COLON", "Expected ':'");
        middleware.push(this.parseExpression());
      } else if (token.kind === "ENDPOINT" || token.value === "endpoint") {
        endpoints.push(this.parseEndpointDecl());
      } else if (token.kind === "GET" || token.kind === "POST_METHOD" || token.kind === "PUT" || token.kind === "PATCH" || token.kind === "DELETE_METHOD" || token.kind === "WEBSOCKET") {
        endpoints.push(this.parseEndpointDecl());
      } else {
        throw unexpectedToken(token, "api block member");
      }
    }
    const end = this.expect("RBRACE", "Expected '}'");
    return {
      kind: "ApiBlock",
      name,
      basePath,
      endpoints,
      middleware,
      location: mergeLocations(start.location, end.location)
    };
  }
  parseEndpointDecl() {
    const start = this.currentToken();
    if (this.check("ENDPOINT") || this.currentToken().value === "endpoint") {
      this.advance();
    }
    const methodToken = this.currentToken();
    let method = "GET";
    switch (methodToken.kind) {
      case "GET":
        method = "GET";
        this.advance();
        break;
      case "POST_METHOD":
        method = "POST";
        this.advance();
        break;
      case "PUT":
        method = "PUT";
        this.advance();
        break;
      case "PATCH":
        method = "PATCH";
        this.advance();
        break;
      case "DELETE_METHOD":
        method = "DELETE";
        this.advance();
        break;
      case "WEBSOCKET":
        method = "WEBSOCKET";
        this.advance();
        break;
      default:
        if (methodToken.value === "GET" || methodToken.value === "get") {
          method = "GET";
          this.advance();
        } else if (methodToken.value === "POST" || methodToken.value === "post") {
          method = "POST";
          this.advance();
        } else if (methodToken.value === "PUT" || methodToken.value === "put") {
          method = "PUT";
          this.advance();
        } else if (methodToken.value === "PATCH" || methodToken.value === "patch") {
          method = "PATCH";
          this.advance();
        } else if (methodToken.value === "DELETE" || methodToken.value === "delete") {
          method = "DELETE";
          this.advance();
        } else {
          throw unexpectedToken(methodToken, "HTTP method");
        }
    }
    const path = this.parseStringLiteral();
    let behavior;
    if (this.match("ARROW")) {
      behavior = this.parseIdentifier();
    }
    let description;
    let auth;
    const middlewareList = [];
    const params = [];
    const headers = [];
    let body;
    let response;
    if (this.check("LBRACE")) {
      this.advance();
      while (!this.check("RBRACE") && !this.isAtEnd()) {
        const token = this.currentToken();
        if (token.kind === "DESCRIPTION" || token.value === "description") {
          description = this.parseDescriptionField();
        } else if (token.kind === "AUTH" || token.value === "auth") {
          this.advance();
          this.expect("COLON", "Expected ':'");
          auth = this.parseExpression();
        } else if (token.kind === "MIDDLEWARE" || token.value === "middleware") {
          this.advance();
          this.expect("COLON", "Expected ':'");
          middlewareList.push(this.parseExpression());
        } else if (token.kind === "PARAMS" || token.value === "params") {
          this.advance();
          this.expect("LBRACE", "Expected '{'");
          while (!this.check("RBRACE") && !this.isAtEnd()) {
            params.push(this.parseField());
          }
          this.expect("RBRACE", "Expected '}'");
        } else if (token.kind === "HEADERS" || token.value === "headers") {
          this.advance();
          this.expect("LBRACE", "Expected '{'");
          while (!this.check("RBRACE") && !this.isAtEnd()) {
            headers.push(this.parseField());
          }
          this.expect("RBRACE", "Expected '}'");
        } else if (token.kind === "BODY" || token.value === "body") {
          this.advance();
          this.expect("COLON", "Expected ':'");
          body = this.parseTypeDefinition();
        } else if (token.value === "response") {
          this.advance();
          this.expect("COLON", "Expected ':'");
          response = this.parseTypeDefinition();
        } else {
          throw unexpectedToken(token, "endpoint member");
        }
      }
      this.expect("RBRACE", "Expected '}'");
    }
    return {
      kind: "EndpointDecl",
      method,
      path,
      behavior,
      description,
      auth,
      middleware: middlewareList,
      params,
      headers,
      body,
      response,
      location: mergeLocations(start.location, this.previousToken().location)
    };
  }
  // --- STORAGE / PERSISTENCE ---
  parseStorageDecl() {
    const start = this.advance();
    const entity = this.parseIdentifier();
    this.expect("LBRACE", "Expected '{'");
    let engine = {
      kind: "StringLiteral",
      value: "postgres",
      location: entity.location
    };
    let table;
    let collection;
    const indexes = [];
    const migrations = [];
    const seeds = [];
    while (!this.check("RBRACE") && !this.isAtEnd()) {
      const token = this.currentToken();
      if (token.kind === "ENGINE" || token.value === "engine") {
        this.advance();
        this.expect("COLON", "Expected ':'");
        engine = this.parseStringLiteral();
      } else if (token.kind === "TABLE" || token.value === "table") {
        this.advance();
        this.expect("COLON", "Expected ':'");
        table = this.parseStringLiteral();
      } else if (token.kind === "COLLECTION" || token.value === "collection") {
        this.advance();
        this.expect("COLON", "Expected ':'");
        collection = this.parseStringLiteral();
      } else if (token.kind === "INDEXES" || token.value === "indexes") {
        this.advance();
        this.expect("LBRACE", "Expected '{'");
        while (!this.check("RBRACE") && !this.isAtEnd()) {
          indexes.push(this.parseIndexDecl());
        }
        this.expect("RBRACE", "Expected '}'");
      } else if (token.kind === "MIGRATIONS" || token.value === "migrations") {
        this.advance();
        this.expect("LBRACE", "Expected '{'");
        while (!this.check("RBRACE") && !this.isAtEnd()) {
          migrations.push(this.parseMigrationDecl());
        }
        this.expect("RBRACE", "Expected '}'");
      } else if (token.kind === "SEEDS" || token.value === "seeds") {
        this.advance();
        this.expect("LBRACE", "Expected '{'");
        while (!this.check("RBRACE") && !this.isAtEnd()) {
          seeds.push(this.parseSeedDecl());
        }
        this.expect("RBRACE", "Expected '}'");
      } else {
        throw unexpectedToken(token, "storage member");
      }
    }
    const end = this.expect("RBRACE", "Expected '}'");
    return {
      kind: "StorageDecl",
      entity,
      engine,
      table,
      collection,
      indexes,
      migrations,
      seeds,
      location: mergeLocations(start.location, end.location)
    };
  }
  parseIndexDecl() {
    const fields = [];
    let unique = false;
    if (this.currentToken().value === "unique") {
      unique = true;
      this.advance();
    }
    fields.push(this.parseIdentifier());
    while (this.match("COMMA")) {
      fields.push(this.parseIdentifier());
    }
    return {
      kind: "IndexDecl",
      fields,
      unique,
      location: fields[0].location
    };
  }
  parseMigrationDecl() {
    const version = this.parseStringLiteral();
    this.expect("LBRACE", "Expected '{'");
    let description;
    const up = [];
    const down = [];
    while (!this.check("RBRACE") && !this.isAtEnd()) {
      const token = this.currentToken();
      if (token.kind === "DESCRIPTION" || token.value === "description") {
        description = this.parseDescriptionField();
      } else if (token.value === "up") {
        this.advance();
        this.expect("LBRACE", "Expected '{'");
        while (!this.check("RBRACE") && !this.isAtEnd()) {
          up.push(this.parseBulletedExpression());
        }
        this.expect("RBRACE", "Expected '}'");
      } else if (token.value === "down") {
        this.advance();
        this.expect("LBRACE", "Expected '{'");
        while (!this.check("RBRACE") && !this.isAtEnd()) {
          down.push(this.parseBulletedExpression());
        }
        this.expect("RBRACE", "Expected '}'");
      } else {
        throw unexpectedToken(token, "migration member");
      }
    }
    this.expect("RBRACE", "Expected '}'");
    return {
      kind: "MigrationDecl",
      version,
      description,
      up,
      down,
      location: version.location
    };
  }
  parseSeedDecl() {
    const name = this.parseStringLiteral();
    this.expect("LBRACE", "Expected '{'");
    const data = [];
    while (!this.check("RBRACE") && !this.isAtEnd()) {
      data.push(this.parseBulletedExpression());
    }
    this.expect("RBRACE", "Expected '}'");
    return {
      kind: "SeedDecl",
      name,
      data,
      location: name.location
    };
  }
  // --- WORKFLOWS ---
  parseWorkflowDecl() {
    const start = this.advance();
    const name = this.parseIdentifier();
    this.expect("LBRACE", "Expected '{'");
    let description;
    const steps = [];
    let onFailure;
    let timeout;
    let input;
    let stepOrder = 1;
    while (!this.check("RBRACE") && !this.isAtEnd()) {
      const token = this.currentToken();
      if (token.kind === "DESCRIPTION" || token.value === "description") {
        description = this.parseDescriptionField();
      } else if (token.kind === "INPUT" || token.value === "input") {
        input = this.parseInput();
      } else if (token.kind === "STEP" || token.value === "step") {
        this.advance();
        let order = stepOrder++;
        if (this.check("NUMBER_LITERAL")) {
          order = parseInt(this.advance().value, 10);
          this.match("COLON");
        }
        const action = this.parseExpression();
        const step = {
          kind: "WorkflowStep",
          order,
          action,
          location: action.location
        };
        if (this.check("LBRACE")) {
          this.advance();
          while (!this.check("RBRACE") && !this.isAtEnd()) {
            const mod = this.currentToken();
            if (mod.kind === "TIMEOUT" || mod.value === "timeout") {
              this.advance();
              this.expect("COLON", "Expected ':'");
              step.timeout = this.parseDurationLiteral();
            } else if (mod.kind === "RETRY" || mod.value === "retry") {
              this.advance();
              this.expect("COLON", "Expected ':'");
              if (this.check("LBRACE")) {
                const blkStart = this.advance();
                let maxAttempts = 3;
                while (!this.check("RBRACE") && !this.isAtEnd()) {
                  const key = this.currentToken().value;
                  this.advance();
                  this.match("COLON");
                  const valTok = this.currentToken();
                  this.parseExpression();
                  if (key === "maxRetries" || key === "maxAttempts") {
                    const n = parseInt(valTok.value, 10);
                    if (!isNaN(n)) maxAttempts = n;
                  }
                  this.match("COMMA");
                }
                this.expect("RBRACE", "Expected '}'");
                step.retry = { kind: "RetrySpec", maxAttempts, location: blkStart.location };
              } else {
                const maxAttempts = parseInt(this.advance().value, 10);
                step.retry = {
                  kind: "RetrySpec",
                  maxAttempts: isNaN(maxAttempts) ? 3 : maxAttempts,
                  location: this.previousToken().location
                };
              }
            } else if (mod.kind === "ROLLBACK" || mod.value === "rollback") {
              this.advance();
              this.expect("COLON", "Expected ':'");
              step.rollback = this.parseExpression();
            } else if (mod.kind === "PARALLEL" || mod.value === "parallel") {
              this.advance();
              step.parallel = true;
            } else if (mod.value === "foreach") {
              this.advance();
              this.expect("COLON", "Expected ':'");
              step.foreach = this.parseExpression();
            } else if (mod.kind === "AWAIT_KW" || mod.value === "await") {
              this.advance();
              step.awaitCondition = this.parseExpression();
              if (this.check("WITHIN") || this.currentToken().value === "within") {
                this.advance();
                step.awaitTimeout = this.parseDurationLiteral();
              }
            } else if ((mod.type === "IDENTIFIER" || mod.type === "KEYWORD") && (mod.value === "dependsOn" || mod.value === "needs" || mod.value === "after") && this.peekNextToken()?.kind === "COLON") {
              this.advance();
              this.advance();
              const deps = [];
              const pushNum = (raw) => {
                const n = parseInt(raw, 10);
                if (!isNaN(n) && !deps.includes(n)) deps.push(n);
              };
              if (this.check("LBRACKET")) {
                this.advance();
                while (!this.check("RBRACKET") && !this.isAtEnd()) {
                  if (this.check("NUMBER_LITERAL")) pushNum(this.advance().value);
                  else this.advance();
                }
                this.expect("RBRACKET", "Expected ']'");
              } else if (this.check("NUMBER_LITERAL")) {
                pushNum(this.advance().value);
              }
              if (deps.length > 0) step.dependsOn = deps;
            } else if ((mod.type === "IDENTIFIER" || mod.type === "KEYWORD") && this.peekNextToken()?.kind === "COLON") {
              const key = mod.value;
              this.advance();
              this.advance();
              const value = this.parseExpression();
              if (key === "condition") step.awaitCondition = value;
            } else {
              throw unexpectedToken(mod, "workflow step modifier");
            }
          }
          this.expect("RBRACE", "Expected '}'");
        }
        steps.push(step);
      } else if (token.kind === "ON_FAILURE" || token.value === "on_failure") {
        this.advance();
        this.expect("COLON", "Expected ':'");
        onFailure = this.parseExpression();
      } else if (token.kind === "TIMEOUT" || token.value === "timeout") {
        this.advance();
        this.expect("COLON", "Expected ':'");
        timeout = this.parseDurationLiteral();
      } else {
        throw unexpectedToken(token, "workflow member");
      }
    }
    const end = this.expect("RBRACE", "Expected '}'");
    return {
      kind: "WorkflowDecl",
      name,
      description,
      steps,
      onFailure,
      timeout,
      input,
      location: mergeLocations(start.location, end.location)
    };
  }
  // --- EVENTS ---
  parseEventDecl() {
    const start = this.advance();
    const name = this.parseIdentifier();
    this.expect("LBRACE", "Expected '{'");
    let description;
    const payload = [];
    while (!this.check("RBRACE") && !this.isAtEnd()) {
      const token = this.currentToken();
      if (token.kind === "DESCRIPTION" || token.value === "description") {
        description = this.parseDescriptionField();
      } else {
        payload.push(this.parseField());
      }
    }
    const end = this.expect("RBRACE", "Expected '}'");
    return {
      kind: "EventDecl",
      name,
      description,
      payload,
      location: mergeLocations(start.location, end.location)
    };
  }
  parseHandlerDecl() {
    const start = this.advance();
    let isAsync = false;
    if (this.check("ASYNC_KW") || this.currentToken().value === "async") {
      isAsync = true;
      this.advance();
    }
    const event = this.parseIdentifier();
    let name;
    if (this.match("ARROW")) {
      name = this.parseIdentifier();
    }
    this.expect("LBRACE", "Expected '{'");
    const action = this.parseExpression();
    const end = this.expect("RBRACE", "Expected '}'");
    return {
      kind: "HandlerDecl",
      event,
      name,
      action,
      async: isAsync,
      location: mergeLocations(start.location, end.location)
    };
  }
  // --- SCREENS / UI ---
  parseScreenDecl() {
    const start = this.advance();
    const name = this.parseIdentifier();
    this.expect("LBRACE", "Expected '{'");
    let description;
    let route;
    let layout;
    const components = [];
    const navigation = [];
    let audience;
    let authentication;
    let visibility;
    let contextEntity;
    let allowedActions;
    while (!this.check("RBRACE") && !this.isAtEnd()) {
      const token = this.currentToken();
      if (token.kind === "DESCRIPTION" || token.value === "description") {
        description = this.parseDescriptionField();
      } else if (token.value === "route") {
        this.advance();
        this.expect("COLON", "Expected ':'");
        route = this.parseStringLiteral();
      } else if (token.kind === "LAYOUT" || token.value === "layout") {
        this.advance();
        this.expect("COLON", "Expected ':'");
        layout = this.parseIdentifier();
      } else if (token.value === "audience") {
        this.advance();
        this.expect("COLON", "Expected ':'");
        audience = this.parseIdentifier();
      } else if (token.value === "authentication") {
        this.advance();
        this.expect("COLON", "Expected ':'");
        authentication = this.parseIdentifier();
      } else if (token.value === "visibility") {
        this.advance();
        this.expect("COLON", "Expected ':'");
        visibility = this.parseIdentifier();
      } else if (token.value === "entity" || token.value === "context") {
        this.advance();
        this.expect("COLON", "Expected ':'");
        contextEntity = this.parseIdentifier();
      } else if (token.value === "allowed_actions" || token.value === "allowedActions") {
        this.advance();
        this.expect("COLON", "Expected ':'");
        allowedActions = this.parseIdentifierSet();
      } else if (token.kind === "COMPONENT" || token.value === "component") {
        components.push(this.parseComponentDecl());
      } else if (token.kind === "FORM" || token.value === "form") {
        components.push(this.parseFormComponent());
      } else if (token.kind === "NAVIGATION" || token.value === "navigation") {
        this.advance();
        this.expect("LBRACE", "Expected '{'");
        while (!this.check("RBRACE") && !this.isAtEnd()) {
          navigation.push(this.parseNavigationDecl());
        }
        this.expect("RBRACE", "Expected '}'");
      } else {
        throw unexpectedToken(token, "screen member");
      }
    }
    const end = this.expect("RBRACE", "Expected '}'");
    return {
      kind: "ScreenDecl",
      name,
      description,
      route,
      layout,
      components,
      navigation,
      ...audience === void 0 ? {} : { audience },
      ...authentication === void 0 ? {} : { authentication },
      ...visibility === void 0 ? {} : { visibility },
      ...contextEntity === void 0 ? {} : { contextEntity },
      ...allowedActions === void 0 || allowedActions.length === 0 ? {} : { allowedActions },
      location: mergeLocations(start.location, end.location)
    };
  }
  parseComponentDecl() {
    this.advance();
    const name = this.parseIdentifier();
    this.expect("LBRACE", "Expected '{'");
    let type = "custom";
    let behavior;
    let entity;
    const fields = [];
    let submit;
    const actions = [];
    let style;
    let refreshOn;
    while (!this.check("RBRACE") && !this.isAtEnd()) {
      const token = this.currentToken();
      if (token.value === "refresh_on") {
        if (refreshOn) throw unexpectedToken(token, "a single 'refresh_on' list");
        this.advance();
        this.expect("COLON", "Expected ':'");
        this.expect("LBRACKET", "Expected '['");
        refreshOn = [];
        while (!this.check("RBRACKET") && !this.isAtEnd()) {
          refreshOn.push(this.parseIdentifier());
          if (!this.match("COMMA")) break;
        }
        this.expect("RBRACKET", "Expected ']'");
      } else if (token.kind === "TYPE" || token.value === "type") {
        this.advance();
        this.expect("COLON", "Expected ':'");
        type = this.advance().value;
      } else if (token.kind === "BEHAVIOR" || token.value === "behavior") {
        this.advance();
        this.expect("COLON", "Expected ':'");
        behavior = this.parseIdentifier();
      } else if (token.kind === "ENTITY" || token.value === "entity") {
        this.advance();
        this.expect("COLON", "Expected ':'");
        entity = this.parseIdentifier();
      } else if (token.kind === "FIELDS" || token.value === "fields") {
        this.advance();
        this.expect("LBRACE", "Expected '{'");
        while (!this.check("RBRACE") && !this.isAtEnd()) {
          fields.push(this.parseScreenFieldDecl());
        }
        this.expect("RBRACE", "Expected '}'");
      } else if (token.kind === "SUBMIT" || token.value === "submit") {
        this.advance();
        this.expect("COLON", "Expected ':'");
        submit = this.parseStringLiteral();
      } else if (token.value === "style") {
        style = this.parseStyleBlock(style);
      } else {
        throw unexpectedToken(token, "component member");
      }
    }
    const end = this.expect("RBRACE", "Expected '}'");
    return {
      kind: "ComponentDecl",
      name,
      type,
      behavior,
      entity,
      fields,
      submit,
      actions,
      ...style === void 0 ? {} : { style },
      ...refreshOn === void 0 ? {} : { refreshOn },
      location: mergeLocations(name.location, end.location)
    };
  }
  parseDesignDecl() {
    const start = this.advance();
    const name = this.parseIdentifier();
    const block = this.parseStyleBlockBody();
    return {
      kind: "DesignDecl",
      name,
      properties: block.props,
      location: mergeLocations(start.location, block.end.location)
    };
  }
  /**
   * `style { key: "value" … }` — native design properties on a component.
   * A repeated key is a parse error (the property set must be unambiguous).
   */
  parseStyleBlock(existing) {
    this.advance();
    return this.parseStyleBlockBody(existing).props;
  }
  parseStyleBlockBody(existing) {
    this.expect("LBRACE", "Expected '{'");
    const props = existing ? [...existing] : [];
    while (!this.check("RBRACE") && !this.isAtEnd()) {
      const keyToken = this.currentToken();
      if (!/^[A-Za-z_][A-Za-z0-9_]*$/.test(keyToken.value)) {
        throw unexpectedToken(keyToken, "style property name");
      }
      this.advance();
      const key = { kind: "Identifier", name: keyToken.value, location: keyToken.location };
      if (props.some((p) => p.name.name === key.name)) {
        throw unexpectedToken(keyToken, `unique style property (duplicate '${key.name}')`);
      }
      this.expect("COLON", "Expected ':'");
      const value = this.parseStringLiteral();
      this.match("COMMA");
      props.push({
        kind: "StyleProperty",
        name: key,
        value,
        location: mergeLocations(keyToken.location, value.location)
      });
    }
    const end = this.expect("RBRACE", "Expected '}'");
    return { props, end };
  }
  parseFormComponent() {
    const start = this.advance();
    const name = this.parseIdentifier();
    let behavior;
    if (this.match("ARROW")) {
      behavior = this.parseIdentifier();
    }
    this.expect("LBRACE", "Expected '{'");
    const fields = [];
    let submit;
    let style;
    while (!this.check("RBRACE") && !this.isAtEnd()) {
      const token = this.currentToken();
      if (token.kind === "SUBMIT" || token.value === "submit") {
        this.advance();
        this.expect("COLON", "Expected ':'");
        submit = this.parseStringLiteral();
      } else if (token.value === "style" && this.peekNextToken()?.kind === "LBRACE") {
        style = this.parseStyleBlock(style);
      } else {
        fields.push(this.parseScreenFieldDecl());
      }
    }
    const end = this.expect("RBRACE", "Expected '}'");
    return {
      kind: "ComponentDecl",
      name,
      type: "form",
      behavior,
      fields,
      submit,
      actions: [],
      ...style === void 0 ? {} : { style },
      location: mergeLocations(start.location, end.location)
    };
  }
  parseScreenFieldDecl() {
    const name = this.parseIdentifier();
    this.expect("COLON", "Expected ':'");
    let inputType;
    let label;
    let validation;
    let required;
    if (this.check("STRING_LITERAL")) {
      inputType = this.parseStringLiteral();
    } else if (this.check("IDENTIFIER") || this.check("STRING_TYPE") || this.check("INT_TYPE") || this.check("DECIMAL_TYPE") || this.check("BOOLEAN_TYPE") || this.check("TIMESTAMP_TYPE") || this.check("UUID_TYPE") || this.check("DURATION_TYPE")) {
      inputType = {
        kind: "StringLiteral",
        value: this.advance().value,
        location: this.previousToken().location
      };
    }
    if (this.check("LBRACKET")) {
      this.advance();
      while (!this.check("RBRACKET") && !this.isAtEnd()) {
        const annot2 = this.currentToken();
        if (annot2.value === "required") {
          required = true;
          this.advance();
        } else if (annot2.value === "label") {
          this.advance();
          this.expect("COLON", "Expected ':'");
          label = this.parseStringLiteral();
        } else if (annot2.value === "validate" || annot2.kind === "VALIDATE") {
          this.advance();
          this.expect("COLON", "Expected ':'");
          validation = this.parseExpression();
        } else {
          this.advance();
        }
        this.match("COMMA");
      }
      this.expect("RBRACKET", "Expected ']'");
    }
    return {
      kind: "ScreenFieldDecl",
      name,
      inputType,
      label,
      validation,
      required,
      location: name.location
    };
  }
  parseNavigationDecl() {
    const label = this.parseStringLiteral();
    this.expect("ARROW", "Expected '->'");
    let target;
    if (this.check("STRING_LITERAL")) {
      target = this.parseStringLiteral();
    } else {
      target = this.parseIdentifier();
    }
    return {
      kind: "NavigationDecl",
      label,
      target,
      location: label.location
    };
  }
  // --- CONFIG / ENVIRONMENT ---
  parseConfigBlock() {
    const start = this.advance();
    let name;
    if (this.check("IDENTIFIER")) {
      name = this.parseIdentifier();
    }
    this.expect("LBRACE", "Expected '{'");
    const entries = [];
    while (!this.check("RBRACE") && !this.isAtEnd()) {
      entries.push(this.parseConfigEntry());
    }
    const end = this.expect("RBRACE", "Expected '}'");
    return {
      kind: "ConfigBlock",
      name,
      entries,
      location: mergeLocations(start.location, end.location)
    };
  }
  parseConfigEntry() {
    const key = this.parseIdentifier();
    this.expect("COLON", "Expected ':'");
    let source = "default";
    let reference;
    let defaultValue;
    let required = true;
    const token = this.currentToken();
    if (token.kind === "ENV" || token.value === "env") {
      source = "env";
      this.advance();
      this.expect("LPAREN", "Expected '('");
      reference = this.parseStringLiteral();
      this.expect("RPAREN", "Expected ')'");
    } else if (token.kind === "SECRET" || token.value === "secret") {
      source = "secret";
      this.advance();
      this.expect("LPAREN", "Expected '('");
      reference = this.parseStringLiteral();
      this.expect("RPAREN", "Expected ')'");
    } else if (token.kind === "STRING_LITERAL") {
      source = "default";
      reference = this.parseStringLiteral();
      required = false;
    } else {
      source = "default";
      const value = this.parseExpression();
      reference = { kind: "StringLiteral", value: "", location: value.location };
      defaultValue = value;
      required = false;
    }
    if (this.match("ASSIGN")) {
      defaultValue = this.parseExpression();
      required = false;
    }
    if (this.check("LBRACKET")) {
      this.advance();
      if (this.currentToken().value === "required") {
        required = true;
        this.advance();
      } else if (this.currentToken().value === "optional") {
        required = false;
        this.advance();
      }
      this.expect("RBRACKET", "Expected ']'");
    }
    return {
      kind: "ConfigEntry",
      key,
      source,
      reference,
      defaultValue,
      required,
      location: key.location
    };
  }
  parseInjection() {
    const start = this.currentToken();
    const typeExpr = this.parseExpression();
    let injectionType = "database_failure";
    const parameters = [];
    if (typeExpr.kind === "CallExpr") {
      const callee = typeExpr.callee;
      if (callee.kind === "Identifier") {
        injectionType = callee.name;
      }
      for (const arg of typeExpr.arguments) {
        if (arg.kind === "BinaryExpr" && arg.operator === "==") ;
      }
    }
    return {
      kind: "Injection",
      type: injectionType,
      target: typeExpr,
      parameters,
      location: mergeLocations(start.location, typeExpr.location)
    };
  }
  parseStatement() {
    const start = this.currentToken();
    const tokenType = this.currentToken().type;
    if ((tokenType === "IDENTIFIER" || tokenType === "KEYWORD") && this.peekNextToken()?.kind === "ASSIGN") {
      const target = this.parseIdentifier();
      this.expect("ASSIGN", "Expected '='");
      const value = this.parseExpression();
      return {
        kind: "AssignmentStmt",
        target,
        value,
        location: mergeLocations(start.location, value.location)
      };
    }
    const expr2 = this.parseExpression();
    if (expr2.kind === "CallExpr") {
      return {
        kind: "CallStmt",
        call: expr2,
        location: expr2.location
      };
    }
    return {
      kind: "CallStmt",
      call: {
        kind: "CallExpr",
        callee: expr2,
        arguments: [],
        location: expr2.location
      },
      location: expr2.location
    };
  }
  // ============================================================================
  // EXPRESSIONS
  // ============================================================================
};

// src/parser.ts
function parse(source, filename) {
  const parser = new StatementParser(filename);
  return parser.parse(source);
}

// src/fuzz-harness.ts
var DEFAULT_FUZZ_LIMITS = {
  maxFileSize: 1024 * 1024,
  // 1MB
  maxTokens: 1e5,
  maxDepth: 1e3,
  timeoutMs: 5e3,
  maxStringLength: 1e5,
  maxIdentifierLength: 1e4
};
async function fuzzParse(input, limits = DEFAULT_FUZZ_LIMITS) {
  const startTime = Date.now();
  const inputSize = new TextEncoder().encode(input).length;
  if (inputSize > limits.maxFileSize) {
    return {
      input: input.slice(0, 100) + "...",
      completed: false,
      timedOut: false,
      exceededLimits: true,
      duration: Date.now() - startTime,
      inputSize
    };
  }
  if (hasExcessiveLengths(input, limits)) {
    return {
      input: input.slice(0, 100) + "...",
      completed: false,
      timedOut: false,
      exceededLimits: true,
      duration: Date.now() - startTime,
      inputSize
    };
  }
  let parseResult;
  let error;
  let stack;
  let timedOut = false;
  let completed = false;
  let tokenCount;
  try {
    const result = await Promise.race([
      Promise.resolve(parse2(input)),
      new Promise(
        (_, reject) => setTimeout(() => reject(new Error("Parse timeout")), limits.timeoutMs)
      )
    ]);
    parseResult = result;
    completed = true;
    if (result.tokens) {
      tokenCount = result.tokens.length;
      if (tokenCount > limits.maxTokens) {
        return {
          input: input.slice(0, 100) + "...",
          completed: false,
          timedOut: false,
          exceededLimits: true,
          duration: Date.now() - startTime,
          inputSize,
          tokenCount
        };
      }
    }
  } catch (err) {
    if (err instanceof Error) {
      if (err.message === "Parse timeout") {
        timedOut = true;
      } else {
        error = err.message;
        stack = err.stack;
      }
    } else {
      error = String(err);
    }
  }
  return {
    input: input.length > 200 ? input.slice(0, 200) + "..." : input,
    completed,
    timedOut,
    exceededLimits: false,
    parseResult,
    error,
    stack,
    duration: Date.now() - startTime,
    inputSize,
    tokenCount
  };
}
function hasExcessiveLengths(input, limits) {
  const stringRegex = /(["'])(?:(?=(\\?))\2.)*?\1/g;
  let match;
  while ((match = stringRegex.exec(input)) !== null) {
    if (match[0].length > limits.maxStringLength) {
      return true;
    }
  }
  const identifierRegex = /\b[a-zA-Z_][a-zA-Z0-9_]{1000,}\b/g;
  if (identifierRegex.test(input)) {
    return true;
  }
  return false;
}
async function batchFuzzParse(inputs, limits = DEFAULT_FUZZ_LIMITS, onProgress) {
  const results = [];
  for (let i = 0; i < inputs.length; i++) {
    const result = await fuzzParse(inputs[i], limits);
    results.push(result);
    if (onProgress) {
      onProgress(result, i, inputs.length);
    }
  }
  return results;
}
function generateFuzzReport(results) {
  const report = {
    total: results.length,
    completed: 0,
    timedOut: 0,
    exceededLimits: 0,
    crashed: 0,
    passed: 0,
    failed: 0,
    crashes: [],
    hangs: [],
    limitViolations: []
  };
  for (const result of results) {
    if (result.exceededLimits) {
      report.exceededLimits++;
      report.limitViolations.push({
        input: result.input,
        reason: result.inputSize > DEFAULT_FUZZ_LIMITS.maxFileSize ? "File size exceeded" : "String/identifier length exceeded"
      });
    } else if (result.timedOut) {
      report.timedOut++;
      report.hangs.push({
        input: result.input,
        duration: result.duration
      });
    } else if (result.completed) {
      report.completed++;
      if (result.parseResult?.success) {
        report.passed++;
      } else {
        report.failed++;
      }
    } else if (result.error) {
      report.crashed++;
      report.crashes.push({
        input: result.input,
        error: result.error,
        stack: result.stack,
        duration: result.duration
      });
    }
  }
  return report;
}

// src/fuzzy-parser.ts
function preprocessSource(source, filename) {
  const warnings = [];
  let normalized = source;
  const domainMatch = normalized.match(/domain\s+(\w+)\s*\{/);
  if (domainMatch) {
    const afterBrace = normalized.indexOf("{", normalized.indexOf(domainMatch[0])) + 1;
    const domainBody = normalized.slice(afterBrace);
    if (!/^\s*version\s*[:"]/m.test(domainBody) && !/^\s*version\s+/m.test(domainBody)) {
      const insertPos = normalized.indexOf("{", normalized.indexOf(domainMatch[0])) + 1;
      normalized = normalized.slice(0, insertPos) + '\n  version: "1.0.0"\n' + normalized.slice(insertPos);
      warnings.push({
        code: "F001",
        message: 'Added missing version field (default: "1.0.0")',
        location: { file: filename, line: 1, column: 1, endLine: 1, endColumn: 1 },
        suggestion: 'Add version: "x.y.z" explicitly'
      });
    }
  }
  const typeShorthands = [
    { from: /\bstring\b(?=[\s|}\],)]|$)/g, to: "String", name: "string" },
    { from: /\bnumber\b(?=[\s|}\],)]|$)/g, to: "Int", name: "number" },
    { from: /\bboolean\b(?=[\s|}\],)]|$)/g, to: "Boolean", name: "boolean" },
    { from: /\bobject\b(?=[\s|}\],)]|$)/g, to: "Struct", name: "object" }
  ];
  for (const { from, to, name } of typeShorthands) {
    const matches = normalized.match(from);
    if (matches) {
      normalized = normalized.replace(from, to);
      warnings.push({
        code: "F002",
        message: `Normalized type shorthand: ${name} -> ${to}`,
        location: { file: filename, line: 1, column: 1, endLine: 1, endColumn: 1 },
        suggestion: `Use ISL primitive: ${to}`
      });
    }
  }
  normalized = normalized.replace(
    /(\w+)\s*:\s*(\w+)\s*\[\s*format\s*:\s*(\w+)\s*\]/g,
    (_, fieldName, typeName, format) => {
      warnings.push({
        code: "F003",
        message: `Normalized inline annotation [format: ${format}] to constraint block`,
        location: { file: filename, line: 1, column: 1, endLine: 1, endColumn: 1 },
        suggestion: `Use { format: "${format}" } constraint`
      });
      return `${fieldName}: ${typeName} { format: "${format}" }`;
    }
  );
  normalized = normalized.replace(/,(\s*\n\s*)(?=[a-zA-Z_]\w*\s*:|\})/g, "$1");
  normalized = normalized.replace(/,(\s*[}\]])/g, "$1");
  const lines = normalized.split("\n");
  const hasTabs = lines.some((l) => l.startsWith("	"));
  if (hasTabs) {
    normalized = lines.map((l) => l.replace(/^\t+/, (m) => "  ".repeat(m.length))).join("\n");
    warnings.push({
      code: "F004",
      message: "Normalized tabs to spaces",
      location: { file: filename, line: 1, column: 1, endLine: 1, endColumn: 1 }
    });
  }
  return { normalized, warnings };
}
var DOMAIN_MEMBER_KEYWORDS = [
  "version",
  "owner",
  "use",
  "imports",
  "import",
  "type",
  "enum",
  "entity",
  "behavior",
  "invariants",
  "policy",
  "view",
  "scenarios",
  "scenario",
  "chaos",
  "api",
  "storage",
  "workflow",
  "event",
  "handler",
  "screen",
  "config"
];
function extractBlocks(source) {
  const blocks = [];
  const domainMatch = source.match(/domain\s+(\w+)\s*\{/);
  if (!domainMatch) return blocks;
  const domainStart = source.indexOf(domainMatch[0]);
  const bodyStart = source.indexOf("{", domainStart) + 1;
  const body = source.slice(bodyStart);
  let pos = 0;
  const lines = body.split("\n");
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    const trimmed = line.trimStart();
    const lineStart = pos;
    for (const kw of DOMAIN_MEMBER_KEYWORDS) {
      const kwRegex = new RegExp(`^${kw}\\s|^${kw}\\s*[=:{]`);
      if (kwRegex.test(trimmed)) {
        const blockStart = bodyStart + lineStart;
        const blockText = extractBlockBody(source, blockStart);
        if (blockText) {
          blocks.push({
            kind: kw,
            start: blockStart,
            end: blockStart + blockText.length,
            text: blockText,
            line: i + 2
          });
        }
        break;
      }
    }
    pos += line.length + 1;
  }
  return blocks;
}
function extractBlockBody(source, start) {
  const segment = source.slice(start);
  const open = segment.indexOf("{");
  if (open === -1) {
    const eq = segment.indexOf("=");
    const colon = segment.indexOf(":");
    const nl = segment.indexOf("\n");
    const end = nl === -1 ? segment.length : nl;
    if (eq !== -1 || colon !== -1) {
      return segment.slice(0, end).trim();
    }
    return null;
  }
  let depth = 1;
  let i = open + 1;
  while (i < segment.length && depth > 0) {
    const c = segment[i];
    if (c === "{") depth++;
    else if (c === "}") depth--;
    i++;
  }
  return segment.slice(0, i);
}
function tryParseBlock(block, filename) {
  const wrapped = `domain __FuzzyTemp__ { version: "1.0.0" ${block} }`;
  return parse(wrapped, filename);
}
function getLineColumn(source, offset) {
  const before = source.slice(0, offset);
  const lines = before.split("\n");
  return {
    line: lines.length,
    column: (lines[lines.length - 1] ?? "").length + 1
  };
}
function parseFuzzy(source, filename = "<input>") {
  const allWarnings = [];
  const allErrors = [];
  const partialNodes = [];
  const { normalized, warnings } = preprocessSource(source, filename);
  allWarnings.push(...warnings);
  const strictResult = parse(normalized, filename);
  if (strictResult.success && strictResult.domain) {
    return {
      ast: strictResult.domain,
      errors: strictResult.errors,
      warnings: allWarnings,
      partialNodes: [],
      coverage: 1,
      success: true
    };
  }
  const totalChars = source.length;
  let parsedChars = 0;
  const domainMatch = normalized.match(/domain\s+(\w+)\s*\{/);
  if (!domainMatch) {
    return {
      ast: null,
      errors: strictResult.errors,
      warnings: allWarnings,
      partialNodes: [],
      coverage: 0,
      success: false
    };
  }
  const domainName = domainMatch[1];
  const blocks = extractBlocks(normalized);
  const emptyDomain = {
    kind: "Domain",
    name: {
      kind: "Identifier",
      name: domainName,
      location: { file: filename, line: 1, column: 1, endLine: 1, endColumn: 1 }
    },
    version: {
      kind: "StringLiteral",
      value: "1.0.0",
      location: { file: filename, line: 1, column: 1, endLine: 1, endColumn: 1 }
    },
    uses: [],
    imports: [],
    types: [],
    entities: [],
    behaviors: [],
    invariants: [],
    policies: [],
    views: [],
    aggregates: [],
    queries: [],
    jobs: [],
    notifications: [],
    scenarios: [],
    chaos: [],
    apis: [],
    storage: [],
    workflows: [],
    events: [],
    handlers: [],
    screens: [],
    location: { file: filename, line: 1, column: 1, endLine: 1, endColumn: 1 }
  };
  for (const block of blocks) {
    const blockResult = tryParseBlock(block.text, filename);
    if (blockResult.success && blockResult.domain) {
      const d = blockResult.domain;
      parsedChars += block.text.length;
      if (d.entities.length) emptyDomain.entities.push(...d.entities);
      if (d.behaviors.length) emptyDomain.behaviors.push(...d.behaviors);
      if (d.types.length) emptyDomain.types.push(...d.types);
      if (d.invariants.length) emptyDomain.invariants.push(...d.invariants);
      if (d.policies.length) emptyDomain.policies.push(...d.policies);
      if (d.views.length) emptyDomain.views.push(...d.views);
      if (d.scenarios.length) emptyDomain.scenarios.push(...d.scenarios);
      if (d.chaos.length) emptyDomain.chaos.push(...d.chaos);
      if (d.imports.length) emptyDomain.imports.push(...d.imports);
      if (d.uses.length) emptyDomain.uses.push(...d.uses);
      if (d.version.value) emptyDomain.version = d.version;
      if (d.owner) emptyDomain.owner = d.owner;
    } else {
      const loc = getLineColumn(normalized, block.start);
      partialNodes.push({
        kind: "PartialNode",
        rawText: block.text,
        error: {
          message: blockResult.errors[0]?.message ?? "Parse failed",
          code: blockResult.errors[0]?.code ?? "P001",
          location: {
            file: filename,
            line: loc.line,
            column: loc.column,
            endLine: loc.line,
            endColumn: loc.column + block.text.length
          }
        },
        blockKind: block.kind
      });
      allErrors.push(...blockResult.errors);
    }
  }
  const coverage = totalChars > 0 ? Math.min(1, parsedChars / totalChars) : 0;
  return {
    ast: emptyDomain,
    errors: allErrors.length > 0 ? allErrors : strictResult.errors,
    warnings: allWarnings,
    partialNodes,
    coverage,
    success: partialNodes.length === 0 && (emptyDomain.entities.length > 0 || emptyDomain.behaviors.length > 0 || emptyDomain.types.length > 0)
  };
}
async function buildCorpusFromDir(rootDir, maxFiles = 1e3) {
  const corpus = [];
  const visited = /* @__PURE__ */ new Set();
  async function collectFiles(dir) {
    if (corpus.length >= maxFiles) {
      return;
    }
    try {
      const entries = await readdir(dir, { withFileTypes: true });
      for (const entry of entries) {
        if (corpus.length >= maxFiles) {
          break;
        }
        const fullPath = join(dir, entry.name);
        if (entry.name.startsWith(".") || entry.name === "node_modules" || entry.name === "dist" || entry.name === "build" || entry.name === ".turbo") {
          continue;
        }
        if (entry.isDirectory()) {
          await collectFiles(fullPath);
        } else if (entry.isFile() && extname(entry.name) === ".isl") {
          if (!visited.has(fullPath)) {
            visited.add(fullPath);
            try {
              const content = await readFile(fullPath, "utf-8");
              corpus.push({
                path: fullPath,
                content,
                size: new TextEncoder().encode(content).length,
                valid: true
                // Assume valid, will be validated during fuzzing
              });
            } catch (err) {
              console.warn(`Failed to read ${fullPath}: ${err}`);
            }
          }
        }
      }
    } catch (err) {
      console.warn(`Failed to read directory ${dir}: ${err}`);
    }
  }
  await collectFiles(rootDir);
  return corpus;
}
async function saveCorpus(corpus, outputPath) {
  const { writeFile } = await import('fs/promises');
  await writeFile(outputPath, JSON.stringify(corpus, null, 2), "utf-8");
}
async function loadCorpus(inputPath) {
  const { readFile: readFile3 } = await import('fs/promises');
  const content = await readFile3(inputPath, "utf-8");
  return JSON.parse(content);
}

// src/grammar/isl-parser.js
function peg$subclass(child, parent) {
  function C() {
    this.constructor = child;
  }
  C.prototype = parent.prototype;
  child.prototype = new C();
}
function peg$SyntaxError(message, expected, found, location) {
  var self = Error.call(this, message);
  if (Object.setPrototypeOf) {
    Object.setPrototypeOf(self, peg$SyntaxError.prototype);
  }
  self.expected = expected;
  self.found = found;
  self.location = location;
  self.name = "SyntaxError";
  return self;
}
peg$subclass(peg$SyntaxError, Error);
function peg$padEnd(str3, targetLength, padString) {
  padString = padString || " ";
  if (str3.length > targetLength) {
    return str3;
  }
  targetLength -= str3.length;
  padString += padString.repeat(targetLength);
  return str3 + padString.slice(0, targetLength);
}
peg$SyntaxError.prototype.format = function(sources) {
  var str3 = "Error: " + this.message;
  if (this.location) {
    var src = null;
    var k;
    for (k = 0; k < sources.length; k++) {
      if (sources[k].source === this.location.source) {
        src = sources[k].text.split(/\r\n|\n|\r/g);
        break;
      }
    }
    var s = this.location.start;
    var offset_s = this.location.source && typeof this.location.source.offset === "function" ? this.location.source.offset(s) : s;
    var loc = this.location.source + ":" + offset_s.line + ":" + offset_s.column;
    if (src) {
      var e = this.location.end;
      var filler = peg$padEnd("", offset_s.line.toString().length, " ");
      var line = src[s.line - 1];
      var last = s.line === e.line ? e.column : line.length + 1;
      var hatLen = last - s.column || 1;
      str3 += "\n --> " + loc + "\n" + filler + " |\n" + offset_s.line + " | " + line + "\n" + filler + " | " + peg$padEnd("", s.column - 1, " ") + peg$padEnd("", hatLen, "^");
    } else {
      str3 += "\n at " + loc;
    }
  }
  return str3;
};
peg$SyntaxError.buildMessage = function(expected, found) {
  var DESCRIBE_EXPECTATION_FNS = {
    literal: function(expectation) {
      return '"' + literalEscape(expectation.text) + '"';
    },
    class: function(expectation) {
      var escapedParts = expectation.parts.map(function(part) {
        return Array.isArray(part) ? classEscape(part[0]) + "-" + classEscape(part[1]) : classEscape(part);
      });
      return "[" + (expectation.inverted ? "^" : "") + escapedParts.join("") + "]";
    },
    any: function() {
      return "any character";
    },
    end: function() {
      return "end of input";
    },
    other: function(expectation) {
      return expectation.description;
    }
  };
  function hex(ch) {
    return ch.charCodeAt(0).toString(16).toUpperCase();
  }
  function literalEscape(s) {
    return s.replace(/\\/g, "\\\\").replace(/"/g, '\\"').replace(/\0/g, "\\0").replace(/\t/g, "\\t").replace(/\n/g, "\\n").replace(/\r/g, "\\r").replace(/[\x00-\x0F]/g, function(ch) {
      return "\\x0" + hex(ch);
    }).replace(/[\x10-\x1F\x7F-\x9F]/g, function(ch) {
      return "\\x" + hex(ch);
    });
  }
  function classEscape(s) {
    return s.replace(/\\/g, "\\\\").replace(/\]/g, "\\]").replace(/\^/g, "\\^").replace(/-/g, "\\-").replace(/\0/g, "\\0").replace(/\t/g, "\\t").replace(/\n/g, "\\n").replace(/\r/g, "\\r").replace(/[\x00-\x0F]/g, function(ch) {
      return "\\x0" + hex(ch);
    }).replace(/[\x10-\x1F\x7F-\x9F]/g, function(ch) {
      return "\\x" + hex(ch);
    });
  }
  function describeExpectation(expectation) {
    return DESCRIBE_EXPECTATION_FNS[expectation.type](expectation);
  }
  function describeExpected(expected2) {
    var descriptions = expected2.map(describeExpectation);
    var i, j;
    descriptions.sort();
    if (descriptions.length > 0) {
      for (i = 1, j = 1; i < descriptions.length; i++) {
        if (descriptions[i - 1] !== descriptions[i]) {
          descriptions[j] = descriptions[i];
          j++;
        }
      }
      descriptions.length = j;
    }
    switch (descriptions.length) {
      case 1:
        return descriptions[0];
      case 2:
        return descriptions[0] + " or " + descriptions[1];
      default:
        return descriptions.slice(0, -1).join(", ") + ", or " + descriptions[descriptions.length - 1];
    }
  }
  function describeFound(found2) {
    return found2 ? '"' + literalEscape(found2) + '"' : "end of input";
  }
  return "Expected " + describeExpected(expected) + " but " + describeFound(found) + " found.";
};
function peg$parse(input, options) {
  options = options !== void 0 ? options : {};
  var peg$FAILED = {};
  var peg$source = options.grammarSource;
  var peg$startRuleFunctions = { Program: peg$parseProgram };
  var peg$startRuleFunction = peg$parseProgram;
  var peg$c0 = "domain";
  var peg$c1 = "{";
  var peg$c2 = "}";
  var peg$c3 = "version";
  var peg$c4 = ":";
  var peg$c5 = "owner";
  var peg$c6 = "imports";
  var peg$c7 = "from";
  var peg$c8 = ",";
  var peg$c9 = "as";
  var peg$c10 = "type";
  var peg$c11 = "=";
  var peg$c12 = "enum";
  var peg$c13 = "|";
  var peg$c14 = "?";
  var peg$c15 = "List";
  var peg$c16 = "<";
  var peg$c17 = ">";
  var peg$c18 = "Map";
  var peg$c19 = "String";
  var peg$c20 = "Int";
  var peg$c21 = "Decimal";
  var peg$c22 = "Boolean";
  var peg$c23 = "Timestamp";
  var peg$c24 = "UUID";
  var peg$c25 = "Duration";
  var peg$c26 = "entity";
  var peg$c27 = "[";
  var peg$c28 = "]";
  var peg$c29 = "@";
  var peg$c30 = "(";
  var peg$c31 = ")";
  var peg$c32 = "invariants";
  var peg$c33 = "lifecycle";
  var peg$c34 = "->";
  var peg$c35 = "behavior";
  var peg$c36 = "description";
  var peg$c37 = "actors";
  var peg$c38 = "must";
  var peg$c39 = "input";
  var peg$c40 = "in";
  var peg$c41 = "output";
  var peg$c42 = "out";
  var peg$c43 = "success";
  var peg$c44 = "errors";
  var peg$c45 = "when";
  var peg$c46 = "retriable";
  var peg$c47 = "retry_after";
  var peg$c48 = "returns";
  var peg$c49 = "preconditions";
  var peg$c50 = "pre";
  var peg$c51 = "postconditions";
  var peg$c52 = "post";
  var peg$c53 = "implies";
  var peg$c54 = "any_error";
  var peg$c55 = "temporal";
  var peg$c56 = "within";
  var peg$c57 = "p";
  var peg$c58 = "response";
  var peg$c59 = "eventually";
  var peg$c60 = "always";
  var peg$c61 = "never";
  var peg$c62 = "immediately";
  var peg$c63 = "security";
  var peg$c64 = "approval";
  var peg$c65 = "requires";
  var peg$c66 = "rate_limit";
  var peg$c67 = "by";
  var peg$c68 = "expires_after";
  var peg$c69 = "compliance";
  var peg$c70 = "scope";
  var peg$c71 = "global";
  var peg$c72 = "transaction";
  var peg$c73 = "policy";
  var peg$c74 = "applies_to";
  var peg$c75 = "all";
  var peg$c76 = "rules";
  var peg$c77 = "default";
  var peg$c78 = "view";
  var peg$c79 = "for";
  var peg$c80 = "fields";
  var peg$c81 = "consistency";
  var peg$c82 = "strong";
  var peg$c83 = "eventual";
  var peg$c84 = "cache";
  var peg$c85 = "ttl";
  var peg$c86 = "invalidate_on";
  var peg$c87 = "scenarios";
  var peg$c88 = "scenario";
  var peg$c89 = "given";
  var peg$c90 = "then";
  var peg$c91 = "chaos";
  var peg$c92 = "inject";
  var peg$c93 = "on";
  var peg$c94 = "with";
  var peg$c95 = "expect";
  var peg$c96 = "database_failure";
  var peg$c97 = "network_latency";
  var peg$c98 = "network_partition";
  var peg$c99 = "service_unavailable";
  var peg$c100 = "cpu_pressure";
  var peg$c101 = "memory_pressure";
  var peg$c102 = "clock_skew";
  var peg$c103 = "concurrent_requests";
  var peg$c104 = "or";
  var peg$c105 = "||";
  var peg$c106 = "and";
  var peg$c107 = "&&";
  var peg$c108 = "iff";
  var peg$c109 = "==";
  var peg$c110 = "!=";
  var peg$c111 = "<=";
  var peg$c112 = ">=";
  var peg$c113 = "not";
  var peg$c114 = "-";
  var peg$c115 = ".";
  var peg$c116 = "old";
  var peg$c117 = "result";
  var peg$c118 = "now";
  var peg$c119 = "=>";
  var peg$c120 = "any";
  var peg$c121 = "none";
  var peg$c122 = "count";
  var peg$c123 = "sum";
  var peg$c124 = "filter";
  var peg$c125 = '"';
  var peg$c126 = "'";
  var peg$c127 = "\\";
  var peg$c128 = "n";
  var peg$c129 = "t";
  var peg$c130 = "r";
  var peg$c131 = "true";
  var peg$c132 = "false";
  var peg$c133 = "null";
  var peg$c134 = "ms";
  var peg$c135 = "seconds";
  var peg$c136 = "minutes";
  var peg$c137 = "hours";
  var peg$c138 = "days";
  var peg$c139 = "s";
  var peg$c140 = "m";
  var peg$c141 = "h";
  var peg$c142 = "d";
  var peg$c143 = "second";
  var peg$c144 = "minute";
  var peg$c145 = "hour";
  var peg$c146 = "day";
  var peg$c147 = "//";
  var peg$c148 = "#";
  var peg$c149 = "/*";
  var peg$c150 = "*/";
  var peg$r0 = /^[0-9]/;
  var peg$r1 = /^[<>]/;
  var peg$r2 = /^[+\-]/;
  var peg$r3 = /^[%*\/]/;
  var peg$r4 = /^[^"\\]/;
  var peg$r5 = /^[^'\\]/;
  var peg$r6 = /^[a-zA-Z_]/;
  var peg$r7 = /^[a-zA-Z0-9_]/;
  var peg$r8 = /^[ \t\n\r]/;
  var peg$r9 = /^[^\n]/;
  var peg$e0 = peg$literalExpectation("domain", false);
  var peg$e1 = peg$literalExpectation("{", false);
  var peg$e2 = peg$literalExpectation("}", false);
  var peg$e3 = peg$literalExpectation("version", false);
  var peg$e4 = peg$literalExpectation(":", false);
  var peg$e5 = peg$literalExpectation("owner", false);
  var peg$e6 = peg$literalExpectation("imports", false);
  var peg$e7 = peg$literalExpectation("from", false);
  var peg$e8 = peg$literalExpectation(",", false);
  var peg$e9 = peg$literalExpectation("as", false);
  var peg$e10 = peg$literalExpectation("type", false);
  var peg$e11 = peg$literalExpectation("=", false);
  var peg$e12 = peg$literalExpectation("enum", false);
  var peg$e13 = peg$literalExpectation("|", false);
  var peg$e14 = peg$literalExpectation("?", false);
  var peg$e15 = peg$literalExpectation("List", false);
  var peg$e16 = peg$literalExpectation("<", false);
  var peg$e17 = peg$literalExpectation(">", false);
  var peg$e18 = peg$literalExpectation("Map", false);
  var peg$e19 = peg$literalExpectation("String", false);
  var peg$e20 = peg$literalExpectation("Int", false);
  var peg$e21 = peg$literalExpectation("Decimal", false);
  var peg$e22 = peg$literalExpectation("Boolean", false);
  var peg$e23 = peg$literalExpectation("Timestamp", false);
  var peg$e24 = peg$literalExpectation("UUID", false);
  var peg$e25 = peg$literalExpectation("Duration", false);
  var peg$e26 = peg$literalExpectation("entity", false);
  var peg$e27 = peg$literalExpectation("[", false);
  var peg$e28 = peg$literalExpectation("]", false);
  var peg$e29 = peg$literalExpectation("@", false);
  var peg$e30 = peg$literalExpectation("(", false);
  var peg$e31 = peg$literalExpectation(")", false);
  var peg$e32 = peg$literalExpectation("invariants", false);
  var peg$e33 = peg$literalExpectation("lifecycle", false);
  var peg$e34 = peg$literalExpectation("->", false);
  var peg$e35 = peg$literalExpectation("behavior", false);
  var peg$e36 = peg$literalExpectation("description", false);
  var peg$e37 = peg$literalExpectation("actors", false);
  var peg$e38 = peg$literalExpectation("must", false);
  var peg$e39 = peg$literalExpectation("input", false);
  var peg$e40 = peg$literalExpectation("in", false);
  var peg$e41 = peg$literalExpectation("output", false);
  var peg$e42 = peg$literalExpectation("out", false);
  var peg$e43 = peg$literalExpectation("success", false);
  var peg$e44 = peg$literalExpectation("errors", false);
  var peg$e45 = peg$literalExpectation("when", false);
  var peg$e46 = peg$literalExpectation("retriable", false);
  var peg$e47 = peg$literalExpectation("retry_after", false);
  var peg$e48 = peg$literalExpectation("returns", false);
  var peg$e49 = peg$literalExpectation("preconditions", false);
  var peg$e50 = peg$literalExpectation("pre", false);
  var peg$e51 = peg$literalExpectation("postconditions", false);
  var peg$e52 = peg$literalExpectation("post", false);
  var peg$e53 = peg$literalExpectation("implies", false);
  var peg$e54 = peg$literalExpectation("any_error", false);
  var peg$e55 = peg$literalExpectation("temporal", false);
  var peg$e56 = peg$literalExpectation("within", false);
  var peg$e57 = peg$literalExpectation("p", false);
  var peg$e58 = peg$classExpectation([["0", "9"]], false, false);
  var peg$e59 = peg$literalExpectation("response", false);
  var peg$e60 = peg$literalExpectation("eventually", false);
  var peg$e61 = peg$literalExpectation("always", false);
  var peg$e62 = peg$literalExpectation("never", false);
  var peg$e63 = peg$literalExpectation("immediately", false);
  var peg$e64 = peg$literalExpectation("security", false);
  var peg$e65 = peg$literalExpectation("approval", false);
  var peg$e66 = peg$literalExpectation("requires", false);
  var peg$e67 = peg$literalExpectation("rate_limit", false);
  var peg$e68 = peg$literalExpectation("by", false);
  var peg$e69 = peg$literalExpectation("expires_after", false);
  var peg$e70 = peg$literalExpectation("compliance", false);
  var peg$e71 = peg$literalExpectation("scope", false);
  var peg$e72 = peg$literalExpectation("global", false);
  var peg$e73 = peg$literalExpectation("transaction", false);
  var peg$e74 = peg$literalExpectation("policy", false);
  var peg$e75 = peg$literalExpectation("applies_to", false);
  var peg$e76 = peg$literalExpectation("all", false);
  var peg$e77 = peg$literalExpectation("rules", false);
  var peg$e78 = peg$literalExpectation("default", false);
  var peg$e79 = peg$literalExpectation("view", false);
  var peg$e80 = peg$literalExpectation("for", false);
  var peg$e81 = peg$literalExpectation("fields", false);
  var peg$e82 = peg$literalExpectation("consistency", false);
  var peg$e83 = peg$literalExpectation("strong", false);
  var peg$e84 = peg$literalExpectation("eventual", false);
  var peg$e85 = peg$literalExpectation("cache", false);
  var peg$e86 = peg$literalExpectation("ttl", false);
  var peg$e87 = peg$literalExpectation("invalidate_on", false);
  var peg$e88 = peg$literalExpectation("scenarios", false);
  var peg$e89 = peg$literalExpectation("scenario", false);
  var peg$e90 = peg$literalExpectation("given", false);
  var peg$e91 = peg$literalExpectation("then", false);
  var peg$e92 = peg$literalExpectation("chaos", false);
  var peg$e93 = peg$literalExpectation("inject", false);
  var peg$e94 = peg$literalExpectation("on", false);
  var peg$e95 = peg$literalExpectation("with", false);
  var peg$e96 = peg$literalExpectation("expect", false);
  var peg$e97 = peg$literalExpectation("database_failure", false);
  var peg$e98 = peg$literalExpectation("network_latency", false);
  var peg$e99 = peg$literalExpectation("network_partition", false);
  var peg$e100 = peg$literalExpectation("service_unavailable", false);
  var peg$e101 = peg$literalExpectation("cpu_pressure", false);
  var peg$e102 = peg$literalExpectation("memory_pressure", false);
  var peg$e103 = peg$literalExpectation("clock_skew", false);
  var peg$e104 = peg$literalExpectation("concurrent_requests", false);
  var peg$e105 = peg$literalExpectation("or", false);
  var peg$e106 = peg$literalExpectation("||", false);
  var peg$e107 = peg$literalExpectation("and", false);
  var peg$e108 = peg$literalExpectation("&&", false);
  var peg$e109 = peg$literalExpectation("iff", false);
  var peg$e110 = peg$literalExpectation("==", false);
  var peg$e111 = peg$literalExpectation("!=", false);
  var peg$e112 = peg$literalExpectation("<=", false);
  var peg$e113 = peg$literalExpectation(">=", false);
  var peg$e114 = peg$classExpectation(["<", ">"], false, false);
  var peg$e115 = peg$classExpectation(["+", "-"], false, false);
  var peg$e116 = peg$classExpectation(["%", "*", "/"], false, false);
  var peg$e117 = peg$literalExpectation("not", false);
  var peg$e118 = peg$literalExpectation("-", false);
  var peg$e119 = peg$literalExpectation(".", false);
  var peg$e120 = peg$literalExpectation("old", false);
  var peg$e121 = peg$literalExpectation("result", false);
  var peg$e122 = peg$literalExpectation("now", false);
  var peg$e123 = peg$literalExpectation("=>", false);
  var peg$e124 = peg$literalExpectation("any", false);
  var peg$e125 = peg$literalExpectation("none", false);
  var peg$e126 = peg$literalExpectation("count", false);
  var peg$e127 = peg$literalExpectation("sum", false);
  var peg$e128 = peg$literalExpectation("filter", false);
  var peg$e129 = peg$literalExpectation('"', false);
  var peg$e130 = peg$literalExpectation("'", false);
  var peg$e131 = peg$literalExpectation("\\", false);
  var peg$e132 = peg$classExpectation(['"', "\\"], true, false);
  var peg$e133 = peg$classExpectation(["'", "\\"], true, false);
  var peg$e134 = peg$literalExpectation("n", false);
  var peg$e135 = peg$literalExpectation("t", false);
  var peg$e136 = peg$literalExpectation("r", false);
  var peg$e137 = peg$literalExpectation("true", false);
  var peg$e138 = peg$literalExpectation("false", false);
  var peg$e139 = peg$literalExpectation("null", false);
  var peg$e140 = peg$literalExpectation("ms", false);
  var peg$e141 = peg$literalExpectation("seconds", false);
  var peg$e142 = peg$literalExpectation("minutes", false);
  var peg$e143 = peg$literalExpectation("hours", false);
  var peg$e144 = peg$literalExpectation("days", false);
  var peg$e145 = peg$literalExpectation("s", false);
  var peg$e146 = peg$literalExpectation("m", false);
  var peg$e147 = peg$literalExpectation("h", false);
  var peg$e148 = peg$literalExpectation("d", false);
  var peg$e149 = peg$literalExpectation("second", false);
  var peg$e150 = peg$literalExpectation("minute", false);
  var peg$e151 = peg$literalExpectation("hour", false);
  var peg$e152 = peg$literalExpectation("day", false);
  var peg$e153 = peg$otherExpectation("identifier");
  var peg$e154 = peg$classExpectation(
    [["a", "z"], ["A", "Z"], "_"],
    false,
    false
  );
  var peg$e155 = peg$classExpectation(
    [["a", "z"], ["A", "Z"], ["0", "9"], "_"],
    false,
    false
  );
  var peg$e156 = peg$otherExpectation("optional whitespace");
  var peg$e157 = peg$otherExpectation("required whitespace");
  var peg$e158 = peg$classExpectation([" ", "	", "\n", "\r"], false, false);
  var peg$e159 = peg$literalExpectation("//", false);
  var peg$e160 = peg$classExpectation(["\n"], true, false);
  var peg$e161 = peg$literalExpectation("#", false);
  var peg$e162 = peg$literalExpectation("/*", false);
  var peg$e163 = peg$literalExpectation("*/", false);
  var peg$e164 = peg$anyExpectation();
  var peg$f0 = function(d) {
    return d;
  };
  var peg$f1 = function(name, members) {
    const domain = {
      kind: "Domain",
      name,
      version: { kind: "StringLiteral", value: "1.0.0", location: loc() },
      owner: void 0,
      imports: [],
      types: [],
      entities: [],
      behaviors: [],
      invariants: [],
      policies: [],
      views: [],
      scenarios: [],
      chaos: [],
      location: loc()
    };
    for (const m of members) {
      if (!m) continue;
      switch (m._memberKind) {
        case "version":
          domain.version = m.value;
          break;
        case "owner":
          domain.owner = m.value;
          break;
        case "import":
          domain.imports.push(m.value);
          break;
        case "type":
          domain.types.push(m.value);
          break;
        case "entity":
          domain.entities.push(m.value);
          break;
        case "behavior":
          domain.behaviors.push(m.value);
          break;
        case "invariantBlock":
          domain.invariants.push(m.value);
          break;
        case "policy":
          domain.policies.push(m.value);
          break;
        case "view":
          domain.views.push(m.value);
          break;
        case "scenarioBlock":
          domain.scenarios.push(m.value);
          break;
        case "chaosBlock":
          domain.chaos.push(m.value);
          break;
      }
    }
    return domain;
  };
  var peg$f2 = function(m) {
    return { _memberKind: "version", value: m };
  };
  var peg$f3 = function(m) {
    return { _memberKind: "owner", value: m };
  };
  var peg$f4 = function(m) {
    return { _memberKind: "import", value: m };
  };
  var peg$f5 = function(m) {
    return { _memberKind: "type", value: m };
  };
  var peg$f6 = function(m) {
    return { _memberKind: "type", value: m };
  };
  var peg$f7 = function(m) {
    return { _memberKind: "entity", value: m };
  };
  var peg$f8 = function(m) {
    return { _memberKind: "behavior", value: m };
  };
  var peg$f9 = function(m) {
    return { _memberKind: "invariantBlock", value: m };
  };
  var peg$f10 = function(m) {
    return { _memberKind: "policy", value: m };
  };
  var peg$f11 = function(m) {
    return { _memberKind: "view", value: m };
  };
  var peg$f12 = function(m) {
    return { _memberKind: "scenarioBlock", value: m };
  };
  var peg$f13 = function(m) {
    return {
      _memberKind: "scenarioBlock",
      value: {
        kind: "ScenarioBlock",
        behaviorName: { kind: "Identifier", name: "global", location: loc() },
        scenarios: [m.value],
        location: loc()
      }
    };
  };
  var peg$f14 = function(m) {
    return { _memberKind: "chaosBlock", value: m };
  };
  var peg$f15 = function() {
    return null;
  };
  var peg$f16 = function(v) {
    return v;
  };
  var peg$f17 = function(v) {
    return v;
  };
  var peg$f18 = function(v) {
    return v;
  };
  var peg$f19 = function(v) {
    return v;
  };
  var peg$f20 = function(items, source) {
    return { kind: "Import", items, from: source, location: loc() };
  };
  var peg$f21 = function(head, tail) {
    return [head, ...tail.map((t) => t[3])];
  };
  var peg$f22 = function(name, alias) {
    return { kind: "ImportItem", name, alias, location: loc() };
  };
  var peg$f23 = function(name) {
    return { kind: "ImportItem", name, alias: void 0, location: loc() };
  };
  var peg$f24 = function(name, def, annots) {
    return {
      kind: "TypeDeclaration",
      name,
      definition: def,
      annotations: annots.map((a) => a[1]),
      location: loc()
    };
  };
  var peg$f25 = function(name, variants) {
    return {
      kind: "TypeDeclaration",
      name,
      definition: { kind: "EnumType", variants, location: loc() },
      annotations: [],
      location: loc()
    };
  };
  var peg$f26 = function(head, tail) {
    return [head, ...tail.map((t) => t[1])];
  };
  var peg$f27 = function(name, value) {
    return { kind: "EnumVariant", name, value, location: loc() };
  };
  var peg$f28 = function(name) {
    return { kind: "EnumVariant", name, value: void 0, location: loc() };
  };
  var peg$f29 = function(head, tail) {
    const variants = [head, ...tail.map((t) => t[3])].map((t) => ({
      kind: "UnionVariant",
      name: t.kind === "ReferenceType" ? t.name.parts[0] : { kind: "Identifier", name: "variant", location: loc() },
      fields: t.kind === "StructType" ? t.fields : [],
      location: t.location
    }));
    return { kind: "UnionType", variants, location: loc() };
  };
  var peg$f30 = function(base) {
    return { kind: "OptionalType", inner: base, location: loc() };
  };
  var peg$f31 = function(base, constraints) {
    return { kind: "ConstrainedType", base, constraints, location: loc() };
  };
  var peg$f32 = function(elem) {
    return { kind: "ListType", element: elem, location: loc() };
  };
  var peg$f33 = function(key, val) {
    return { kind: "MapType", key, value: val, location: loc() };
  };
  var peg$f34 = function(fields) {
    return { kind: "StructType", fields, location: loc() };
  };
  var peg$f35 = function(name) {
    return { kind: "ReferenceType", name, location: loc() };
  };
  var peg$f36 = function(t) {
    return { kind: "PrimitiveType", name: t, location: loc() };
  };
  var peg$f37 = function(head, tail) {
    return [head, ...tail.map((t) => t[1])];
  };
  var peg$f38 = function(name, value) {
    return { kind: "Constraint", name, value, location: loc() };
  };
  var peg$f39 = function(name, members) {
    const entity = {
      kind: "Entity",
      name,
      fields: [],
      invariants: [],
      lifecycle: void 0,
      location: loc()
    };
    for (const m of members) {
      if (!m) continue;
      if (m._kind === "field") entity.fields.push(m.value);
      else if (m._kind === "invariants") entity.invariants.push(...m.value);
      else if (m._kind === "lifecycle") entity.lifecycle = m.value;
    }
    return entity;
  };
  var peg$f40 = function(m) {
    return { _kind: "field", value: m };
  };
  var peg$f41 = function(m) {
    return { _kind: "invariants", value: m };
  };
  var peg$f42 = function(m) {
    return { _kind: "lifecycle", value: m };
  };
  var peg$f43 = function() {
    return null;
  };
  var peg$f44 = function(name, type, optional, annots, default_) {
    return {
      kind: "Field",
      name,
      type,
      optional: optional === "?",
      annotations: annots || [],
      defaultValue: default_ ? default_[3] : void 0,
      location: loc()
    };
  };
  var peg$f45 = function(head, tail) {
    return [head, ...tail.map((t) => t[3])];
  };
  var peg$f46 = function() {
    return [];
  };
  var peg$f47 = function(head, tail) {
    return [head, ...tail.map((t) => t[3])];
  };
  var peg$f48 = function(name, value) {
    return { kind: "Annotation", name, value, location: loc() };
  };
  var peg$f49 = function(name) {
    return { kind: "Annotation", name, value: void 0, location: loc() };
  };
  var peg$f50 = function(name, value) {
    return { kind: "Annotation", name, value, location: loc() };
  };
  var peg$f51 = function(name) {
    return { kind: "Annotation", name, value: void 0, location: loc() };
  };
  var peg$f52 = function(exprs) {
    return exprs;
  };
  var peg$f53 = function(transitions) {
    return { kind: "LifecycleSpec", transitions, location: loc() };
  };
  var peg$f54 = function(head, tail) {
    return [...head, ...tail.flatMap((t) => t[1])];
  };
  var peg$f55 = function(from, to, rest) {
    const hops = [{ kind: "LifecycleTransition", from, to, location: loc() }];
    let prev = to;
    for (const r of rest) {
      const next = r[3];
      hops.push({
        kind: "LifecycleTransition",
        from: prev,
        to: next,
        location: loc()
      });
      prev = next;
    }
    return hops;
  };
  var peg$f56 = function(name, sections) {
    const b = {
      kind: "Behavior",
      name,
      description: void 0,
      actors: void 0,
      input: { kind: "InputSpec", fields: [], location: loc() },
      output: {
        kind: "OutputSpec",
        success: { kind: "PrimitiveType", name: "Boolean", location: loc() },
        errors: [],
        location: loc()
      },
      preconditions: [],
      postconditions: [],
      invariants: [],
      temporal: [],
      security: [],
      compliance: [],
      observability: void 0,
      location: loc()
    };
    for (const s of sections) {
      if (!s) continue;
      switch (s._section) {
        case "description":
          b.description = s.value;
          break;
        case "actors":
          b.actors = s.value;
          break;
        case "input":
          b.input = s.value;
          break;
        case "output":
          b.output = s.value;
          break;
        case "preconditions":
          b.preconditions = s.value;
          break;
        case "postconditions":
          b.postconditions = s.value;
          break;
        case "invariants":
          b.invariants = s.value;
          break;
        case "temporal":
          b.temporal = s.value;
          break;
        case "security":
          b.security = s.value.filter((item) => item.kind === "SecuritySpec");
          {
            const policies = s.value.filter(
              (item) => item.kind === "ApprovalPolicySpec"
            );
            if (policies.length > 1)
              error("at most one approval { \u2026 } block per behavior");
            if (policies.length === 1) b.approvalPolicy = policies[0];
          }
          break;
        case "compliance":
          b.compliance = s.value;
          break;
      }
    }
    return b;
  };
  var peg$f57 = function(s) {
    return { _section: "description", value: s };
  };
  var peg$f58 = function(s) {
    return { _section: "actors", value: s };
  };
  var peg$f59 = function(s) {
    return { _section: "input", value: s };
  };
  var peg$f60 = function(s) {
    return { _section: "output", value: s };
  };
  var peg$f61 = function(s) {
    return { _section: "preconditions", value: s };
  };
  var peg$f62 = function(s) {
    return { _section: "postconditions", value: s };
  };
  var peg$f63 = function(s) {
    return { _section: "invariants", value: s };
  };
  var peg$f64 = function(s) {
    return { _section: "temporal", value: s };
  };
  var peg$f65 = function(s) {
    return { _section: "security", value: s };
  };
  var peg$f66 = function(s) {
    return { _section: "compliance", value: s };
  };
  var peg$f67 = function() {
    return null;
  };
  var peg$f68 = function(v) {
    return v;
  };
  var peg$f69 = function(actors) {
    return actors;
  };
  var peg$f70 = function(name, constraints) {
    return { kind: "ActorSpec", name, constraints, location: loc() };
  };
  var peg$f71 = function(head, tail) {
    return [head, ...tail.map((t) => t[1])];
  };
  var peg$f72 = function() {
    return [];
  };
  var peg$f73 = function(expr2) {
    return expr2;
  };
  var peg$f74 = function(expr2) {
    return expr2;
  };
  var peg$f75 = function(fields) {
    return { kind: "InputSpec", fields, location: loc() };
  };
  var peg$f76 = function(members) {
    const output = {
      kind: "OutputSpec",
      success: { kind: "PrimitiveType", name: "Boolean", location: loc() },
      errors: [],
      location: loc()
    };
    for (const m of members) {
      if (m._kind === "success") output.success = m.value;
      else if (m._kind === "errors") output.errors = m.value;
    }
    return output;
  };
  var peg$f77 = function(type) {
    return { _kind: "success", value: type };
  };
  var peg$f78 = function(errors) {
    return { _kind: "errors", value: errors };
  };
  var peg$f79 = function(f) {
    return {
      _kind: "success",
      value: {
        kind: "ReferenceType",
        name: { kind: "QualifiedName", parts: [f.name], location: f.location },
        location: f.location
      }
    };
  };
  var peg$f80 = function(name, props) {
    const err = {
      kind: "ErrorSpec",
      name,
      when: void 0,
      retriable: false,
      retryAfter: void 0,
      returns: void 0,
      location: loc()
    };
    for (const p of props) {
      if (p._prop === "when") err.when = p.value;
      else if (p._prop === "retriable") err.retriable = p.value;
      else if (p._prop === "retry_after") err.retryAfter = p.value;
      else if (p._prop === "returns") err.returns = p.value;
    }
    return err;
  };
  var peg$f81 = function(name) {
    return {
      kind: "ErrorSpec",
      name,
      when: void 0,
      retriable: false,
      retryAfter: void 0,
      returns: void 0,
      location: loc()
    };
  };
  var peg$f82 = function(v) {
    return { _prop: "when", value: v };
  };
  var peg$f83 = function(v) {
    return { _prop: "retriable", value: v.value };
  };
  var peg$f84 = function(v) {
    return { _prop: "retry_after", value: v };
  };
  var peg$f85 = function(v) {
    return { _prop: "returns", value: v };
  };
  var peg$f86 = function(exprs) {
    return exprs;
  };
  var peg$f87 = function(blocks) {
    return blocks;
  };
  var peg$f88 = function(cond, preds) {
    return [
      {
        kind: "PostconditionBlock",
        condition: cond,
        predicates: preds,
        location: loc()
      }
    ];
  };
  var peg$f89 = function(head, tail) {
    return [head, ...tail.map((t) => t[1])];
  };
  var peg$f90 = function(cond, preds) {
    return {
      kind: "PostconditionBlock",
      condition: cond,
      predicates: preds,
      location: loc()
    };
  };
  var peg$f91 = function(cond, preds) {
    return {
      kind: "PostconditionBlock",
      condition: cond,
      predicates: preds,
      location: loc()
    };
  };
  var peg$f92 = function() {
    return "success";
  };
  var peg$f93 = function() {
    return "any_error";
  };
  var peg$f94 = function(id2) {
    return id2;
  };
  var peg$f95 = function(exprs) {
    return exprs;
  };
  var peg$f96 = function(specs) {
    return specs;
  };
  var peg$f97 = function(op, pred, dur, percentile) {
    return {
      kind: "TemporalSpec",
      operator: op,
      predicate: pred,
      duration: dur,
      percentile: percentile ? parseInt(percentile[3].join(""), 10) : void 0,
      location: loc()
    };
  };
  var peg$f98 = function(dur, percentile, pred) {
    return {
      kind: "TemporalSpec",
      operator: "within",
      predicate: pred,
      duration: dur,
      percentile: percentile ? parseInt(percentile[3].join(""), 10) : void 0,
      location: loc()
    };
  };
  var peg$f99 = function(op, dur, pred) {
    return {
      kind: "TemporalSpec",
      operator: op,
      predicate: pred,
      duration: dur,
      percentile: void 0,
      location: loc()
    };
  };
  var peg$f100 = function(dur, percentile) {
    return {
      kind: "TemporalSpec",
      operator: "response",
      predicate: { kind: "BooleanLiteral", value: true, location: loc() },
      duration: dur,
      percentile: percentile ? parseInt(percentile[3].join(""), 10) : void 0,
      location: loc()
    };
  };
  var peg$f101 = function() {
    return "eventually";
  };
  var peg$f102 = function() {
    return "always";
  };
  var peg$f103 = function() {
    return "within";
  };
  var peg$f104 = function() {
    return "never";
  };
  var peg$f105 = function() {
    return "immediately";
  };
  var peg$f106 = function(specs) {
    return specs;
  };
  var peg$f107 = function(items) {
    const by = items.find((item) => item._prop === "by");
    const expires = items.find((item) => item._prop === "expires_after");
    if (!by) error("approval { by: <role> } \u2014 the approver role is required");
    return {
      kind: "ApprovalPolicySpec",
      by: by.value,
      ...expires ? { expiresAfter: expires.value } : {},
      location: loc()
    };
  };
  var peg$f108 = function(details, when) {
    return {
      kind: "SecuritySpec",
      type: "requires",
      details,
      when,
      location: loc()
    };
  };
  var peg$f109 = function(details) {
    return { kind: "SecuritySpec", type: "requires", details, location: loc() };
  };
  var peg$f110 = function(details) {
    return {
      kind: "SecuritySpec",
      type: "rate_limit",
      details,
      location: loc()
    };
  };
  var peg$f111 = function(v) {
    return { _prop: "by", value: v };
  };
  var peg$f112 = function(v) {
    return { _prop: "expires_after", value: v };
  };
  var peg$f113 = function(specs) {
    return specs;
  };
  var peg$f114 = function(standard, reqs) {
    return {
      kind: "ComplianceSpec",
      standard,
      requirements: reqs,
      location: loc()
    };
  };
  var peg$f115 = function(name, desc, scope, preds) {
    return {
      kind: "InvariantBlock",
      name,
      description: desc ? desc[4] : void 0,
      scope: scope ? scope[4] : "global",
      predicates: preds,
      location: loc()
    };
  };
  var peg$f116 = function(name, target, rules) {
    return { kind: "Policy", name, appliesTo: target, rules, location: loc() };
  };
  var peg$f117 = function() {
    return { kind: "PolicyTarget", target: "all", location: loc() };
  };
  var peg$f118 = function(head, tail) {
    return {
      kind: "PolicyTarget",
      target: [head, ...tail.map((t) => t[3])],
      location: loc()
    };
  };
  var peg$f119 = function(rules) {
    return rules;
  };
  var peg$f120 = function() {
    return [];
  };
  var peg$f121 = function(cond, action) {
    return { kind: "PolicyRule", condition: cond, action, location: loc() };
  };
  var peg$f122 = function(action) {
    return {
      kind: "PolicyRule",
      condition: void 0,
      action,
      location: loc()
    };
  };
  var peg$f123 = function(name, entity, members) {
    const view = {
      kind: "View",
      name,
      forEntity: {
        kind: "ReferenceType",
        name: entity,
        location: entity.location
      },
      fields: [],
      consistency: {
        kind: "ConsistencySpec",
        mode: "eventual",
        location: loc()
      },
      cache: void 0,
      location: loc()
    };
    for (const m of members) {
      if (m._kind === "field") view.fields.push(m.value);
      else if (m._kind === "consistency") view.consistency = m.value;
      else if (m._kind === "cache") view.cache = m.value;
    }
    return view;
  };
  var peg$f124 = function(fields) {
    return { _kind: "field", value: fields };
  };
  var peg$f125 = function(mode) {
    return {
      _kind: "consistency",
      value: { kind: "ConsistencySpec", mode, location: loc() }
    };
  };
  var peg$f126 = function(ttl, inv) {
    return {
      _kind: "cache",
      value: {
        kind: "CacheSpec",
        ttl,
        invalidateOn: inv ? [inv[4]] : [],
        location: loc()
      }
    };
  };
  var peg$f127 = function(head, tail) {
    return [head, ...tail.map((t) => t[1])];
  };
  var peg$f128 = function() {
    return [];
  };
  var peg$f129 = function(name, type, expr2) {
    return {
      kind: "ViewField",
      name,
      type,
      computation: expr2,
      location: loc()
    };
  };
  var peg$f130 = function(behaviorName, scenarios) {
    return { kind: "ScenarioBlock", behaviorName, scenarios, location: loc() };
  };
  var peg$f131 = function(name, given, when, then) {
    return {
      kind: "Scenario",
      name,
      given: given || [],
      when: when || [],
      then: then || [],
      location: loc()
    };
  };
  var peg$f132 = function(name, given, when, then) {
    return {
      kind: "Scenario",
      name,
      given: given || [],
      when: when || [],
      then: then || [],
      location: loc()
    };
  };
  var peg$f133 = function(stmts) {
    return stmts;
  };
  var peg$f134 = function(stmts) {
    return stmts;
  };
  var peg$f135 = function(exprs) {
    return exprs;
  };
  var peg$f136 = function(head, tail) {
    return [head, ...tail.map((t) => t[1])];
  };
  var peg$f137 = function() {
    return [];
  };
  var peg$f138 = function(target, call) {
    return { kind: "AssignmentStmt", target, value: call, location: loc() };
  };
  var peg$f139 = function(call) {
    return { kind: "CallStmt", target: void 0, call, location: loc() };
  };
  var peg$f140 = function(behaviorName, scenarios) {
    return { kind: "ChaosBlock", behaviorName, scenarios, location: loc() };
  };
  var peg$f141 = function(name, members) {
    const inject = [];
    const when = [];
    const thenExprs = [];
    const expectBlock = [];
    let withClause = void 0;
    for (const m of members) {
      if (!m) continue;
      switch (m._kind) {
        case "injectBlock":
          inject.push(...m.value);
          break;
        case "inlineInject":
          inject.push(m.value);
          break;
        case "when":
          when.push(...m.value);
          break;
        case "then":
          thenExprs.push(...m.value);
          break;
        case "expect":
          expectBlock.push(...m.value);
          break;
        case "with":
          withClause = m.value;
          break;
      }
    }
    const injections = inject.map((inj) => ({
      kind: "ChaosInjection",
      type: {
        kind: "Identifier",
        name: typeof inj.type === "string" ? inj.type : "database_failure",
        location: inj.location
      },
      arguments: (inj.parameters || []).map((p) => ({
        kind: "ChaosArgument",
        name: p.name,
        value: p.value,
        location: p.location
      })),
      location: inj.location
    }));
    const thenExpectations = thenExprs.map((e) => ({
      kind: "ChaosExpectation",
      condition: e,
      expression: e,
      location: e.location
    }));
    const expectations = [...expectBlock, ...thenExpectations];
    return {
      kind: "ChaosScenario",
      name,
      inject,
      when,
      then: thenExprs,
      injections,
      expectations,
      withClause,
      withClauses: withClause ? [withClause] : [],
      location: loc()
    };
  };
  var peg$f142 = function(m) {
    return { _kind: "injectBlock", value: m };
  };
  var peg$f143 = function(m) {
    return { _kind: "inlineInject", value: m };
  };
  var peg$f144 = function(m) {
    return { _kind: "expect", value: m };
  };
  var peg$f145 = function(m) {
    return { _kind: "when", value: m };
  };
  var peg$f146 = function(m) {
    return { _kind: "then", value: m };
  };
  var peg$f147 = function(m) {
    return { _kind: "with", value: m };
  };
  var peg$f148 = function(injections) {
    return injections;
  };
  var peg$f149 = function(type, target, withParams) {
    return {
      kind: "Injection",
      type,
      target,
      parameters: withParams || [],
      location: loc()
    };
  };
  var peg$f150 = function(params) {
    return params;
  };
  var peg$f151 = function(head, tail) {
    return [head, ...tail.map((t) => t[3])];
  };
  var peg$f152 = function() {
    return [];
  };
  var peg$f153 = function(exprs) {
    return exprs.map((e) => ({
      kind: "ChaosExpectation",
      condition: e,
      expression: e,
      description: void 0,
      location: e.location
    }));
  };
  var peg$f154 = function(args) {
    return { kind: "ChaosWithClause", args, location: loc() };
  };
  var peg$f155 = function(head, tail) {
    return [head, ...tail.map((t) => t[3])];
  };
  var peg$f156 = function() {
    return [];
  };
  var peg$f157 = function(name, value) {
    return { kind: "ChaosArgument", name, value, location: loc() };
  };
  var peg$f158 = function(type, target, params) {
    return {
      kind: "Injection",
      type,
      target,
      parameters: params || [],
      location: loc()
    };
  };
  var peg$f159 = function() {
    return "database_failure";
  };
  var peg$f160 = function() {
    return "network_latency";
  };
  var peg$f161 = function() {
    return "network_partition";
  };
  var peg$f162 = function() {
    return "service_unavailable";
  };
  var peg$f163 = function() {
    return "cpu_pressure";
  };
  var peg$f164 = function() {
    return "memory_pressure";
  };
  var peg$f165 = function() {
    return "clock_skew";
  };
  var peg$f166 = function() {
    return "concurrent_requests";
  };
  var peg$f167 = function(head, tail) {
    return [head, ...tail.map((t) => t[3])];
  };
  var peg$f168 = function(name, value) {
    return { kind: "InjectionParam", name, value, location: loc() };
  };
  var peg$f169 = function(head, tail) {
    return [head, ...tail.map((t) => t[1])];
  };
  var peg$f170 = function() {
    return [];
  };
  var peg$f171 = function(head, tail) {
    return buildBinaryChain(head, tail);
  };
  var peg$f172 = function(head, tail) {
    return buildBinaryChain(head, tail);
  };
  var peg$f173 = function(head, tail) {
    return buildBinaryChain(head, tail);
  };
  var peg$f174 = function(head, tail) {
    return buildBinaryChain(head, tail);
  };
  var peg$f175 = function(head, tail) {
    return buildBinaryChain(head, tail);
  };
  var peg$f176 = function(head, tail) {
    return buildBinaryChain(head, tail);
  };
  var peg$f177 = function(head, tail) {
    return buildBinaryChain(head, tail);
  };
  var peg$f178 = function(operand) {
    return { kind: "UnaryExpr", operator: "not", operand, location: loc() };
  };
  var peg$f179 = function(operand) {
    return { kind: "UnaryExpr", operator: "-", operand, location: loc() };
  };
  var peg$f180 = function(head, tail) {
    return tail.reduce((expr2, op) => {
      if (op._type === "member") {
        return {
          kind: "MemberExpr",
          object: expr2,
          property: op.property,
          location: loc()
        };
      } else if (op._type === "call") {
        return {
          kind: "CallExpr",
          callee: expr2,
          arguments: op.args,
          location: loc()
        };
      } else if (op._type === "index") {
        return {
          kind: "IndexExpr",
          object: expr2,
          index: op.index,
          location: loc()
        };
      }
      return expr2;
    }, head);
  };
  var peg$f181 = function(prop) {
    return { _type: "member", property: prop };
  };
  var peg$f182 = function(args) {
    return { _type: "call", args };
  };
  var peg$f183 = function(index) {
    return { _type: "index", index };
  };
  var peg$f184 = function(head, tail) {
    return [head, ...tail.map((t) => t[3])];
  };
  var peg$f185 = function() {
    return [];
  };
  var peg$f186 = function(callee, args) {
    return {
      kind: "CallExpr",
      callee: {
        kind: "ReferenceType",
        name: callee,
        location: callee.location
      },
      arguments: args,
      location: loc()
    };
  };
  var peg$f187 = function(expr2) {
    return { kind: "OldExpr", expression: expr2, location: loc() };
  };
  var peg$f188 = function(prop) {
    return { kind: "ResultExpr", property: prop, location: loc() };
  };
  var peg$f189 = function() {
    return { kind: "ResultExpr", property: void 0, location: loc() };
  };
  var peg$f190 = function(prop) {
    return { kind: "InputExpr", property: prop, location: loc() };
  };
  var peg$f191 = function() {
    return {
      kind: "CallExpr",
      callee: { kind: "Identifier", name: "now", location: loc() },
      arguments: [],
      location: loc()
    };
  };
  var peg$f192 = function(quantifier, collection, lambda) {
    return {
      kind: "QuantifierExpr",
      quantifier,
      variable: lambda.params[0],
      collection,
      predicate: lambda.body,
      location: loc()
    };
  };
  var peg$f193 = function(quantifier, variable, collection, pred) {
    return {
      kind: "QuantifierExpr",
      quantifier,
      variable,
      collection,
      predicate: pred,
      location: loc()
    };
  };
  var peg$f194 = function(params, body) {
    return { kind: "LambdaExpr", params, body, location: loc() };
  };
  var peg$f195 = function(param, body) {
    return { kind: "LambdaExpr", params: [param], body, location: loc() };
  };
  var peg$f196 = function(elements) {
    return { kind: "ListExpr", elements, location: loc() };
  };
  var peg$f197 = function(expr2) {
    return expr2;
  };
  var peg$f198 = function(id2) {
    return id2;
  };
  var peg$f199 = function() {
    return "all";
  };
  var peg$f200 = function() {
    return "any";
  };
  var peg$f201 = function() {
    return "none";
  };
  var peg$f202 = function() {
    return "count";
  };
  var peg$f203 = function() {
    return "sum";
  };
  var peg$f204 = function() {
    return "filter";
  };
  var peg$f205 = function(params, body) {
    return { kind: "LambdaExpr", params, body, location: loc() };
  };
  var peg$f206 = function(param, body) {
    return { kind: "LambdaExpr", params: [param], body, location: loc() };
  };
  var peg$f207 = function(head, tail) {
    return [head, ...tail.map((t) => t[3])];
  };
  var peg$f208 = function() {
    return [];
  };
  var peg$f209 = function(chars) {
    return { kind: "StringLiteral", value: chars.join(""), location: loc() };
  };
  var peg$f210 = function(chars) {
    return { kind: "StringLiteral", value: chars.join(""), location: loc() };
  };
  var peg$f211 = function(c) {
    return c;
  };
  var peg$f212 = function(c) {
    return c;
  };
  var peg$f213 = function() {
    return "\n";
  };
  var peg$f214 = function() {
    return "	";
  };
  var peg$f215 = function() {
    return "\r";
  };
  var peg$f216 = function() {
    return "\\";
  };
  var peg$f217 = function() {
    return '"';
  };
  var peg$f218 = function() {
    return "'";
  };
  var peg$f219 = function(digits) {
    return {
      kind: "NumberLiteral",
      value: parseFloat(digits),
      isFloat: true,
      location: loc()
    };
  };
  var peg$f220 = function(digits) {
    return {
      kind: "NumberLiteral",
      value: parseInt(digits, 10),
      isFloat: false,
      location: loc()
    };
  };
  var peg$f221 = function() {
    return { kind: "BooleanLiteral", value: true, location: loc() };
  };
  var peg$f222 = function() {
    return { kind: "BooleanLiteral", value: false, location: loc() };
  };
  var peg$f223 = function() {
    return { kind: "NullLiteral", location: loc() };
  };
  var peg$f224 = function(value, unit) {
    return {
      kind: "DurationLiteral",
      value: parseFloat(value),
      unit,
      location: loc()
    };
  };
  var peg$f225 = function(value, unit) {
    return {
      kind: "DurationLiteral",
      value: parseFloat(value),
      unit,
      location: loc()
    };
  };
  var peg$f226 = function() {
    return "ms";
  };
  var peg$f227 = function() {
    return "seconds";
  };
  var peg$f228 = function() {
    return "minutes";
  };
  var peg$f229 = function() {
    return "hours";
  };
  var peg$f230 = function() {
    return "days";
  };
  var peg$f231 = function() {
    return "seconds";
  };
  var peg$f232 = function() {
    return "minutes";
  };
  var peg$f233 = function() {
    return "hours";
  };
  var peg$f234 = function() {
    return "days";
  };
  var peg$f235 = function() {
    return "ms";
  };
  var peg$f236 = function() {
    return "seconds";
  };
  var peg$f237 = function() {
    return "seconds";
  };
  var peg$f238 = function() {
    return "minutes";
  };
  var peg$f239 = function() {
    return "minutes";
  };
  var peg$f240 = function() {
    return "hours";
  };
  var peg$f241 = function() {
    return "hours";
  };
  var peg$f242 = function() {
    return "days";
  };
  var peg$f243 = function() {
    return "days";
  };
  var peg$f244 = function() {
    return "seconds";
  };
  var peg$f245 = function() {
    return "minutes";
  };
  var peg$f246 = function() {
    return "hours";
  };
  var peg$f247 = function() {
    return "days";
  };
  var peg$f248 = function(name) {
    return { kind: "Identifier", name, location: loc() };
  };
  var peg$f249 = function(head, tail) {
    return {
      kind: "QualifiedName",
      parts: [head, ...tail.map((t) => t[1])],
      location: loc()
    };
  };
  var peg$f250 = function(id2) {
    return { kind: "QualifiedName", parts: [id2], location: loc() };
  };
  var peg$f251 = function() {
    return null;
  };
  var peg$f252 = function() {
    return null;
  };
  var peg$f253 = function() {
    return null;
  };
  var peg$currPos = options.peg$currPos | 0;
  var peg$savedPos = peg$currPos;
  var peg$posDetailsCache = [{ line: 1, column: 1 }];
  var peg$maxFailPos = peg$currPos;
  var peg$maxFailExpected = options.peg$maxFailExpected || [];
  var peg$silentFails = options.peg$silentFails | 0;
  var peg$result;
  if (options.startRule) {
    if (!(options.startRule in peg$startRuleFunctions)) {
      throw new Error(
        `Can't start parsing from rule "` + options.startRule + '".'
      );
    }
    peg$startRuleFunction = peg$startRuleFunctions[options.startRule];
  }
  function location() {
    return peg$computeLocation(peg$savedPos, peg$currPos);
  }
  function error(message, location2) {
    location2 = location2 !== void 0 ? location2 : peg$computeLocation(peg$savedPos, peg$currPos);
    throw peg$buildSimpleError(message, location2);
  }
  function peg$literalExpectation(text2, ignoreCase) {
    return { type: "literal", text: text2, ignoreCase };
  }
  function peg$classExpectation(parts, inverted, ignoreCase) {
    return {
      type: "class",
      parts,
      inverted,
      ignoreCase
    };
  }
  function peg$anyExpectation() {
    return { type: "any" };
  }
  function peg$endExpectation() {
    return { type: "end" };
  }
  function peg$otherExpectation(description) {
    return { type: "other", description };
  }
  function peg$computePosDetails(pos) {
    var details = peg$posDetailsCache[pos];
    var p;
    if (details) {
      return details;
    } else {
      if (pos >= peg$posDetailsCache.length) {
        p = peg$posDetailsCache.length - 1;
      } else {
        p = pos;
        while (!peg$posDetailsCache[--p]) {
        }
      }
      details = peg$posDetailsCache[p];
      details = {
        line: details.line,
        column: details.column
      };
      while (p < pos) {
        if (input.charCodeAt(p) === 10) {
          details.line++;
          details.column = 1;
        } else {
          details.column++;
        }
        p++;
      }
      peg$posDetailsCache[pos] = details;
      return details;
    }
  }
  function peg$computeLocation(startPos, endPos, offset2) {
    var startPosDetails = peg$computePosDetails(startPos);
    var endPosDetails = peg$computePosDetails(endPos);
    var res = {
      source: peg$source,
      start: {
        offset: startPos,
        line: startPosDetails.line,
        column: startPosDetails.column
      },
      end: {
        offset: endPos,
        line: endPosDetails.line,
        column: endPosDetails.column
      }
    };
    return res;
  }
  function peg$fail(expected2) {
    if (peg$currPos < peg$maxFailPos) {
      return;
    }
    if (peg$currPos > peg$maxFailPos) {
      peg$maxFailPos = peg$currPos;
      peg$maxFailExpected = [];
    }
    peg$maxFailExpected.push(expected2);
  }
  function peg$buildSimpleError(message, location2) {
    return new peg$SyntaxError(message, null, null, location2);
  }
  function peg$buildStructuredError(expected2, found, location2) {
    return new peg$SyntaxError(
      peg$SyntaxError.buildMessage(expected2, found),
      expected2,
      found,
      location2
    );
  }
  function peg$parseProgram() {
    var s0, s2;
    s0 = peg$currPos;
    peg$parse_();
    s2 = peg$parseDomain();
    if (s2 !== peg$FAILED) {
      peg$parse_();
      peg$savedPos = s0;
      s0 = peg$f0(s2);
    } else {
      peg$currPos = s0;
      s0 = peg$FAILED;
    }
    return s0;
  }
  function peg$parseDomain() {
    var s0, s1, s2, s3, s5, s7, s8, s9;
    s0 = peg$currPos;
    if (input.substr(peg$currPos, 6) === peg$c0) {
      s1 = peg$c0;
      peg$currPos += 6;
    } else {
      s1 = peg$FAILED;
      if (peg$silentFails === 0) {
        peg$fail(peg$e0);
      }
    }
    if (s1 !== peg$FAILED) {
      s2 = peg$parse__();
      if (s2 !== peg$FAILED) {
        s3 = peg$parseIdentifier();
        if (s3 !== peg$FAILED) {
          peg$parse_();
          if (input.charCodeAt(peg$currPos) === 123) {
            s5 = peg$c1;
            peg$currPos++;
          } else {
            s5 = peg$FAILED;
            if (peg$silentFails === 0) {
              peg$fail(peg$e1);
            }
          }
          if (s5 !== peg$FAILED) {
            peg$parse_();
            s7 = [];
            s8 = peg$parseDomainMember();
            while (s8 !== peg$FAILED) {
              s7.push(s8);
              s8 = peg$parseDomainMember();
            }
            s8 = peg$parse_();
            if (input.charCodeAt(peg$currPos) === 125) {
              s9 = peg$c2;
              peg$currPos++;
            } else {
              s9 = peg$FAILED;
              if (peg$silentFails === 0) {
                peg$fail(peg$e2);
              }
            }
            if (s9 !== peg$FAILED) {
              peg$savedPos = s0;
              s0 = peg$f1(s3, s7);
            } else {
              peg$currPos = s0;
              s0 = peg$FAILED;
            }
          } else {
            peg$currPos = s0;
            s0 = peg$FAILED;
          }
        } else {
          peg$currPos = s0;
          s0 = peg$FAILED;
        }
      } else {
        peg$currPos = s0;
        s0 = peg$FAILED;
      }
    } else {
      peg$currPos = s0;
      s0 = peg$FAILED;
    }
    return s0;
  }
  function peg$parseDomainMember() {
    var s0, s1;
    s0 = peg$currPos;
    s1 = peg$parseVersionField();
    if (s1 !== peg$FAILED) {
      peg$savedPos = s0;
      s1 = peg$f2(s1);
    }
    s0 = s1;
    if (s0 === peg$FAILED) {
      s0 = peg$currPos;
      s1 = peg$parseOwnerField();
      if (s1 !== peg$FAILED) {
        peg$savedPos = s0;
        s1 = peg$f3(s1);
      }
      s0 = s1;
      if (s0 === peg$FAILED) {
        s0 = peg$currPos;
        s1 = peg$parseImportDecl();
        if (s1 !== peg$FAILED) {
          peg$savedPos = s0;
          s1 = peg$f4(s1);
        }
        s0 = s1;
        if (s0 === peg$FAILED) {
          s0 = peg$currPos;
          s1 = peg$parseTypeDeclaration();
          if (s1 !== peg$FAILED) {
            peg$savedPos = s0;
            s1 = peg$f5(s1);
          }
          s0 = s1;
          if (s0 === peg$FAILED) {
            s0 = peg$currPos;
            s1 = peg$parseEnumDeclaration();
            if (s1 !== peg$FAILED) {
              peg$savedPos = s0;
              s1 = peg$f6(s1);
            }
            s0 = s1;
            if (s0 === peg$FAILED) {
              s0 = peg$currPos;
              s1 = peg$parseEntityDecl();
              if (s1 !== peg$FAILED) {
                peg$savedPos = s0;
                s1 = peg$f7(s1);
              }
              s0 = s1;
              if (s0 === peg$FAILED) {
                s0 = peg$currPos;
                s1 = peg$parseBehaviorDecl();
                if (s1 !== peg$FAILED) {
                  peg$savedPos = s0;
                  s1 = peg$f8(s1);
                }
                s0 = s1;
                if (s0 === peg$FAILED) {
                  s0 = peg$currPos;
                  s1 = peg$parseInvariantBlock();
                  if (s1 !== peg$FAILED) {
                    peg$savedPos = s0;
                    s1 = peg$f9(s1);
                  }
                  s0 = s1;
                  if (s0 === peg$FAILED) {
                    s0 = peg$currPos;
                    s1 = peg$parsePolicyDecl();
                    if (s1 !== peg$FAILED) {
                      peg$savedPos = s0;
                      s1 = peg$f10(s1);
                    }
                    s0 = s1;
                    if (s0 === peg$FAILED) {
                      s0 = peg$currPos;
                      s1 = peg$parseViewDecl();
                      if (s1 !== peg$FAILED) {
                        peg$savedPos = s0;
                        s1 = peg$f11(s1);
                      }
                      s0 = s1;
                      if (s0 === peg$FAILED) {
                        s0 = peg$currPos;
                        s1 = peg$parseScenarioBlock();
                        if (s1 !== peg$FAILED) {
                          peg$savedPos = s0;
                          s1 = peg$f12(s1);
                        }
                        s0 = s1;
                        if (s0 === peg$FAILED) {
                          s0 = peg$currPos;
                          s1 = peg$parseStandaloneScenario();
                          if (s1 !== peg$FAILED) {
                            peg$savedPos = s0;
                            s1 = peg$f13(s1);
                          }
                          s0 = s1;
                          if (s0 === peg$FAILED) {
                            s0 = peg$currPos;
                            s1 = peg$parseChaosBlock();
                            if (s1 !== peg$FAILED) {
                              peg$savedPos = s0;
                              s1 = peg$f14(s1);
                            }
                            s0 = s1;
                            if (s0 === peg$FAILED) {
                              s0 = peg$currPos;
                              s1 = peg$parseComment();
                              if (s1 !== peg$FAILED) {
                                peg$parse_();
                                peg$savedPos = s0;
                                s0 = peg$f15();
                              } else {
                                peg$currPos = s0;
                                s0 = peg$FAILED;
                              }
                            }
                          }
                        }
                      }
                    }
                  }
                }
              }
            }
          }
        }
      }
    }
    return s0;
  }
  function peg$parseVersionField() {
    var s0, s1, s2, s3, s5;
    s0 = peg$currPos;
    if (input.substr(peg$currPos, 7) === peg$c3) {
      s1 = peg$c3;
      peg$currPos += 7;
    } else {
      s1 = peg$FAILED;
      if (peg$silentFails === 0) {
        peg$fail(peg$e3);
      }
    }
    if (s1 !== peg$FAILED) {
      s2 = peg$parse_();
      if (input.charCodeAt(peg$currPos) === 58) {
        s3 = peg$c4;
        peg$currPos++;
      } else {
        s3 = peg$FAILED;
        if (peg$silentFails === 0) {
          peg$fail(peg$e4);
        }
      }
      if (s3 !== peg$FAILED) {
        peg$parse_();
        s5 = peg$parseStringLit();
        if (s5 !== peg$FAILED) {
          peg$parse_();
          peg$savedPos = s0;
          s0 = peg$f16(s5);
        } else {
          peg$currPos = s0;
          s0 = peg$FAILED;
        }
      } else {
        peg$currPos = s0;
        s0 = peg$FAILED;
      }
    } else {
      peg$currPos = s0;
      s0 = peg$FAILED;
    }
    if (s0 === peg$FAILED) {
      s0 = peg$currPos;
      if (input.substr(peg$currPos, 7) === peg$c3) {
        s1 = peg$c3;
        peg$currPos += 7;
      } else {
        s1 = peg$FAILED;
        if (peg$silentFails === 0) {
          peg$fail(peg$e3);
        }
      }
      if (s1 !== peg$FAILED) {
        s2 = peg$parse__();
        if (s2 !== peg$FAILED) {
          s3 = peg$parseStringLit();
          if (s3 !== peg$FAILED) {
            peg$parse_();
            peg$savedPos = s0;
            s0 = peg$f17(s3);
          } else {
            peg$currPos = s0;
            s0 = peg$FAILED;
          }
        } else {
          peg$currPos = s0;
          s0 = peg$FAILED;
        }
      } else {
        peg$currPos = s0;
        s0 = peg$FAILED;
      }
    }
    return s0;
  }
  function peg$parseOwnerField() {
    var s0, s1, s2, s3, s5;
    s0 = peg$currPos;
    if (input.substr(peg$currPos, 5) === peg$c5) {
      s1 = peg$c5;
      peg$currPos += 5;
    } else {
      s1 = peg$FAILED;
      if (peg$silentFails === 0) {
        peg$fail(peg$e5);
      }
    }
    if (s1 !== peg$FAILED) {
      s2 = peg$parse_();
      if (input.charCodeAt(peg$currPos) === 58) {
        s3 = peg$c4;
        peg$currPos++;
      } else {
        s3 = peg$FAILED;
        if (peg$silentFails === 0) {
          peg$fail(peg$e4);
        }
      }
      if (s3 !== peg$FAILED) {
        peg$parse_();
        s5 = peg$parseStringLit();
        if (s5 !== peg$FAILED) {
          peg$parse_();
          peg$savedPos = s0;
          s0 = peg$f18(s5);
        } else {
          peg$currPos = s0;
          s0 = peg$FAILED;
        }
      } else {
        peg$currPos = s0;
        s0 = peg$FAILED;
      }
    } else {
      peg$currPos = s0;
      s0 = peg$FAILED;
    }
    if (s0 === peg$FAILED) {
      s0 = peg$currPos;
      if (input.substr(peg$currPos, 5) === peg$c5) {
        s1 = peg$c5;
        peg$currPos += 5;
      } else {
        s1 = peg$FAILED;
        if (peg$silentFails === 0) {
          peg$fail(peg$e5);
        }
      }
      if (s1 !== peg$FAILED) {
        s2 = peg$parse__();
        if (s2 !== peg$FAILED) {
          s3 = peg$parseStringLit();
          if (s3 !== peg$FAILED) {
            peg$parse_();
            peg$savedPos = s0;
            s0 = peg$f19(s3);
          } else {
            peg$currPos = s0;
            s0 = peg$FAILED;
          }
        } else {
          peg$currPos = s0;
          s0 = peg$FAILED;
        }
      } else {
        peg$currPos = s0;
        s0 = peg$FAILED;
      }
    }
    return s0;
  }
  function peg$parseImportDecl() {
    var s0, s1, s3, s5, s7, s9, s10, s11;
    s0 = peg$currPos;
    if (input.substr(peg$currPos, 7) === peg$c6) {
      s1 = peg$c6;
      peg$currPos += 7;
    } else {
      s1 = peg$FAILED;
      if (peg$silentFails === 0) {
        peg$fail(peg$e6);
      }
    }
    if (s1 !== peg$FAILED) {
      peg$parse_();
      if (input.charCodeAt(peg$currPos) === 123) {
        s3 = peg$c1;
        peg$currPos++;
      } else {
        s3 = peg$FAILED;
        if (peg$silentFails === 0) {
          peg$fail(peg$e1);
        }
      }
      if (s3 !== peg$FAILED) {
        peg$parse_();
        s5 = peg$parseImportItemList();
        if (s5 !== peg$FAILED) {
          peg$parse_();
          if (input.charCodeAt(peg$currPos) === 125) {
            s7 = peg$c2;
            peg$currPos++;
          } else {
            s7 = peg$FAILED;
            if (peg$silentFails === 0) {
              peg$fail(peg$e2);
            }
          }
          if (s7 !== peg$FAILED) {
            peg$parse_();
            if (input.substr(peg$currPos, 4) === peg$c7) {
              s9 = peg$c7;
              peg$currPos += 4;
            } else {
              s9 = peg$FAILED;
              if (peg$silentFails === 0) {
                peg$fail(peg$e7);
              }
            }
            if (s9 !== peg$FAILED) {
              s10 = peg$parse__();
              if (s10 !== peg$FAILED) {
                s11 = peg$parseStringLit();
                if (s11 !== peg$FAILED) {
                  peg$parse_();
                  peg$savedPos = s0;
                  s0 = peg$f20(s5, s11);
                } else {
                  peg$currPos = s0;
                  s0 = peg$FAILED;
                }
              } else {
                peg$currPos = s0;
                s0 = peg$FAILED;
              }
            } else {
              peg$currPos = s0;
              s0 = peg$FAILED;
            }
          } else {
            peg$currPos = s0;
            s0 = peg$FAILED;
          }
        } else {
          peg$currPos = s0;
          s0 = peg$FAILED;
        }
      } else {
        peg$currPos = s0;
        s0 = peg$FAILED;
      }
    } else {
      peg$currPos = s0;
      s0 = peg$FAILED;
    }
    return s0;
  }
  function peg$parseImportItemList() {
    var s0, s1, s2, s3, s4, s5, s6, s7;
    s0 = peg$currPos;
    s1 = peg$parseImportItem();
    if (s1 !== peg$FAILED) {
      s2 = [];
      s3 = peg$currPos;
      s4 = peg$parse_();
      if (input.charCodeAt(peg$currPos) === 44) {
        s5 = peg$c8;
        peg$currPos++;
      } else {
        s5 = peg$FAILED;
        if (peg$silentFails === 0) {
          peg$fail(peg$e8);
        }
      }
      if (s5 !== peg$FAILED) {
        s6 = peg$parse_();
        s7 = peg$parseImportItem();
        if (s7 !== peg$FAILED) {
          s4 = [s4, s5, s6, s7];
          s3 = s4;
        } else {
          peg$currPos = s3;
          s3 = peg$FAILED;
        }
      } else {
        peg$currPos = s3;
        s3 = peg$FAILED;
      }
      while (s3 !== peg$FAILED) {
        s2.push(s3);
        s3 = peg$currPos;
        s4 = peg$parse_();
        if (input.charCodeAt(peg$currPos) === 44) {
          s5 = peg$c8;
          peg$currPos++;
        } else {
          s5 = peg$FAILED;
          if (peg$silentFails === 0) {
            peg$fail(peg$e8);
          }
        }
        if (s5 !== peg$FAILED) {
          s6 = peg$parse_();
          s7 = peg$parseImportItem();
          if (s7 !== peg$FAILED) {
            s4 = [s4, s5, s6, s7];
            s3 = s4;
          } else {
            peg$currPos = s3;
            s3 = peg$FAILED;
          }
        } else {
          peg$currPos = s3;
          s3 = peg$FAILED;
        }
      }
      s3 = peg$currPos;
      s4 = peg$parse_();
      if (input.charCodeAt(peg$currPos) === 44) {
        s5 = peg$c8;
        peg$currPos++;
      } else {
        s5 = peg$FAILED;
        if (peg$silentFails === 0) {
          peg$fail(peg$e8);
        }
      }
      if (s5 !== peg$FAILED) {
        s4 = [s4, s5];
        s3 = s4;
      } else {
        peg$currPos = s3;
        s3 = peg$FAILED;
      }
      if (s3 === peg$FAILED) {
        s3 = null;
      }
      peg$savedPos = s0;
      s0 = peg$f21(s1, s2);
    } else {
      peg$currPos = s0;
      s0 = peg$FAILED;
    }
    return s0;
  }
  function peg$parseImportItem() {
    var s0, s1, s3, s4, s5;
    s0 = peg$currPos;
    s1 = peg$parseIdentifier();
    if (s1 !== peg$FAILED) {
      peg$parse_();
      if (input.substr(peg$currPos, 2) === peg$c9) {
        s3 = peg$c9;
        peg$currPos += 2;
      } else {
        s3 = peg$FAILED;
        if (peg$silentFails === 0) {
          peg$fail(peg$e9);
        }
      }
      if (s3 !== peg$FAILED) {
        s4 = peg$parse__();
        if (s4 !== peg$FAILED) {
          s5 = peg$parseIdentifier();
          if (s5 !== peg$FAILED) {
            peg$savedPos = s0;
            s0 = peg$f22(s1, s5);
          } else {
            peg$currPos = s0;
            s0 = peg$FAILED;
          }
        } else {
          peg$currPos = s0;
          s0 = peg$FAILED;
        }
      } else {
        peg$currPos = s0;
        s0 = peg$FAILED;
      }
    } else {
      peg$currPos = s0;
      s0 = peg$FAILED;
    }
    if (s0 === peg$FAILED) {
      s0 = peg$currPos;
      s1 = peg$parseIdentifier();
      if (s1 !== peg$FAILED) {
        peg$savedPos = s0;
        s1 = peg$f23(s1);
      }
      s0 = s1;
    }
    return s0;
  }
  function peg$parseTypeDeclaration() {
    var s0, s1, s2, s3, s5, s7, s8, s9, s10, s11;
    s0 = peg$currPos;
    if (input.substr(peg$currPos, 4) === peg$c10) {
      s1 = peg$c10;
      peg$currPos += 4;
    } else {
      s1 = peg$FAILED;
      if (peg$silentFails === 0) {
        peg$fail(peg$e10);
      }
    }
    if (s1 !== peg$FAILED) {
      s2 = peg$parse__();
      if (s2 !== peg$FAILED) {
        s3 = peg$parseIdentifier();
        if (s3 !== peg$FAILED) {
          peg$parse_();
          if (input.charCodeAt(peg$currPos) === 61) {
            s5 = peg$c11;
            peg$currPos++;
          } else {
            s5 = peg$FAILED;
            if (peg$silentFails === 0) {
              peg$fail(peg$e11);
            }
          }
          if (s5 !== peg$FAILED) {
            peg$parse_();
            s7 = peg$parseUnionTypeDef();
            if (s7 !== peg$FAILED) {
              s8 = [];
              s9 = peg$currPos;
              s10 = peg$parse_();
              s11 = peg$parseAnnotation();
              if (s11 !== peg$FAILED) {
                s10 = [s10, s11];
                s9 = s10;
              } else {
                peg$currPos = s9;
                s9 = peg$FAILED;
              }
              while (s9 !== peg$FAILED) {
                s8.push(s9);
                s9 = peg$currPos;
                s10 = peg$parse_();
                s11 = peg$parseAnnotation();
                if (s11 !== peg$FAILED) {
                  s10 = [s10, s11];
                  s9 = s10;
                } else {
                  peg$currPos = s9;
                  s9 = peg$FAILED;
                }
              }
              s9 = peg$parse_();
              peg$savedPos = s0;
              s0 = peg$f24(s3, s7, s8);
            } else {
              peg$currPos = s0;
              s0 = peg$FAILED;
            }
          } else {
            peg$currPos = s0;
            s0 = peg$FAILED;
          }
        } else {
          peg$currPos = s0;
          s0 = peg$FAILED;
        }
      } else {
        peg$currPos = s0;
        s0 = peg$FAILED;
      }
    } else {
      peg$currPos = s0;
      s0 = peg$FAILED;
    }
    return s0;
  }
  function peg$parseEnumDeclaration() {
    var s0, s1, s2, s3, s5, s7, s9;
    s0 = peg$currPos;
    if (input.substr(peg$currPos, 4) === peg$c12) {
      s1 = peg$c12;
      peg$currPos += 4;
    } else {
      s1 = peg$FAILED;
      if (peg$silentFails === 0) {
        peg$fail(peg$e12);
      }
    }
    if (s1 !== peg$FAILED) {
      s2 = peg$parse__();
      if (s2 !== peg$FAILED) {
        s3 = peg$parseIdentifier();
        if (s3 !== peg$FAILED) {
          peg$parse_();
          if (input.charCodeAt(peg$currPos) === 123) {
            s5 = peg$c1;
            peg$currPos++;
          } else {
            s5 = peg$FAILED;
            if (peg$silentFails === 0) {
              peg$fail(peg$e1);
            }
          }
          if (s5 !== peg$FAILED) {
            peg$parse_();
            s7 = peg$parseEnumVariantList();
            if (s7 !== peg$FAILED) {
              peg$parse_();
              if (input.charCodeAt(peg$currPos) === 125) {
                s9 = peg$c2;
                peg$currPos++;
              } else {
                s9 = peg$FAILED;
                if (peg$silentFails === 0) {
                  peg$fail(peg$e2);
                }
              }
              if (s9 !== peg$FAILED) {
                peg$savedPos = s0;
                s0 = peg$f25(s3, s7);
              } else {
                peg$currPos = s0;
                s0 = peg$FAILED;
              }
            } else {
              peg$currPos = s0;
              s0 = peg$FAILED;
            }
          } else {
            peg$currPos = s0;
            s0 = peg$FAILED;
          }
        } else {
          peg$currPos = s0;
          s0 = peg$FAILED;
        }
      } else {
        peg$currPos = s0;
        s0 = peg$FAILED;
      }
    } else {
      peg$currPos = s0;
      s0 = peg$FAILED;
    }
    return s0;
  }
  function peg$parseEnumVariantList() {
    var s0, s1, s2, s3, s4, s5;
    s0 = peg$currPos;
    s1 = peg$parseEnumVariant();
    if (s1 !== peg$FAILED) {
      s2 = [];
      s3 = peg$currPos;
      s4 = peg$parse_();
      s5 = peg$parseEnumVariant();
      if (s5 !== peg$FAILED) {
        s4 = [s4, s5];
        s3 = s4;
      } else {
        peg$currPos = s3;
        s3 = peg$FAILED;
      }
      while (s3 !== peg$FAILED) {
        s2.push(s3);
        s3 = peg$currPos;
        s4 = peg$parse_();
        s5 = peg$parseEnumVariant();
        if (s5 !== peg$FAILED) {
          s4 = [s4, s5];
          s3 = s4;
        } else {
          peg$currPos = s3;
          s3 = peg$FAILED;
        }
      }
      peg$savedPos = s0;
      s0 = peg$f26(s1, s2);
    } else {
      peg$currPos = s0;
      s0 = peg$FAILED;
    }
    return s0;
  }
  function peg$parseEnumVariant() {
    var s0, s1, s3, s5;
    s0 = peg$currPos;
    s1 = peg$parseIdentifier();
    if (s1 !== peg$FAILED) {
      peg$parse_();
      if (input.charCodeAt(peg$currPos) === 61) {
        s3 = peg$c11;
        peg$currPos++;
      } else {
        s3 = peg$FAILED;
        if (peg$silentFails === 0) {
          peg$fail(peg$e11);
        }
      }
      if (s3 !== peg$FAILED) {
        peg$parse_();
        s5 = peg$parseLiteral();
        if (s5 !== peg$FAILED) {
          peg$parse_();
          peg$savedPos = s0;
          s0 = peg$f27(s1, s5);
        } else {
          peg$currPos = s0;
          s0 = peg$FAILED;
        }
      } else {
        peg$currPos = s0;
        s0 = peg$FAILED;
      }
    } else {
      peg$currPos = s0;
      s0 = peg$FAILED;
    }
    if (s0 === peg$FAILED) {
      s0 = peg$currPos;
      s1 = peg$parseIdentifier();
      if (s1 !== peg$FAILED) {
        peg$parse_();
        peg$savedPos = s0;
        s0 = peg$f28(s1);
      } else {
        peg$currPos = s0;
        s0 = peg$FAILED;
      }
    }
    return s0;
  }
  function peg$parseUnionTypeDef() {
    var s0, s1, s2, s3, s4, s5, s6, s7;
    s0 = peg$currPos;
    s1 = peg$parseSingleTypeDef();
    if (s1 !== peg$FAILED) {
      s2 = [];
      s3 = peg$currPos;
      s4 = peg$parse_();
      if (input.charCodeAt(peg$currPos) === 124) {
        s5 = peg$c13;
        peg$currPos++;
      } else {
        s5 = peg$FAILED;
        if (peg$silentFails === 0) {
          peg$fail(peg$e13);
        }
      }
      if (s5 !== peg$FAILED) {
        s6 = peg$parse_();
        s7 = peg$parseSingleTypeDef();
        if (s7 !== peg$FAILED) {
          s4 = [s4, s5, s6, s7];
          s3 = s4;
        } else {
          peg$currPos = s3;
          s3 = peg$FAILED;
        }
      } else {
        peg$currPos = s3;
        s3 = peg$FAILED;
      }
      if (s3 !== peg$FAILED) {
        while (s3 !== peg$FAILED) {
          s2.push(s3);
          s3 = peg$currPos;
          s4 = peg$parse_();
          if (input.charCodeAt(peg$currPos) === 124) {
            s5 = peg$c13;
            peg$currPos++;
          } else {
            s5 = peg$FAILED;
            if (peg$silentFails === 0) {
              peg$fail(peg$e13);
            }
          }
          if (s5 !== peg$FAILED) {
            s6 = peg$parse_();
            s7 = peg$parseSingleTypeDef();
            if (s7 !== peg$FAILED) {
              s4 = [s4, s5, s6, s7];
              s3 = s4;
            } else {
              peg$currPos = s3;
              s3 = peg$FAILED;
            }
          } else {
            peg$currPos = s3;
            s3 = peg$FAILED;
          }
        }
      } else {
        s2 = peg$FAILED;
      }
      if (s2 !== peg$FAILED) {
        peg$savedPos = s0;
        s0 = peg$f29(s1, s2);
      } else {
        peg$currPos = s0;
        s0 = peg$FAILED;
      }
    } else {
      peg$currPos = s0;
      s0 = peg$FAILED;
    }
    if (s0 === peg$FAILED) {
      s0 = peg$parseSingleTypeDef();
    }
    return s0;
  }
  function peg$parseSingleTypeDef() {
    var s0, s1, s2, s3;
    s0 = peg$currPos;
    s1 = peg$parseBaseTypeDef();
    if (s1 !== peg$FAILED) {
      if (input.charCodeAt(peg$currPos) === 63) {
        s2 = peg$c14;
        peg$currPos++;
      } else {
        s2 = peg$FAILED;
        if (peg$silentFails === 0) {
          peg$fail(peg$e14);
        }
      }
      if (s2 !== peg$FAILED) {
        peg$savedPos = s0;
        s0 = peg$f30(s1);
      } else {
        peg$currPos = s0;
        s0 = peg$FAILED;
      }
    } else {
      peg$currPos = s0;
      s0 = peg$FAILED;
    }
    if (s0 === peg$FAILED) {
      s0 = peg$currPos;
      s1 = peg$parseBaseTypeDef();
      if (s1 !== peg$FAILED) {
        s2 = peg$parse_();
        s3 = peg$parseConstraintBlock();
        if (s3 !== peg$FAILED) {
          peg$savedPos = s0;
          s0 = peg$f31(s1, s3);
        } else {
          peg$currPos = s0;
          s0 = peg$FAILED;
        }
      } else {
        peg$currPos = s0;
        s0 = peg$FAILED;
      }
      if (s0 === peg$FAILED) {
        s0 = peg$parseBaseTypeDef();
      }
    }
    return s0;
  }
  function peg$parseBaseTypeDef() {
    var s0, s1, s3, s5, s7, s9, s11;
    s0 = peg$currPos;
    if (input.substr(peg$currPos, 4) === peg$c15) {
      s1 = peg$c15;
      peg$currPos += 4;
    } else {
      s1 = peg$FAILED;
      if (peg$silentFails === 0) {
        peg$fail(peg$e15);
      }
    }
    if (s1 !== peg$FAILED) {
      peg$parse_();
      if (input.charCodeAt(peg$currPos) === 60) {
        s3 = peg$c16;
        peg$currPos++;
      } else {
        s3 = peg$FAILED;
        if (peg$silentFails === 0) {
          peg$fail(peg$e16);
        }
      }
      if (s3 !== peg$FAILED) {
        peg$parse_();
        s5 = peg$parseUnionTypeDef();
        if (s5 !== peg$FAILED) {
          peg$parse_();
          if (input.charCodeAt(peg$currPos) === 62) {
            s7 = peg$c17;
            peg$currPos++;
          } else {
            s7 = peg$FAILED;
            if (peg$silentFails === 0) {
              peg$fail(peg$e17);
            }
          }
          if (s7 !== peg$FAILED) {
            peg$savedPos = s0;
            s0 = peg$f32(s5);
          } else {
            peg$currPos = s0;
            s0 = peg$FAILED;
          }
        } else {
          peg$currPos = s0;
          s0 = peg$FAILED;
        }
      } else {
        peg$currPos = s0;
        s0 = peg$FAILED;
      }
    } else {
      peg$currPos = s0;
      s0 = peg$FAILED;
    }
    if (s0 === peg$FAILED) {
      s0 = peg$currPos;
      if (input.substr(peg$currPos, 3) === peg$c18) {
        s1 = peg$c18;
        peg$currPos += 3;
      } else {
        s1 = peg$FAILED;
        if (peg$silentFails === 0) {
          peg$fail(peg$e18);
        }
      }
      if (s1 !== peg$FAILED) {
        peg$parse_();
        if (input.charCodeAt(peg$currPos) === 60) {
          s3 = peg$c16;
          peg$currPos++;
        } else {
          s3 = peg$FAILED;
          if (peg$silentFails === 0) {
            peg$fail(peg$e16);
          }
        }
        if (s3 !== peg$FAILED) {
          peg$parse_();
          s5 = peg$parseUnionTypeDef();
          if (s5 !== peg$FAILED) {
            peg$parse_();
            if (input.charCodeAt(peg$currPos) === 44) {
              s7 = peg$c8;
              peg$currPos++;
            } else {
              s7 = peg$FAILED;
              if (peg$silentFails === 0) {
                peg$fail(peg$e8);
              }
            }
            if (s7 !== peg$FAILED) {
              peg$parse_();
              s9 = peg$parseUnionTypeDef();
              if (s9 !== peg$FAILED) {
                peg$parse_();
                if (input.charCodeAt(peg$currPos) === 62) {
                  s11 = peg$c17;
                  peg$currPos++;
                } else {
                  s11 = peg$FAILED;
                  if (peg$silentFails === 0) {
                    peg$fail(peg$e17);
                  }
                }
                if (s11 !== peg$FAILED) {
                  peg$savedPos = s0;
                  s0 = peg$f33(s5, s9);
                } else {
                  peg$currPos = s0;
                  s0 = peg$FAILED;
                }
              } else {
                peg$currPos = s0;
                s0 = peg$FAILED;
              }
            } else {
              peg$currPos = s0;
              s0 = peg$FAILED;
            }
          } else {
            peg$currPos = s0;
            s0 = peg$FAILED;
          }
        } else {
          peg$currPos = s0;
          s0 = peg$FAILED;
        }
      } else {
        peg$currPos = s0;
        s0 = peg$FAILED;
      }
      if (s0 === peg$FAILED) {
        s0 = peg$currPos;
        if (input.charCodeAt(peg$currPos) === 123) {
          s1 = peg$c1;
          peg$currPos++;
        } else {
          s1 = peg$FAILED;
          if (peg$silentFails === 0) {
            peg$fail(peg$e1);
          }
        }
        if (s1 !== peg$FAILED) {
          peg$parse_();
          s3 = peg$parseFieldList();
          if (s3 !== peg$FAILED) {
            peg$parse_();
            if (input.charCodeAt(peg$currPos) === 125) {
              s5 = peg$c2;
              peg$currPos++;
            } else {
              s5 = peg$FAILED;
              if (peg$silentFails === 0) {
                peg$fail(peg$e2);
              }
            }
            if (s5 !== peg$FAILED) {
              peg$savedPos = s0;
              s0 = peg$f34(s3);
            } else {
              peg$currPos = s0;
              s0 = peg$FAILED;
            }
          } else {
            peg$currPos = s0;
            s0 = peg$FAILED;
          }
        } else {
          peg$currPos = s0;
          s0 = peg$FAILED;
        }
        if (s0 === peg$FAILED) {
          s0 = peg$parsePrimitiveTypeName();
          if (s0 === peg$FAILED) {
            s0 = peg$currPos;
            s1 = peg$parseQualifiedName();
            if (s1 !== peg$FAILED) {
              peg$savedPos = s0;
              s1 = peg$f35(s1);
            }
            s0 = s1;
          }
        }
      }
    }
    return s0;
  }
  function peg$parsePrimitiveTypeName() {
    var s0, s1, s2, s3;
    s0 = peg$currPos;
    if (input.substr(peg$currPos, 6) === peg$c19) {
      s1 = peg$c19;
      peg$currPos += 6;
    } else {
      s1 = peg$FAILED;
      if (peg$silentFails === 0) {
        peg$fail(peg$e19);
      }
    }
    if (s1 === peg$FAILED) {
      if (input.substr(peg$currPos, 3) === peg$c20) {
        s1 = peg$c20;
        peg$currPos += 3;
      } else {
        s1 = peg$FAILED;
        if (peg$silentFails === 0) {
          peg$fail(peg$e20);
        }
      }
      if (s1 === peg$FAILED) {
        if (input.substr(peg$currPos, 7) === peg$c21) {
          s1 = peg$c21;
          peg$currPos += 7;
        } else {
          s1 = peg$FAILED;
          if (peg$silentFails === 0) {
            peg$fail(peg$e21);
          }
        }
        if (s1 === peg$FAILED) {
          if (input.substr(peg$currPos, 7) === peg$c22) {
            s1 = peg$c22;
            peg$currPos += 7;
          } else {
            s1 = peg$FAILED;
            if (peg$silentFails === 0) {
              peg$fail(peg$e22);
            }
          }
          if (s1 === peg$FAILED) {
            if (input.substr(peg$currPos, 9) === peg$c23) {
              s1 = peg$c23;
              peg$currPos += 9;
            } else {
              s1 = peg$FAILED;
              if (peg$silentFails === 0) {
                peg$fail(peg$e23);
              }
            }
            if (s1 === peg$FAILED) {
              if (input.substr(peg$currPos, 4) === peg$c24) {
                s1 = peg$c24;
                peg$currPos += 4;
              } else {
                s1 = peg$FAILED;
                if (peg$silentFails === 0) {
                  peg$fail(peg$e24);
                }
              }
              if (s1 === peg$FAILED) {
                if (input.substr(peg$currPos, 8) === peg$c25) {
                  s1 = peg$c25;
                  peg$currPos += 8;
                } else {
                  s1 = peg$FAILED;
                  if (peg$silentFails === 0) {
                    peg$fail(peg$e25);
                  }
                }
              }
            }
          }
        }
      }
    }
    if (s1 !== peg$FAILED) {
      s2 = peg$currPos;
      peg$silentFails++;
      s3 = peg$parseIdentChar();
      peg$silentFails--;
      if (s3 === peg$FAILED) {
        s2 = void 0;
      } else {
        peg$currPos = s2;
        s2 = peg$FAILED;
      }
      if (s2 !== peg$FAILED) {
        peg$savedPos = s0;
        s0 = peg$f36(s1);
      } else {
        peg$currPos = s0;
        s0 = peg$FAILED;
      }
    } else {
      peg$currPos = s0;
      s0 = peg$FAILED;
    }
    return s0;
  }
  function peg$parseConstraintBlock() {
    var s0, s1, s3, s4, s5, s6, s7;
    s0 = peg$currPos;
    if (input.charCodeAt(peg$currPos) === 123) {
      s1 = peg$c1;
      peg$currPos++;
    } else {
      s1 = peg$FAILED;
      if (peg$silentFails === 0) {
        peg$fail(peg$e1);
      }
    }
    if (s1 !== peg$FAILED) {
      peg$parse_();
      s3 = peg$parseConstraintItem();
      if (s3 !== peg$FAILED) {
        s4 = [];
        s5 = peg$currPos;
        s6 = peg$parse_();
        s7 = peg$parseConstraintItem();
        if (s7 !== peg$FAILED) {
          s6 = [s6, s7];
          s5 = s6;
        } else {
          peg$currPos = s5;
          s5 = peg$FAILED;
        }
        while (s5 !== peg$FAILED) {
          s4.push(s5);
          s5 = peg$currPos;
          s6 = peg$parse_();
          s7 = peg$parseConstraintItem();
          if (s7 !== peg$FAILED) {
            s6 = [s6, s7];
            s5 = s6;
          } else {
            peg$currPos = s5;
            s5 = peg$FAILED;
          }
        }
        s5 = peg$parse_();
        if (input.charCodeAt(peg$currPos) === 125) {
          s6 = peg$c2;
          peg$currPos++;
        } else {
          s6 = peg$FAILED;
          if (peg$silentFails === 0) {
            peg$fail(peg$e2);
          }
        }
        if (s6 !== peg$FAILED) {
          peg$savedPos = s0;
          s0 = peg$f37(s3, s4);
        } else {
          peg$currPos = s0;
          s0 = peg$FAILED;
        }
      } else {
        peg$currPos = s0;
        s0 = peg$FAILED;
      }
    } else {
      peg$currPos = s0;
      s0 = peg$FAILED;
    }
    return s0;
  }
  function peg$parseConstraintItem() {
    var s0, s1, s3, s5;
    s0 = peg$currPos;
    s1 = peg$parseIdentifierName();
    if (s1 !== peg$FAILED) {
      peg$parse_();
      if (input.charCodeAt(peg$currPos) === 58) {
        s3 = peg$c4;
        peg$currPos++;
      } else {
        s3 = peg$FAILED;
        if (peg$silentFails === 0) {
          peg$fail(peg$e4);
        }
      }
      if (s3 !== peg$FAILED) {
        peg$parse_();
        s5 = peg$parseOrExpr();
        if (s5 !== peg$FAILED) {
          peg$savedPos = s0;
          s0 = peg$f38(s1, s5);
        } else {
          peg$currPos = s0;
          s0 = peg$FAILED;
        }
      } else {
        peg$currPos = s0;
        s0 = peg$FAILED;
      }
    } else {
      peg$currPos = s0;
      s0 = peg$FAILED;
    }
    return s0;
  }
  function peg$parseEntityDecl() {
    var s0, s1, s2, s3, s5, s7, s8, s9;
    s0 = peg$currPos;
    if (input.substr(peg$currPos, 6) === peg$c26) {
      s1 = peg$c26;
      peg$currPos += 6;
    } else {
      s1 = peg$FAILED;
      if (peg$silentFails === 0) {
        peg$fail(peg$e26);
      }
    }
    if (s1 !== peg$FAILED) {
      s2 = peg$parse__();
      if (s2 !== peg$FAILED) {
        s3 = peg$parseIdentifier();
        if (s3 !== peg$FAILED) {
          peg$parse_();
          if (input.charCodeAt(peg$currPos) === 123) {
            s5 = peg$c1;
            peg$currPos++;
          } else {
            s5 = peg$FAILED;
            if (peg$silentFails === 0) {
              peg$fail(peg$e1);
            }
          }
          if (s5 !== peg$FAILED) {
            peg$parse_();
            s7 = [];
            s8 = peg$parseEntityMember();
            while (s8 !== peg$FAILED) {
              s7.push(s8);
              s8 = peg$parseEntityMember();
            }
            s8 = peg$parse_();
            if (input.charCodeAt(peg$currPos) === 125) {
              s9 = peg$c2;
              peg$currPos++;
            } else {
              s9 = peg$FAILED;
              if (peg$silentFails === 0) {
                peg$fail(peg$e2);
              }
            }
            if (s9 !== peg$FAILED) {
              peg$savedPos = s0;
              s0 = peg$f39(s3, s7);
            } else {
              peg$currPos = s0;
              s0 = peg$FAILED;
            }
          } else {
            peg$currPos = s0;
            s0 = peg$FAILED;
          }
        } else {
          peg$currPos = s0;
          s0 = peg$FAILED;
        }
      } else {
        peg$currPos = s0;
        s0 = peg$FAILED;
      }
    } else {
      peg$currPos = s0;
      s0 = peg$FAILED;
    }
    return s0;
  }
  function peg$parseEntityMember() {
    var s0, s1;
    s0 = peg$currPos;
    s1 = peg$parseFieldDecl();
    if (s1 !== peg$FAILED) {
      peg$savedPos = s0;
      s1 = peg$f40(s1);
    }
    s0 = s1;
    if (s0 === peg$FAILED) {
      s0 = peg$currPos;
      s1 = peg$parseInvariantsSection();
      if (s1 !== peg$FAILED) {
        peg$savedPos = s0;
        s1 = peg$f41(s1);
      }
      s0 = s1;
      if (s0 === peg$FAILED) {
        s0 = peg$currPos;
        s1 = peg$parseLifecycleSection();
        if (s1 !== peg$FAILED) {
          peg$savedPos = s0;
          s1 = peg$f42(s1);
        }
        s0 = s1;
        if (s0 === peg$FAILED) {
          s0 = peg$currPos;
          s1 = peg$parseComment();
          if (s1 !== peg$FAILED) {
            peg$parse_();
            peg$savedPos = s0;
            s0 = peg$f43();
          } else {
            peg$currPos = s0;
            s0 = peg$FAILED;
          }
        }
      }
    }
    return s0;
  }
  function peg$parseFieldDecl() {
    var s0, s1, s3, s5, s6, s8, s9, s10, s11, s12, s13;
    s0 = peg$currPos;
    s1 = peg$parseIdentifier();
    if (s1 !== peg$FAILED) {
      peg$parse_();
      if (input.charCodeAt(peg$currPos) === 58) {
        s3 = peg$c4;
        peg$currPos++;
      } else {
        s3 = peg$FAILED;
        if (peg$silentFails === 0) {
          peg$fail(peg$e4);
        }
      }
      if (s3 !== peg$FAILED) {
        peg$parse_();
        s5 = peg$parseUnionTypeDef();
        if (s5 !== peg$FAILED) {
          if (input.charCodeAt(peg$currPos) === 63) {
            s6 = peg$c14;
            peg$currPos++;
          } else {
            s6 = peg$FAILED;
            if (peg$silentFails === 0) {
              peg$fail(peg$e14);
            }
          }
          if (s6 === peg$FAILED) {
            s6 = null;
          }
          peg$parse_();
          s8 = peg$parseAnnotationList();
          if (s8 === peg$FAILED) {
            s8 = null;
          }
          s9 = peg$currPos;
          s10 = peg$parse_();
          if (input.charCodeAt(peg$currPos) === 61) {
            s11 = peg$c11;
            peg$currPos++;
          } else {
            s11 = peg$FAILED;
            if (peg$silentFails === 0) {
              peg$fail(peg$e11);
            }
          }
          if (s11 !== peg$FAILED) {
            s12 = peg$parse_();
            s13 = peg$parseOrExpr();
            if (s13 !== peg$FAILED) {
              s10 = [s10, s11, s12, s13];
              s9 = s10;
            } else {
              peg$currPos = s9;
              s9 = peg$FAILED;
            }
          } else {
            peg$currPos = s9;
            s9 = peg$FAILED;
          }
          if (s9 === peg$FAILED) {
            s9 = null;
          }
          s10 = peg$parse_();
          peg$savedPos = s0;
          s0 = peg$f44(s1, s5, s6, s8, s9);
        } else {
          peg$currPos = s0;
          s0 = peg$FAILED;
        }
      } else {
        peg$currPos = s0;
        s0 = peg$FAILED;
      }
    } else {
      peg$currPos = s0;
      s0 = peg$FAILED;
    }
    return s0;
  }
  function peg$parseFieldList() {
    var s0, s1, s2, s3, s4, s5, s6, s7;
    s0 = peg$currPos;
    s1 = peg$parseFieldDecl();
    if (s1 !== peg$FAILED) {
      s2 = [];
      s3 = peg$currPos;
      s4 = peg$parse_();
      if (input.charCodeAt(peg$currPos) === 44) {
        s5 = peg$c8;
        peg$currPos++;
      } else {
        s5 = peg$FAILED;
        if (peg$silentFails === 0) {
          peg$fail(peg$e8);
        }
      }
      if (s5 === peg$FAILED) {
        s5 = null;
      }
      s6 = peg$parse_();
      s7 = peg$parseFieldDecl();
      if (s7 !== peg$FAILED) {
        s4 = [s4, s5, s6, s7];
        s3 = s4;
      } else {
        peg$currPos = s3;
        s3 = peg$FAILED;
      }
      while (s3 !== peg$FAILED) {
        s2.push(s3);
        s3 = peg$currPos;
        s4 = peg$parse_();
        if (input.charCodeAt(peg$currPos) === 44) {
          s5 = peg$c8;
          peg$currPos++;
        } else {
          s5 = peg$FAILED;
          if (peg$silentFails === 0) {
            peg$fail(peg$e8);
          }
        }
        if (s5 === peg$FAILED) {
          s5 = null;
        }
        s6 = peg$parse_();
        s7 = peg$parseFieldDecl();
        if (s7 !== peg$FAILED) {
          s4 = [s4, s5, s6, s7];
          s3 = s4;
        } else {
          peg$currPos = s3;
          s3 = peg$FAILED;
        }
      }
      s3 = peg$currPos;
      s4 = peg$parse_();
      if (input.charCodeAt(peg$currPos) === 44) {
        s5 = peg$c8;
        peg$currPos++;
      } else {
        s5 = peg$FAILED;
        if (peg$silentFails === 0) {
          peg$fail(peg$e8);
        }
      }
      if (s5 !== peg$FAILED) {
        s4 = [s4, s5];
        s3 = s4;
      } else {
        peg$currPos = s3;
        s3 = peg$FAILED;
      }
      if (s3 === peg$FAILED) {
        s3 = null;
      }
      peg$savedPos = s0;
      s0 = peg$f45(s1, s2);
    } else {
      peg$currPos = s0;
      s0 = peg$FAILED;
    }
    if (s0 === peg$FAILED) {
      s0 = peg$currPos;
      s1 = peg$parse_();
      peg$savedPos = s0;
      s1 = peg$f46();
      s0 = s1;
    }
    return s0;
  }
  function peg$parseAnnotationList() {
    var s0, s1, s3, s4, s5, s6, s7, s8, s9;
    s0 = peg$currPos;
    if (input.charCodeAt(peg$currPos) === 91) {
      s1 = peg$c27;
      peg$currPos++;
    } else {
      s1 = peg$FAILED;
      if (peg$silentFails === 0) {
        peg$fail(peg$e27);
      }
    }
    if (s1 !== peg$FAILED) {
      peg$parse_();
      s3 = peg$parseAnnotationItem();
      if (s3 !== peg$FAILED) {
        s4 = [];
        s5 = peg$currPos;
        s6 = peg$parse_();
        if (input.charCodeAt(peg$currPos) === 44) {
          s7 = peg$c8;
          peg$currPos++;
        } else {
          s7 = peg$FAILED;
          if (peg$silentFails === 0) {
            peg$fail(peg$e8);
          }
        }
        if (s7 !== peg$FAILED) {
          s8 = peg$parse_();
          s9 = peg$parseAnnotationItem();
          if (s9 !== peg$FAILED) {
            s6 = [s6, s7, s8, s9];
            s5 = s6;
          } else {
            peg$currPos = s5;
            s5 = peg$FAILED;
          }
        } else {
          peg$currPos = s5;
          s5 = peg$FAILED;
        }
        while (s5 !== peg$FAILED) {
          s4.push(s5);
          s5 = peg$currPos;
          s6 = peg$parse_();
          if (input.charCodeAt(peg$currPos) === 44) {
            s7 = peg$c8;
            peg$currPos++;
          } else {
            s7 = peg$FAILED;
            if (peg$silentFails === 0) {
              peg$fail(peg$e8);
            }
          }
          if (s7 !== peg$FAILED) {
            s8 = peg$parse_();
            s9 = peg$parseAnnotationItem();
            if (s9 !== peg$FAILED) {
              s6 = [s6, s7, s8, s9];
              s5 = s6;
            } else {
              peg$currPos = s5;
              s5 = peg$FAILED;
            }
          } else {
            peg$currPos = s5;
            s5 = peg$FAILED;
          }
        }
        s5 = peg$parse_();
        if (input.charCodeAt(peg$currPos) === 93) {
          s6 = peg$c28;
          peg$currPos++;
        } else {
          s6 = peg$FAILED;
          if (peg$silentFails === 0) {
            peg$fail(peg$e28);
          }
        }
        if (s6 !== peg$FAILED) {
          peg$savedPos = s0;
          s0 = peg$f47(s3, s4);
        } else {
          peg$currPos = s0;
          s0 = peg$FAILED;
        }
      } else {
        peg$currPos = s0;
        s0 = peg$FAILED;
      }
    } else {
      peg$currPos = s0;
      s0 = peg$FAILED;
    }
    return s0;
  }
  function peg$parseAnnotationItem() {
    var s0, s1, s3, s5;
    s0 = peg$currPos;
    s1 = peg$parseIdentifier();
    if (s1 !== peg$FAILED) {
      peg$parse_();
      if (input.charCodeAt(peg$currPos) === 58) {
        s3 = peg$c4;
        peg$currPos++;
      } else {
        s3 = peg$FAILED;
        if (peg$silentFails === 0) {
          peg$fail(peg$e4);
        }
      }
      if (s3 !== peg$FAILED) {
        peg$parse_();
        s5 = peg$parseOrExpr();
        if (s5 !== peg$FAILED) {
          peg$savedPos = s0;
          s0 = peg$f48(s1, s5);
        } else {
          peg$currPos = s0;
          s0 = peg$FAILED;
        }
      } else {
        peg$currPos = s0;
        s0 = peg$FAILED;
      }
    } else {
      peg$currPos = s0;
      s0 = peg$FAILED;
    }
    if (s0 === peg$FAILED) {
      s0 = peg$currPos;
      s1 = peg$parseIdentifier();
      if (s1 !== peg$FAILED) {
        peg$savedPos = s0;
        s1 = peg$f49(s1);
      }
      s0 = s1;
    }
    return s0;
  }
  function peg$parseAnnotation() {
    var s0, s1, s2, s4, s6, s8;
    s0 = peg$currPos;
    if (input.charCodeAt(peg$currPos) === 64) {
      s1 = peg$c29;
      peg$currPos++;
    } else {
      s1 = peg$FAILED;
      if (peg$silentFails === 0) {
        peg$fail(peg$e29);
      }
    }
    if (s1 !== peg$FAILED) {
      s2 = peg$parseIdentifier();
      if (s2 !== peg$FAILED) {
        peg$parse_();
        if (input.charCodeAt(peg$currPos) === 40) {
          s4 = peg$c30;
          peg$currPos++;
        } else {
          s4 = peg$FAILED;
          if (peg$silentFails === 0) {
            peg$fail(peg$e30);
          }
        }
        if (s4 !== peg$FAILED) {
          peg$parse_();
          s6 = peg$parseOrExpr();
          if (s6 !== peg$FAILED) {
            peg$parse_();
            if (input.charCodeAt(peg$currPos) === 41) {
              s8 = peg$c31;
              peg$currPos++;
            } else {
              s8 = peg$FAILED;
              if (peg$silentFails === 0) {
                peg$fail(peg$e31);
              }
            }
            if (s8 !== peg$FAILED) {
              peg$savedPos = s0;
              s0 = peg$f50(s2, s6);
            } else {
              peg$currPos = s0;
              s0 = peg$FAILED;
            }
          } else {
            peg$currPos = s0;
            s0 = peg$FAILED;
          }
        } else {
          peg$currPos = s0;
          s0 = peg$FAILED;
        }
      } else {
        peg$currPos = s0;
        s0 = peg$FAILED;
      }
    } else {
      peg$currPos = s0;
      s0 = peg$FAILED;
    }
    if (s0 === peg$FAILED) {
      s0 = peg$currPos;
      if (input.charCodeAt(peg$currPos) === 64) {
        s1 = peg$c29;
        peg$currPos++;
      } else {
        s1 = peg$FAILED;
        if (peg$silentFails === 0) {
          peg$fail(peg$e29);
        }
      }
      if (s1 !== peg$FAILED) {
        s2 = peg$parseIdentifier();
        if (s2 !== peg$FAILED) {
          peg$savedPos = s0;
          s0 = peg$f51(s2);
        } else {
          peg$currPos = s0;
          s0 = peg$FAILED;
        }
      } else {
        peg$currPos = s0;
        s0 = peg$FAILED;
      }
    }
    return s0;
  }
  function peg$parseInvariantsSection() {
    var s0, s1, s3, s5, s7;
    s0 = peg$currPos;
    if (input.substr(peg$currPos, 10) === peg$c32) {
      s1 = peg$c32;
      peg$currPos += 10;
    } else {
      s1 = peg$FAILED;
      if (peg$silentFails === 0) {
        peg$fail(peg$e32);
      }
    }
    if (s1 !== peg$FAILED) {
      peg$parse_();
      if (input.charCodeAt(peg$currPos) === 123) {
        s3 = peg$c1;
        peg$currPos++;
      } else {
        s3 = peg$FAILED;
        if (peg$silentFails === 0) {
          peg$fail(peg$e1);
        }
      }
      if (s3 !== peg$FAILED) {
        peg$parse_();
        s5 = peg$parseExpressionList();
        if (s5 !== peg$FAILED) {
          peg$parse_();
          if (input.charCodeAt(peg$currPos) === 125) {
            s7 = peg$c2;
            peg$currPos++;
          } else {
            s7 = peg$FAILED;
            if (peg$silentFails === 0) {
              peg$fail(peg$e2);
            }
          }
          if (s7 !== peg$FAILED) {
            peg$parse_();
            peg$savedPos = s0;
            s0 = peg$f52(s5);
          } else {
            peg$currPos = s0;
            s0 = peg$FAILED;
          }
        } else {
          peg$currPos = s0;
          s0 = peg$FAILED;
        }
      } else {
        peg$currPos = s0;
        s0 = peg$FAILED;
      }
    } else {
      peg$currPos = s0;
      s0 = peg$FAILED;
    }
    return s0;
  }
  function peg$parseLifecycleSection() {
    var s0, s1, s3, s5, s7;
    s0 = peg$currPos;
    if (input.substr(peg$currPos, 9) === peg$c33) {
      s1 = peg$c33;
      peg$currPos += 9;
    } else {
      s1 = peg$FAILED;
      if (peg$silentFails === 0) {
        peg$fail(peg$e33);
      }
    }
    if (s1 !== peg$FAILED) {
      peg$parse_();
      if (input.charCodeAt(peg$currPos) === 123) {
        s3 = peg$c1;
        peg$currPos++;
      } else {
        s3 = peg$FAILED;
        if (peg$silentFails === 0) {
          peg$fail(peg$e1);
        }
      }
      if (s3 !== peg$FAILED) {
        peg$parse_();
        s5 = peg$parseTransitionList();
        if (s5 !== peg$FAILED) {
          peg$parse_();
          if (input.charCodeAt(peg$currPos) === 125) {
            s7 = peg$c2;
            peg$currPos++;
          } else {
            s7 = peg$FAILED;
            if (peg$silentFails === 0) {
              peg$fail(peg$e2);
            }
          }
          if (s7 !== peg$FAILED) {
            peg$parse_();
            peg$savedPos = s0;
            s0 = peg$f53(s5);
          } else {
            peg$currPos = s0;
            s0 = peg$FAILED;
          }
        } else {
          peg$currPos = s0;
          s0 = peg$FAILED;
        }
      } else {
        peg$currPos = s0;
        s0 = peg$FAILED;
      }
    } else {
      peg$currPos = s0;
      s0 = peg$FAILED;
    }
    return s0;
  }
  function peg$parseTransitionList() {
    var s0, s1, s2, s3, s4, s5;
    s0 = peg$currPos;
    s1 = peg$parseTransition();
    if (s1 !== peg$FAILED) {
      s2 = [];
      s3 = peg$currPos;
      s4 = peg$parse_();
      s5 = peg$parseTransition();
      if (s5 !== peg$FAILED) {
        s4 = [s4, s5];
        s3 = s4;
      } else {
        peg$currPos = s3;
        s3 = peg$FAILED;
      }
      while (s3 !== peg$FAILED) {
        s2.push(s3);
        s3 = peg$currPos;
        s4 = peg$parse_();
        s5 = peg$parseTransition();
        if (s5 !== peg$FAILED) {
          s4 = [s4, s5];
          s3 = s4;
        } else {
          peg$currPos = s3;
          s3 = peg$FAILED;
        }
      }
      peg$savedPos = s0;
      s0 = peg$f54(s1, s2);
    } else {
      peg$currPos = s0;
      s0 = peg$FAILED;
    }
    return s0;
  }
  function peg$parseTransition() {
    var s0, s1, s3, s5, s6, s7, s8, s9, s10, s11;
    s0 = peg$currPos;
    s1 = peg$parseIdentifier();
    if (s1 !== peg$FAILED) {
      peg$parse_();
      if (input.substr(peg$currPos, 2) === peg$c34) {
        s3 = peg$c34;
        peg$currPos += 2;
      } else {
        s3 = peg$FAILED;
        if (peg$silentFails === 0) {
          peg$fail(peg$e34);
        }
      }
      if (s3 !== peg$FAILED) {
        peg$parse_();
        s5 = peg$parseIdentifier();
        if (s5 !== peg$FAILED) {
          s6 = [];
          s7 = peg$currPos;
          s8 = peg$parse_();
          if (input.substr(peg$currPos, 2) === peg$c34) {
            s9 = peg$c34;
            peg$currPos += 2;
          } else {
            s9 = peg$FAILED;
            if (peg$silentFails === 0) {
              peg$fail(peg$e34);
            }
          }
          if (s9 !== peg$FAILED) {
            s10 = peg$parse_();
            s11 = peg$parseIdentifier();
            if (s11 !== peg$FAILED) {
              s8 = [s8, s9, s10, s11];
              s7 = s8;
            } else {
              peg$currPos = s7;
              s7 = peg$FAILED;
            }
          } else {
            peg$currPos = s7;
            s7 = peg$FAILED;
          }
          while (s7 !== peg$FAILED) {
            s6.push(s7);
            s7 = peg$currPos;
            s8 = peg$parse_();
            if (input.substr(peg$currPos, 2) === peg$c34) {
              s9 = peg$c34;
              peg$currPos += 2;
            } else {
              s9 = peg$FAILED;
              if (peg$silentFails === 0) {
                peg$fail(peg$e34);
              }
            }
            if (s9 !== peg$FAILED) {
              s10 = peg$parse_();
              s11 = peg$parseIdentifier();
              if (s11 !== peg$FAILED) {
                s8 = [s8, s9, s10, s11];
                s7 = s8;
              } else {
                peg$currPos = s7;
                s7 = peg$FAILED;
              }
            } else {
              peg$currPos = s7;
              s7 = peg$FAILED;
            }
          }
          s7 = peg$parse_();
          peg$savedPos = s0;
          s0 = peg$f55(s1, s5, s6);
        } else {
          peg$currPos = s0;
          s0 = peg$FAILED;
        }
      } else {
        peg$currPos = s0;
        s0 = peg$FAILED;
      }
    } else {
      peg$currPos = s0;
      s0 = peg$FAILED;
    }
    return s0;
  }
  function peg$parseBehaviorDecl() {
    var s0, s1, s2, s3, s5, s7, s8, s9;
    s0 = peg$currPos;
    if (input.substr(peg$currPos, 8) === peg$c35) {
      s1 = peg$c35;
      peg$currPos += 8;
    } else {
      s1 = peg$FAILED;
      if (peg$silentFails === 0) {
        peg$fail(peg$e35);
      }
    }
    if (s1 !== peg$FAILED) {
      s2 = peg$parse__();
      if (s2 !== peg$FAILED) {
        s3 = peg$parseIdentifier();
        if (s3 !== peg$FAILED) {
          peg$parse_();
          if (input.charCodeAt(peg$currPos) === 123) {
            s5 = peg$c1;
            peg$currPos++;
          } else {
            s5 = peg$FAILED;
            if (peg$silentFails === 0) {
              peg$fail(peg$e1);
            }
          }
          if (s5 !== peg$FAILED) {
            peg$parse_();
            s7 = [];
            s8 = peg$parseBehaviorSection();
            while (s8 !== peg$FAILED) {
              s7.push(s8);
              s8 = peg$parseBehaviorSection();
            }
            s8 = peg$parse_();
            if (input.charCodeAt(peg$currPos) === 125) {
              s9 = peg$c2;
              peg$currPos++;
            } else {
              s9 = peg$FAILED;
              if (peg$silentFails === 0) {
                peg$fail(peg$e2);
              }
            }
            if (s9 !== peg$FAILED) {
              peg$savedPos = s0;
              s0 = peg$f56(s3, s7);
            } else {
              peg$currPos = s0;
              s0 = peg$FAILED;
            }
          } else {
            peg$currPos = s0;
            s0 = peg$FAILED;
          }
        } else {
          peg$currPos = s0;
          s0 = peg$FAILED;
        }
      } else {
        peg$currPos = s0;
        s0 = peg$FAILED;
      }
    } else {
      peg$currPos = s0;
      s0 = peg$FAILED;
    }
    return s0;
  }
  function peg$parseBehaviorSection() {
    var s0, s1;
    s0 = peg$currPos;
    s1 = peg$parseDescriptionSection();
    if (s1 !== peg$FAILED) {
      peg$savedPos = s0;
      s1 = peg$f57(s1);
    }
    s0 = s1;
    if (s0 === peg$FAILED) {
      s0 = peg$currPos;
      s1 = peg$parseActorsSection();
      if (s1 !== peg$FAILED) {
        peg$savedPos = s0;
        s1 = peg$f58(s1);
      }
      s0 = s1;
      if (s0 === peg$FAILED) {
        s0 = peg$currPos;
        s1 = peg$parseInputSection();
        if (s1 !== peg$FAILED) {
          peg$savedPos = s0;
          s1 = peg$f59(s1);
        }
        s0 = s1;
        if (s0 === peg$FAILED) {
          s0 = peg$currPos;
          s1 = peg$parseOutputSection();
          if (s1 !== peg$FAILED) {
            peg$savedPos = s0;
            s1 = peg$f60(s1);
          }
          s0 = s1;
          if (s0 === peg$FAILED) {
            s0 = peg$currPos;
            s1 = peg$parsePreconditionsSection();
            if (s1 !== peg$FAILED) {
              peg$savedPos = s0;
              s1 = peg$f61(s1);
            }
            s0 = s1;
            if (s0 === peg$FAILED) {
              s0 = peg$currPos;
              s1 = peg$parsePostconditionsSection();
              if (s1 !== peg$FAILED) {
                peg$savedPos = s0;
                s1 = peg$f62(s1);
              }
              s0 = s1;
              if (s0 === peg$FAILED) {
                s0 = peg$currPos;
                s1 = peg$parseBehaviorInvariantsSection();
                if (s1 !== peg$FAILED) {
                  peg$savedPos = s0;
                  s1 = peg$f63(s1);
                }
                s0 = s1;
                if (s0 === peg$FAILED) {
                  s0 = peg$currPos;
                  s1 = peg$parseTemporalSection();
                  if (s1 !== peg$FAILED) {
                    peg$savedPos = s0;
                    s1 = peg$f64(s1);
                  }
                  s0 = s1;
                  if (s0 === peg$FAILED) {
                    s0 = peg$currPos;
                    s1 = peg$parseSecuritySection();
                    if (s1 !== peg$FAILED) {
                      peg$savedPos = s0;
                      s1 = peg$f65(s1);
                    }
                    s0 = s1;
                    if (s0 === peg$FAILED) {
                      s0 = peg$currPos;
                      s1 = peg$parseComplianceSection();
                      if (s1 !== peg$FAILED) {
                        peg$savedPos = s0;
                        s1 = peg$f66(s1);
                      }
                      s0 = s1;
                      if (s0 === peg$FAILED) {
                        s0 = peg$currPos;
                        s1 = peg$parseComment();
                        if (s1 !== peg$FAILED) {
                          peg$parse_();
                          peg$savedPos = s0;
                          s0 = peg$f67();
                        } else {
                          peg$currPos = s0;
                          s0 = peg$FAILED;
                        }
                      }
                    }
                  }
                }
              }
            }
          }
        }
      }
    }
    return s0;
  }
  function peg$parseDescriptionSection() {
    var s0, s1, s3, s5;
    s0 = peg$currPos;
    if (input.substr(peg$currPos, 11) === peg$c36) {
      s1 = peg$c36;
      peg$currPos += 11;
    } else {
      s1 = peg$FAILED;
      if (peg$silentFails === 0) {
        peg$fail(peg$e36);
      }
    }
    if (s1 !== peg$FAILED) {
      peg$parse_();
      if (input.charCodeAt(peg$currPos) === 58) {
        s3 = peg$c4;
        peg$currPos++;
      } else {
        s3 = peg$FAILED;
        if (peg$silentFails === 0) {
          peg$fail(peg$e4);
        }
      }
      if (s3 !== peg$FAILED) {
        peg$parse_();
        s5 = peg$parseStringLit();
        if (s5 !== peg$FAILED) {
          peg$parse_();
          peg$savedPos = s0;
          s0 = peg$f68(s5);
        } else {
          peg$currPos = s0;
          s0 = peg$FAILED;
        }
      } else {
        peg$currPos = s0;
        s0 = peg$FAILED;
      }
    } else {
      peg$currPos = s0;
      s0 = peg$FAILED;
    }
    return s0;
  }
  function peg$parseActorsSection() {
    var s0, s1, s3, s5, s6, s7;
    s0 = peg$currPos;
    if (input.substr(peg$currPos, 6) === peg$c37) {
      s1 = peg$c37;
      peg$currPos += 6;
    } else {
      s1 = peg$FAILED;
      if (peg$silentFails === 0) {
        peg$fail(peg$e37);
      }
    }
    if (s1 !== peg$FAILED) {
      peg$parse_();
      if (input.charCodeAt(peg$currPos) === 123) {
        s3 = peg$c1;
        peg$currPos++;
      } else {
        s3 = peg$FAILED;
        if (peg$silentFails === 0) {
          peg$fail(peg$e1);
        }
      }
      if (s3 !== peg$FAILED) {
        peg$parse_();
        s5 = [];
        s6 = peg$parseActorDecl();
        while (s6 !== peg$FAILED) {
          s5.push(s6);
          s6 = peg$parseActorDecl();
        }
        s6 = peg$parse_();
        if (input.charCodeAt(peg$currPos) === 125) {
          s7 = peg$c2;
          peg$currPos++;
        } else {
          s7 = peg$FAILED;
          if (peg$silentFails === 0) {
            peg$fail(peg$e2);
          }
        }
        if (s7 !== peg$FAILED) {
          peg$parse_();
          peg$savedPos = s0;
          s0 = peg$f69(s5);
        } else {
          peg$currPos = s0;
          s0 = peg$FAILED;
        }
      } else {
        peg$currPos = s0;
        s0 = peg$FAILED;
      }
    } else {
      peg$currPos = s0;
      s0 = peg$FAILED;
    }
    return s0;
  }
  function peg$parseActorDecl() {
    var s0, s1, s3, s5, s7;
    s0 = peg$currPos;
    s1 = peg$parseIdentifier();
    if (s1 !== peg$FAILED) {
      peg$parse_();
      if (input.charCodeAt(peg$currPos) === 123) {
        s3 = peg$c1;
        peg$currPos++;
      } else {
        s3 = peg$FAILED;
        if (peg$silentFails === 0) {
          peg$fail(peg$e1);
        }
      }
      if (s3 !== peg$FAILED) {
        peg$parse_();
        s5 = peg$parseActorConstraintList();
        if (s5 !== peg$FAILED) {
          peg$parse_();
          if (input.charCodeAt(peg$currPos) === 125) {
            s7 = peg$c2;
            peg$currPos++;
          } else {
            s7 = peg$FAILED;
            if (peg$silentFails === 0) {
              peg$fail(peg$e2);
            }
          }
          if (s7 !== peg$FAILED) {
            peg$parse_();
            peg$savedPos = s0;
            s0 = peg$f70(s1, s5);
          } else {
            peg$currPos = s0;
            s0 = peg$FAILED;
          }
        } else {
          peg$currPos = s0;
          s0 = peg$FAILED;
        }
      } else {
        peg$currPos = s0;
        s0 = peg$FAILED;
      }
    } else {
      peg$currPos = s0;
      s0 = peg$FAILED;
    }
    return s0;
  }
  function peg$parseActorConstraintList() {
    var s0, s1, s2, s3, s4, s5;
    s0 = peg$currPos;
    s1 = peg$parseActorConstraint();
    if (s1 !== peg$FAILED) {
      s2 = [];
      s3 = peg$currPos;
      s4 = peg$parse_();
      s5 = peg$parseActorConstraint();
      if (s5 !== peg$FAILED) {
        s4 = [s4, s5];
        s3 = s4;
      } else {
        peg$currPos = s3;
        s3 = peg$FAILED;
      }
      while (s3 !== peg$FAILED) {
        s2.push(s3);
        s3 = peg$currPos;
        s4 = peg$parse_();
        s5 = peg$parseActorConstraint();
        if (s5 !== peg$FAILED) {
          s4 = [s4, s5];
          s3 = s4;
        } else {
          peg$currPos = s3;
          s3 = peg$FAILED;
        }
      }
      peg$savedPos = s0;
      s0 = peg$f71(s1, s2);
    } else {
      peg$currPos = s0;
      s0 = peg$FAILED;
    }
    if (s0 === peg$FAILED) {
      s0 = peg$currPos;
      s1 = peg$parse_();
      peg$savedPos = s0;
      s1 = peg$f72();
      s0 = s1;
    }
    return s0;
  }
  function peg$parseActorConstraint() {
    var s0, s1, s3, s5;
    s0 = peg$currPos;
    if (input.substr(peg$currPos, 4) === peg$c38) {
      s1 = peg$c38;
      peg$currPos += 4;
    } else {
      s1 = peg$FAILED;
      if (peg$silentFails === 0) {
        peg$fail(peg$e38);
      }
    }
    if (s1 !== peg$FAILED) {
      peg$parse_();
      if (input.charCodeAt(peg$currPos) === 58) {
        s3 = peg$c4;
        peg$currPos++;
      } else {
        s3 = peg$FAILED;
        if (peg$silentFails === 0) {
          peg$fail(peg$e4);
        }
      }
      if (s3 !== peg$FAILED) {
        peg$parse_();
        s5 = peg$parseOrExpr();
        if (s5 !== peg$FAILED) {
          peg$parse_();
          peg$savedPos = s0;
          s0 = peg$f73(s5);
        } else {
          peg$currPos = s0;
          s0 = peg$FAILED;
        }
      } else {
        peg$currPos = s0;
        s0 = peg$FAILED;
      }
    } else {
      peg$currPos = s0;
      s0 = peg$FAILED;
    }
    if (s0 === peg$FAILED) {
      s0 = peg$currPos;
      s1 = peg$parseOrExpr();
      if (s1 !== peg$FAILED) {
        peg$parse_();
        peg$savedPos = s0;
        s0 = peg$f74(s1);
      } else {
        peg$currPos = s0;
        s0 = peg$FAILED;
      }
    }
    return s0;
  }
  function peg$parseInputSection() {
    var s0, s1, s3, s5, s7;
    s0 = peg$currPos;
    if (input.substr(peg$currPos, 5) === peg$c39) {
      s1 = peg$c39;
      peg$currPos += 5;
    } else {
      s1 = peg$FAILED;
      if (peg$silentFails === 0) {
        peg$fail(peg$e39);
      }
    }
    if (s1 === peg$FAILED) {
      if (input.substr(peg$currPos, 2) === peg$c40) {
        s1 = peg$c40;
        peg$currPos += 2;
      } else {
        s1 = peg$FAILED;
        if (peg$silentFails === 0) {
          peg$fail(peg$e40);
        }
      }
    }
    if (s1 !== peg$FAILED) {
      peg$parse_();
      if (input.charCodeAt(peg$currPos) === 123) {
        s3 = peg$c1;
        peg$currPos++;
      } else {
        s3 = peg$FAILED;
        if (peg$silentFails === 0) {
          peg$fail(peg$e1);
        }
      }
      if (s3 !== peg$FAILED) {
        peg$parse_();
        s5 = peg$parseFieldList();
        if (s5 !== peg$FAILED) {
          peg$parse_();
          if (input.charCodeAt(peg$currPos) === 125) {
            s7 = peg$c2;
            peg$currPos++;
          } else {
            s7 = peg$FAILED;
            if (peg$silentFails === 0) {
              peg$fail(peg$e2);
            }
          }
          if (s7 !== peg$FAILED) {
            peg$parse_();
            peg$savedPos = s0;
            s0 = peg$f75(s5);
          } else {
            peg$currPos = s0;
            s0 = peg$FAILED;
          }
        } else {
          peg$currPos = s0;
          s0 = peg$FAILED;
        }
      } else {
        peg$currPos = s0;
        s0 = peg$FAILED;
      }
    } else {
      peg$currPos = s0;
      s0 = peg$FAILED;
    }
    return s0;
  }
  function peg$parseOutputSection() {
    var s0, s1, s3, s5, s6, s7;
    s0 = peg$currPos;
    if (input.substr(peg$currPos, 6) === peg$c41) {
      s1 = peg$c41;
      peg$currPos += 6;
    } else {
      s1 = peg$FAILED;
      if (peg$silentFails === 0) {
        peg$fail(peg$e41);
      }
    }
    if (s1 === peg$FAILED) {
      if (input.substr(peg$currPos, 3) === peg$c42) {
        s1 = peg$c42;
        peg$currPos += 3;
      } else {
        s1 = peg$FAILED;
        if (peg$silentFails === 0) {
          peg$fail(peg$e42);
        }
      }
    }
    if (s1 !== peg$FAILED) {
      peg$parse_();
      if (input.charCodeAt(peg$currPos) === 123) {
        s3 = peg$c1;
        peg$currPos++;
      } else {
        s3 = peg$FAILED;
        if (peg$silentFails === 0) {
          peg$fail(peg$e1);
        }
      }
      if (s3 !== peg$FAILED) {
        peg$parse_();
        s5 = [];
        s6 = peg$parseOutputMember();
        while (s6 !== peg$FAILED) {
          s5.push(s6);
          s6 = peg$parseOutputMember();
        }
        s6 = peg$parse_();
        if (input.charCodeAt(peg$currPos) === 125) {
          s7 = peg$c2;
          peg$currPos++;
        } else {
          s7 = peg$FAILED;
          if (peg$silentFails === 0) {
            peg$fail(peg$e2);
          }
        }
        if (s7 !== peg$FAILED) {
          peg$parse_();
          peg$savedPos = s0;
          s0 = peg$f76(s5);
        } else {
          peg$currPos = s0;
          s0 = peg$FAILED;
        }
      } else {
        peg$currPos = s0;
        s0 = peg$FAILED;
      }
    } else {
      peg$currPos = s0;
      s0 = peg$FAILED;
    }
    return s0;
  }
  function peg$parseOutputMember() {
    var s0, s1, s3, s5, s6, s7;
    s0 = peg$currPos;
    if (input.substr(peg$currPos, 7) === peg$c43) {
      s1 = peg$c43;
      peg$currPos += 7;
    } else {
      s1 = peg$FAILED;
      if (peg$silentFails === 0) {
        peg$fail(peg$e43);
      }
    }
    if (s1 !== peg$FAILED) {
      peg$parse_();
      if (input.charCodeAt(peg$currPos) === 58) {
        s3 = peg$c4;
        peg$currPos++;
      } else {
        s3 = peg$FAILED;
        if (peg$silentFails === 0) {
          peg$fail(peg$e4);
        }
      }
      if (s3 !== peg$FAILED) {
        peg$parse_();
        s5 = peg$parseUnionTypeDef();
        if (s5 !== peg$FAILED) {
          s6 = peg$parse_();
          peg$savedPos = s0;
          s0 = peg$f77(s5);
        } else {
          peg$currPos = s0;
          s0 = peg$FAILED;
        }
      } else {
        peg$currPos = s0;
        s0 = peg$FAILED;
      }
    } else {
      peg$currPos = s0;
      s0 = peg$FAILED;
    }
    if (s0 === peg$FAILED) {
      s0 = peg$currPos;
      if (input.substr(peg$currPos, 6) === peg$c44) {
        s1 = peg$c44;
        peg$currPos += 6;
      } else {
        s1 = peg$FAILED;
        if (peg$silentFails === 0) {
          peg$fail(peg$e44);
        }
      }
      if (s1 !== peg$FAILED) {
        peg$parse_();
        if (input.charCodeAt(peg$currPos) === 123) {
          s3 = peg$c1;
          peg$currPos++;
        } else {
          s3 = peg$FAILED;
          if (peg$silentFails === 0) {
            peg$fail(peg$e1);
          }
        }
        if (s3 !== peg$FAILED) {
          peg$parse_();
          s5 = [];
          s6 = peg$parseErrorDecl();
          while (s6 !== peg$FAILED) {
            s5.push(s6);
            s6 = peg$parseErrorDecl();
          }
          s6 = peg$parse_();
          if (input.charCodeAt(peg$currPos) === 125) {
            s7 = peg$c2;
            peg$currPos++;
          } else {
            s7 = peg$FAILED;
            if (peg$silentFails === 0) {
              peg$fail(peg$e2);
            }
          }
          if (s7 !== peg$FAILED) {
            peg$parse_();
            peg$savedPos = s0;
            s0 = peg$f78(s5);
          } else {
            peg$currPos = s0;
            s0 = peg$FAILED;
          }
        } else {
          peg$currPos = s0;
          s0 = peg$FAILED;
        }
      } else {
        peg$currPos = s0;
        s0 = peg$FAILED;
      }
      if (s0 === peg$FAILED) {
        s0 = peg$currPos;
        s1 = peg$parseFieldDecl();
        if (s1 !== peg$FAILED) {
          peg$savedPos = s0;
          s1 = peg$f79(s1);
        }
        s0 = s1;
      }
    }
    return s0;
  }
  function peg$parseErrorDecl() {
    var s0, s1, s3, s5, s6, s7;
    s0 = peg$currPos;
    s1 = peg$parseIdentifier();
    if (s1 !== peg$FAILED) {
      peg$parse_();
      if (input.charCodeAt(peg$currPos) === 123) {
        s3 = peg$c1;
        peg$currPos++;
      } else {
        s3 = peg$FAILED;
        if (peg$silentFails === 0) {
          peg$fail(peg$e1);
        }
      }
      if (s3 !== peg$FAILED) {
        peg$parse_();
        s5 = [];
        s6 = peg$parseErrorProp();
        while (s6 !== peg$FAILED) {
          s5.push(s6);
          s6 = peg$parseErrorProp();
        }
        s6 = peg$parse_();
        if (input.charCodeAt(peg$currPos) === 125) {
          s7 = peg$c2;
          peg$currPos++;
        } else {
          s7 = peg$FAILED;
          if (peg$silentFails === 0) {
            peg$fail(peg$e2);
          }
        }
        if (s7 !== peg$FAILED) {
          peg$parse_();
          peg$savedPos = s0;
          s0 = peg$f80(s1, s5);
        } else {
          peg$currPos = s0;
          s0 = peg$FAILED;
        }
      } else {
        peg$currPos = s0;
        s0 = peg$FAILED;
      }
    } else {
      peg$currPos = s0;
      s0 = peg$FAILED;
    }
    if (s0 === peg$FAILED) {
      s0 = peg$currPos;
      s1 = peg$parseIdentifier();
      if (s1 !== peg$FAILED) {
        peg$parse_();
        peg$savedPos = s0;
        s0 = peg$f81(s1);
      } else {
        peg$currPos = s0;
        s0 = peg$FAILED;
      }
    }
    return s0;
  }
  function peg$parseErrorProp() {
    var s0, s1, s3, s5;
    s0 = peg$currPos;
    if (input.substr(peg$currPos, 4) === peg$c45) {
      s1 = peg$c45;
      peg$currPos += 4;
    } else {
      s1 = peg$FAILED;
      if (peg$silentFails === 0) {
        peg$fail(peg$e45);
      }
    }
    if (s1 !== peg$FAILED) {
      peg$parse_();
      if (input.charCodeAt(peg$currPos) === 58) {
        s3 = peg$c4;
        peg$currPos++;
      } else {
        s3 = peg$FAILED;
        if (peg$silentFails === 0) {
          peg$fail(peg$e4);
        }
      }
      if (s3 !== peg$FAILED) {
        peg$parse_();
        s5 = peg$parseStringLit();
        if (s5 !== peg$FAILED) {
          peg$parse_();
          peg$savedPos = s0;
          s0 = peg$f82(s5);
        } else {
          peg$currPos = s0;
          s0 = peg$FAILED;
        }
      } else {
        peg$currPos = s0;
        s0 = peg$FAILED;
      }
    } else {
      peg$currPos = s0;
      s0 = peg$FAILED;
    }
    if (s0 === peg$FAILED) {
      s0 = peg$currPos;
      if (input.substr(peg$currPos, 9) === peg$c46) {
        s1 = peg$c46;
        peg$currPos += 9;
      } else {
        s1 = peg$FAILED;
        if (peg$silentFails === 0) {
          peg$fail(peg$e46);
        }
      }
      if (s1 !== peg$FAILED) {
        peg$parse_();
        if (input.charCodeAt(peg$currPos) === 58) {
          s3 = peg$c4;
          peg$currPos++;
        } else {
          s3 = peg$FAILED;
          if (peg$silentFails === 0) {
            peg$fail(peg$e4);
          }
        }
        if (s3 !== peg$FAILED) {
          peg$parse_();
          s5 = peg$parseBoolLit();
          if (s5 !== peg$FAILED) {
            peg$parse_();
            peg$savedPos = s0;
            s0 = peg$f83(s5);
          } else {
            peg$currPos = s0;
            s0 = peg$FAILED;
          }
        } else {
          peg$currPos = s0;
          s0 = peg$FAILED;
        }
      } else {
        peg$currPos = s0;
        s0 = peg$FAILED;
      }
      if (s0 === peg$FAILED) {
        s0 = peg$currPos;
        if (input.substr(peg$currPos, 11) === peg$c47) {
          s1 = peg$c47;
          peg$currPos += 11;
        } else {
          s1 = peg$FAILED;
          if (peg$silentFails === 0) {
            peg$fail(peg$e47);
          }
        }
        if (s1 !== peg$FAILED) {
          peg$parse_();
          if (input.charCodeAt(peg$currPos) === 58) {
            s3 = peg$c4;
            peg$currPos++;
          } else {
            s3 = peg$FAILED;
            if (peg$silentFails === 0) {
              peg$fail(peg$e4);
            }
          }
          if (s3 !== peg$FAILED) {
            peg$parse_();
            s5 = peg$parseOrExpr();
            if (s5 !== peg$FAILED) {
              peg$parse_();
              peg$savedPos = s0;
              s0 = peg$f84(s5);
            } else {
              peg$currPos = s0;
              s0 = peg$FAILED;
            }
          } else {
            peg$currPos = s0;
            s0 = peg$FAILED;
          }
        } else {
          peg$currPos = s0;
          s0 = peg$FAILED;
        }
        if (s0 === peg$FAILED) {
          s0 = peg$currPos;
          if (input.substr(peg$currPos, 7) === peg$c48) {
            s1 = peg$c48;
            peg$currPos += 7;
          } else {
            s1 = peg$FAILED;
            if (peg$silentFails === 0) {
              peg$fail(peg$e48);
            }
          }
          if (s1 !== peg$FAILED) {
            peg$parse_();
            if (input.charCodeAt(peg$currPos) === 58) {
              s3 = peg$c4;
              peg$currPos++;
            } else {
              s3 = peg$FAILED;
              if (peg$silentFails === 0) {
                peg$fail(peg$e4);
              }
            }
            if (s3 !== peg$FAILED) {
              peg$parse_();
              s5 = peg$parseUnionTypeDef();
              if (s5 !== peg$FAILED) {
                peg$parse_();
                peg$savedPos = s0;
                s0 = peg$f85(s5);
              } else {
                peg$currPos = s0;
                s0 = peg$FAILED;
              }
            } else {
              peg$currPos = s0;
              s0 = peg$FAILED;
            }
          } else {
            peg$currPos = s0;
            s0 = peg$FAILED;
          }
        }
      }
    }
    return s0;
  }
  function peg$parsePreconditionsSection() {
    var s0, s1, s3, s5, s7;
    s0 = peg$currPos;
    if (input.substr(peg$currPos, 13) === peg$c49) {
      s1 = peg$c49;
      peg$currPos += 13;
    } else {
      s1 = peg$FAILED;
      if (peg$silentFails === 0) {
        peg$fail(peg$e49);
      }
    }
    if (s1 === peg$FAILED) {
      if (input.substr(peg$currPos, 3) === peg$c50) {
        s1 = peg$c50;
        peg$currPos += 3;
      } else {
        s1 = peg$FAILED;
        if (peg$silentFails === 0) {
          peg$fail(peg$e50);
        }
      }
    }
    if (s1 !== peg$FAILED) {
      peg$parse_();
      if (input.charCodeAt(peg$currPos) === 123) {
        s3 = peg$c1;
        peg$currPos++;
      } else {
        s3 = peg$FAILED;
        if (peg$silentFails === 0) {
          peg$fail(peg$e1);
        }
      }
      if (s3 !== peg$FAILED) {
        peg$parse_();
        s5 = peg$parseExpressionList();
        if (s5 !== peg$FAILED) {
          peg$parse_();
          if (input.charCodeAt(peg$currPos) === 125) {
            s7 = peg$c2;
            peg$currPos++;
          } else {
            s7 = peg$FAILED;
            if (peg$silentFails === 0) {
              peg$fail(peg$e2);
            }
          }
          if (s7 !== peg$FAILED) {
            peg$parse_();
            peg$savedPos = s0;
            s0 = peg$f86(s5);
          } else {
            peg$currPos = s0;
            s0 = peg$FAILED;
          }
        } else {
          peg$currPos = s0;
          s0 = peg$FAILED;
        }
      } else {
        peg$currPos = s0;
        s0 = peg$FAILED;
      }
    } else {
      peg$currPos = s0;
      s0 = peg$FAILED;
    }
    return s0;
  }
  function peg$parsePostconditionsSection() {
    var s0, s1, s2, s3, s5, s7, s9;
    s0 = peg$currPos;
    if (input.substr(peg$currPos, 14) === peg$c51) {
      s1 = peg$c51;
      peg$currPos += 14;
    } else {
      s1 = peg$FAILED;
      if (peg$silentFails === 0) {
        peg$fail(peg$e51);
      }
    }
    if (s1 === peg$FAILED) {
      if (input.substr(peg$currPos, 4) === peg$c52) {
        s1 = peg$c52;
        peg$currPos += 4;
      } else {
        s1 = peg$FAILED;
        if (peg$silentFails === 0) {
          peg$fail(peg$e52);
        }
      }
    }
    if (s1 !== peg$FAILED) {
      s2 = peg$parse_();
      if (input.charCodeAt(peg$currPos) === 123) {
        s3 = peg$c1;
        peg$currPos++;
      } else {
        s3 = peg$FAILED;
        if (peg$silentFails === 0) {
          peg$fail(peg$e1);
        }
      }
      if (s3 !== peg$FAILED) {
        peg$parse_();
        s5 = peg$parsePostconditionBlockList();
        if (s5 !== peg$FAILED) {
          peg$parse_();
          if (input.charCodeAt(peg$currPos) === 125) {
            s7 = peg$c2;
            peg$currPos++;
          } else {
            s7 = peg$FAILED;
            if (peg$silentFails === 0) {
              peg$fail(peg$e2);
            }
          }
          if (s7 !== peg$FAILED) {
            peg$parse_();
            peg$savedPos = s0;
            s0 = peg$f87(s5);
          } else {
            peg$currPos = s0;
            s0 = peg$FAILED;
          }
        } else {
          peg$currPos = s0;
          s0 = peg$FAILED;
        }
      } else {
        peg$currPos = s0;
        s0 = peg$FAILED;
      }
    } else {
      peg$currPos = s0;
      s0 = peg$FAILED;
    }
    if (s0 === peg$FAILED) {
      s0 = peg$currPos;
      if (input.substr(peg$currPos, 4) === peg$c52) {
        s1 = peg$c52;
        peg$currPos += 4;
      } else {
        s1 = peg$FAILED;
        if (peg$silentFails === 0) {
          peg$fail(peg$e52);
        }
      }
      if (s1 !== peg$FAILED) {
        s2 = peg$parse__();
        if (s2 !== peg$FAILED) {
          s3 = peg$parsePostconditionCondition();
          if (s3 !== peg$FAILED) {
            peg$parse_();
            if (input.charCodeAt(peg$currPos) === 123) {
              s5 = peg$c1;
              peg$currPos++;
            } else {
              s5 = peg$FAILED;
              if (peg$silentFails === 0) {
                peg$fail(peg$e1);
              }
            }
            if (s5 !== peg$FAILED) {
              peg$parse_();
              s7 = peg$parseExpressionList();
              if (s7 !== peg$FAILED) {
                peg$parse_();
                if (input.charCodeAt(peg$currPos) === 125) {
                  s9 = peg$c2;
                  peg$currPos++;
                } else {
                  s9 = peg$FAILED;
                  if (peg$silentFails === 0) {
                    peg$fail(peg$e2);
                  }
                }
                if (s9 !== peg$FAILED) {
                  peg$parse_();
                  peg$savedPos = s0;
                  s0 = peg$f88(s3, s7);
                } else {
                  peg$currPos = s0;
                  s0 = peg$FAILED;
                }
              } else {
                peg$currPos = s0;
                s0 = peg$FAILED;
              }
            } else {
              peg$currPos = s0;
              s0 = peg$FAILED;
            }
          } else {
            peg$currPos = s0;
            s0 = peg$FAILED;
          }
        } else {
          peg$currPos = s0;
          s0 = peg$FAILED;
        }
      } else {
        peg$currPos = s0;
        s0 = peg$FAILED;
      }
    }
    return s0;
  }
  function peg$parsePostconditionBlockList() {
    var s0, s1, s2, s3, s4, s5;
    s0 = peg$currPos;
    s1 = peg$parsePostconditionEntry();
    if (s1 !== peg$FAILED) {
      s2 = [];
      s3 = peg$currPos;
      s4 = peg$parse_();
      s5 = peg$parsePostconditionEntry();
      if (s5 !== peg$FAILED) {
        s4 = [s4, s5];
        s3 = s4;
      } else {
        peg$currPos = s3;
        s3 = peg$FAILED;
      }
      while (s3 !== peg$FAILED) {
        s2.push(s3);
        s3 = peg$currPos;
        s4 = peg$parse_();
        s5 = peg$parsePostconditionEntry();
        if (s5 !== peg$FAILED) {
          s4 = [s4, s5];
          s3 = s4;
        } else {
          peg$currPos = s3;
          s3 = peg$FAILED;
        }
      }
      peg$savedPos = s0;
      s0 = peg$f89(s1, s2);
    } else {
      peg$currPos = s0;
      s0 = peg$FAILED;
    }
    return s0;
  }
  function peg$parsePostconditionEntry() {
    var s0, s1, s2, s3, s4, s5, s6, s7, s8, s9;
    s0 = peg$currPos;
    s1 = peg$parsePostconditionCondition();
    if (s1 !== peg$FAILED) {
      s2 = peg$parse_();
      s3 = peg$currPos;
      if (input.substr(peg$currPos, 7) === peg$c53) {
        s4 = peg$c53;
        peg$currPos += 7;
      } else {
        s4 = peg$FAILED;
        if (peg$silentFails === 0) {
          peg$fail(peg$e53);
        }
      }
      if (s4 !== peg$FAILED) {
        s5 = peg$parse_();
        s4 = [s4, s5];
        s3 = s4;
      } else {
        peg$currPos = s3;
        s3 = peg$FAILED;
      }
      if (s3 === peg$FAILED) {
        s3 = null;
      }
      if (input.charCodeAt(peg$currPos) === 123) {
        s4 = peg$c1;
        peg$currPos++;
      } else {
        s4 = peg$FAILED;
        if (peg$silentFails === 0) {
          peg$fail(peg$e1);
        }
      }
      if (s4 !== peg$FAILED) {
        s5 = peg$parse_();
        s6 = peg$parseExpressionList();
        if (s6 !== peg$FAILED) {
          s7 = peg$parse_();
          if (input.charCodeAt(peg$currPos) === 125) {
            s8 = peg$c2;
            peg$currPos++;
          } else {
            s8 = peg$FAILED;
            if (peg$silentFails === 0) {
              peg$fail(peg$e2);
            }
          }
          if (s8 !== peg$FAILED) {
            s9 = peg$parse_();
            peg$savedPos = s0;
            s0 = peg$f90(s1, s6);
          } else {
            peg$currPos = s0;
            s0 = peg$FAILED;
          }
        } else {
          peg$currPos = s0;
          s0 = peg$FAILED;
        }
      } else {
        peg$currPos = s0;
        s0 = peg$FAILED;
      }
    } else {
      peg$currPos = s0;
      s0 = peg$FAILED;
    }
    if (s0 === peg$FAILED) {
      s0 = peg$currPos;
      s1 = peg$parsePostconditionCondition();
      if (s1 !== peg$FAILED) {
        s2 = peg$parse__();
        if (s2 !== peg$FAILED) {
          if (input.substr(peg$currPos, 7) === peg$c53) {
            s3 = peg$c53;
            peg$currPos += 7;
          } else {
            s3 = peg$FAILED;
            if (peg$silentFails === 0) {
              peg$fail(peg$e53);
            }
          }
          if (s3 !== peg$FAILED) {
            s4 = peg$parse_();
            if (input.charCodeAt(peg$currPos) === 123) {
              s5 = peg$c1;
              peg$currPos++;
            } else {
              s5 = peg$FAILED;
              if (peg$silentFails === 0) {
                peg$fail(peg$e1);
              }
            }
            if (s5 !== peg$FAILED) {
              s6 = peg$parse_();
              s7 = peg$parseExpressionList();
              if (s7 !== peg$FAILED) {
                s8 = peg$parse_();
                if (input.charCodeAt(peg$currPos) === 125) {
                  s9 = peg$c2;
                  peg$currPos++;
                } else {
                  s9 = peg$FAILED;
                  if (peg$silentFails === 0) {
                    peg$fail(peg$e2);
                  }
                }
                if (s9 !== peg$FAILED) {
                  peg$parse_();
                  peg$savedPos = s0;
                  s0 = peg$f91(s1, s7);
                } else {
                  peg$currPos = s0;
                  s0 = peg$FAILED;
                }
              } else {
                peg$currPos = s0;
                s0 = peg$FAILED;
              }
            } else {
              peg$currPos = s0;
              s0 = peg$FAILED;
            }
          } else {
            peg$currPos = s0;
            s0 = peg$FAILED;
          }
        } else {
          peg$currPos = s0;
          s0 = peg$FAILED;
        }
      } else {
        peg$currPos = s0;
        s0 = peg$FAILED;
      }
    }
    return s0;
  }
  function peg$parsePostconditionCondition() {
    var s0, s1;
    s0 = peg$currPos;
    if (input.substr(peg$currPos, 7) === peg$c43) {
      s1 = peg$c43;
      peg$currPos += 7;
    } else {
      s1 = peg$FAILED;
      if (peg$silentFails === 0) {
        peg$fail(peg$e43);
      }
    }
    if (s1 !== peg$FAILED) {
      peg$savedPos = s0;
      s1 = peg$f92();
    }
    s0 = s1;
    if (s0 === peg$FAILED) {
      s0 = peg$currPos;
      if (input.substr(peg$currPos, 9) === peg$c54) {
        s1 = peg$c54;
        peg$currPos += 9;
      } else {
        s1 = peg$FAILED;
        if (peg$silentFails === 0) {
          peg$fail(peg$e54);
        }
      }
      if (s1 !== peg$FAILED) {
        peg$savedPos = s0;
        s1 = peg$f93();
      }
      s0 = s1;
      if (s0 === peg$FAILED) {
        s0 = peg$currPos;
        s1 = peg$parseIdentifier();
        if (s1 !== peg$FAILED) {
          peg$savedPos = s0;
          s1 = peg$f94(s1);
        }
        s0 = s1;
      }
    }
    return s0;
  }
  function peg$parseBehaviorInvariantsSection() {
    var s0, s1, s3, s5, s7;
    s0 = peg$currPos;
    if (input.substr(peg$currPos, 10) === peg$c32) {
      s1 = peg$c32;
      peg$currPos += 10;
    } else {
      s1 = peg$FAILED;
      if (peg$silentFails === 0) {
        peg$fail(peg$e32);
      }
    }
    if (s1 !== peg$FAILED) {
      peg$parse_();
      if (input.charCodeAt(peg$currPos) === 123) {
        s3 = peg$c1;
        peg$currPos++;
      } else {
        s3 = peg$FAILED;
        if (peg$silentFails === 0) {
          peg$fail(peg$e1);
        }
      }
      if (s3 !== peg$FAILED) {
        peg$parse_();
        s5 = peg$parseExpressionList();
        if (s5 !== peg$FAILED) {
          peg$parse_();
          if (input.charCodeAt(peg$currPos) === 125) {
            s7 = peg$c2;
            peg$currPos++;
          } else {
            s7 = peg$FAILED;
            if (peg$silentFails === 0) {
              peg$fail(peg$e2);
            }
          }
          if (s7 !== peg$FAILED) {
            peg$parse_();
            peg$savedPos = s0;
            s0 = peg$f95(s5);
          } else {
            peg$currPos = s0;
            s0 = peg$FAILED;
          }
        } else {
          peg$currPos = s0;
          s0 = peg$FAILED;
        }
      } else {
        peg$currPos = s0;
        s0 = peg$FAILED;
      }
    } else {
      peg$currPos = s0;
      s0 = peg$FAILED;
    }
    return s0;
  }
  function peg$parseTemporalSection() {
    var s0, s1, s3, s5, s6, s7;
    s0 = peg$currPos;
    if (input.substr(peg$currPos, 8) === peg$c55) {
      s1 = peg$c55;
      peg$currPos += 8;
    } else {
      s1 = peg$FAILED;
      if (peg$silentFails === 0) {
        peg$fail(peg$e55);
      }
    }
    if (s1 !== peg$FAILED) {
      peg$parse_();
      if (input.charCodeAt(peg$currPos) === 123) {
        s3 = peg$c1;
        peg$currPos++;
      } else {
        s3 = peg$FAILED;
        if (peg$silentFails === 0) {
          peg$fail(peg$e1);
        }
      }
      if (s3 !== peg$FAILED) {
        peg$parse_();
        s5 = [];
        s6 = peg$parseTemporalSpecItem();
        while (s6 !== peg$FAILED) {
          s5.push(s6);
          s6 = peg$parseTemporalSpecItem();
        }
        s6 = peg$parse_();
        if (input.charCodeAt(peg$currPos) === 125) {
          s7 = peg$c2;
          peg$currPos++;
        } else {
          s7 = peg$FAILED;
          if (peg$silentFails === 0) {
            peg$fail(peg$e2);
          }
        }
        if (s7 !== peg$FAILED) {
          peg$parse_();
          peg$savedPos = s0;
          s0 = peg$f96(s5);
        } else {
          peg$currPos = s0;
          s0 = peg$FAILED;
        }
      } else {
        peg$currPos = s0;
        s0 = peg$FAILED;
      }
    } else {
      peg$currPos = s0;
      s0 = peg$FAILED;
    }
    return s0;
  }
  function peg$parseTemporalSpecItem() {
    var s0, s1, s2, s3, s4, s5, s6, s7, s8, s9, s10, s11, s12, s13, s14, s15;
    s0 = peg$currPos;
    s1 = peg$parseTemporalOp();
    if (s1 !== peg$FAILED) {
      s2 = peg$parse__();
      if (s2 !== peg$FAILED) {
        s3 = peg$parseOrExpr();
        if (s3 !== peg$FAILED) {
          s4 = peg$parse__();
          if (s4 !== peg$FAILED) {
            if (input.substr(peg$currPos, 6) === peg$c56) {
              s5 = peg$c56;
              peg$currPos += 6;
            } else {
              s5 = peg$FAILED;
              if (peg$silentFails === 0) {
                peg$fail(peg$e56);
              }
            }
            if (s5 !== peg$FAILED) {
              s6 = peg$parse__();
              if (s6 !== peg$FAILED) {
                s7 = peg$parseDurationLit();
                if (s7 !== peg$FAILED) {
                  s8 = peg$parse_();
                  s9 = peg$currPos;
                  if (input.charCodeAt(peg$currPos) === 40) {
                    s10 = peg$c30;
                    peg$currPos++;
                  } else {
                    s10 = peg$FAILED;
                    if (peg$silentFails === 0) {
                      peg$fail(peg$e30);
                    }
                  }
                  if (s10 !== peg$FAILED) {
                    s11 = peg$parse_();
                    if (input.charCodeAt(peg$currPos) === 112) {
                      s12 = peg$c57;
                      peg$currPos++;
                    } else {
                      s12 = peg$FAILED;
                      if (peg$silentFails === 0) {
                        peg$fail(peg$e57);
                      }
                    }
                    if (s12 !== peg$FAILED) {
                      s13 = [];
                      s14 = input.charAt(peg$currPos);
                      if (peg$r0.test(s14)) {
                        peg$currPos++;
                      } else {
                        s14 = peg$FAILED;
                        if (peg$silentFails === 0) {
                          peg$fail(peg$e58);
                        }
                      }
                      if (s14 !== peg$FAILED) {
                        while (s14 !== peg$FAILED) {
                          s13.push(s14);
                          s14 = input.charAt(peg$currPos);
                          if (peg$r0.test(s14)) {
                            peg$currPos++;
                          } else {
                            s14 = peg$FAILED;
                            if (peg$silentFails === 0) {
                              peg$fail(peg$e58);
                            }
                          }
                        }
                      } else {
                        s13 = peg$FAILED;
                      }
                      if (s13 !== peg$FAILED) {
                        s14 = peg$parse_();
                        if (input.charCodeAt(peg$currPos) === 41) {
                          s15 = peg$c31;
                          peg$currPos++;
                        } else {
                          s15 = peg$FAILED;
                          if (peg$silentFails === 0) {
                            peg$fail(peg$e31);
                          }
                        }
                        if (s15 !== peg$FAILED) {
                          s10 = [s10, s11, s12, s13, s14, s15];
                          s9 = s10;
                        } else {
                          peg$currPos = s9;
                          s9 = peg$FAILED;
                        }
                      } else {
                        peg$currPos = s9;
                        s9 = peg$FAILED;
                      }
                    } else {
                      peg$currPos = s9;
                      s9 = peg$FAILED;
                    }
                  } else {
                    peg$currPos = s9;
                    s9 = peg$FAILED;
                  }
                  if (s9 === peg$FAILED) {
                    s9 = null;
                  }
                  s10 = peg$parse_();
                  peg$savedPos = s0;
                  s0 = peg$f97(s1, s3, s7, s9);
                } else {
                  peg$currPos = s0;
                  s0 = peg$FAILED;
                }
              } else {
                peg$currPos = s0;
                s0 = peg$FAILED;
              }
            } else {
              peg$currPos = s0;
              s0 = peg$FAILED;
            }
          } else {
            peg$currPos = s0;
            s0 = peg$FAILED;
          }
        } else {
          peg$currPos = s0;
          s0 = peg$FAILED;
        }
      } else {
        peg$currPos = s0;
        s0 = peg$FAILED;
      }
    } else {
      peg$currPos = s0;
      s0 = peg$FAILED;
    }
    if (s0 === peg$FAILED) {
      s0 = peg$currPos;
      if (input.substr(peg$currPos, 6) === peg$c56) {
        s1 = peg$c56;
        peg$currPos += 6;
      } else {
        s1 = peg$FAILED;
        if (peg$silentFails === 0) {
          peg$fail(peg$e56);
        }
      }
      if (s1 !== peg$FAILED) {
        s2 = peg$parse__();
        if (s2 !== peg$FAILED) {
          s3 = peg$parseDurationLit();
          if (s3 !== peg$FAILED) {
            s4 = peg$parse_();
            s5 = peg$currPos;
            if (input.charCodeAt(peg$currPos) === 40) {
              s6 = peg$c30;
              peg$currPos++;
            } else {
              s6 = peg$FAILED;
              if (peg$silentFails === 0) {
                peg$fail(peg$e30);
              }
            }
            if (s6 !== peg$FAILED) {
              s7 = peg$parse_();
              if (input.charCodeAt(peg$currPos) === 112) {
                s8 = peg$c57;
                peg$currPos++;
              } else {
                s8 = peg$FAILED;
                if (peg$silentFails === 0) {
                  peg$fail(peg$e57);
                }
              }
              if (s8 !== peg$FAILED) {
                s9 = [];
                s10 = input.charAt(peg$currPos);
                if (peg$r0.test(s10)) {
                  peg$currPos++;
                } else {
                  s10 = peg$FAILED;
                  if (peg$silentFails === 0) {
                    peg$fail(peg$e58);
                  }
                }
                if (s10 !== peg$FAILED) {
                  while (s10 !== peg$FAILED) {
                    s9.push(s10);
                    s10 = input.charAt(peg$currPos);
                    if (peg$r0.test(s10)) {
                      peg$currPos++;
                    } else {
                      s10 = peg$FAILED;
                      if (peg$silentFails === 0) {
                        peg$fail(peg$e58);
                      }
                    }
                  }
                } else {
                  s9 = peg$FAILED;
                }
                if (s9 !== peg$FAILED) {
                  s10 = peg$parse_();
                  if (input.charCodeAt(peg$currPos) === 41) {
                    s11 = peg$c31;
                    peg$currPos++;
                  } else {
                    s11 = peg$FAILED;
                    if (peg$silentFails === 0) {
                      peg$fail(peg$e31);
                    }
                  }
                  if (s11 !== peg$FAILED) {
                    s6 = [s6, s7, s8, s9, s10, s11];
                    s5 = s6;
                  } else {
                    peg$currPos = s5;
                    s5 = peg$FAILED;
                  }
                } else {
                  peg$currPos = s5;
                  s5 = peg$FAILED;
                }
              } else {
                peg$currPos = s5;
                s5 = peg$FAILED;
              }
            } else {
              peg$currPos = s5;
              s5 = peg$FAILED;
            }
            if (s5 === peg$FAILED) {
              s5 = null;
            }
            s6 = peg$parse_();
            if (input.charCodeAt(peg$currPos) === 58) {
              s7 = peg$c4;
              peg$currPos++;
            } else {
              s7 = peg$FAILED;
              if (peg$silentFails === 0) {
                peg$fail(peg$e4);
              }
            }
            if (s7 !== peg$FAILED) {
              s8 = peg$parse_();
              s9 = peg$parseOrExpr();
              if (s9 !== peg$FAILED) {
                s10 = peg$parse_();
                peg$savedPos = s0;
                s0 = peg$f98(s3, s5, s9);
              } else {
                peg$currPos = s0;
                s0 = peg$FAILED;
              }
            } else {
              peg$currPos = s0;
              s0 = peg$FAILED;
            }
          } else {
            peg$currPos = s0;
            s0 = peg$FAILED;
          }
        } else {
          peg$currPos = s0;
          s0 = peg$FAILED;
        }
      } else {
        peg$currPos = s0;
        s0 = peg$FAILED;
      }
      if (s0 === peg$FAILED) {
        s0 = peg$currPos;
        s1 = peg$parseTemporalOp();
        if (s1 !== peg$FAILED) {
          s2 = peg$parse__();
          if (s2 !== peg$FAILED) {
            if (input.substr(peg$currPos, 6) === peg$c56) {
              s3 = peg$c56;
              peg$currPos += 6;
            } else {
              s3 = peg$FAILED;
              if (peg$silentFails === 0) {
                peg$fail(peg$e56);
              }
            }
            if (s3 !== peg$FAILED) {
              s4 = peg$parse__();
              if (s4 !== peg$FAILED) {
                s5 = peg$parseDurationLit();
                if (s5 !== peg$FAILED) {
                  s6 = peg$parse_();
                  if (input.charCodeAt(peg$currPos) === 58) {
                    s7 = peg$c4;
                    peg$currPos++;
                  } else {
                    s7 = peg$FAILED;
                    if (peg$silentFails === 0) {
                      peg$fail(peg$e4);
                    }
                  }
                  if (s7 !== peg$FAILED) {
                    s8 = peg$parse_();
                    s9 = peg$parseOrExpr();
                    if (s9 !== peg$FAILED) {
                      s10 = peg$parse_();
                      peg$savedPos = s0;
                      s0 = peg$f99(s1, s5, s9);
                    } else {
                      peg$currPos = s0;
                      s0 = peg$FAILED;
                    }
                  } else {
                    peg$currPos = s0;
                    s0 = peg$FAILED;
                  }
                } else {
                  peg$currPos = s0;
                  s0 = peg$FAILED;
                }
              } else {
                peg$currPos = s0;
                s0 = peg$FAILED;
              }
            } else {
              peg$currPos = s0;
              s0 = peg$FAILED;
            }
          } else {
            peg$currPos = s0;
            s0 = peg$FAILED;
          }
        } else {
          peg$currPos = s0;
          s0 = peg$FAILED;
        }
        if (s0 === peg$FAILED) {
          s0 = peg$currPos;
          if (input.substr(peg$currPos, 8) === peg$c58) {
            s1 = peg$c58;
            peg$currPos += 8;
          } else {
            s1 = peg$FAILED;
            if (peg$silentFails === 0) {
              peg$fail(peg$e59);
            }
          }
          if (s1 !== peg$FAILED) {
            s2 = peg$parse__();
            if (s2 !== peg$FAILED) {
              if (input.substr(peg$currPos, 6) === peg$c56) {
                s3 = peg$c56;
                peg$currPos += 6;
              } else {
                s3 = peg$FAILED;
                if (peg$silentFails === 0) {
                  peg$fail(peg$e56);
                }
              }
              if (s3 !== peg$FAILED) {
                s4 = peg$parse__();
                if (s4 !== peg$FAILED) {
                  s5 = peg$parseDurationLit();
                  if (s5 !== peg$FAILED) {
                    s6 = peg$parse_();
                    s7 = peg$currPos;
                    if (input.charCodeAt(peg$currPos) === 40) {
                      s8 = peg$c30;
                      peg$currPos++;
                    } else {
                      s8 = peg$FAILED;
                      if (peg$silentFails === 0) {
                        peg$fail(peg$e30);
                      }
                    }
                    if (s8 !== peg$FAILED) {
                      s9 = peg$parse_();
                      if (input.charCodeAt(peg$currPos) === 112) {
                        s10 = peg$c57;
                        peg$currPos++;
                      } else {
                        s10 = peg$FAILED;
                        if (peg$silentFails === 0) {
                          peg$fail(peg$e57);
                        }
                      }
                      if (s10 !== peg$FAILED) {
                        s11 = [];
                        s12 = input.charAt(peg$currPos);
                        if (peg$r0.test(s12)) {
                          peg$currPos++;
                        } else {
                          s12 = peg$FAILED;
                          if (peg$silentFails === 0) {
                            peg$fail(peg$e58);
                          }
                        }
                        if (s12 !== peg$FAILED) {
                          while (s12 !== peg$FAILED) {
                            s11.push(s12);
                            s12 = input.charAt(peg$currPos);
                            if (peg$r0.test(s12)) {
                              peg$currPos++;
                            } else {
                              s12 = peg$FAILED;
                              if (peg$silentFails === 0) {
                                peg$fail(peg$e58);
                              }
                            }
                          }
                        } else {
                          s11 = peg$FAILED;
                        }
                        if (s11 !== peg$FAILED) {
                          s12 = peg$parse_();
                          if (input.charCodeAt(peg$currPos) === 41) {
                            s13 = peg$c31;
                            peg$currPos++;
                          } else {
                            s13 = peg$FAILED;
                            if (peg$silentFails === 0) {
                              peg$fail(peg$e31);
                            }
                          }
                          if (s13 !== peg$FAILED) {
                            s8 = [s8, s9, s10, s11, s12, s13];
                            s7 = s8;
                          } else {
                            peg$currPos = s7;
                            s7 = peg$FAILED;
                          }
                        } else {
                          peg$currPos = s7;
                          s7 = peg$FAILED;
                        }
                      } else {
                        peg$currPos = s7;
                        s7 = peg$FAILED;
                      }
                    } else {
                      peg$currPos = s7;
                      s7 = peg$FAILED;
                    }
                    if (s7 === peg$FAILED) {
                      s7 = null;
                    }
                    s8 = peg$parse_();
                    peg$savedPos = s0;
                    s0 = peg$f100(s5, s7);
                  } else {
                    peg$currPos = s0;
                    s0 = peg$FAILED;
                  }
                } else {
                  peg$currPos = s0;
                  s0 = peg$FAILED;
                }
              } else {
                peg$currPos = s0;
                s0 = peg$FAILED;
              }
            } else {
              peg$currPos = s0;
              s0 = peg$FAILED;
            }
          } else {
            peg$currPos = s0;
            s0 = peg$FAILED;
          }
        }
      }
    }
    return s0;
  }
  function peg$parseTemporalOp() {
    var s0, s1;
    s0 = peg$currPos;
    if (input.substr(peg$currPos, 10) === peg$c59) {
      s1 = peg$c59;
      peg$currPos += 10;
    } else {
      s1 = peg$FAILED;
      if (peg$silentFails === 0) {
        peg$fail(peg$e60);
      }
    }
    if (s1 !== peg$FAILED) {
      peg$savedPos = s0;
      s1 = peg$f101();
    }
    s0 = s1;
    if (s0 === peg$FAILED) {
      s0 = peg$currPos;
      if (input.substr(peg$currPos, 6) === peg$c60) {
        s1 = peg$c60;
        peg$currPos += 6;
      } else {
        s1 = peg$FAILED;
        if (peg$silentFails === 0) {
          peg$fail(peg$e61);
        }
      }
      if (s1 !== peg$FAILED) {
        peg$savedPos = s0;
        s1 = peg$f102();
      }
      s0 = s1;
      if (s0 === peg$FAILED) {
        s0 = peg$currPos;
        if (input.substr(peg$currPos, 6) === peg$c56) {
          s1 = peg$c56;
          peg$currPos += 6;
        } else {
          s1 = peg$FAILED;
          if (peg$silentFails === 0) {
            peg$fail(peg$e56);
          }
        }
        if (s1 !== peg$FAILED) {
          peg$savedPos = s0;
          s1 = peg$f103();
        }
        s0 = s1;
        if (s0 === peg$FAILED) {
          s0 = peg$currPos;
          if (input.substr(peg$currPos, 5) === peg$c61) {
            s1 = peg$c61;
            peg$currPos += 5;
          } else {
            s1 = peg$FAILED;
            if (peg$silentFails === 0) {
              peg$fail(peg$e62);
            }
          }
          if (s1 !== peg$FAILED) {
            peg$savedPos = s0;
            s1 = peg$f104();
          }
          s0 = s1;
          if (s0 === peg$FAILED) {
            s0 = peg$currPos;
            if (input.substr(peg$currPos, 11) === peg$c62) {
              s1 = peg$c62;
              peg$currPos += 11;
            } else {
              s1 = peg$FAILED;
              if (peg$silentFails === 0) {
                peg$fail(peg$e63);
              }
            }
            if (s1 !== peg$FAILED) {
              peg$savedPos = s0;
              s1 = peg$f105();
            }
            s0 = s1;
          }
        }
      }
    }
    return s0;
  }
  function peg$parseSecuritySection() {
    var s0, s1, s3, s5, s6, s7;
    s0 = peg$currPos;
    if (input.substr(peg$currPos, 8) === peg$c63) {
      s1 = peg$c63;
      peg$currPos += 8;
    } else {
      s1 = peg$FAILED;
      if (peg$silentFails === 0) {
        peg$fail(peg$e64);
      }
    }
    if (s1 !== peg$FAILED) {
      peg$parse_();
      if (input.charCodeAt(peg$currPos) === 123) {
        s3 = peg$c1;
        peg$currPos++;
      } else {
        s3 = peg$FAILED;
        if (peg$silentFails === 0) {
          peg$fail(peg$e1);
        }
      }
      if (s3 !== peg$FAILED) {
        peg$parse_();
        s5 = [];
        s6 = peg$parseSecuritySpecItem();
        while (s6 !== peg$FAILED) {
          s5.push(s6);
          s6 = peg$parseSecuritySpecItem();
        }
        s6 = peg$parse_();
        if (input.charCodeAt(peg$currPos) === 125) {
          s7 = peg$c2;
          peg$currPos++;
        } else {
          s7 = peg$FAILED;
          if (peg$silentFails === 0) {
            peg$fail(peg$e2);
          }
        }
        if (s7 !== peg$FAILED) {
          peg$parse_();
          peg$savedPos = s0;
          s0 = peg$f106(s5);
        } else {
          peg$currPos = s0;
          s0 = peg$FAILED;
        }
      } else {
        peg$currPos = s0;
        s0 = peg$FAILED;
      }
    } else {
      peg$currPos = s0;
      s0 = peg$FAILED;
    }
    return s0;
  }
  function peg$parseSecuritySpecItem() {
    var s0, s1, s2, s3, s4, s5, s6, s7;
    s0 = peg$currPos;
    if (input.substr(peg$currPos, 8) === peg$c64) {
      s1 = peg$c64;
      peg$currPos += 8;
    } else {
      s1 = peg$FAILED;
      if (peg$silentFails === 0) {
        peg$fail(peg$e65);
      }
    }
    if (s1 !== peg$FAILED) {
      s2 = peg$parse_();
      if (input.charCodeAt(peg$currPos) === 123) {
        s3 = peg$c1;
        peg$currPos++;
      } else {
        s3 = peg$FAILED;
        if (peg$silentFails === 0) {
          peg$fail(peg$e1);
        }
      }
      if (s3 !== peg$FAILED) {
        s4 = peg$parse_();
        s5 = [];
        s6 = peg$parseApprovalPolicyItem();
        while (s6 !== peg$FAILED) {
          s5.push(s6);
          s6 = peg$parseApprovalPolicyItem();
        }
        s6 = peg$parse_();
        if (input.charCodeAt(peg$currPos) === 125) {
          s7 = peg$c2;
          peg$currPos++;
        } else {
          s7 = peg$FAILED;
          if (peg$silentFails === 0) {
            peg$fail(peg$e2);
          }
        }
        if (s7 !== peg$FAILED) {
          peg$parse_();
          peg$savedPos = s0;
          s0 = peg$f107(s5);
        } else {
          peg$currPos = s0;
          s0 = peg$FAILED;
        }
      } else {
        peg$currPos = s0;
        s0 = peg$FAILED;
      }
    } else {
      peg$currPos = s0;
      s0 = peg$FAILED;
    }
    if (s0 === peg$FAILED) {
      s0 = peg$currPos;
      if (input.substr(peg$currPos, 8) === peg$c65) {
        s1 = peg$c65;
        peg$currPos += 8;
      } else {
        s1 = peg$FAILED;
        if (peg$silentFails === 0) {
          peg$fail(peg$e66);
        }
      }
      if (s1 !== peg$FAILED) {
        s2 = peg$parse__();
        if (s2 !== peg$FAILED) {
          s3 = peg$parseOrExpr();
          if (s3 !== peg$FAILED) {
            s4 = peg$parse__();
            if (s4 !== peg$FAILED) {
              if (input.substr(peg$currPos, 4) === peg$c45) {
                s5 = peg$c45;
                peg$currPos += 4;
              } else {
                s5 = peg$FAILED;
                if (peg$silentFails === 0) {
                  peg$fail(peg$e45);
                }
              }
              if (s5 !== peg$FAILED) {
                s6 = peg$parse__();
                if (s6 !== peg$FAILED) {
                  s7 = peg$parseOrExpr();
                  if (s7 !== peg$FAILED) {
                    peg$parse_();
                    peg$savedPos = s0;
                    s0 = peg$f108(s3, s7);
                  } else {
                    peg$currPos = s0;
                    s0 = peg$FAILED;
                  }
                } else {
                  peg$currPos = s0;
                  s0 = peg$FAILED;
                }
              } else {
                peg$currPos = s0;
                s0 = peg$FAILED;
              }
            } else {
              peg$currPos = s0;
              s0 = peg$FAILED;
            }
          } else {
            peg$currPos = s0;
            s0 = peg$FAILED;
          }
        } else {
          peg$currPos = s0;
          s0 = peg$FAILED;
        }
      } else {
        peg$currPos = s0;
        s0 = peg$FAILED;
      }
      if (s0 === peg$FAILED) {
        s0 = peg$currPos;
        if (input.substr(peg$currPos, 8) === peg$c65) {
          s1 = peg$c65;
          peg$currPos += 8;
        } else {
          s1 = peg$FAILED;
          if (peg$silentFails === 0) {
            peg$fail(peg$e66);
          }
        }
        if (s1 !== peg$FAILED) {
          s2 = peg$parse__();
          if (s2 !== peg$FAILED) {
            s3 = peg$parseOrExpr();
            if (s3 !== peg$FAILED) {
              s4 = peg$parse_();
              peg$savedPos = s0;
              s0 = peg$f109(s3);
            } else {
              peg$currPos = s0;
              s0 = peg$FAILED;
            }
          } else {
            peg$currPos = s0;
            s0 = peg$FAILED;
          }
        } else {
          peg$currPos = s0;
          s0 = peg$FAILED;
        }
        if (s0 === peg$FAILED) {
          s0 = peg$currPos;
          if (input.substr(peg$currPos, 10) === peg$c66) {
            s1 = peg$c66;
            peg$currPos += 10;
          } else {
            s1 = peg$FAILED;
            if (peg$silentFails === 0) {
              peg$fail(peg$e67);
            }
          }
          if (s1 !== peg$FAILED) {
            s2 = peg$parse__();
            if (s2 !== peg$FAILED) {
              s3 = peg$parseOrExpr();
              if (s3 !== peg$FAILED) {
                s4 = peg$parse_();
                peg$savedPos = s0;
                s0 = peg$f110(s3);
              } else {
                peg$currPos = s0;
                s0 = peg$FAILED;
              }
            } else {
              peg$currPos = s0;
              s0 = peg$FAILED;
            }
          } else {
            peg$currPos = s0;
            s0 = peg$FAILED;
          }
        }
      }
    }
    return s0;
  }
  function peg$parseApprovalPolicyItem() {
    var s0, s1, s3, s5;
    s0 = peg$currPos;
    if (input.substr(peg$currPos, 2) === peg$c67) {
      s1 = peg$c67;
      peg$currPos += 2;
    } else {
      s1 = peg$FAILED;
      if (peg$silentFails === 0) {
        peg$fail(peg$e68);
      }
    }
    if (s1 !== peg$FAILED) {
      peg$parse_();
      if (input.charCodeAt(peg$currPos) === 58) {
        s3 = peg$c4;
        peg$currPos++;
      } else {
        s3 = peg$FAILED;
        if (peg$silentFails === 0) {
          peg$fail(peg$e4);
        }
      }
      if (s3 !== peg$FAILED) {
        peg$parse_();
        s5 = peg$parseIdentifier();
        if (s5 !== peg$FAILED) {
          peg$parse_();
          peg$savedPos = s0;
          s0 = peg$f111(s5);
        } else {
          peg$currPos = s0;
          s0 = peg$FAILED;
        }
      } else {
        peg$currPos = s0;
        s0 = peg$FAILED;
      }
    } else {
      peg$currPos = s0;
      s0 = peg$FAILED;
    }
    if (s0 === peg$FAILED) {
      s0 = peg$currPos;
      if (input.substr(peg$currPos, 13) === peg$c68) {
        s1 = peg$c68;
        peg$currPos += 13;
      } else {
        s1 = peg$FAILED;
        if (peg$silentFails === 0) {
          peg$fail(peg$e69);
        }
      }
      if (s1 !== peg$FAILED) {
        peg$parse_();
        if (input.charCodeAt(peg$currPos) === 58) {
          s3 = peg$c4;
          peg$currPos++;
        } else {
          s3 = peg$FAILED;
          if (peg$silentFails === 0) {
            peg$fail(peg$e4);
          }
        }
        if (s3 !== peg$FAILED) {
          peg$parse_();
          s5 = peg$parseDurationLit();
          if (s5 !== peg$FAILED) {
            peg$parse_();
            peg$savedPos = s0;
            s0 = peg$f112(s5);
          } else {
            peg$currPos = s0;
            s0 = peg$FAILED;
          }
        } else {
          peg$currPos = s0;
          s0 = peg$FAILED;
        }
      } else {
        peg$currPos = s0;
        s0 = peg$FAILED;
      }
    }
    return s0;
  }
  function peg$parseComplianceSection() {
    var s0, s1, s3, s5, s6, s7;
    s0 = peg$currPos;
    if (input.substr(peg$currPos, 10) === peg$c69) {
      s1 = peg$c69;
      peg$currPos += 10;
    } else {
      s1 = peg$FAILED;
      if (peg$silentFails === 0) {
        peg$fail(peg$e70);
      }
    }
    if (s1 !== peg$FAILED) {
      peg$parse_();
      if (input.charCodeAt(peg$currPos) === 123) {
        s3 = peg$c1;
        peg$currPos++;
      } else {
        s3 = peg$FAILED;
        if (peg$silentFails === 0) {
          peg$fail(peg$e1);
        }
      }
      if (s3 !== peg$FAILED) {
        peg$parse_();
        s5 = [];
        s6 = peg$parseComplianceItem();
        while (s6 !== peg$FAILED) {
          s5.push(s6);
          s6 = peg$parseComplianceItem();
        }
        s6 = peg$parse_();
        if (input.charCodeAt(peg$currPos) === 125) {
          s7 = peg$c2;
          peg$currPos++;
        } else {
          s7 = peg$FAILED;
          if (peg$silentFails === 0) {
            peg$fail(peg$e2);
          }
        }
        if (s7 !== peg$FAILED) {
          peg$parse_();
          peg$savedPos = s0;
          s0 = peg$f113(s5);
        } else {
          peg$currPos = s0;
          s0 = peg$FAILED;
        }
      } else {
        peg$currPos = s0;
        s0 = peg$FAILED;
      }
    } else {
      peg$currPos = s0;
      s0 = peg$FAILED;
    }
    return s0;
  }
  function peg$parseComplianceItem() {
    var s0, s1, s3, s5, s7;
    s0 = peg$currPos;
    s1 = peg$parseIdentifier();
    if (s1 !== peg$FAILED) {
      peg$parse_();
      if (input.charCodeAt(peg$currPos) === 123) {
        s3 = peg$c1;
        peg$currPos++;
      } else {
        s3 = peg$FAILED;
        if (peg$silentFails === 0) {
          peg$fail(peg$e1);
        }
      }
      if (s3 !== peg$FAILED) {
        peg$parse_();
        s5 = peg$parseExpressionList();
        if (s5 !== peg$FAILED) {
          peg$parse_();
          if (input.charCodeAt(peg$currPos) === 125) {
            s7 = peg$c2;
            peg$currPos++;
          } else {
            s7 = peg$FAILED;
            if (peg$silentFails === 0) {
              peg$fail(peg$e2);
            }
          }
          if (s7 !== peg$FAILED) {
            peg$parse_();
            peg$savedPos = s0;
            s0 = peg$f114(s1, s5);
          } else {
            peg$currPos = s0;
            s0 = peg$FAILED;
          }
        } else {
          peg$currPos = s0;
          s0 = peg$FAILED;
        }
      } else {
        peg$currPos = s0;
        s0 = peg$FAILED;
      }
    } else {
      peg$currPos = s0;
      s0 = peg$FAILED;
    }
    return s0;
  }
  function peg$parseInvariantBlock() {
    var s0, s1, s2, s3, s5, s6, s7, s8, s9, s10, s11, s12;
    s0 = peg$currPos;
    if (input.substr(peg$currPos, 10) === peg$c32) {
      s1 = peg$c32;
      peg$currPos += 10;
    } else {
      s1 = peg$FAILED;
      if (peg$silentFails === 0) {
        peg$fail(peg$e32);
      }
    }
    if (s1 !== peg$FAILED) {
      s2 = peg$parse__();
      if (s2 !== peg$FAILED) {
        s3 = peg$parseIdentifier();
        if (s3 !== peg$FAILED) {
          peg$parse_();
          s5 = peg$currPos;
          if (input.substr(peg$currPos, 11) === peg$c36) {
            s6 = peg$c36;
            peg$currPos += 11;
          } else {
            s6 = peg$FAILED;
            if (peg$silentFails === 0) {
              peg$fail(peg$e36);
            }
          }
          if (s6 !== peg$FAILED) {
            s7 = peg$parse_();
            if (input.charCodeAt(peg$currPos) === 58) {
              s8 = peg$c4;
              peg$currPos++;
            } else {
              s8 = peg$FAILED;
              if (peg$silentFails === 0) {
                peg$fail(peg$e4);
              }
            }
            if (s8 !== peg$FAILED) {
              s9 = peg$parse_();
              s10 = peg$parseStringLit();
              if (s10 !== peg$FAILED) {
                s11 = peg$parse_();
                s6 = [s6, s7, s8, s9, s10, s11];
                s5 = s6;
              } else {
                peg$currPos = s5;
                s5 = peg$FAILED;
              }
            } else {
              peg$currPos = s5;
              s5 = peg$FAILED;
            }
          } else {
            peg$currPos = s5;
            s5 = peg$FAILED;
          }
          if (s5 === peg$FAILED) {
            s5 = null;
          }
          s6 = peg$currPos;
          if (input.substr(peg$currPos, 5) === peg$c70) {
            s7 = peg$c70;
            peg$currPos += 5;
          } else {
            s7 = peg$FAILED;
            if (peg$silentFails === 0) {
              peg$fail(peg$e71);
            }
          }
          if (s7 !== peg$FAILED) {
            s8 = peg$parse_();
            if (input.charCodeAt(peg$currPos) === 58) {
              s9 = peg$c4;
              peg$currPos++;
            } else {
              s9 = peg$FAILED;
              if (peg$silentFails === 0) {
                peg$fail(peg$e4);
              }
            }
            if (s9 !== peg$FAILED) {
              s10 = peg$parse_();
              if (input.substr(peg$currPos, 6) === peg$c71) {
                s11 = peg$c71;
                peg$currPos += 6;
              } else {
                s11 = peg$FAILED;
                if (peg$silentFails === 0) {
                  peg$fail(peg$e72);
                }
              }
              if (s11 === peg$FAILED) {
                if (input.substr(peg$currPos, 11) === peg$c72) {
                  s11 = peg$c72;
                  peg$currPos += 11;
                } else {
                  s11 = peg$FAILED;
                  if (peg$silentFails === 0) {
                    peg$fail(peg$e73);
                  }
                }
              }
              if (s11 !== peg$FAILED) {
                s12 = peg$parse_();
                s7 = [s7, s8, s9, s10, s11, s12];
                s6 = s7;
              } else {
                peg$currPos = s6;
                s6 = peg$FAILED;
              }
            } else {
              peg$currPos = s6;
              s6 = peg$FAILED;
            }
          } else {
            peg$currPos = s6;
            s6 = peg$FAILED;
          }
          if (s6 === peg$FAILED) {
            s6 = null;
          }
          if (input.charCodeAt(peg$currPos) === 123) {
            s7 = peg$c1;
            peg$currPos++;
          } else {
            s7 = peg$FAILED;
            if (peg$silentFails === 0) {
              peg$fail(peg$e1);
            }
          }
          if (s7 !== peg$FAILED) {
            s8 = peg$parse_();
            s9 = peg$parseExpressionList();
            if (s9 !== peg$FAILED) {
              s10 = peg$parse_();
              if (input.charCodeAt(peg$currPos) === 125) {
                s11 = peg$c2;
                peg$currPos++;
              } else {
                s11 = peg$FAILED;
                if (peg$silentFails === 0) {
                  peg$fail(peg$e2);
                }
              }
              if (s11 !== peg$FAILED) {
                s12 = peg$parse_();
                peg$savedPos = s0;
                s0 = peg$f115(s3, s5, s6, s9);
              } else {
                peg$currPos = s0;
                s0 = peg$FAILED;
              }
            } else {
              peg$currPos = s0;
              s0 = peg$FAILED;
            }
          } else {
            peg$currPos = s0;
            s0 = peg$FAILED;
          }
        } else {
          peg$currPos = s0;
          s0 = peg$FAILED;
        }
      } else {
        peg$currPos = s0;
        s0 = peg$FAILED;
      }
    } else {
      peg$currPos = s0;
      s0 = peg$FAILED;
    }
    return s0;
  }
  function peg$parsePolicyDecl() {
    var s0, s1, s2, s3, s5, s7, s9, s11, s13, s15;
    s0 = peg$currPos;
    if (input.substr(peg$currPos, 6) === peg$c73) {
      s1 = peg$c73;
      peg$currPos += 6;
    } else {
      s1 = peg$FAILED;
      if (peg$silentFails === 0) {
        peg$fail(peg$e74);
      }
    }
    if (s1 !== peg$FAILED) {
      s2 = peg$parse__();
      if (s2 !== peg$FAILED) {
        s3 = peg$parseIdentifier();
        if (s3 !== peg$FAILED) {
          peg$parse_();
          if (input.charCodeAt(peg$currPos) === 123) {
            s5 = peg$c1;
            peg$currPos++;
          } else {
            s5 = peg$FAILED;
            if (peg$silentFails === 0) {
              peg$fail(peg$e1);
            }
          }
          if (s5 !== peg$FAILED) {
            peg$parse_();
            if (input.substr(peg$currPos, 10) === peg$c74) {
              s7 = peg$c74;
              peg$currPos += 10;
            } else {
              s7 = peg$FAILED;
              if (peg$silentFails === 0) {
                peg$fail(peg$e75);
              }
            }
            if (s7 !== peg$FAILED) {
              peg$parse_();
              if (input.charCodeAt(peg$currPos) === 58) {
                s9 = peg$c4;
                peg$currPos++;
              } else {
                s9 = peg$FAILED;
                if (peg$silentFails === 0) {
                  peg$fail(peg$e4);
                }
              }
              if (s9 !== peg$FAILED) {
                peg$parse_();
                s11 = peg$parsePolicyTarget();
                if (s11 !== peg$FAILED) {
                  peg$parse_();
                  s13 = peg$parsePolicyRuleList();
                  if (s13 !== peg$FAILED) {
                    peg$parse_();
                    if (input.charCodeAt(peg$currPos) === 125) {
                      s15 = peg$c2;
                      peg$currPos++;
                    } else {
                      s15 = peg$FAILED;
                      if (peg$silentFails === 0) {
                        peg$fail(peg$e2);
                      }
                    }
                    if (s15 !== peg$FAILED) {
                      peg$savedPos = s0;
                      s0 = peg$f116(s3, s11, s13);
                    } else {
                      peg$currPos = s0;
                      s0 = peg$FAILED;
                    }
                  } else {
                    peg$currPos = s0;
                    s0 = peg$FAILED;
                  }
                } else {
                  peg$currPos = s0;
                  s0 = peg$FAILED;
                }
              } else {
                peg$currPos = s0;
                s0 = peg$FAILED;
              }
            } else {
              peg$currPos = s0;
              s0 = peg$FAILED;
            }
          } else {
            peg$currPos = s0;
            s0 = peg$FAILED;
          }
        } else {
          peg$currPos = s0;
          s0 = peg$FAILED;
        }
      } else {
        peg$currPos = s0;
        s0 = peg$FAILED;
      }
    } else {
      peg$currPos = s0;
      s0 = peg$FAILED;
    }
    return s0;
  }
  function peg$parsePolicyTarget() {
    var s0, s1, s3, s4, s5, s6, s7, s8, s9;
    s0 = peg$currPos;
    if (input.substr(peg$currPos, 3) === peg$c75) {
      s1 = peg$c75;
      peg$currPos += 3;
    } else {
      s1 = peg$FAILED;
      if (peg$silentFails === 0) {
        peg$fail(peg$e76);
      }
    }
    if (s1 !== peg$FAILED) {
      peg$savedPos = s0;
      s1 = peg$f117();
    }
    s0 = s1;
    if (s0 === peg$FAILED) {
      s0 = peg$currPos;
      if (input.charCodeAt(peg$currPos) === 91) {
        s1 = peg$c27;
        peg$currPos++;
      } else {
        s1 = peg$FAILED;
        if (peg$silentFails === 0) {
          peg$fail(peg$e27);
        }
      }
      if (s1 !== peg$FAILED) {
        peg$parse_();
        s3 = peg$parseIdentifier();
        if (s3 !== peg$FAILED) {
          s4 = [];
          s5 = peg$currPos;
          s6 = peg$parse_();
          if (input.charCodeAt(peg$currPos) === 44) {
            s7 = peg$c8;
            peg$currPos++;
          } else {
            s7 = peg$FAILED;
            if (peg$silentFails === 0) {
              peg$fail(peg$e8);
            }
          }
          if (s7 !== peg$FAILED) {
            s8 = peg$parse_();
            s9 = peg$parseIdentifier();
            if (s9 !== peg$FAILED) {
              s6 = [s6, s7, s8, s9];
              s5 = s6;
            } else {
              peg$currPos = s5;
              s5 = peg$FAILED;
            }
          } else {
            peg$currPos = s5;
            s5 = peg$FAILED;
          }
          while (s5 !== peg$FAILED) {
            s4.push(s5);
            s5 = peg$currPos;
            s6 = peg$parse_();
            if (input.charCodeAt(peg$currPos) === 44) {
              s7 = peg$c8;
              peg$currPos++;
            } else {
              s7 = peg$FAILED;
              if (peg$silentFails === 0) {
                peg$fail(peg$e8);
              }
            }
            if (s7 !== peg$FAILED) {
              s8 = peg$parse_();
              s9 = peg$parseIdentifier();
              if (s9 !== peg$FAILED) {
                s6 = [s6, s7, s8, s9];
                s5 = s6;
              } else {
                peg$currPos = s5;
                s5 = peg$FAILED;
              }
            } else {
              peg$currPos = s5;
              s5 = peg$FAILED;
            }
          }
          s5 = peg$parse_();
          if (input.charCodeAt(peg$currPos) === 93) {
            s6 = peg$c28;
            peg$currPos++;
          } else {
            s6 = peg$FAILED;
            if (peg$silentFails === 0) {
              peg$fail(peg$e28);
            }
          }
          if (s6 !== peg$FAILED) {
            peg$savedPos = s0;
            s0 = peg$f118(s3, s4);
          } else {
            peg$currPos = s0;
            s0 = peg$FAILED;
          }
        } else {
          peg$currPos = s0;
          s0 = peg$FAILED;
        }
      } else {
        peg$currPos = s0;
        s0 = peg$FAILED;
      }
    }
    return s0;
  }
  function peg$parsePolicyRuleList() {
    var s0, s1, s3, s5, s6, s7;
    s0 = peg$currPos;
    if (input.substr(peg$currPos, 5) === peg$c76) {
      s1 = peg$c76;
      peg$currPos += 5;
    } else {
      s1 = peg$FAILED;
      if (peg$silentFails === 0) {
        peg$fail(peg$e77);
      }
    }
    if (s1 !== peg$FAILED) {
      peg$parse_();
      if (input.charCodeAt(peg$currPos) === 123) {
        s3 = peg$c1;
        peg$currPos++;
      } else {
        s3 = peg$FAILED;
        if (peg$silentFails === 0) {
          peg$fail(peg$e1);
        }
      }
      if (s3 !== peg$FAILED) {
        peg$parse_();
        s5 = [];
        s6 = peg$parsePolicyRule();
        while (s6 !== peg$FAILED) {
          s5.push(s6);
          s6 = peg$parsePolicyRule();
        }
        s6 = peg$parse_();
        if (input.charCodeAt(peg$currPos) === 125) {
          s7 = peg$c2;
          peg$currPos++;
        } else {
          s7 = peg$FAILED;
          if (peg$silentFails === 0) {
            peg$fail(peg$e2);
          }
        }
        if (s7 !== peg$FAILED) {
          peg$parse_();
          peg$savedPos = s0;
          s0 = peg$f119(s5);
        } else {
          peg$currPos = s0;
          s0 = peg$FAILED;
        }
      } else {
        peg$currPos = s0;
        s0 = peg$FAILED;
      }
    } else {
      peg$currPos = s0;
      s0 = peg$FAILED;
    }
    if (s0 === peg$FAILED) {
      s0 = peg$currPos;
      s1 = peg$parse_();
      peg$savedPos = s0;
      s1 = peg$f120();
      s0 = s1;
    }
    return s0;
  }
  function peg$parsePolicyRule() {
    var s0, s1, s3, s5, s7;
    s0 = peg$currPos;
    if (input.substr(peg$currPos, 4) === peg$c45) {
      s1 = peg$c45;
      peg$currPos += 4;
    } else {
      s1 = peg$FAILED;
      if (peg$silentFails === 0) {
        peg$fail(peg$e45);
      }
    }
    if (s1 !== peg$FAILED) {
      peg$parse_();
      s3 = peg$parseOrExpr();
      if (s3 !== peg$FAILED) {
        peg$parse_();
        if (input.charCodeAt(peg$currPos) === 58) {
          s5 = peg$c4;
          peg$currPos++;
        } else {
          s5 = peg$FAILED;
          if (peg$silentFails === 0) {
            peg$fail(peg$e4);
          }
        }
        if (s5 !== peg$FAILED) {
          peg$parse_();
          s7 = peg$parseOrExpr();
          if (s7 !== peg$FAILED) {
            peg$parse_();
            peg$savedPos = s0;
            s0 = peg$f121(s3, s7);
          } else {
            peg$currPos = s0;
            s0 = peg$FAILED;
          }
        } else {
          peg$currPos = s0;
          s0 = peg$FAILED;
        }
      } else {
        peg$currPos = s0;
        s0 = peg$FAILED;
      }
    } else {
      peg$currPos = s0;
      s0 = peg$FAILED;
    }
    if (s0 === peg$FAILED) {
      s0 = peg$currPos;
      if (input.substr(peg$currPos, 7) === peg$c77) {
        s1 = peg$c77;
        peg$currPos += 7;
      } else {
        s1 = peg$FAILED;
        if (peg$silentFails === 0) {
          peg$fail(peg$e78);
        }
      }
      if (s1 !== peg$FAILED) {
        peg$parse_();
        if (input.charCodeAt(peg$currPos) === 58) {
          s3 = peg$c4;
          peg$currPos++;
        } else {
          s3 = peg$FAILED;
          if (peg$silentFails === 0) {
            peg$fail(peg$e4);
          }
        }
        if (s3 !== peg$FAILED) {
          peg$parse_();
          s5 = peg$parseOrExpr();
          if (s5 !== peg$FAILED) {
            peg$parse_();
            peg$savedPos = s0;
            s0 = peg$f122(s5);
          } else {
            peg$currPos = s0;
            s0 = peg$FAILED;
          }
        } else {
          peg$currPos = s0;
          s0 = peg$FAILED;
        }
      } else {
        peg$currPos = s0;
        s0 = peg$FAILED;
      }
    }
    return s0;
  }
  function peg$parseViewDecl() {
    var s0, s1, s2, s3, s5, s6, s7, s9, s11, s12, s13;
    s0 = peg$currPos;
    if (input.substr(peg$currPos, 4) === peg$c78) {
      s1 = peg$c78;
      peg$currPos += 4;
    } else {
      s1 = peg$FAILED;
      if (peg$silentFails === 0) {
        peg$fail(peg$e79);
      }
    }
    if (s1 !== peg$FAILED) {
      s2 = peg$parse__();
      if (s2 !== peg$FAILED) {
        s3 = peg$parseIdentifier();
        if (s3 !== peg$FAILED) {
          peg$parse_();
          if (input.substr(peg$currPos, 3) === peg$c79) {
            s5 = peg$c79;
            peg$currPos += 3;
          } else {
            s5 = peg$FAILED;
            if (peg$silentFails === 0) {
              peg$fail(peg$e80);
            }
          }
          if (s5 !== peg$FAILED) {
            s6 = peg$parse__();
            if (s6 !== peg$FAILED) {
              s7 = peg$parseQualifiedName();
              if (s7 !== peg$FAILED) {
                peg$parse_();
                if (input.charCodeAt(peg$currPos) === 123) {
                  s9 = peg$c1;
                  peg$currPos++;
                } else {
                  s9 = peg$FAILED;
                  if (peg$silentFails === 0) {
                    peg$fail(peg$e1);
                  }
                }
                if (s9 !== peg$FAILED) {
                  peg$parse_();
                  s11 = [];
                  s12 = peg$parseViewMember();
                  while (s12 !== peg$FAILED) {
                    s11.push(s12);
                    s12 = peg$parseViewMember();
                  }
                  s12 = peg$parse_();
                  if (input.charCodeAt(peg$currPos) === 125) {
                    s13 = peg$c2;
                    peg$currPos++;
                  } else {
                    s13 = peg$FAILED;
                    if (peg$silentFails === 0) {
                      peg$fail(peg$e2);
                    }
                  }
                  if (s13 !== peg$FAILED) {
                    peg$savedPos = s0;
                    s0 = peg$f123(s3, s7, s11);
                  } else {
                    peg$currPos = s0;
                    s0 = peg$FAILED;
                  }
                } else {
                  peg$currPos = s0;
                  s0 = peg$FAILED;
                }
              } else {
                peg$currPos = s0;
                s0 = peg$FAILED;
              }
            } else {
              peg$currPos = s0;
              s0 = peg$FAILED;
            }
          } else {
            peg$currPos = s0;
            s0 = peg$FAILED;
          }
        } else {
          peg$currPos = s0;
          s0 = peg$FAILED;
        }
      } else {
        peg$currPos = s0;
        s0 = peg$FAILED;
      }
    } else {
      peg$currPos = s0;
      s0 = peg$FAILED;
    }
    return s0;
  }
  function peg$parseViewMember() {
    var s0, s1, s3, s5, s7, s9, s11, s12, s13, s14, s15, s16, s17;
    s0 = peg$currPos;
    if (input.substr(peg$currPos, 6) === peg$c80) {
      s1 = peg$c80;
      peg$currPos += 6;
    } else {
      s1 = peg$FAILED;
      if (peg$silentFails === 0) {
        peg$fail(peg$e81);
      }
    }
    if (s1 !== peg$FAILED) {
      peg$parse_();
      if (input.charCodeAt(peg$currPos) === 123) {
        s3 = peg$c1;
        peg$currPos++;
      } else {
        s3 = peg$FAILED;
        if (peg$silentFails === 0) {
          peg$fail(peg$e1);
        }
      }
      if (s3 !== peg$FAILED) {
        peg$parse_();
        s5 = peg$parseViewFieldList();
        if (s5 !== peg$FAILED) {
          peg$parse_();
          if (input.charCodeAt(peg$currPos) === 125) {
            s7 = peg$c2;
            peg$currPos++;
          } else {
            s7 = peg$FAILED;
            if (peg$silentFails === 0) {
              peg$fail(peg$e2);
            }
          }
          if (s7 !== peg$FAILED) {
            peg$parse_();
            peg$savedPos = s0;
            s0 = peg$f124(s5);
          } else {
            peg$currPos = s0;
            s0 = peg$FAILED;
          }
        } else {
          peg$currPos = s0;
          s0 = peg$FAILED;
        }
      } else {
        peg$currPos = s0;
        s0 = peg$FAILED;
      }
    } else {
      peg$currPos = s0;
      s0 = peg$FAILED;
    }
    if (s0 === peg$FAILED) {
      s0 = peg$currPos;
      if (input.substr(peg$currPos, 11) === peg$c81) {
        s1 = peg$c81;
        peg$currPos += 11;
      } else {
        s1 = peg$FAILED;
        if (peg$silentFails === 0) {
          peg$fail(peg$e82);
        }
      }
      if (s1 !== peg$FAILED) {
        peg$parse_();
        if (input.charCodeAt(peg$currPos) === 58) {
          s3 = peg$c4;
          peg$currPos++;
        } else {
          s3 = peg$FAILED;
          if (peg$silentFails === 0) {
            peg$fail(peg$e4);
          }
        }
        if (s3 !== peg$FAILED) {
          peg$parse_();
          if (input.substr(peg$currPos, 6) === peg$c82) {
            s5 = peg$c82;
            peg$currPos += 6;
          } else {
            s5 = peg$FAILED;
            if (peg$silentFails === 0) {
              peg$fail(peg$e83);
            }
          }
          if (s5 === peg$FAILED) {
            if (input.substr(peg$currPos, 8) === peg$c83) {
              s5 = peg$c83;
              peg$currPos += 8;
            } else {
              s5 = peg$FAILED;
              if (peg$silentFails === 0) {
                peg$fail(peg$e84);
              }
            }
          }
          if (s5 !== peg$FAILED) {
            peg$parse_();
            peg$savedPos = s0;
            s0 = peg$f125(s5);
          } else {
            peg$currPos = s0;
            s0 = peg$FAILED;
          }
        } else {
          peg$currPos = s0;
          s0 = peg$FAILED;
        }
      } else {
        peg$currPos = s0;
        s0 = peg$FAILED;
      }
      if (s0 === peg$FAILED) {
        s0 = peg$currPos;
        if (input.substr(peg$currPos, 5) === peg$c84) {
          s1 = peg$c84;
          peg$currPos += 5;
        } else {
          s1 = peg$FAILED;
          if (peg$silentFails === 0) {
            peg$fail(peg$e85);
          }
        }
        if (s1 !== peg$FAILED) {
          peg$parse_();
          if (input.charCodeAt(peg$currPos) === 123) {
            s3 = peg$c1;
            peg$currPos++;
          } else {
            s3 = peg$FAILED;
            if (peg$silentFails === 0) {
              peg$fail(peg$e1);
            }
          }
          if (s3 !== peg$FAILED) {
            peg$parse_();
            if (input.substr(peg$currPos, 3) === peg$c85) {
              s5 = peg$c85;
              peg$currPos += 3;
            } else {
              s5 = peg$FAILED;
              if (peg$silentFails === 0) {
                peg$fail(peg$e86);
              }
            }
            if (s5 !== peg$FAILED) {
              peg$parse_();
              if (input.charCodeAt(peg$currPos) === 58) {
                s7 = peg$c4;
                peg$currPos++;
              } else {
                s7 = peg$FAILED;
                if (peg$silentFails === 0) {
                  peg$fail(peg$e4);
                }
              }
              if (s7 !== peg$FAILED) {
                peg$parse_();
                s9 = peg$parseDurationLit();
                if (s9 !== peg$FAILED) {
                  peg$parse_();
                  s11 = peg$currPos;
                  if (input.substr(peg$currPos, 13) === peg$c86) {
                    s12 = peg$c86;
                    peg$currPos += 13;
                  } else {
                    s12 = peg$FAILED;
                    if (peg$silentFails === 0) {
                      peg$fail(peg$e87);
                    }
                  }
                  if (s12 !== peg$FAILED) {
                    s13 = peg$parse_();
                    if (input.charCodeAt(peg$currPos) === 58) {
                      s14 = peg$c4;
                      peg$currPos++;
                    } else {
                      s14 = peg$FAILED;
                      if (peg$silentFails === 0) {
                        peg$fail(peg$e4);
                      }
                    }
                    if (s14 !== peg$FAILED) {
                      s15 = peg$parse_();
                      s16 = peg$parseOrExpr();
                      if (s16 !== peg$FAILED) {
                        s17 = peg$parse_();
                        s12 = [s12, s13, s14, s15, s16, s17];
                        s11 = s12;
                      } else {
                        peg$currPos = s11;
                        s11 = peg$FAILED;
                      }
                    } else {
                      peg$currPos = s11;
                      s11 = peg$FAILED;
                    }
                  } else {
                    peg$currPos = s11;
                    s11 = peg$FAILED;
                  }
                  if (s11 === peg$FAILED) {
                    s11 = null;
                  }
                  if (input.charCodeAt(peg$currPos) === 125) {
                    s12 = peg$c2;
                    peg$currPos++;
                  } else {
                    s12 = peg$FAILED;
                    if (peg$silentFails === 0) {
                      peg$fail(peg$e2);
                    }
                  }
                  if (s12 !== peg$FAILED) {
                    s13 = peg$parse_();
                    peg$savedPos = s0;
                    s0 = peg$f126(s9, s11);
                  } else {
                    peg$currPos = s0;
                    s0 = peg$FAILED;
                  }
                } else {
                  peg$currPos = s0;
                  s0 = peg$FAILED;
                }
              } else {
                peg$currPos = s0;
                s0 = peg$FAILED;
              }
            } else {
              peg$currPos = s0;
              s0 = peg$FAILED;
            }
          } else {
            peg$currPos = s0;
            s0 = peg$FAILED;
          }
        } else {
          peg$currPos = s0;
          s0 = peg$FAILED;
        }
      }
    }
    return s0;
  }
  function peg$parseViewFieldList() {
    var s0, s1, s2, s3, s4, s5;
    s0 = peg$currPos;
    s1 = peg$parseViewFieldItem();
    if (s1 !== peg$FAILED) {
      s2 = [];
      s3 = peg$currPos;
      s4 = peg$parse_();
      s5 = peg$parseViewFieldItem();
      if (s5 !== peg$FAILED) {
        s4 = [s4, s5];
        s3 = s4;
      } else {
        peg$currPos = s3;
        s3 = peg$FAILED;
      }
      while (s3 !== peg$FAILED) {
        s2.push(s3);
        s3 = peg$currPos;
        s4 = peg$parse_();
        s5 = peg$parseViewFieldItem();
        if (s5 !== peg$FAILED) {
          s4 = [s4, s5];
          s3 = s4;
        } else {
          peg$currPos = s3;
          s3 = peg$FAILED;
        }
      }
      peg$savedPos = s0;
      s0 = peg$f127(s1, s2);
    } else {
      peg$currPos = s0;
      s0 = peg$FAILED;
    }
    if (s0 === peg$FAILED) {
      s0 = peg$currPos;
      s1 = peg$parse_();
      peg$savedPos = s0;
      s1 = peg$f128();
      s0 = s1;
    }
    return s0;
  }
  function peg$parseViewFieldItem() {
    var s0, s1, s3, s5, s7, s9;
    s0 = peg$currPos;
    s1 = peg$parseIdentifier();
    if (s1 !== peg$FAILED) {
      peg$parse_();
      if (input.charCodeAt(peg$currPos) === 58) {
        s3 = peg$c4;
        peg$currPos++;
      } else {
        s3 = peg$FAILED;
        if (peg$silentFails === 0) {
          peg$fail(peg$e4);
        }
      }
      if (s3 !== peg$FAILED) {
        peg$parse_();
        s5 = peg$parseUnionTypeDef();
        if (s5 !== peg$FAILED) {
          peg$parse_();
          if (input.charCodeAt(peg$currPos) === 61) {
            s7 = peg$c11;
            peg$currPos++;
          } else {
            s7 = peg$FAILED;
            if (peg$silentFails === 0) {
              peg$fail(peg$e11);
            }
          }
          if (s7 !== peg$FAILED) {
            peg$parse_();
            s9 = peg$parseOrExpr();
            if (s9 !== peg$FAILED) {
              peg$parse_();
              peg$savedPos = s0;
              s0 = peg$f129(s1, s5, s9);
            } else {
              peg$currPos = s0;
              s0 = peg$FAILED;
            }
          } else {
            peg$currPos = s0;
            s0 = peg$FAILED;
          }
        } else {
          peg$currPos = s0;
          s0 = peg$FAILED;
        }
      } else {
        peg$currPos = s0;
        s0 = peg$FAILED;
      }
    } else {
      peg$currPos = s0;
      s0 = peg$FAILED;
    }
    return s0;
  }
  function peg$parseScenarioBlock() {
    var s0, s1, s2, s3, s5, s7, s8, s9;
    s0 = peg$currPos;
    if (input.substr(peg$currPos, 9) === peg$c87) {
      s1 = peg$c87;
      peg$currPos += 9;
    } else {
      s1 = peg$FAILED;
      if (peg$silentFails === 0) {
        peg$fail(peg$e88);
      }
    }
    if (s1 !== peg$FAILED) {
      s2 = peg$parse__();
      if (s2 !== peg$FAILED) {
        s3 = peg$parseIdentifier();
        if (s3 !== peg$FAILED) {
          peg$parse_();
          if (input.charCodeAt(peg$currPos) === 123) {
            s5 = peg$c1;
            peg$currPos++;
          } else {
            s5 = peg$FAILED;
            if (peg$silentFails === 0) {
              peg$fail(peg$e1);
            }
          }
          if (s5 !== peg$FAILED) {
            peg$parse_();
            s7 = [];
            s8 = peg$parseScenarioItem();
            while (s8 !== peg$FAILED) {
              s7.push(s8);
              s8 = peg$parseScenarioItem();
            }
            s8 = peg$parse_();
            if (input.charCodeAt(peg$currPos) === 125) {
              s9 = peg$c2;
              peg$currPos++;
            } else {
              s9 = peg$FAILED;
              if (peg$silentFails === 0) {
                peg$fail(peg$e2);
              }
            }
            if (s9 !== peg$FAILED) {
              peg$savedPos = s0;
              s0 = peg$f130(s3, s7);
            } else {
              peg$currPos = s0;
              s0 = peg$FAILED;
            }
          } else {
            peg$currPos = s0;
            s0 = peg$FAILED;
          }
        } else {
          peg$currPos = s0;
          s0 = peg$FAILED;
        }
      } else {
        peg$currPos = s0;
        s0 = peg$FAILED;
      }
    } else {
      peg$currPos = s0;
      s0 = peg$FAILED;
    }
    return s0;
  }
  function peg$parseScenarioItem() {
    var s0, s1, s2, s3, s5, s7, s8, s9, s10;
    s0 = peg$currPos;
    if (input.substr(peg$currPos, 8) === peg$c88) {
      s1 = peg$c88;
      peg$currPos += 8;
    } else {
      s1 = peg$FAILED;
      if (peg$silentFails === 0) {
        peg$fail(peg$e89);
      }
    }
    if (s1 !== peg$FAILED) {
      s2 = peg$parse__();
      if (s2 !== peg$FAILED) {
        s3 = peg$parseStringLit();
        if (s3 !== peg$FAILED) {
          peg$parse_();
          if (input.charCodeAt(peg$currPos) === 123) {
            s5 = peg$c1;
            peg$currPos++;
          } else {
            s5 = peg$FAILED;
            if (peg$silentFails === 0) {
              peg$fail(peg$e1);
            }
          }
          if (s5 !== peg$FAILED) {
            peg$parse_();
            s7 = peg$parseGivenBlock();
            if (s7 === peg$FAILED) {
              s7 = null;
            }
            s8 = peg$parseWhenBlock();
            if (s8 !== peg$FAILED) {
              s9 = peg$parseThenBlock();
              if (s9 !== peg$FAILED) {
                if (input.charCodeAt(peg$currPos) === 125) {
                  s10 = peg$c2;
                  peg$currPos++;
                } else {
                  s10 = peg$FAILED;
                  if (peg$silentFails === 0) {
                    peg$fail(peg$e2);
                  }
                }
                if (s10 !== peg$FAILED) {
                  peg$parse_();
                  peg$savedPos = s0;
                  s0 = peg$f131(s3, s7, s8, s9);
                } else {
                  peg$currPos = s0;
                  s0 = peg$FAILED;
                }
              } else {
                peg$currPos = s0;
                s0 = peg$FAILED;
              }
            } else {
              peg$currPos = s0;
              s0 = peg$FAILED;
            }
          } else {
            peg$currPos = s0;
            s0 = peg$FAILED;
          }
        } else {
          peg$currPos = s0;
          s0 = peg$FAILED;
        }
      } else {
        peg$currPos = s0;
        s0 = peg$FAILED;
      }
    } else {
      peg$currPos = s0;
      s0 = peg$FAILED;
    }
    return s0;
  }
  function peg$parseStandaloneScenario() {
    var s0, s1, s2, s3, s5, s7, s8, s9, s10;
    s0 = peg$currPos;
    if (input.substr(peg$currPos, 8) === peg$c88) {
      s1 = peg$c88;
      peg$currPos += 8;
    } else {
      s1 = peg$FAILED;
      if (peg$silentFails === 0) {
        peg$fail(peg$e89);
      }
    }
    if (s1 !== peg$FAILED) {
      s2 = peg$parse__();
      if (s2 !== peg$FAILED) {
        s3 = peg$parseStringLit();
        if (s3 !== peg$FAILED) {
          peg$parse_();
          if (input.charCodeAt(peg$currPos) === 123) {
            s5 = peg$c1;
            peg$currPos++;
          } else {
            s5 = peg$FAILED;
            if (peg$silentFails === 0) {
              peg$fail(peg$e1);
            }
          }
          if (s5 !== peg$FAILED) {
            peg$parse_();
            s7 = peg$parseGivenBlock();
            if (s7 === peg$FAILED) {
              s7 = null;
            }
            s8 = peg$parseWhenBlock();
            if (s8 !== peg$FAILED) {
              s9 = peg$parseThenBlock();
              if (s9 !== peg$FAILED) {
                if (input.charCodeAt(peg$currPos) === 125) {
                  s10 = peg$c2;
                  peg$currPos++;
                } else {
                  s10 = peg$FAILED;
                  if (peg$silentFails === 0) {
                    peg$fail(peg$e2);
                  }
                }
                if (s10 !== peg$FAILED) {
                  peg$parse_();
                  peg$savedPos = s0;
                  s0 = peg$f132(s3, s7, s8, s9);
                } else {
                  peg$currPos = s0;
                  s0 = peg$FAILED;
                }
              } else {
                peg$currPos = s0;
                s0 = peg$FAILED;
              }
            } else {
              peg$currPos = s0;
              s0 = peg$FAILED;
            }
          } else {
            peg$currPos = s0;
            s0 = peg$FAILED;
          }
        } else {
          peg$currPos = s0;
          s0 = peg$FAILED;
        }
      } else {
        peg$currPos = s0;
        s0 = peg$FAILED;
      }
    } else {
      peg$currPos = s0;
      s0 = peg$FAILED;
    }
    return s0;
  }
  function peg$parseGivenBlock() {
    var s0, s1, s3, s5, s7;
    s0 = peg$currPos;
    if (input.substr(peg$currPos, 5) === peg$c89) {
      s1 = peg$c89;
      peg$currPos += 5;
    } else {
      s1 = peg$FAILED;
      if (peg$silentFails === 0) {
        peg$fail(peg$e90);
      }
    }
    if (s1 !== peg$FAILED) {
      peg$parse_();
      if (input.charCodeAt(peg$currPos) === 123) {
        s3 = peg$c1;
        peg$currPos++;
      } else {
        s3 = peg$FAILED;
        if (peg$silentFails === 0) {
          peg$fail(peg$e1);
        }
      }
      if (s3 !== peg$FAILED) {
        peg$parse_();
        s5 = peg$parseStatementList();
        if (s5 !== peg$FAILED) {
          peg$parse_();
          if (input.charCodeAt(peg$currPos) === 125) {
            s7 = peg$c2;
            peg$currPos++;
          } else {
            s7 = peg$FAILED;
            if (peg$silentFails === 0) {
              peg$fail(peg$e2);
            }
          }
          if (s7 !== peg$FAILED) {
            peg$parse_();
            peg$savedPos = s0;
            s0 = peg$f133(s5);
          } else {
            peg$currPos = s0;
            s0 = peg$FAILED;
          }
        } else {
          peg$currPos = s0;
          s0 = peg$FAILED;
        }
      } else {
        peg$currPos = s0;
        s0 = peg$FAILED;
      }
    } else {
      peg$currPos = s0;
      s0 = peg$FAILED;
    }
    return s0;
  }
  function peg$parseWhenBlock() {
    var s0, s1, s3, s5, s7;
    s0 = peg$currPos;
    if (input.substr(peg$currPos, 4) === peg$c45) {
      s1 = peg$c45;
      peg$currPos += 4;
    } else {
      s1 = peg$FAILED;
      if (peg$silentFails === 0) {
        peg$fail(peg$e45);
      }
    }
    if (s1 !== peg$FAILED) {
      peg$parse_();
      if (input.charCodeAt(peg$currPos) === 123) {
        s3 = peg$c1;
        peg$currPos++;
      } else {
        s3 = peg$FAILED;
        if (peg$silentFails === 0) {
          peg$fail(peg$e1);
        }
      }
      if (s3 !== peg$FAILED) {
        peg$parse_();
        s5 = peg$parseStatementList();
        if (s5 !== peg$FAILED) {
          peg$parse_();
          if (input.charCodeAt(peg$currPos) === 125) {
            s7 = peg$c2;
            peg$currPos++;
          } else {
            s7 = peg$FAILED;
            if (peg$silentFails === 0) {
              peg$fail(peg$e2);
            }
          }
          if (s7 !== peg$FAILED) {
            peg$parse_();
            peg$savedPos = s0;
            s0 = peg$f134(s5);
          } else {
            peg$currPos = s0;
            s0 = peg$FAILED;
          }
        } else {
          peg$currPos = s0;
          s0 = peg$FAILED;
        }
      } else {
        peg$currPos = s0;
        s0 = peg$FAILED;
      }
    } else {
      peg$currPos = s0;
      s0 = peg$FAILED;
    }
    return s0;
  }
  function peg$parseThenBlock() {
    var s0, s1, s3, s5, s7;
    s0 = peg$currPos;
    if (input.substr(peg$currPos, 4) === peg$c90) {
      s1 = peg$c90;
      peg$currPos += 4;
    } else {
      s1 = peg$FAILED;
      if (peg$silentFails === 0) {
        peg$fail(peg$e91);
      }
    }
    if (s1 !== peg$FAILED) {
      peg$parse_();
      if (input.charCodeAt(peg$currPos) === 123) {
        s3 = peg$c1;
        peg$currPos++;
      } else {
        s3 = peg$FAILED;
        if (peg$silentFails === 0) {
          peg$fail(peg$e1);
        }
      }
      if (s3 !== peg$FAILED) {
        peg$parse_();
        s5 = peg$parseExpressionList();
        if (s5 !== peg$FAILED) {
          peg$parse_();
          if (input.charCodeAt(peg$currPos) === 125) {
            s7 = peg$c2;
            peg$currPos++;
          } else {
            s7 = peg$FAILED;
            if (peg$silentFails === 0) {
              peg$fail(peg$e2);
            }
          }
          if (s7 !== peg$FAILED) {
            peg$parse_();
            peg$savedPos = s0;
            s0 = peg$f135(s5);
          } else {
            peg$currPos = s0;
            s0 = peg$FAILED;
          }
        } else {
          peg$currPos = s0;
          s0 = peg$FAILED;
        }
      } else {
        peg$currPos = s0;
        s0 = peg$FAILED;
      }
    } else {
      peg$currPos = s0;
      s0 = peg$FAILED;
    }
    return s0;
  }
  function peg$parseStatementList() {
    var s0, s1, s2, s3, s4, s5;
    s0 = peg$currPos;
    s1 = peg$parseStatement();
    if (s1 !== peg$FAILED) {
      s2 = [];
      s3 = peg$currPos;
      s4 = peg$parse_();
      s5 = peg$parseStatement();
      if (s5 !== peg$FAILED) {
        s4 = [s4, s5];
        s3 = s4;
      } else {
        peg$currPos = s3;
        s3 = peg$FAILED;
      }
      while (s3 !== peg$FAILED) {
        s2.push(s3);
        s3 = peg$currPos;
        s4 = peg$parse_();
        s5 = peg$parseStatement();
        if (s5 !== peg$FAILED) {
          s4 = [s4, s5];
          s3 = s4;
        } else {
          peg$currPos = s3;
          s3 = peg$FAILED;
        }
      }
      peg$savedPos = s0;
      s0 = peg$f136(s1, s2);
    } else {
      peg$currPos = s0;
      s0 = peg$FAILED;
    }
    if (s0 === peg$FAILED) {
      s0 = peg$currPos;
      s1 = peg$parse_();
      peg$savedPos = s0;
      s1 = peg$f137();
      s0 = s1;
    }
    return s0;
  }
  function peg$parseStatement() {
    var s0, s1, s3, s5;
    s0 = peg$currPos;
    s1 = peg$parseIdentifier();
    if (s1 !== peg$FAILED) {
      peg$parse_();
      if (input.charCodeAt(peg$currPos) === 61) {
        s3 = peg$c11;
        peg$currPos++;
      } else {
        s3 = peg$FAILED;
        if (peg$silentFails === 0) {
          peg$fail(peg$e11);
        }
      }
      if (s3 !== peg$FAILED) {
        peg$parse_();
        s5 = peg$parseCallExpression();
        if (s5 !== peg$FAILED) {
          peg$parse_();
          peg$savedPos = s0;
          s0 = peg$f138(s1, s5);
        } else {
          peg$currPos = s0;
          s0 = peg$FAILED;
        }
      } else {
        peg$currPos = s0;
        s0 = peg$FAILED;
      }
    } else {
      peg$currPos = s0;
      s0 = peg$FAILED;
    }
    if (s0 === peg$FAILED) {
      s0 = peg$currPos;
      s1 = peg$parseCallExpression();
      if (s1 !== peg$FAILED) {
        peg$parse_();
        peg$savedPos = s0;
        s0 = peg$f139(s1);
      } else {
        peg$currPos = s0;
        s0 = peg$FAILED;
      }
    }
    return s0;
  }
  function peg$parseChaosBlock() {
    var s0, s1, s2, s3, s5, s7, s8, s9;
    s0 = peg$currPos;
    if (input.substr(peg$currPos, 5) === peg$c91) {
      s1 = peg$c91;
      peg$currPos += 5;
    } else {
      s1 = peg$FAILED;
      if (peg$silentFails === 0) {
        peg$fail(peg$e92);
      }
    }
    if (s1 !== peg$FAILED) {
      s2 = peg$parse__();
      if (s2 !== peg$FAILED) {
        s3 = peg$parseIdentifier();
        if (s3 !== peg$FAILED) {
          peg$parse_();
          if (input.charCodeAt(peg$currPos) === 123) {
            s5 = peg$c1;
            peg$currPos++;
          } else {
            s5 = peg$FAILED;
            if (peg$silentFails === 0) {
              peg$fail(peg$e1);
            }
          }
          if (s5 !== peg$FAILED) {
            peg$parse_();
            s7 = [];
            s8 = peg$parseChaosScenarioItem();
            while (s8 !== peg$FAILED) {
              s7.push(s8);
              s8 = peg$parseChaosScenarioItem();
            }
            s8 = peg$parse_();
            if (input.charCodeAt(peg$currPos) === 125) {
              s9 = peg$c2;
              peg$currPos++;
            } else {
              s9 = peg$FAILED;
              if (peg$silentFails === 0) {
                peg$fail(peg$e2);
              }
            }
            if (s9 !== peg$FAILED) {
              peg$savedPos = s0;
              s0 = peg$f140(s3, s7);
            } else {
              peg$currPos = s0;
              s0 = peg$FAILED;
            }
          } else {
            peg$currPos = s0;
            s0 = peg$FAILED;
          }
        } else {
          peg$currPos = s0;
          s0 = peg$FAILED;
        }
      } else {
        peg$currPos = s0;
        s0 = peg$FAILED;
      }
    } else {
      peg$currPos = s0;
      s0 = peg$FAILED;
    }
    return s0;
  }
  function peg$parseChaosScenarioItem() {
    var s0, s1, s2, s3, s5, s7, s8, s9;
    s0 = peg$currPos;
    if (input.substr(peg$currPos, 8) === peg$c88) {
      s1 = peg$c88;
      peg$currPos += 8;
    } else {
      s1 = peg$FAILED;
      if (peg$silentFails === 0) {
        peg$fail(peg$e89);
      }
    }
    if (s1 !== peg$FAILED) {
      s2 = peg$parse__();
      if (s2 !== peg$FAILED) {
        s3 = peg$parseStringLit();
        if (s3 !== peg$FAILED) {
          peg$parse_();
          if (input.charCodeAt(peg$currPos) === 123) {
            s5 = peg$c1;
            peg$currPos++;
          } else {
            s5 = peg$FAILED;
            if (peg$silentFails === 0) {
              peg$fail(peg$e1);
            }
          }
          if (s5 !== peg$FAILED) {
            peg$parse_();
            s7 = [];
            s8 = peg$parseChaosScenarioMember();
            while (s8 !== peg$FAILED) {
              s7.push(s8);
              s8 = peg$parseChaosScenarioMember();
            }
            s8 = peg$parse_();
            if (input.charCodeAt(peg$currPos) === 125) {
              s9 = peg$c2;
              peg$currPos++;
            } else {
              s9 = peg$FAILED;
              if (peg$silentFails === 0) {
                peg$fail(peg$e2);
              }
            }
            if (s9 !== peg$FAILED) {
              peg$parse_();
              peg$savedPos = s0;
              s0 = peg$f141(s3, s7);
            } else {
              peg$currPos = s0;
              s0 = peg$FAILED;
            }
          } else {
            peg$currPos = s0;
            s0 = peg$FAILED;
          }
        } else {
          peg$currPos = s0;
          s0 = peg$FAILED;
        }
      } else {
        peg$currPos = s0;
        s0 = peg$FAILED;
      }
    } else {
      peg$currPos = s0;
      s0 = peg$FAILED;
    }
    return s0;
  }
  function peg$parseChaosScenarioMember() {
    var s0, s1;
    s0 = peg$currPos;
    s1 = peg$parseInjectBlock();
    if (s1 !== peg$FAILED) {
      peg$savedPos = s0;
      s1 = peg$f142(s1);
    }
    s0 = s1;
    if (s0 === peg$FAILED) {
      s0 = peg$currPos;
      s1 = peg$parseChaosInlineInject();
      if (s1 !== peg$FAILED) {
        peg$savedPos = s0;
        s1 = peg$f143(s1);
      }
      s0 = s1;
      if (s0 === peg$FAILED) {
        s0 = peg$currPos;
        s1 = peg$parseChaosExpectBlock();
        if (s1 !== peg$FAILED) {
          peg$savedPos = s0;
          s1 = peg$f144(s1);
        }
        s0 = s1;
        if (s0 === peg$FAILED) {
          s0 = peg$currPos;
          s1 = peg$parseWhenBlock();
          if (s1 !== peg$FAILED) {
            peg$savedPos = s0;
            s1 = peg$f145(s1);
          }
          s0 = s1;
          if (s0 === peg$FAILED) {
            s0 = peg$currPos;
            s1 = peg$parseThenBlock();
            if (s1 !== peg$FAILED) {
              peg$savedPos = s0;
              s1 = peg$f146(s1);
            }
            s0 = s1;
            if (s0 === peg$FAILED) {
              s0 = peg$currPos;
              s1 = peg$parseChaosWithBlock();
              if (s1 !== peg$FAILED) {
                peg$savedPos = s0;
                s1 = peg$f147(s1);
              }
              s0 = s1;
            }
          }
        }
      }
    }
    return s0;
  }
  function peg$parseInjectBlock() {
    var s0, s1, s3, s5, s6, s7;
    s0 = peg$currPos;
    if (input.substr(peg$currPos, 6) === peg$c92) {
      s1 = peg$c92;
      peg$currPos += 6;
    } else {
      s1 = peg$FAILED;
      if (peg$silentFails === 0) {
        peg$fail(peg$e93);
      }
    }
    if (s1 !== peg$FAILED) {
      peg$parse_();
      if (input.charCodeAt(peg$currPos) === 123) {
        s3 = peg$c1;
        peg$currPos++;
      } else {
        s3 = peg$FAILED;
        if (peg$silentFails === 0) {
          peg$fail(peg$e1);
        }
      }
      if (s3 !== peg$FAILED) {
        peg$parse_();
        s5 = [];
        s6 = peg$parseInjectionItem();
        while (s6 !== peg$FAILED) {
          s5.push(s6);
          s6 = peg$parseInjectionItem();
        }
        s6 = peg$parse_();
        if (input.charCodeAt(peg$currPos) === 125) {
          s7 = peg$c2;
          peg$currPos++;
        } else {
          s7 = peg$FAILED;
          if (peg$silentFails === 0) {
            peg$fail(peg$e2);
          }
        }
        if (s7 !== peg$FAILED) {
          peg$parse_();
          peg$savedPos = s0;
          s0 = peg$f148(s5);
        } else {
          peg$currPos = s0;
          s0 = peg$FAILED;
        }
      } else {
        peg$currPos = s0;
        s0 = peg$FAILED;
      }
    } else {
      peg$currPos = s0;
      s0 = peg$FAILED;
    }
    return s0;
  }
  function peg$parseChaosInlineInject() {
    var s0, s1, s2, s3, s4, s5, s6, s7, s9;
    s0 = peg$currPos;
    if (input.substr(peg$currPos, 6) === peg$c92) {
      s1 = peg$c92;
      peg$currPos += 6;
    } else {
      s1 = peg$FAILED;
      if (peg$silentFails === 0) {
        peg$fail(peg$e93);
      }
    }
    if (s1 !== peg$FAILED) {
      s2 = peg$parse__();
      if (s2 !== peg$FAILED) {
        s3 = peg$parseIdentifierName();
        if (s3 !== peg$FAILED) {
          s4 = peg$parse__();
          if (s4 !== peg$FAILED) {
            if (input.substr(peg$currPos, 2) === peg$c93) {
              s5 = peg$c93;
              peg$currPos += 2;
            } else {
              s5 = peg$FAILED;
              if (peg$silentFails === 0) {
                peg$fail(peg$e94);
              }
            }
            if (s5 !== peg$FAILED) {
              s6 = peg$parse__();
              if (s6 !== peg$FAILED) {
                s7 = peg$parsePostfixExpr();
                if (s7 !== peg$FAILED) {
                  peg$parse_();
                  s9 = peg$parseChaosInlineWith();
                  if (s9 === peg$FAILED) {
                    s9 = null;
                  }
                  peg$parse_();
                  peg$savedPos = s0;
                  s0 = peg$f149(s3, s7, s9);
                } else {
                  peg$currPos = s0;
                  s0 = peg$FAILED;
                }
              } else {
                peg$currPos = s0;
                s0 = peg$FAILED;
              }
            } else {
              peg$currPos = s0;
              s0 = peg$FAILED;
            }
          } else {
            peg$currPos = s0;
            s0 = peg$FAILED;
          }
        } else {
          peg$currPos = s0;
          s0 = peg$FAILED;
        }
      } else {
        peg$currPos = s0;
        s0 = peg$FAILED;
      }
    } else {
      peg$currPos = s0;
      s0 = peg$FAILED;
    }
    return s0;
  }
  function peg$parseChaosInlineWith() {
    var s0, s1, s3, s5, s7;
    s0 = peg$currPos;
    if (input.substr(peg$currPos, 4) === peg$c94) {
      s1 = peg$c94;
      peg$currPos += 4;
    } else {
      s1 = peg$FAILED;
      if (peg$silentFails === 0) {
        peg$fail(peg$e95);
      }
    }
    if (s1 !== peg$FAILED) {
      peg$parse_();
      if (input.charCodeAt(peg$currPos) === 123) {
        s3 = peg$c1;
        peg$currPos++;
      } else {
        s3 = peg$FAILED;
        if (peg$silentFails === 0) {
          peg$fail(peg$e1);
        }
      }
      if (s3 !== peg$FAILED) {
        peg$parse_();
        s5 = peg$parseInjectionParamList();
        if (s5 !== peg$FAILED) {
          peg$parse_();
          if (input.charCodeAt(peg$currPos) === 125) {
            s7 = peg$c2;
            peg$currPos++;
          } else {
            s7 = peg$FAILED;
            if (peg$silentFails === 0) {
              peg$fail(peg$e2);
            }
          }
          if (s7 !== peg$FAILED) {
            peg$savedPos = s0;
            s0 = peg$f150(s5);
          } else {
            peg$currPos = s0;
            s0 = peg$FAILED;
          }
        } else {
          peg$currPos = s0;
          s0 = peg$FAILED;
        }
      } else {
        peg$currPos = s0;
        s0 = peg$FAILED;
      }
    } else {
      peg$currPos = s0;
      s0 = peg$FAILED;
    }
    return s0;
  }
  function peg$parseInjectionParamList() {
    var s0, s1, s2, s3, s4, s5, s6, s7;
    s0 = peg$currPos;
    s1 = peg$parseInjectionParam();
    if (s1 !== peg$FAILED) {
      s2 = [];
      s3 = peg$currPos;
      s4 = peg$parse_();
      if (input.charCodeAt(peg$currPos) === 44) {
        s5 = peg$c8;
        peg$currPos++;
      } else {
        s5 = peg$FAILED;
        if (peg$silentFails === 0) {
          peg$fail(peg$e8);
        }
      }
      if (s5 === peg$FAILED) {
        s5 = null;
      }
      s6 = peg$parse_();
      s7 = peg$parseInjectionParam();
      if (s7 !== peg$FAILED) {
        s4 = [s4, s5, s6, s7];
        s3 = s4;
      } else {
        peg$currPos = s3;
        s3 = peg$FAILED;
      }
      while (s3 !== peg$FAILED) {
        s2.push(s3);
        s3 = peg$currPos;
        s4 = peg$parse_();
        if (input.charCodeAt(peg$currPos) === 44) {
          s5 = peg$c8;
          peg$currPos++;
        } else {
          s5 = peg$FAILED;
          if (peg$silentFails === 0) {
            peg$fail(peg$e8);
          }
        }
        if (s5 === peg$FAILED) {
          s5 = null;
        }
        s6 = peg$parse_();
        s7 = peg$parseInjectionParam();
        if (s7 !== peg$FAILED) {
          s4 = [s4, s5, s6, s7];
          s3 = s4;
        } else {
          peg$currPos = s3;
          s3 = peg$FAILED;
        }
      }
      peg$savedPos = s0;
      s0 = peg$f151(s1, s2);
    } else {
      peg$currPos = s0;
      s0 = peg$FAILED;
    }
    if (s0 === peg$FAILED) {
      s0 = peg$currPos;
      s1 = peg$parse_();
      peg$savedPos = s0;
      s1 = peg$f152();
      s0 = s1;
    }
    return s0;
  }
  function peg$parseChaosExpectBlock() {
    var s0, s1, s3, s5, s7;
    s0 = peg$currPos;
    if (input.substr(peg$currPos, 6) === peg$c95) {
      s1 = peg$c95;
      peg$currPos += 6;
    } else {
      s1 = peg$FAILED;
      if (peg$silentFails === 0) {
        peg$fail(peg$e96);
      }
    }
    if (s1 !== peg$FAILED) {
      peg$parse_();
      if (input.charCodeAt(peg$currPos) === 123) {
        s3 = peg$c1;
        peg$currPos++;
      } else {
        s3 = peg$FAILED;
        if (peg$silentFails === 0) {
          peg$fail(peg$e1);
        }
      }
      if (s3 !== peg$FAILED) {
        peg$parse_();
        s5 = peg$parseExpressionList();
        if (s5 !== peg$FAILED) {
          peg$parse_();
          if (input.charCodeAt(peg$currPos) === 125) {
            s7 = peg$c2;
            peg$currPos++;
          } else {
            s7 = peg$FAILED;
            if (peg$silentFails === 0) {
              peg$fail(peg$e2);
            }
          }
          if (s7 !== peg$FAILED) {
            peg$parse_();
            peg$savedPos = s0;
            s0 = peg$f153(s5);
          } else {
            peg$currPos = s0;
            s0 = peg$FAILED;
          }
        } else {
          peg$currPos = s0;
          s0 = peg$FAILED;
        }
      } else {
        peg$currPos = s0;
        s0 = peg$FAILED;
      }
    } else {
      peg$currPos = s0;
      s0 = peg$FAILED;
    }
    return s0;
  }
  function peg$parseChaosWithBlock() {
    var s0, s1, s3, s5, s7;
    s0 = peg$currPos;
    if (input.substr(peg$currPos, 4) === peg$c94) {
      s1 = peg$c94;
      peg$currPos += 4;
    } else {
      s1 = peg$FAILED;
      if (peg$silentFails === 0) {
        peg$fail(peg$e95);
      }
    }
    if (s1 !== peg$FAILED) {
      peg$parse_();
      if (input.charCodeAt(peg$currPos) === 123) {
        s3 = peg$c1;
        peg$currPos++;
      } else {
        s3 = peg$FAILED;
        if (peg$silentFails === 0) {
          peg$fail(peg$e1);
        }
      }
      if (s3 !== peg$FAILED) {
        peg$parse_();
        s5 = peg$parseChaosArgList();
        if (s5 !== peg$FAILED) {
          peg$parse_();
          if (input.charCodeAt(peg$currPos) === 125) {
            s7 = peg$c2;
            peg$currPos++;
          } else {
            s7 = peg$FAILED;
            if (peg$silentFails === 0) {
              peg$fail(peg$e2);
            }
          }
          if (s7 !== peg$FAILED) {
            peg$parse_();
            peg$savedPos = s0;
            s0 = peg$f154(s5);
          } else {
            peg$currPos = s0;
            s0 = peg$FAILED;
          }
        } else {
          peg$currPos = s0;
          s0 = peg$FAILED;
        }
      } else {
        peg$currPos = s0;
        s0 = peg$FAILED;
      }
    } else {
      peg$currPos = s0;
      s0 = peg$FAILED;
    }
    return s0;
  }
  function peg$parseChaosArgList() {
    var s0, s1, s2, s3, s4, s5, s6, s7;
    s0 = peg$currPos;
    s1 = peg$parseChaosArgItem();
    if (s1 !== peg$FAILED) {
      s2 = [];
      s3 = peg$currPos;
      s4 = peg$parse_();
      if (input.charCodeAt(peg$currPos) === 44) {
        s5 = peg$c8;
        peg$currPos++;
      } else {
        s5 = peg$FAILED;
        if (peg$silentFails === 0) {
          peg$fail(peg$e8);
        }
      }
      if (s5 === peg$FAILED) {
        s5 = null;
      }
      s6 = peg$parse_();
      s7 = peg$parseChaosArgItem();
      if (s7 !== peg$FAILED) {
        s4 = [s4, s5, s6, s7];
        s3 = s4;
      } else {
        peg$currPos = s3;
        s3 = peg$FAILED;
      }
      while (s3 !== peg$FAILED) {
        s2.push(s3);
        s3 = peg$currPos;
        s4 = peg$parse_();
        if (input.charCodeAt(peg$currPos) === 44) {
          s5 = peg$c8;
          peg$currPos++;
        } else {
          s5 = peg$FAILED;
          if (peg$silentFails === 0) {
            peg$fail(peg$e8);
          }
        }
        if (s5 === peg$FAILED) {
          s5 = null;
        }
        s6 = peg$parse_();
        s7 = peg$parseChaosArgItem();
        if (s7 !== peg$FAILED) {
          s4 = [s4, s5, s6, s7];
          s3 = s4;
        } else {
          peg$currPos = s3;
          s3 = peg$FAILED;
        }
      }
      peg$savedPos = s0;
      s0 = peg$f155(s1, s2);
    } else {
      peg$currPos = s0;
      s0 = peg$FAILED;
    }
    if (s0 === peg$FAILED) {
      s0 = peg$currPos;
      s1 = peg$parse_();
      peg$savedPos = s0;
      s1 = peg$f156();
      s0 = s1;
    }
    return s0;
  }
  function peg$parseChaosArgItem() {
    var s0, s1, s3, s5;
    s0 = peg$currPos;
    s1 = peg$parseIdentifier();
    if (s1 !== peg$FAILED) {
      peg$parse_();
      if (input.charCodeAt(peg$currPos) === 58) {
        s3 = peg$c4;
        peg$currPos++;
      } else {
        s3 = peg$FAILED;
        if (peg$silentFails === 0) {
          peg$fail(peg$e4);
        }
      }
      if (s3 !== peg$FAILED) {
        peg$parse_();
        s5 = peg$parseOrExpr();
        if (s5 !== peg$FAILED) {
          peg$parse_();
          peg$savedPos = s0;
          s0 = peg$f157(s1, s5);
        } else {
          peg$currPos = s0;
          s0 = peg$FAILED;
        }
      } else {
        peg$currPos = s0;
        s0 = peg$FAILED;
      }
    } else {
      peg$currPos = s0;
      s0 = peg$FAILED;
    }
    return s0;
  }
  function peg$parseInjectionItem() {
    var s0, s1, s3, s5;
    s0 = peg$currPos;
    s1 = peg$parseInjectionTypeName();
    if (s1 !== peg$FAILED) {
      peg$parse_();
      s3 = peg$parseOrExpr();
      if (s3 !== peg$FAILED) {
        peg$parse_();
        s5 = peg$parseInjectionParams();
        if (s5 === peg$FAILED) {
          s5 = null;
        }
        peg$parse_();
        peg$savedPos = s0;
        s0 = peg$f158(s1, s3, s5);
      } else {
        peg$currPos = s0;
        s0 = peg$FAILED;
      }
    } else {
      peg$currPos = s0;
      s0 = peg$FAILED;
    }
    return s0;
  }
  function peg$parseInjectionTypeName() {
    var s0, s1;
    s0 = peg$currPos;
    if (input.substr(peg$currPos, 16) === peg$c96) {
      s1 = peg$c96;
      peg$currPos += 16;
    } else {
      s1 = peg$FAILED;
      if (peg$silentFails === 0) {
        peg$fail(peg$e97);
      }
    }
    if (s1 !== peg$FAILED) {
      peg$savedPos = s0;
      s1 = peg$f159();
    }
    s0 = s1;
    if (s0 === peg$FAILED) {
      s0 = peg$currPos;
      if (input.substr(peg$currPos, 15) === peg$c97) {
        s1 = peg$c97;
        peg$currPos += 15;
      } else {
        s1 = peg$FAILED;
        if (peg$silentFails === 0) {
          peg$fail(peg$e98);
        }
      }
      if (s1 !== peg$FAILED) {
        peg$savedPos = s0;
        s1 = peg$f160();
      }
      s0 = s1;
      if (s0 === peg$FAILED) {
        s0 = peg$currPos;
        if (input.substr(peg$currPos, 17) === peg$c98) {
          s1 = peg$c98;
          peg$currPos += 17;
        } else {
          s1 = peg$FAILED;
          if (peg$silentFails === 0) {
            peg$fail(peg$e99);
          }
        }
        if (s1 !== peg$FAILED) {
          peg$savedPos = s0;
          s1 = peg$f161();
        }
        s0 = s1;
        if (s0 === peg$FAILED) {
          s0 = peg$currPos;
          if (input.substr(peg$currPos, 19) === peg$c99) {
            s1 = peg$c99;
            peg$currPos += 19;
          } else {
            s1 = peg$FAILED;
            if (peg$silentFails === 0) {
              peg$fail(peg$e100);
            }
          }
          if (s1 !== peg$FAILED) {
            peg$savedPos = s0;
            s1 = peg$f162();
          }
          s0 = s1;
          if (s0 === peg$FAILED) {
            s0 = peg$currPos;
            if (input.substr(peg$currPos, 12) === peg$c100) {
              s1 = peg$c100;
              peg$currPos += 12;
            } else {
              s1 = peg$FAILED;
              if (peg$silentFails === 0) {
                peg$fail(peg$e101);
              }
            }
            if (s1 !== peg$FAILED) {
              peg$savedPos = s0;
              s1 = peg$f163();
            }
            s0 = s1;
            if (s0 === peg$FAILED) {
              s0 = peg$currPos;
              if (input.substr(peg$currPos, 15) === peg$c101) {
                s1 = peg$c101;
                peg$currPos += 15;
              } else {
                s1 = peg$FAILED;
                if (peg$silentFails === 0) {
                  peg$fail(peg$e102);
                }
              }
              if (s1 !== peg$FAILED) {
                peg$savedPos = s0;
                s1 = peg$f164();
              }
              s0 = s1;
              if (s0 === peg$FAILED) {
                s0 = peg$currPos;
                if (input.substr(peg$currPos, 10) === peg$c102) {
                  s1 = peg$c102;
                  peg$currPos += 10;
                } else {
                  s1 = peg$FAILED;
                  if (peg$silentFails === 0) {
                    peg$fail(peg$e103);
                  }
                }
                if (s1 !== peg$FAILED) {
                  peg$savedPos = s0;
                  s1 = peg$f165();
                }
                s0 = s1;
                if (s0 === peg$FAILED) {
                  s0 = peg$currPos;
                  if (input.substr(peg$currPos, 19) === peg$c103) {
                    s1 = peg$c103;
                    peg$currPos += 19;
                  } else {
                    s1 = peg$FAILED;
                    if (peg$silentFails === 0) {
                      peg$fail(peg$e104);
                    }
                  }
                  if (s1 !== peg$FAILED) {
                    peg$savedPos = s0;
                    s1 = peg$f166();
                  }
                  s0 = s1;
                }
              }
            }
          }
        }
      }
    }
    return s0;
  }
  function peg$parseInjectionParams() {
    var s0, s1, s3, s4, s5, s6, s7, s8, s9;
    s0 = peg$currPos;
    if (input.charCodeAt(peg$currPos) === 123) {
      s1 = peg$c1;
      peg$currPos++;
    } else {
      s1 = peg$FAILED;
      if (peg$silentFails === 0) {
        peg$fail(peg$e1);
      }
    }
    if (s1 !== peg$FAILED) {
      peg$parse_();
      s3 = peg$parseInjectionParam();
      if (s3 !== peg$FAILED) {
        s4 = [];
        s5 = peg$currPos;
        s6 = peg$parse_();
        if (input.charCodeAt(peg$currPos) === 44) {
          s7 = peg$c8;
          peg$currPos++;
        } else {
          s7 = peg$FAILED;
          if (peg$silentFails === 0) {
            peg$fail(peg$e8);
          }
        }
        if (s7 !== peg$FAILED) {
          s8 = peg$parse_();
          s9 = peg$parseInjectionParam();
          if (s9 !== peg$FAILED) {
            s6 = [s6, s7, s8, s9];
            s5 = s6;
          } else {
            peg$currPos = s5;
            s5 = peg$FAILED;
          }
        } else {
          peg$currPos = s5;
          s5 = peg$FAILED;
        }
        while (s5 !== peg$FAILED) {
          s4.push(s5);
          s5 = peg$currPos;
          s6 = peg$parse_();
          if (input.charCodeAt(peg$currPos) === 44) {
            s7 = peg$c8;
            peg$currPos++;
          } else {
            s7 = peg$FAILED;
            if (peg$silentFails === 0) {
              peg$fail(peg$e8);
            }
          }
          if (s7 !== peg$FAILED) {
            s8 = peg$parse_();
            s9 = peg$parseInjectionParam();
            if (s9 !== peg$FAILED) {
              s6 = [s6, s7, s8, s9];
              s5 = s6;
            } else {
              peg$currPos = s5;
              s5 = peg$FAILED;
            }
          } else {
            peg$currPos = s5;
            s5 = peg$FAILED;
          }
        }
        s5 = peg$parse_();
        if (input.charCodeAt(peg$currPos) === 125) {
          s6 = peg$c2;
          peg$currPos++;
        } else {
          s6 = peg$FAILED;
          if (peg$silentFails === 0) {
            peg$fail(peg$e2);
          }
        }
        if (s6 !== peg$FAILED) {
          peg$savedPos = s0;
          s0 = peg$f167(s3, s4);
        } else {
          peg$currPos = s0;
          s0 = peg$FAILED;
        }
      } else {
        peg$currPos = s0;
        s0 = peg$FAILED;
      }
    } else {
      peg$currPos = s0;
      s0 = peg$FAILED;
    }
    return s0;
  }
  function peg$parseInjectionParam() {
    var s0, s1, s3, s5;
    s0 = peg$currPos;
    s1 = peg$parseIdentifier();
    if (s1 !== peg$FAILED) {
      peg$parse_();
      if (input.charCodeAt(peg$currPos) === 58) {
        s3 = peg$c4;
        peg$currPos++;
      } else {
        s3 = peg$FAILED;
        if (peg$silentFails === 0) {
          peg$fail(peg$e4);
        }
      }
      if (s3 !== peg$FAILED) {
        peg$parse_();
        s5 = peg$parseOrExpr();
        if (s5 !== peg$FAILED) {
          peg$savedPos = s0;
          s0 = peg$f168(s1, s5);
        } else {
          peg$currPos = s0;
          s0 = peg$FAILED;
        }
      } else {
        peg$currPos = s0;
        s0 = peg$FAILED;
      }
    } else {
      peg$currPos = s0;
      s0 = peg$FAILED;
    }
    return s0;
  }
  function peg$parseExpressionList() {
    var s0, s1, s2, s3, s4, s5;
    s0 = peg$currPos;
    s1 = peg$parseOrExpr();
    if (s1 !== peg$FAILED) {
      s2 = [];
      s3 = peg$currPos;
      s4 = peg$parse_();
      s5 = peg$parseOrExpr();
      if (s5 !== peg$FAILED) {
        s4 = [s4, s5];
        s3 = s4;
      } else {
        peg$currPos = s3;
        s3 = peg$FAILED;
      }
      while (s3 !== peg$FAILED) {
        s2.push(s3);
        s3 = peg$currPos;
        s4 = peg$parse_();
        s5 = peg$parseOrExpr();
        if (s5 !== peg$FAILED) {
          s4 = [s4, s5];
          s3 = s4;
        } else {
          peg$currPos = s3;
          s3 = peg$FAILED;
        }
      }
      peg$savedPos = s0;
      s0 = peg$f169(s1, s2);
    } else {
      peg$currPos = s0;
      s0 = peg$FAILED;
    }
    if (s0 === peg$FAILED) {
      s0 = peg$currPos;
      s1 = peg$parse_();
      peg$savedPos = s0;
      s1 = peg$f170();
      s0 = s1;
    }
    return s0;
  }
  function peg$parseOrExpr() {
    var s0, s1, s2, s3, s4, s5, s6, s7;
    s0 = peg$currPos;
    s1 = peg$parseAndExpr();
    if (s1 !== peg$FAILED) {
      s2 = [];
      s3 = peg$currPos;
      s4 = peg$parse_();
      if (input.substr(peg$currPos, 2) === peg$c104) {
        s5 = peg$c104;
        peg$currPos += 2;
      } else {
        s5 = peg$FAILED;
        if (peg$silentFails === 0) {
          peg$fail(peg$e105);
        }
      }
      if (s5 === peg$FAILED) {
        if (input.substr(peg$currPos, 2) === peg$c105) {
          s5 = peg$c105;
          peg$currPos += 2;
        } else {
          s5 = peg$FAILED;
          if (peg$silentFails === 0) {
            peg$fail(peg$e106);
          }
        }
      }
      if (s5 !== peg$FAILED) {
        s6 = peg$parse_();
        s7 = peg$parseAndExpr();
        if (s7 !== peg$FAILED) {
          s4 = [s4, s5, s6, s7];
          s3 = s4;
        } else {
          peg$currPos = s3;
          s3 = peg$FAILED;
        }
      } else {
        peg$currPos = s3;
        s3 = peg$FAILED;
      }
      while (s3 !== peg$FAILED) {
        s2.push(s3);
        s3 = peg$currPos;
        s4 = peg$parse_();
        if (input.substr(peg$currPos, 2) === peg$c104) {
          s5 = peg$c104;
          peg$currPos += 2;
        } else {
          s5 = peg$FAILED;
          if (peg$silentFails === 0) {
            peg$fail(peg$e105);
          }
        }
        if (s5 === peg$FAILED) {
          if (input.substr(peg$currPos, 2) === peg$c105) {
            s5 = peg$c105;
            peg$currPos += 2;
          } else {
            s5 = peg$FAILED;
            if (peg$silentFails === 0) {
              peg$fail(peg$e106);
            }
          }
        }
        if (s5 !== peg$FAILED) {
          s6 = peg$parse_();
          s7 = peg$parseAndExpr();
          if (s7 !== peg$FAILED) {
            s4 = [s4, s5, s6, s7];
            s3 = s4;
          } else {
            peg$currPos = s3;
            s3 = peg$FAILED;
          }
        } else {
          peg$currPos = s3;
          s3 = peg$FAILED;
        }
      }
      peg$savedPos = s0;
      s0 = peg$f171(s1, s2);
    } else {
      peg$currPos = s0;
      s0 = peg$FAILED;
    }
    return s0;
  }
  function peg$parseAndExpr() {
    var s0, s1, s2, s3, s4, s5, s6, s7;
    s0 = peg$currPos;
    s1 = peg$parseImpliesExpr();
    if (s1 !== peg$FAILED) {
      s2 = [];
      s3 = peg$currPos;
      s4 = peg$parse_();
      if (input.substr(peg$currPos, 3) === peg$c106) {
        s5 = peg$c106;
        peg$currPos += 3;
      } else {
        s5 = peg$FAILED;
        if (peg$silentFails === 0) {
          peg$fail(peg$e107);
        }
      }
      if (s5 === peg$FAILED) {
        if (input.substr(peg$currPos, 2) === peg$c107) {
          s5 = peg$c107;
          peg$currPos += 2;
        } else {
          s5 = peg$FAILED;
          if (peg$silentFails === 0) {
            peg$fail(peg$e108);
          }
        }
      }
      if (s5 !== peg$FAILED) {
        s6 = peg$parse_();
        s7 = peg$parseImpliesExpr();
        if (s7 !== peg$FAILED) {
          s4 = [s4, s5, s6, s7];
          s3 = s4;
        } else {
          peg$currPos = s3;
          s3 = peg$FAILED;
        }
      } else {
        peg$currPos = s3;
        s3 = peg$FAILED;
      }
      while (s3 !== peg$FAILED) {
        s2.push(s3);
        s3 = peg$currPos;
        s4 = peg$parse_();
        if (input.substr(peg$currPos, 3) === peg$c106) {
          s5 = peg$c106;
          peg$currPos += 3;
        } else {
          s5 = peg$FAILED;
          if (peg$silentFails === 0) {
            peg$fail(peg$e107);
          }
        }
        if (s5 === peg$FAILED) {
          if (input.substr(peg$currPos, 2) === peg$c107) {
            s5 = peg$c107;
            peg$currPos += 2;
          } else {
            s5 = peg$FAILED;
            if (peg$silentFails === 0) {
              peg$fail(peg$e108);
            }
          }
        }
        if (s5 !== peg$FAILED) {
          s6 = peg$parse_();
          s7 = peg$parseImpliesExpr();
          if (s7 !== peg$FAILED) {
            s4 = [s4, s5, s6, s7];
            s3 = s4;
          } else {
            peg$currPos = s3;
            s3 = peg$FAILED;
          }
        } else {
          peg$currPos = s3;
          s3 = peg$FAILED;
        }
      }
      peg$savedPos = s0;
      s0 = peg$f172(s1, s2);
    } else {
      peg$currPos = s0;
      s0 = peg$FAILED;
    }
    return s0;
  }
  function peg$parseImpliesExpr() {
    var s0, s1, s2, s3, s4, s5, s6, s7;
    s0 = peg$currPos;
    s1 = peg$parseEqualityExpr();
    if (s1 !== peg$FAILED) {
      s2 = [];
      s3 = peg$currPos;
      s4 = peg$parse_();
      if (input.substr(peg$currPos, 7) === peg$c53) {
        s5 = peg$c53;
        peg$currPos += 7;
      } else {
        s5 = peg$FAILED;
        if (peg$silentFails === 0) {
          peg$fail(peg$e53);
        }
      }
      if (s5 === peg$FAILED) {
        if (input.substr(peg$currPos, 3) === peg$c108) {
          s5 = peg$c108;
          peg$currPos += 3;
        } else {
          s5 = peg$FAILED;
          if (peg$silentFails === 0) {
            peg$fail(peg$e109);
          }
        }
      }
      if (s5 !== peg$FAILED) {
        s6 = peg$parse_();
        s7 = peg$parseEqualityExpr();
        if (s7 !== peg$FAILED) {
          s4 = [s4, s5, s6, s7];
          s3 = s4;
        } else {
          peg$currPos = s3;
          s3 = peg$FAILED;
        }
      } else {
        peg$currPos = s3;
        s3 = peg$FAILED;
      }
      while (s3 !== peg$FAILED) {
        s2.push(s3);
        s3 = peg$currPos;
        s4 = peg$parse_();
        if (input.substr(peg$currPos, 7) === peg$c53) {
          s5 = peg$c53;
          peg$currPos += 7;
        } else {
          s5 = peg$FAILED;
          if (peg$silentFails === 0) {
            peg$fail(peg$e53);
          }
        }
        if (s5 === peg$FAILED) {
          if (input.substr(peg$currPos, 3) === peg$c108) {
            s5 = peg$c108;
            peg$currPos += 3;
          } else {
            s5 = peg$FAILED;
            if (peg$silentFails === 0) {
              peg$fail(peg$e109);
            }
          }
        }
        if (s5 !== peg$FAILED) {
          s6 = peg$parse_();
          s7 = peg$parseEqualityExpr();
          if (s7 !== peg$FAILED) {
            s4 = [s4, s5, s6, s7];
            s3 = s4;
          } else {
            peg$currPos = s3;
            s3 = peg$FAILED;
          }
        } else {
          peg$currPos = s3;
          s3 = peg$FAILED;
        }
      }
      peg$savedPos = s0;
      s0 = peg$f173(s1, s2);
    } else {
      peg$currPos = s0;
      s0 = peg$FAILED;
    }
    return s0;
  }
  function peg$parseEqualityExpr() {
    var s0, s1, s2, s3, s4, s5, s6, s7;
    s0 = peg$currPos;
    s1 = peg$parseComparisonExpr();
    if (s1 !== peg$FAILED) {
      s2 = [];
      s3 = peg$currPos;
      s4 = peg$parse_();
      if (input.substr(peg$currPos, 2) === peg$c109) {
        s5 = peg$c109;
        peg$currPos += 2;
      } else {
        s5 = peg$FAILED;
        if (peg$silentFails === 0) {
          peg$fail(peg$e110);
        }
      }
      if (s5 === peg$FAILED) {
        if (input.substr(peg$currPos, 2) === peg$c110) {
          s5 = peg$c110;
          peg$currPos += 2;
        } else {
          s5 = peg$FAILED;
          if (peg$silentFails === 0) {
            peg$fail(peg$e111);
          }
        }
      }
      if (s5 !== peg$FAILED) {
        s6 = peg$parse_();
        s7 = peg$parseComparisonExpr();
        if (s7 !== peg$FAILED) {
          s4 = [s4, s5, s6, s7];
          s3 = s4;
        } else {
          peg$currPos = s3;
          s3 = peg$FAILED;
        }
      } else {
        peg$currPos = s3;
        s3 = peg$FAILED;
      }
      while (s3 !== peg$FAILED) {
        s2.push(s3);
        s3 = peg$currPos;
        s4 = peg$parse_();
        if (input.substr(peg$currPos, 2) === peg$c109) {
          s5 = peg$c109;
          peg$currPos += 2;
        } else {
          s5 = peg$FAILED;
          if (peg$silentFails === 0) {
            peg$fail(peg$e110);
          }
        }
        if (s5 === peg$FAILED) {
          if (input.substr(peg$currPos, 2) === peg$c110) {
            s5 = peg$c110;
            peg$currPos += 2;
          } else {
            s5 = peg$FAILED;
            if (peg$silentFails === 0) {
              peg$fail(peg$e111);
            }
          }
        }
        if (s5 !== peg$FAILED) {
          s6 = peg$parse_();
          s7 = peg$parseComparisonExpr();
          if (s7 !== peg$FAILED) {
            s4 = [s4, s5, s6, s7];
            s3 = s4;
          } else {
            peg$currPos = s3;
            s3 = peg$FAILED;
          }
        } else {
          peg$currPos = s3;
          s3 = peg$FAILED;
        }
      }
      peg$savedPos = s0;
      s0 = peg$f174(s1, s2);
    } else {
      peg$currPos = s0;
      s0 = peg$FAILED;
    }
    return s0;
  }
  function peg$parseComparisonExpr() {
    var s0, s1, s2, s3, s4, s5, s6, s7;
    s0 = peg$currPos;
    s1 = peg$parseAdditiveExpr();
    if (s1 !== peg$FAILED) {
      s2 = [];
      s3 = peg$currPos;
      s4 = peg$parse_();
      if (input.substr(peg$currPos, 2) === peg$c111) {
        s5 = peg$c111;
        peg$currPos += 2;
      } else {
        s5 = peg$FAILED;
        if (peg$silentFails === 0) {
          peg$fail(peg$e112);
        }
      }
      if (s5 === peg$FAILED) {
        if (input.substr(peg$currPos, 2) === peg$c112) {
          s5 = peg$c112;
          peg$currPos += 2;
        } else {
          s5 = peg$FAILED;
          if (peg$silentFails === 0) {
            peg$fail(peg$e113);
          }
        }
        if (s5 === peg$FAILED) {
          s5 = input.charAt(peg$currPos);
          if (peg$r1.test(s5)) {
            peg$currPos++;
          } else {
            s5 = peg$FAILED;
            if (peg$silentFails === 0) {
              peg$fail(peg$e114);
            }
          }
          if (s5 === peg$FAILED) {
            if (input.substr(peg$currPos, 2) === peg$c40) {
              s5 = peg$c40;
              peg$currPos += 2;
            } else {
              s5 = peg$FAILED;
              if (peg$silentFails === 0) {
                peg$fail(peg$e40);
              }
            }
          }
        }
      }
      if (s5 !== peg$FAILED) {
        s6 = peg$parse_();
        s7 = peg$parseAdditiveExpr();
        if (s7 !== peg$FAILED) {
          s4 = [s4, s5, s6, s7];
          s3 = s4;
        } else {
          peg$currPos = s3;
          s3 = peg$FAILED;
        }
      } else {
        peg$currPos = s3;
        s3 = peg$FAILED;
      }
      while (s3 !== peg$FAILED) {
        s2.push(s3);
        s3 = peg$currPos;
        s4 = peg$parse_();
        if (input.substr(peg$currPos, 2) === peg$c111) {
          s5 = peg$c111;
          peg$currPos += 2;
        } else {
          s5 = peg$FAILED;
          if (peg$silentFails === 0) {
            peg$fail(peg$e112);
          }
        }
        if (s5 === peg$FAILED) {
          if (input.substr(peg$currPos, 2) === peg$c112) {
            s5 = peg$c112;
            peg$currPos += 2;
          } else {
            s5 = peg$FAILED;
            if (peg$silentFails === 0) {
              peg$fail(peg$e113);
            }
          }
          if (s5 === peg$FAILED) {
            s5 = input.charAt(peg$currPos);
            if (peg$r1.test(s5)) {
              peg$currPos++;
            } else {
              s5 = peg$FAILED;
              if (peg$silentFails === 0) {
                peg$fail(peg$e114);
              }
            }
            if (s5 === peg$FAILED) {
              if (input.substr(peg$currPos, 2) === peg$c40) {
                s5 = peg$c40;
                peg$currPos += 2;
              } else {
                s5 = peg$FAILED;
                if (peg$silentFails === 0) {
                  peg$fail(peg$e40);
                }
              }
            }
          }
        }
        if (s5 !== peg$FAILED) {
          s6 = peg$parse_();
          s7 = peg$parseAdditiveExpr();
          if (s7 !== peg$FAILED) {
            s4 = [s4, s5, s6, s7];
            s3 = s4;
          } else {
            peg$currPos = s3;
            s3 = peg$FAILED;
          }
        } else {
          peg$currPos = s3;
          s3 = peg$FAILED;
        }
      }
      peg$savedPos = s0;
      s0 = peg$f175(s1, s2);
    } else {
      peg$currPos = s0;
      s0 = peg$FAILED;
    }
    return s0;
  }
  function peg$parseAdditiveExpr() {
    var s0, s1, s2, s3, s4, s5, s6, s7;
    s0 = peg$currPos;
    s1 = peg$parseMultiplicativeExpr();
    if (s1 !== peg$FAILED) {
      s2 = [];
      s3 = peg$currPos;
      s4 = peg$parse_();
      s5 = input.charAt(peg$currPos);
      if (peg$r2.test(s5)) {
        peg$currPos++;
      } else {
        s5 = peg$FAILED;
        if (peg$silentFails === 0) {
          peg$fail(peg$e115);
        }
      }
      if (s5 !== peg$FAILED) {
        s6 = peg$parse_();
        s7 = peg$parseMultiplicativeExpr();
        if (s7 !== peg$FAILED) {
          s4 = [s4, s5, s6, s7];
          s3 = s4;
        } else {
          peg$currPos = s3;
          s3 = peg$FAILED;
        }
      } else {
        peg$currPos = s3;
        s3 = peg$FAILED;
      }
      while (s3 !== peg$FAILED) {
        s2.push(s3);
        s3 = peg$currPos;
        s4 = peg$parse_();
        s5 = input.charAt(peg$currPos);
        if (peg$r2.test(s5)) {
          peg$currPos++;
        } else {
          s5 = peg$FAILED;
          if (peg$silentFails === 0) {
            peg$fail(peg$e115);
          }
        }
        if (s5 !== peg$FAILED) {
          s6 = peg$parse_();
          s7 = peg$parseMultiplicativeExpr();
          if (s7 !== peg$FAILED) {
            s4 = [s4, s5, s6, s7];
            s3 = s4;
          } else {
            peg$currPos = s3;
            s3 = peg$FAILED;
          }
        } else {
          peg$currPos = s3;
          s3 = peg$FAILED;
        }
      }
      peg$savedPos = s0;
      s0 = peg$f176(s1, s2);
    } else {
      peg$currPos = s0;
      s0 = peg$FAILED;
    }
    return s0;
  }
  function peg$parseMultiplicativeExpr() {
    var s0, s1, s2, s3, s4, s5, s6, s7;
    s0 = peg$currPos;
    s1 = peg$parseUnaryExpr();
    if (s1 !== peg$FAILED) {
      s2 = [];
      s3 = peg$currPos;
      s4 = peg$parse_();
      s5 = input.charAt(peg$currPos);
      if (peg$r3.test(s5)) {
        peg$currPos++;
      } else {
        s5 = peg$FAILED;
        if (peg$silentFails === 0) {
          peg$fail(peg$e116);
        }
      }
      if (s5 !== peg$FAILED) {
        s6 = peg$parse_();
        s7 = peg$parseUnaryExpr();
        if (s7 !== peg$FAILED) {
          s4 = [s4, s5, s6, s7];
          s3 = s4;
        } else {
          peg$currPos = s3;
          s3 = peg$FAILED;
        }
      } else {
        peg$currPos = s3;
        s3 = peg$FAILED;
      }
      while (s3 !== peg$FAILED) {
        s2.push(s3);
        s3 = peg$currPos;
        s4 = peg$parse_();
        s5 = input.charAt(peg$currPos);
        if (peg$r3.test(s5)) {
          peg$currPos++;
        } else {
          s5 = peg$FAILED;
          if (peg$silentFails === 0) {
            peg$fail(peg$e116);
          }
        }
        if (s5 !== peg$FAILED) {
          s6 = peg$parse_();
          s7 = peg$parseUnaryExpr();
          if (s7 !== peg$FAILED) {
            s4 = [s4, s5, s6, s7];
            s3 = s4;
          } else {
            peg$currPos = s3;
            s3 = peg$FAILED;
          }
        } else {
          peg$currPos = s3;
          s3 = peg$FAILED;
        }
      }
      peg$savedPos = s0;
      s0 = peg$f177(s1, s2);
    } else {
      peg$currPos = s0;
      s0 = peg$FAILED;
    }
    return s0;
  }
  function peg$parseUnaryExpr() {
    var s0, s1, s2, s3;
    s0 = peg$currPos;
    if (input.substr(peg$currPos, 3) === peg$c113) {
      s1 = peg$c113;
      peg$currPos += 3;
    } else {
      s1 = peg$FAILED;
      if (peg$silentFails === 0) {
        peg$fail(peg$e117);
      }
    }
    if (s1 !== peg$FAILED) {
      s2 = peg$parse__();
      if (s2 !== peg$FAILED) {
        s3 = peg$parseUnaryExpr();
        if (s3 !== peg$FAILED) {
          peg$savedPos = s0;
          s0 = peg$f178(s3);
        } else {
          peg$currPos = s0;
          s0 = peg$FAILED;
        }
      } else {
        peg$currPos = s0;
        s0 = peg$FAILED;
      }
    } else {
      peg$currPos = s0;
      s0 = peg$FAILED;
    }
    if (s0 === peg$FAILED) {
      s0 = peg$currPos;
      if (input.charCodeAt(peg$currPos) === 45) {
        s1 = peg$c114;
        peg$currPos++;
      } else {
        s1 = peg$FAILED;
        if (peg$silentFails === 0) {
          peg$fail(peg$e118);
        }
      }
      if (s1 !== peg$FAILED) {
        s2 = peg$parsePostfixExpr();
        if (s2 !== peg$FAILED) {
          peg$savedPos = s0;
          s0 = peg$f179(s2);
        } else {
          peg$currPos = s0;
          s0 = peg$FAILED;
        }
      } else {
        peg$currPos = s0;
        s0 = peg$FAILED;
      }
      if (s0 === peg$FAILED) {
        s0 = peg$parsePostfixExpr();
      }
    }
    return s0;
  }
  function peg$parsePostfixExpr() {
    var s0, s1, s2, s3;
    s0 = peg$currPos;
    s1 = peg$parsePrimaryExpr();
    if (s1 !== peg$FAILED) {
      s2 = [];
      s3 = peg$parsePostfixOp();
      while (s3 !== peg$FAILED) {
        s2.push(s3);
        s3 = peg$parsePostfixOp();
      }
      peg$savedPos = s0;
      s0 = peg$f180(s1, s2);
    } else {
      peg$currPos = s0;
      s0 = peg$FAILED;
    }
    return s0;
  }
  function peg$parsePostfixOp() {
    var s0, s1, s2, s3, s5;
    s0 = peg$currPos;
    if (input.charCodeAt(peg$currPos) === 46) {
      s1 = peg$c115;
      peg$currPos++;
    } else {
      s1 = peg$FAILED;
      if (peg$silentFails === 0) {
        peg$fail(peg$e119);
      }
    }
    if (s1 !== peg$FAILED) {
      s2 = peg$parseIdentifier();
      if (s2 !== peg$FAILED) {
        peg$savedPos = s0;
        s0 = peg$f181(s2);
      } else {
        peg$currPos = s0;
        s0 = peg$FAILED;
      }
    } else {
      peg$currPos = s0;
      s0 = peg$FAILED;
    }
    if (s0 === peg$FAILED) {
      s0 = peg$currPos;
      if (input.charCodeAt(peg$currPos) === 40) {
        s1 = peg$c30;
        peg$currPos++;
      } else {
        s1 = peg$FAILED;
        if (peg$silentFails === 0) {
          peg$fail(peg$e30);
        }
      }
      if (s1 !== peg$FAILED) {
        s2 = peg$parse_();
        s3 = peg$parseArgList();
        if (s3 !== peg$FAILED) {
          peg$parse_();
          if (input.charCodeAt(peg$currPos) === 41) {
            s5 = peg$c31;
            peg$currPos++;
          } else {
            s5 = peg$FAILED;
            if (peg$silentFails === 0) {
              peg$fail(peg$e31);
            }
          }
          if (s5 !== peg$FAILED) {
            peg$savedPos = s0;
            s0 = peg$f182(s3);
          } else {
            peg$currPos = s0;
            s0 = peg$FAILED;
          }
        } else {
          peg$currPos = s0;
          s0 = peg$FAILED;
        }
      } else {
        peg$currPos = s0;
        s0 = peg$FAILED;
      }
      if (s0 === peg$FAILED) {
        s0 = peg$currPos;
        if (input.charCodeAt(peg$currPos) === 91) {
          s1 = peg$c27;
          peg$currPos++;
        } else {
          s1 = peg$FAILED;
          if (peg$silentFails === 0) {
            peg$fail(peg$e27);
          }
        }
        if (s1 !== peg$FAILED) {
          s2 = peg$parse_();
          s3 = peg$parseOrExpr();
          if (s3 !== peg$FAILED) {
            peg$parse_();
            if (input.charCodeAt(peg$currPos) === 93) {
              s5 = peg$c28;
              peg$currPos++;
            } else {
              s5 = peg$FAILED;
              if (peg$silentFails === 0) {
                peg$fail(peg$e28);
              }
            }
            if (s5 !== peg$FAILED) {
              peg$savedPos = s0;
              s0 = peg$f183(s3);
            } else {
              peg$currPos = s0;
              s0 = peg$FAILED;
            }
          } else {
            peg$currPos = s0;
            s0 = peg$FAILED;
          }
        } else {
          peg$currPos = s0;
          s0 = peg$FAILED;
        }
      }
    }
    return s0;
  }
  function peg$parseArgList() {
    var s0, s1, s2, s3, s4, s5, s6, s7;
    s0 = peg$currPos;
    s1 = peg$parseOrExpr();
    if (s1 !== peg$FAILED) {
      s2 = [];
      s3 = peg$currPos;
      s4 = peg$parse_();
      if (input.charCodeAt(peg$currPos) === 44) {
        s5 = peg$c8;
        peg$currPos++;
      } else {
        s5 = peg$FAILED;
        if (peg$silentFails === 0) {
          peg$fail(peg$e8);
        }
      }
      if (s5 !== peg$FAILED) {
        s6 = peg$parse_();
        s7 = peg$parseOrExpr();
        if (s7 !== peg$FAILED) {
          s4 = [s4, s5, s6, s7];
          s3 = s4;
        } else {
          peg$currPos = s3;
          s3 = peg$FAILED;
        }
      } else {
        peg$currPos = s3;
        s3 = peg$FAILED;
      }
      while (s3 !== peg$FAILED) {
        s2.push(s3);
        s3 = peg$currPos;
        s4 = peg$parse_();
        if (input.charCodeAt(peg$currPos) === 44) {
          s5 = peg$c8;
          peg$currPos++;
        } else {
          s5 = peg$FAILED;
          if (peg$silentFails === 0) {
            peg$fail(peg$e8);
          }
        }
        if (s5 !== peg$FAILED) {
          s6 = peg$parse_();
          s7 = peg$parseOrExpr();
          if (s7 !== peg$FAILED) {
            s4 = [s4, s5, s6, s7];
            s3 = s4;
          } else {
            peg$currPos = s3;
            s3 = peg$FAILED;
          }
        } else {
          peg$currPos = s3;
          s3 = peg$FAILED;
        }
      }
      peg$savedPos = s0;
      s0 = peg$f184(s1, s2);
    } else {
      peg$currPos = s0;
      s0 = peg$FAILED;
    }
    if (s0 === peg$FAILED) {
      s0 = peg$currPos;
      s1 = peg$parse_();
      peg$savedPos = s0;
      s1 = peg$f185();
      s0 = s1;
    }
    return s0;
  }
  function peg$parseCallExpression() {
    var s0, s1, s3, s5, s7;
    s0 = peg$currPos;
    s1 = peg$parseQualifiedName();
    if (s1 !== peg$FAILED) {
      peg$parse_();
      if (input.charCodeAt(peg$currPos) === 40) {
        s3 = peg$c30;
        peg$currPos++;
      } else {
        s3 = peg$FAILED;
        if (peg$silentFails === 0) {
          peg$fail(peg$e30);
        }
      }
      if (s3 !== peg$FAILED) {
        peg$parse_();
        s5 = peg$parseArgList();
        if (s5 !== peg$FAILED) {
          peg$parse_();
          if (input.charCodeAt(peg$currPos) === 41) {
            s7 = peg$c31;
            peg$currPos++;
          } else {
            s7 = peg$FAILED;
            if (peg$silentFails === 0) {
              peg$fail(peg$e31);
            }
          }
          if (s7 !== peg$FAILED) {
            peg$savedPos = s0;
            s0 = peg$f186(s1, s5);
          } else {
            peg$currPos = s0;
            s0 = peg$FAILED;
          }
        } else {
          peg$currPos = s0;
          s0 = peg$FAILED;
        }
      } else {
        peg$currPos = s0;
        s0 = peg$FAILED;
      }
    } else {
      peg$currPos = s0;
      s0 = peg$FAILED;
    }
    return s0;
  }
  function peg$parsePrimaryExpr() {
    var s0, s1, s2, s3, s4, s5, s6, s7, s9, s11;
    s0 = peg$currPos;
    if (input.substr(peg$currPos, 3) === peg$c116) {
      s1 = peg$c116;
      peg$currPos += 3;
    } else {
      s1 = peg$FAILED;
      if (peg$silentFails === 0) {
        peg$fail(peg$e120);
      }
    }
    if (s1 !== peg$FAILED) {
      s2 = peg$parse_();
      if (input.charCodeAt(peg$currPos) === 40) {
        s3 = peg$c30;
        peg$currPos++;
      } else {
        s3 = peg$FAILED;
        if (peg$silentFails === 0) {
          peg$fail(peg$e30);
        }
      }
      if (s3 !== peg$FAILED) {
        s4 = peg$parse_();
        s5 = peg$parseOrExpr();
        if (s5 !== peg$FAILED) {
          s6 = peg$parse_();
          if (input.charCodeAt(peg$currPos) === 41) {
            s7 = peg$c31;
            peg$currPos++;
          } else {
            s7 = peg$FAILED;
            if (peg$silentFails === 0) {
              peg$fail(peg$e31);
            }
          }
          if (s7 !== peg$FAILED) {
            peg$savedPos = s0;
            s0 = peg$f187(s5);
          } else {
            peg$currPos = s0;
            s0 = peg$FAILED;
          }
        } else {
          peg$currPos = s0;
          s0 = peg$FAILED;
        }
      } else {
        peg$currPos = s0;
        s0 = peg$FAILED;
      }
    } else {
      peg$currPos = s0;
      s0 = peg$FAILED;
    }
    if (s0 === peg$FAILED) {
      s0 = peg$currPos;
      if (input.substr(peg$currPos, 6) === peg$c117) {
        s1 = peg$c117;
        peg$currPos += 6;
      } else {
        s1 = peg$FAILED;
        if (peg$silentFails === 0) {
          peg$fail(peg$e121);
        }
      }
      if (s1 !== peg$FAILED) {
        if (input.charCodeAt(peg$currPos) === 46) {
          s2 = peg$c115;
          peg$currPos++;
        } else {
          s2 = peg$FAILED;
          if (peg$silentFails === 0) {
            peg$fail(peg$e119);
          }
        }
        if (s2 !== peg$FAILED) {
          s3 = peg$parseIdentifier();
          if (s3 !== peg$FAILED) {
            peg$savedPos = s0;
            s0 = peg$f188(s3);
          } else {
            peg$currPos = s0;
            s0 = peg$FAILED;
          }
        } else {
          peg$currPos = s0;
          s0 = peg$FAILED;
        }
      } else {
        peg$currPos = s0;
        s0 = peg$FAILED;
      }
      if (s0 === peg$FAILED) {
        s0 = peg$currPos;
        if (input.substr(peg$currPos, 6) === peg$c117) {
          s1 = peg$c117;
          peg$currPos += 6;
        } else {
          s1 = peg$FAILED;
          if (peg$silentFails === 0) {
            peg$fail(peg$e121);
          }
        }
        if (s1 !== peg$FAILED) {
          s2 = peg$currPos;
          peg$silentFails++;
          s3 = peg$parseIdentChar();
          peg$silentFails--;
          if (s3 === peg$FAILED) {
            s2 = void 0;
          } else {
            peg$currPos = s2;
            s2 = peg$FAILED;
          }
          if (s2 !== peg$FAILED) {
            peg$savedPos = s0;
            s0 = peg$f189();
          } else {
            peg$currPos = s0;
            s0 = peg$FAILED;
          }
        } else {
          peg$currPos = s0;
          s0 = peg$FAILED;
        }
        if (s0 === peg$FAILED) {
          s0 = peg$currPos;
          if (input.substr(peg$currPos, 5) === peg$c39) {
            s1 = peg$c39;
            peg$currPos += 5;
          } else {
            s1 = peg$FAILED;
            if (peg$silentFails === 0) {
              peg$fail(peg$e39);
            }
          }
          if (s1 !== peg$FAILED) {
            if (input.charCodeAt(peg$currPos) === 46) {
              s2 = peg$c115;
              peg$currPos++;
            } else {
              s2 = peg$FAILED;
              if (peg$silentFails === 0) {
                peg$fail(peg$e119);
              }
            }
            if (s2 !== peg$FAILED) {
              s3 = peg$parseIdentifier();
              if (s3 !== peg$FAILED) {
                peg$savedPos = s0;
                s0 = peg$f190(s3);
              } else {
                peg$currPos = s0;
                s0 = peg$FAILED;
              }
            } else {
              peg$currPos = s0;
              s0 = peg$FAILED;
            }
          } else {
            peg$currPos = s0;
            s0 = peg$FAILED;
          }
          if (s0 === peg$FAILED) {
            s0 = peg$currPos;
            if (input.substr(peg$currPos, 3) === peg$c118) {
              s1 = peg$c118;
              peg$currPos += 3;
            } else {
              s1 = peg$FAILED;
              if (peg$silentFails === 0) {
                peg$fail(peg$e122);
              }
            }
            if (s1 !== peg$FAILED) {
              s2 = peg$currPos;
              peg$silentFails++;
              s3 = peg$parseIdentChar();
              peg$silentFails--;
              if (s3 === peg$FAILED) {
                s2 = void 0;
              } else {
                peg$currPos = s2;
                s2 = peg$FAILED;
              }
              if (s2 !== peg$FAILED) {
                peg$savedPos = s0;
                s0 = peg$f191();
              } else {
                peg$currPos = s0;
                s0 = peg$FAILED;
              }
            } else {
              peg$currPos = s0;
              s0 = peg$FAILED;
            }
            if (s0 === peg$FAILED) {
              s0 = peg$currPos;
              s1 = peg$parseQuantifierName();
              if (s1 !== peg$FAILED) {
                s2 = peg$parse_();
                if (input.charCodeAt(peg$currPos) === 40) {
                  s3 = peg$c30;
                  peg$currPos++;
                } else {
                  s3 = peg$FAILED;
                  if (peg$silentFails === 0) {
                    peg$fail(peg$e30);
                  }
                }
                if (s3 !== peg$FAILED) {
                  s4 = peg$parse_();
                  s5 = peg$parseOrExpr();
                  if (s5 !== peg$FAILED) {
                    s6 = peg$parse_();
                    if (input.charCodeAt(peg$currPos) === 44) {
                      s7 = peg$c8;
                      peg$currPos++;
                    } else {
                      s7 = peg$FAILED;
                      if (peg$silentFails === 0) {
                        peg$fail(peg$e8);
                      }
                    }
                    if (s7 !== peg$FAILED) {
                      peg$parse_();
                      s9 = peg$parseLambdaExpr();
                      if (s9 !== peg$FAILED) {
                        peg$parse_();
                        if (input.charCodeAt(peg$currPos) === 41) {
                          s11 = peg$c31;
                          peg$currPos++;
                        } else {
                          s11 = peg$FAILED;
                          if (peg$silentFails === 0) {
                            peg$fail(peg$e31);
                          }
                        }
                        if (s11 !== peg$FAILED) {
                          peg$savedPos = s0;
                          s0 = peg$f192(s1, s5, s9);
                        } else {
                          peg$currPos = s0;
                          s0 = peg$FAILED;
                        }
                      } else {
                        peg$currPos = s0;
                        s0 = peg$FAILED;
                      }
                    } else {
                      peg$currPos = s0;
                      s0 = peg$FAILED;
                    }
                  } else {
                    peg$currPos = s0;
                    s0 = peg$FAILED;
                  }
                } else {
                  peg$currPos = s0;
                  s0 = peg$FAILED;
                }
              } else {
                peg$currPos = s0;
                s0 = peg$FAILED;
              }
              if (s0 === peg$FAILED) {
                s0 = peg$currPos;
                s1 = peg$parseQuantifierName();
                if (s1 !== peg$FAILED) {
                  s2 = peg$parse__();
                  if (s2 !== peg$FAILED) {
                    s3 = peg$parseIdentifier();
                    if (s3 !== peg$FAILED) {
                      s4 = peg$parse__();
                      if (s4 !== peg$FAILED) {
                        if (input.substr(peg$currPos, 2) === peg$c40) {
                          s5 = peg$c40;
                          peg$currPos += 2;
                        } else {
                          s5 = peg$FAILED;
                          if (peg$silentFails === 0) {
                            peg$fail(peg$e40);
                          }
                        }
                        if (s5 !== peg$FAILED) {
                          s6 = peg$parse__();
                          if (s6 !== peg$FAILED) {
                            s7 = peg$parseOrExpr();
                            if (s7 !== peg$FAILED) {
                              peg$parse_();
                              if (input.charCodeAt(peg$currPos) === 58) {
                                s9 = peg$c4;
                                peg$currPos++;
                              } else {
                                s9 = peg$FAILED;
                                if (peg$silentFails === 0) {
                                  peg$fail(peg$e4);
                                }
                              }
                              if (s9 !== peg$FAILED) {
                                peg$parse_();
                                s11 = peg$parseOrExpr();
                                if (s11 !== peg$FAILED) {
                                  peg$savedPos = s0;
                                  s0 = peg$f193(s1, s3, s7, s11);
                                } else {
                                  peg$currPos = s0;
                                  s0 = peg$FAILED;
                                }
                              } else {
                                peg$currPos = s0;
                                s0 = peg$FAILED;
                              }
                            } else {
                              peg$currPos = s0;
                              s0 = peg$FAILED;
                            }
                          } else {
                            peg$currPos = s0;
                            s0 = peg$FAILED;
                          }
                        } else {
                          peg$currPos = s0;
                          s0 = peg$FAILED;
                        }
                      } else {
                        peg$currPos = s0;
                        s0 = peg$FAILED;
                      }
                    } else {
                      peg$currPos = s0;
                      s0 = peg$FAILED;
                    }
                  } else {
                    peg$currPos = s0;
                    s0 = peg$FAILED;
                  }
                } else {
                  peg$currPos = s0;
                  s0 = peg$FAILED;
                }
                if (s0 === peg$FAILED) {
                  s0 = peg$currPos;
                  if (input.charCodeAt(peg$currPos) === 40) {
                    s1 = peg$c30;
                    peg$currPos++;
                  } else {
                    s1 = peg$FAILED;
                    if (peg$silentFails === 0) {
                      peg$fail(peg$e30);
                    }
                  }
                  if (s1 !== peg$FAILED) {
                    s2 = peg$parse_();
                    s3 = peg$parseLambdaParams();
                    if (s3 !== peg$FAILED) {
                      s4 = peg$parse_();
                      if (input.charCodeAt(peg$currPos) === 41) {
                        s5 = peg$c31;
                        peg$currPos++;
                      } else {
                        s5 = peg$FAILED;
                        if (peg$silentFails === 0) {
                          peg$fail(peg$e31);
                        }
                      }
                      if (s5 !== peg$FAILED) {
                        s6 = peg$parse_();
                        if (input.substr(peg$currPos, 2) === peg$c119) {
                          s7 = peg$c119;
                          peg$currPos += 2;
                        } else {
                          s7 = peg$FAILED;
                          if (peg$silentFails === 0) {
                            peg$fail(peg$e123);
                          }
                        }
                        if (s7 !== peg$FAILED) {
                          peg$parse_();
                          s9 = peg$parseOrExpr();
                          if (s9 !== peg$FAILED) {
                            peg$savedPos = s0;
                            s0 = peg$f194(s3, s9);
                          } else {
                            peg$currPos = s0;
                            s0 = peg$FAILED;
                          }
                        } else {
                          peg$currPos = s0;
                          s0 = peg$FAILED;
                        }
                      } else {
                        peg$currPos = s0;
                        s0 = peg$FAILED;
                      }
                    } else {
                      peg$currPos = s0;
                      s0 = peg$FAILED;
                    }
                  } else {
                    peg$currPos = s0;
                    s0 = peg$FAILED;
                  }
                  if (s0 === peg$FAILED) {
                    s0 = peg$currPos;
                    s1 = peg$parseIdentifier();
                    if (s1 !== peg$FAILED) {
                      s2 = peg$parse_();
                      if (input.substr(peg$currPos, 2) === peg$c119) {
                        s3 = peg$c119;
                        peg$currPos += 2;
                      } else {
                        s3 = peg$FAILED;
                        if (peg$silentFails === 0) {
                          peg$fail(peg$e123);
                        }
                      }
                      if (s3 !== peg$FAILED) {
                        s4 = peg$parse_();
                        s5 = peg$parseOrExpr();
                        if (s5 !== peg$FAILED) {
                          peg$savedPos = s0;
                          s0 = peg$f195(s1, s5);
                        } else {
                          peg$currPos = s0;
                          s0 = peg$FAILED;
                        }
                      } else {
                        peg$currPos = s0;
                        s0 = peg$FAILED;
                      }
                    } else {
                      peg$currPos = s0;
                      s0 = peg$FAILED;
                    }
                    if (s0 === peg$FAILED) {
                      s0 = peg$currPos;
                      if (input.charCodeAt(peg$currPos) === 91) {
                        s1 = peg$c27;
                        peg$currPos++;
                      } else {
                        s1 = peg$FAILED;
                        if (peg$silentFails === 0) {
                          peg$fail(peg$e27);
                        }
                      }
                      if (s1 !== peg$FAILED) {
                        s2 = peg$parse_();
                        s3 = peg$parseArgList();
                        if (s3 !== peg$FAILED) {
                          s4 = peg$parse_();
                          if (input.charCodeAt(peg$currPos) === 93) {
                            s5 = peg$c28;
                            peg$currPos++;
                          } else {
                            s5 = peg$FAILED;
                            if (peg$silentFails === 0) {
                              peg$fail(peg$e28);
                            }
                          }
                          if (s5 !== peg$FAILED) {
                            peg$savedPos = s0;
                            s0 = peg$f196(s3);
                          } else {
                            peg$currPos = s0;
                            s0 = peg$FAILED;
                          }
                        } else {
                          peg$currPos = s0;
                          s0 = peg$FAILED;
                        }
                      } else {
                        peg$currPos = s0;
                        s0 = peg$FAILED;
                      }
                      if (s0 === peg$FAILED) {
                        s0 = peg$currPos;
                        if (input.charCodeAt(peg$currPos) === 40) {
                          s1 = peg$c30;
                          peg$currPos++;
                        } else {
                          s1 = peg$FAILED;
                          if (peg$silentFails === 0) {
                            peg$fail(peg$e30);
                          }
                        }
                        if (s1 !== peg$FAILED) {
                          s2 = peg$parse_();
                          s3 = peg$parseOrExpr();
                          if (s3 !== peg$FAILED) {
                            s4 = peg$parse_();
                            if (input.charCodeAt(peg$currPos) === 41) {
                              s5 = peg$c31;
                              peg$currPos++;
                            } else {
                              s5 = peg$FAILED;
                              if (peg$silentFails === 0) {
                                peg$fail(peg$e31);
                              }
                            }
                            if (s5 !== peg$FAILED) {
                              peg$savedPos = s0;
                              s0 = peg$f197(s3);
                            } else {
                              peg$currPos = s0;
                              s0 = peg$FAILED;
                            }
                          } else {
                            peg$currPos = s0;
                            s0 = peg$FAILED;
                          }
                        } else {
                          peg$currPos = s0;
                          s0 = peg$FAILED;
                        }
                        if (s0 === peg$FAILED) {
                          s0 = peg$parseDurationLit();
                          if (s0 === peg$FAILED) {
                            s0 = peg$parseNumberLit();
                            if (s0 === peg$FAILED) {
                              s0 = peg$parseStringLit();
                              if (s0 === peg$FAILED) {
                                s0 = peg$parseBoolLit();
                                if (s0 === peg$FAILED) {
                                  s0 = peg$parseNullLit();
                                  if (s0 === peg$FAILED) {
                                    s0 = peg$currPos;
                                    s1 = peg$parseIdentifier();
                                    if (s1 !== peg$FAILED) {
                                      s2 = peg$currPos;
                                      peg$silentFails++;
                                      s3 = peg$currPos;
                                      s4 = peg$parse_();
                                      if (input.substr(peg$currPos, 2) === peg$c119) {
                                        s5 = peg$c119;
                                        peg$currPos += 2;
                                      } else {
                                        s5 = peg$FAILED;
                                        if (peg$silentFails === 0) {
                                          peg$fail(peg$e123);
                                        }
                                      }
                                      if (s5 !== peg$FAILED) {
                                        s4 = [s4, s5];
                                        s3 = s4;
                                      } else {
                                        peg$currPos = s3;
                                        s3 = peg$FAILED;
                                      }
                                      peg$silentFails--;
                                      if (s3 === peg$FAILED) {
                                        s2 = void 0;
                                      } else {
                                        peg$currPos = s2;
                                        s2 = peg$FAILED;
                                      }
                                      if (s2 !== peg$FAILED) {
                                        peg$savedPos = s0;
                                        s0 = peg$f198(s1);
                                      } else {
                                        peg$currPos = s0;
                                        s0 = peg$FAILED;
                                      }
                                    } else {
                                      peg$currPos = s0;
                                      s0 = peg$FAILED;
                                    }
                                  }
                                }
                              }
                            }
                          }
                        }
                      }
                    }
                  }
                }
              }
            }
          }
        }
      }
    }
    return s0;
  }
  function peg$parseQuantifierName() {
    var s0, s1;
    s0 = peg$currPos;
    if (input.substr(peg$currPos, 3) === peg$c75) {
      s1 = peg$c75;
      peg$currPos += 3;
    } else {
      s1 = peg$FAILED;
      if (peg$silentFails === 0) {
        peg$fail(peg$e76);
      }
    }
    if (s1 !== peg$FAILED) {
      peg$savedPos = s0;
      s1 = peg$f199();
    }
    s0 = s1;
    if (s0 === peg$FAILED) {
      s0 = peg$currPos;
      if (input.substr(peg$currPos, 3) === peg$c120) {
        s1 = peg$c120;
        peg$currPos += 3;
      } else {
        s1 = peg$FAILED;
        if (peg$silentFails === 0) {
          peg$fail(peg$e124);
        }
      }
      if (s1 !== peg$FAILED) {
        peg$savedPos = s0;
        s1 = peg$f200();
      }
      s0 = s1;
      if (s0 === peg$FAILED) {
        s0 = peg$currPos;
        if (input.substr(peg$currPos, 4) === peg$c121) {
          s1 = peg$c121;
          peg$currPos += 4;
        } else {
          s1 = peg$FAILED;
          if (peg$silentFails === 0) {
            peg$fail(peg$e125);
          }
        }
        if (s1 !== peg$FAILED) {
          peg$savedPos = s0;
          s1 = peg$f201();
        }
        s0 = s1;
        if (s0 === peg$FAILED) {
          s0 = peg$currPos;
          if (input.substr(peg$currPos, 5) === peg$c122) {
            s1 = peg$c122;
            peg$currPos += 5;
          } else {
            s1 = peg$FAILED;
            if (peg$silentFails === 0) {
              peg$fail(peg$e126);
            }
          }
          if (s1 !== peg$FAILED) {
            peg$savedPos = s0;
            s1 = peg$f202();
          }
          s0 = s1;
          if (s0 === peg$FAILED) {
            s0 = peg$currPos;
            if (input.substr(peg$currPos, 3) === peg$c123) {
              s1 = peg$c123;
              peg$currPos += 3;
            } else {
              s1 = peg$FAILED;
              if (peg$silentFails === 0) {
                peg$fail(peg$e127);
              }
            }
            if (s1 !== peg$FAILED) {
              peg$savedPos = s0;
              s1 = peg$f203();
            }
            s0 = s1;
            if (s0 === peg$FAILED) {
              s0 = peg$currPos;
              if (input.substr(peg$currPos, 6) === peg$c124) {
                s1 = peg$c124;
                peg$currPos += 6;
              } else {
                s1 = peg$FAILED;
                if (peg$silentFails === 0) {
                  peg$fail(peg$e128);
                }
              }
              if (s1 !== peg$FAILED) {
                peg$savedPos = s0;
                s1 = peg$f204();
              }
              s0 = s1;
            }
          }
        }
      }
    }
    return s0;
  }
  function peg$parseLambdaExpr() {
    var s0, s1, s3, s5, s7, s9;
    s0 = peg$currPos;
    if (input.charCodeAt(peg$currPos) === 40) {
      s1 = peg$c30;
      peg$currPos++;
    } else {
      s1 = peg$FAILED;
      if (peg$silentFails === 0) {
        peg$fail(peg$e30);
      }
    }
    if (s1 !== peg$FAILED) {
      peg$parse_();
      s3 = peg$parseLambdaParams();
      if (s3 !== peg$FAILED) {
        peg$parse_();
        if (input.charCodeAt(peg$currPos) === 41) {
          s5 = peg$c31;
          peg$currPos++;
        } else {
          s5 = peg$FAILED;
          if (peg$silentFails === 0) {
            peg$fail(peg$e31);
          }
        }
        if (s5 !== peg$FAILED) {
          peg$parse_();
          if (input.substr(peg$currPos, 2) === peg$c119) {
            s7 = peg$c119;
            peg$currPos += 2;
          } else {
            s7 = peg$FAILED;
            if (peg$silentFails === 0) {
              peg$fail(peg$e123);
            }
          }
          if (s7 !== peg$FAILED) {
            peg$parse_();
            s9 = peg$parseOrExpr();
            if (s9 !== peg$FAILED) {
              peg$savedPos = s0;
              s0 = peg$f205(s3, s9);
            } else {
              peg$currPos = s0;
              s0 = peg$FAILED;
            }
          } else {
            peg$currPos = s0;
            s0 = peg$FAILED;
          }
        } else {
          peg$currPos = s0;
          s0 = peg$FAILED;
        }
      } else {
        peg$currPos = s0;
        s0 = peg$FAILED;
      }
    } else {
      peg$currPos = s0;
      s0 = peg$FAILED;
    }
    if (s0 === peg$FAILED) {
      s0 = peg$currPos;
      s1 = peg$parseIdentifier();
      if (s1 !== peg$FAILED) {
        peg$parse_();
        if (input.substr(peg$currPos, 2) === peg$c119) {
          s3 = peg$c119;
          peg$currPos += 2;
        } else {
          s3 = peg$FAILED;
          if (peg$silentFails === 0) {
            peg$fail(peg$e123);
          }
        }
        if (s3 !== peg$FAILED) {
          peg$parse_();
          s5 = peg$parseOrExpr();
          if (s5 !== peg$FAILED) {
            peg$savedPos = s0;
            s0 = peg$f206(s1, s5);
          } else {
            peg$currPos = s0;
            s0 = peg$FAILED;
          }
        } else {
          peg$currPos = s0;
          s0 = peg$FAILED;
        }
      } else {
        peg$currPos = s0;
        s0 = peg$FAILED;
      }
    }
    return s0;
  }
  function peg$parseLambdaParams() {
    var s0, s1, s2, s3, s4, s5, s6, s7;
    s0 = peg$currPos;
    s1 = peg$parseIdentifier();
    if (s1 !== peg$FAILED) {
      s2 = [];
      s3 = peg$currPos;
      s4 = peg$parse_();
      if (input.charCodeAt(peg$currPos) === 44) {
        s5 = peg$c8;
        peg$currPos++;
      } else {
        s5 = peg$FAILED;
        if (peg$silentFails === 0) {
          peg$fail(peg$e8);
        }
      }
      if (s5 !== peg$FAILED) {
        s6 = peg$parse_();
        s7 = peg$parseIdentifier();
        if (s7 !== peg$FAILED) {
          s4 = [s4, s5, s6, s7];
          s3 = s4;
        } else {
          peg$currPos = s3;
          s3 = peg$FAILED;
        }
      } else {
        peg$currPos = s3;
        s3 = peg$FAILED;
      }
      while (s3 !== peg$FAILED) {
        s2.push(s3);
        s3 = peg$currPos;
        s4 = peg$parse_();
        if (input.charCodeAt(peg$currPos) === 44) {
          s5 = peg$c8;
          peg$currPos++;
        } else {
          s5 = peg$FAILED;
          if (peg$silentFails === 0) {
            peg$fail(peg$e8);
          }
        }
        if (s5 !== peg$FAILED) {
          s6 = peg$parse_();
          s7 = peg$parseIdentifier();
          if (s7 !== peg$FAILED) {
            s4 = [s4, s5, s6, s7];
            s3 = s4;
          } else {
            peg$currPos = s3;
            s3 = peg$FAILED;
          }
        } else {
          peg$currPos = s3;
          s3 = peg$FAILED;
        }
      }
      peg$savedPos = s0;
      s0 = peg$f207(s1, s2);
    } else {
      peg$currPos = s0;
      s0 = peg$FAILED;
    }
    if (s0 === peg$FAILED) {
      s0 = peg$currPos;
      s1 = peg$parse_();
      peg$savedPos = s0;
      s1 = peg$f208();
      s0 = s1;
    }
    return s0;
  }
  function peg$parseLiteral() {
    var s0;
    s0 = peg$parseStringLit();
    if (s0 === peg$FAILED) {
      s0 = peg$parseNumberLit();
      if (s0 === peg$FAILED) {
        s0 = peg$parseBoolLit();
        if (s0 === peg$FAILED) {
          s0 = peg$parseNullLit();
          if (s0 === peg$FAILED) {
            s0 = peg$parseDurationLit();
          }
        }
      }
    }
    return s0;
  }
  function peg$parseStringLit() {
    var s0, s1, s2, s3;
    s0 = peg$currPos;
    if (input.charCodeAt(peg$currPos) === 34) {
      s1 = peg$c125;
      peg$currPos++;
    } else {
      s1 = peg$FAILED;
      if (peg$silentFails === 0) {
        peg$fail(peg$e129);
      }
    }
    if (s1 !== peg$FAILED) {
      s2 = [];
      s3 = peg$parseDoubleStringChar();
      while (s3 !== peg$FAILED) {
        s2.push(s3);
        s3 = peg$parseDoubleStringChar();
      }
      if (input.charCodeAt(peg$currPos) === 34) {
        s3 = peg$c125;
        peg$currPos++;
      } else {
        s3 = peg$FAILED;
        if (peg$silentFails === 0) {
          peg$fail(peg$e129);
        }
      }
      if (s3 !== peg$FAILED) {
        peg$savedPos = s0;
        s0 = peg$f209(s2);
      } else {
        peg$currPos = s0;
        s0 = peg$FAILED;
      }
    } else {
      peg$currPos = s0;
      s0 = peg$FAILED;
    }
    if (s0 === peg$FAILED) {
      s0 = peg$currPos;
      if (input.charCodeAt(peg$currPos) === 39) {
        s1 = peg$c126;
        peg$currPos++;
      } else {
        s1 = peg$FAILED;
        if (peg$silentFails === 0) {
          peg$fail(peg$e130);
        }
      }
      if (s1 !== peg$FAILED) {
        s2 = [];
        s3 = peg$parseSingleStringChar();
        while (s3 !== peg$FAILED) {
          s2.push(s3);
          s3 = peg$parseSingleStringChar();
        }
        if (input.charCodeAt(peg$currPos) === 39) {
          s3 = peg$c126;
          peg$currPos++;
        } else {
          s3 = peg$FAILED;
          if (peg$silentFails === 0) {
            peg$fail(peg$e130);
          }
        }
        if (s3 !== peg$FAILED) {
          peg$savedPos = s0;
          s0 = peg$f210(s2);
        } else {
          peg$currPos = s0;
          s0 = peg$FAILED;
        }
      } else {
        peg$currPos = s0;
        s0 = peg$FAILED;
      }
    }
    return s0;
  }
  function peg$parseDoubleStringChar() {
    var s0, s1, s2;
    s0 = peg$currPos;
    if (input.charCodeAt(peg$currPos) === 92) {
      s1 = peg$c127;
      peg$currPos++;
    } else {
      s1 = peg$FAILED;
      if (peg$silentFails === 0) {
        peg$fail(peg$e131);
      }
    }
    if (s1 !== peg$FAILED) {
      s2 = peg$parseEscapeChar();
      if (s2 !== peg$FAILED) {
        peg$savedPos = s0;
        s0 = peg$f211(s2);
      } else {
        peg$currPos = s0;
        s0 = peg$FAILED;
      }
    } else {
      peg$currPos = s0;
      s0 = peg$FAILED;
    }
    if (s0 === peg$FAILED) {
      s0 = input.charAt(peg$currPos);
      if (peg$r4.test(s0)) {
        peg$currPos++;
      } else {
        s0 = peg$FAILED;
        if (peg$silentFails === 0) {
          peg$fail(peg$e132);
        }
      }
    }
    return s0;
  }
  function peg$parseSingleStringChar() {
    var s0, s1, s2;
    s0 = peg$currPos;
    if (input.charCodeAt(peg$currPos) === 92) {
      s1 = peg$c127;
      peg$currPos++;
    } else {
      s1 = peg$FAILED;
      if (peg$silentFails === 0) {
        peg$fail(peg$e131);
      }
    }
    if (s1 !== peg$FAILED) {
      s2 = peg$parseEscapeChar();
      if (s2 !== peg$FAILED) {
        peg$savedPos = s0;
        s0 = peg$f212(s2);
      } else {
        peg$currPos = s0;
        s0 = peg$FAILED;
      }
    } else {
      peg$currPos = s0;
      s0 = peg$FAILED;
    }
    if (s0 === peg$FAILED) {
      s0 = input.charAt(peg$currPos);
      if (peg$r5.test(s0)) {
        peg$currPos++;
      } else {
        s0 = peg$FAILED;
        if (peg$silentFails === 0) {
          peg$fail(peg$e133);
        }
      }
    }
    return s0;
  }
  function peg$parseEscapeChar() {
    var s0, s1;
    s0 = peg$currPos;
    if (input.charCodeAt(peg$currPos) === 110) {
      s1 = peg$c128;
      peg$currPos++;
    } else {
      s1 = peg$FAILED;
      if (peg$silentFails === 0) {
        peg$fail(peg$e134);
      }
    }
    if (s1 !== peg$FAILED) {
      peg$savedPos = s0;
      s1 = peg$f213();
    }
    s0 = s1;
    if (s0 === peg$FAILED) {
      s0 = peg$currPos;
      if (input.charCodeAt(peg$currPos) === 116) {
        s1 = peg$c129;
        peg$currPos++;
      } else {
        s1 = peg$FAILED;
        if (peg$silentFails === 0) {
          peg$fail(peg$e135);
        }
      }
      if (s1 !== peg$FAILED) {
        peg$savedPos = s0;
        s1 = peg$f214();
      }
      s0 = s1;
      if (s0 === peg$FAILED) {
        s0 = peg$currPos;
        if (input.charCodeAt(peg$currPos) === 114) {
          s1 = peg$c130;
          peg$currPos++;
        } else {
          s1 = peg$FAILED;
          if (peg$silentFails === 0) {
            peg$fail(peg$e136);
          }
        }
        if (s1 !== peg$FAILED) {
          peg$savedPos = s0;
          s1 = peg$f215();
        }
        s0 = s1;
        if (s0 === peg$FAILED) {
          s0 = peg$currPos;
          if (input.charCodeAt(peg$currPos) === 92) {
            s1 = peg$c127;
            peg$currPos++;
          } else {
            s1 = peg$FAILED;
            if (peg$silentFails === 0) {
              peg$fail(peg$e131);
            }
          }
          if (s1 !== peg$FAILED) {
            peg$savedPos = s0;
            s1 = peg$f216();
          }
          s0 = s1;
          if (s0 === peg$FAILED) {
            s0 = peg$currPos;
            if (input.charCodeAt(peg$currPos) === 34) {
              s1 = peg$c125;
              peg$currPos++;
            } else {
              s1 = peg$FAILED;
              if (peg$silentFails === 0) {
                peg$fail(peg$e129);
              }
            }
            if (s1 !== peg$FAILED) {
              peg$savedPos = s0;
              s1 = peg$f217();
            }
            s0 = s1;
            if (s0 === peg$FAILED) {
              s0 = peg$currPos;
              if (input.charCodeAt(peg$currPos) === 39) {
                s1 = peg$c126;
                peg$currPos++;
              } else {
                s1 = peg$FAILED;
                if (peg$silentFails === 0) {
                  peg$fail(peg$e130);
                }
              }
              if (s1 !== peg$FAILED) {
                peg$savedPos = s0;
                s1 = peg$f218();
              }
              s0 = s1;
            }
          }
        }
      }
    }
    return s0;
  }
  function peg$parseNumberLit() {
    var s0, s1, s2, s3, s4, s5, s6;
    s0 = peg$currPos;
    s1 = peg$currPos;
    s2 = peg$currPos;
    s3 = [];
    s4 = input.charAt(peg$currPos);
    if (peg$r0.test(s4)) {
      peg$currPos++;
    } else {
      s4 = peg$FAILED;
      if (peg$silentFails === 0) {
        peg$fail(peg$e58);
      }
    }
    if (s4 !== peg$FAILED) {
      while (s4 !== peg$FAILED) {
        s3.push(s4);
        s4 = input.charAt(peg$currPos);
        if (peg$r0.test(s4)) {
          peg$currPos++;
        } else {
          s4 = peg$FAILED;
          if (peg$silentFails === 0) {
            peg$fail(peg$e58);
          }
        }
      }
    } else {
      s3 = peg$FAILED;
    }
    if (s3 !== peg$FAILED) {
      if (input.charCodeAt(peg$currPos) === 46) {
        s4 = peg$c115;
        peg$currPos++;
      } else {
        s4 = peg$FAILED;
        if (peg$silentFails === 0) {
          peg$fail(peg$e119);
        }
      }
      if (s4 !== peg$FAILED) {
        s5 = [];
        s6 = input.charAt(peg$currPos);
        if (peg$r0.test(s6)) {
          peg$currPos++;
        } else {
          s6 = peg$FAILED;
          if (peg$silentFails === 0) {
            peg$fail(peg$e58);
          }
        }
        if (s6 !== peg$FAILED) {
          while (s6 !== peg$FAILED) {
            s5.push(s6);
            s6 = input.charAt(peg$currPos);
            if (peg$r0.test(s6)) {
              peg$currPos++;
            } else {
              s6 = peg$FAILED;
              if (peg$silentFails === 0) {
                peg$fail(peg$e58);
              }
            }
          }
        } else {
          s5 = peg$FAILED;
        }
        if (s5 !== peg$FAILED) {
          s3 = [s3, s4, s5];
          s2 = s3;
        } else {
          peg$currPos = s2;
          s2 = peg$FAILED;
        }
      } else {
        peg$currPos = s2;
        s2 = peg$FAILED;
      }
    } else {
      peg$currPos = s2;
      s2 = peg$FAILED;
    }
    if (s2 !== peg$FAILED) {
      s1 = input.substring(s1, peg$currPos);
    } else {
      s1 = s2;
    }
    if (s1 !== peg$FAILED) {
      peg$savedPos = s0;
      s1 = peg$f219(s1);
    }
    s0 = s1;
    if (s0 === peg$FAILED) {
      s0 = peg$currPos;
      s1 = peg$currPos;
      s2 = [];
      s3 = input.charAt(peg$currPos);
      if (peg$r0.test(s3)) {
        peg$currPos++;
      } else {
        s3 = peg$FAILED;
        if (peg$silentFails === 0) {
          peg$fail(peg$e58);
        }
      }
      if (s3 !== peg$FAILED) {
        while (s3 !== peg$FAILED) {
          s2.push(s3);
          s3 = input.charAt(peg$currPos);
          if (peg$r0.test(s3)) {
            peg$currPos++;
          } else {
            s3 = peg$FAILED;
            if (peg$silentFails === 0) {
              peg$fail(peg$e58);
            }
          }
        }
      } else {
        s2 = peg$FAILED;
      }
      if (s2 !== peg$FAILED) {
        s1 = input.substring(s1, peg$currPos);
      } else {
        s1 = s2;
      }
      if (s1 !== peg$FAILED) {
        peg$savedPos = s0;
        s1 = peg$f220(s1);
      }
      s0 = s1;
    }
    return s0;
  }
  function peg$parseBoolLit() {
    var s0, s1, s2, s3;
    s0 = peg$currPos;
    if (input.substr(peg$currPos, 4) === peg$c131) {
      s1 = peg$c131;
      peg$currPos += 4;
    } else {
      s1 = peg$FAILED;
      if (peg$silentFails === 0) {
        peg$fail(peg$e137);
      }
    }
    if (s1 !== peg$FAILED) {
      s2 = peg$currPos;
      peg$silentFails++;
      s3 = peg$parseIdentChar();
      peg$silentFails--;
      if (s3 === peg$FAILED) {
        s2 = void 0;
      } else {
        peg$currPos = s2;
        s2 = peg$FAILED;
      }
      if (s2 !== peg$FAILED) {
        peg$savedPos = s0;
        s0 = peg$f221();
      } else {
        peg$currPos = s0;
        s0 = peg$FAILED;
      }
    } else {
      peg$currPos = s0;
      s0 = peg$FAILED;
    }
    if (s0 === peg$FAILED) {
      s0 = peg$currPos;
      if (input.substr(peg$currPos, 5) === peg$c132) {
        s1 = peg$c132;
        peg$currPos += 5;
      } else {
        s1 = peg$FAILED;
        if (peg$silentFails === 0) {
          peg$fail(peg$e138);
        }
      }
      if (s1 !== peg$FAILED) {
        s2 = peg$currPos;
        peg$silentFails++;
        s3 = peg$parseIdentChar();
        peg$silentFails--;
        if (s3 === peg$FAILED) {
          s2 = void 0;
        } else {
          peg$currPos = s2;
          s2 = peg$FAILED;
        }
        if (s2 !== peg$FAILED) {
          peg$savedPos = s0;
          s0 = peg$f222();
        } else {
          peg$currPos = s0;
          s0 = peg$FAILED;
        }
      } else {
        peg$currPos = s0;
        s0 = peg$FAILED;
      }
    }
    return s0;
  }
  function peg$parseNullLit() {
    var s0, s1, s2, s3;
    s0 = peg$currPos;
    if (input.substr(peg$currPos, 4) === peg$c133) {
      s1 = peg$c133;
      peg$currPos += 4;
    } else {
      s1 = peg$FAILED;
      if (peg$silentFails === 0) {
        peg$fail(peg$e139);
      }
    }
    if (s1 !== peg$FAILED) {
      s2 = peg$currPos;
      peg$silentFails++;
      s3 = peg$parseIdentChar();
      peg$silentFails--;
      if (s3 === peg$FAILED) {
        s2 = void 0;
      } else {
        peg$currPos = s2;
        s2 = peg$FAILED;
      }
      if (s2 !== peg$FAILED) {
        peg$savedPos = s0;
        s0 = peg$f223();
      } else {
        peg$currPos = s0;
        s0 = peg$FAILED;
      }
    } else {
      peg$currPos = s0;
      s0 = peg$FAILED;
    }
    return s0;
  }
  function peg$parseDurationLit() {
    var s0, s1, s2, s3, s4, s5, s6, s7;
    s0 = peg$currPos;
    s1 = peg$currPos;
    s2 = peg$currPos;
    s3 = [];
    s4 = input.charAt(peg$currPos);
    if (peg$r0.test(s4)) {
      peg$currPos++;
    } else {
      s4 = peg$FAILED;
      if (peg$silentFails === 0) {
        peg$fail(peg$e58);
      }
    }
    if (s4 !== peg$FAILED) {
      while (s4 !== peg$FAILED) {
        s3.push(s4);
        s4 = input.charAt(peg$currPos);
        if (peg$r0.test(s4)) {
          peg$currPos++;
        } else {
          s4 = peg$FAILED;
          if (peg$silentFails === 0) {
            peg$fail(peg$e58);
          }
        }
      }
    } else {
      s3 = peg$FAILED;
    }
    if (s3 !== peg$FAILED) {
      s4 = peg$currPos;
      if (input.charCodeAt(peg$currPos) === 46) {
        s5 = peg$c115;
        peg$currPos++;
      } else {
        s5 = peg$FAILED;
        if (peg$silentFails === 0) {
          peg$fail(peg$e119);
        }
      }
      if (s5 !== peg$FAILED) {
        s6 = [];
        s7 = input.charAt(peg$currPos);
        if (peg$r0.test(s7)) {
          peg$currPos++;
        } else {
          s7 = peg$FAILED;
          if (peg$silentFails === 0) {
            peg$fail(peg$e58);
          }
        }
        if (s7 !== peg$FAILED) {
          while (s7 !== peg$FAILED) {
            s6.push(s7);
            s7 = input.charAt(peg$currPos);
            if (peg$r0.test(s7)) {
              peg$currPos++;
            } else {
              s7 = peg$FAILED;
              if (peg$silentFails === 0) {
                peg$fail(peg$e58);
              }
            }
          }
        } else {
          s6 = peg$FAILED;
        }
        if (s6 !== peg$FAILED) {
          s5 = [s5, s6];
          s4 = s5;
        } else {
          peg$currPos = s4;
          s4 = peg$FAILED;
        }
      } else {
        peg$currPos = s4;
        s4 = peg$FAILED;
      }
      if (s4 === peg$FAILED) {
        s4 = null;
      }
      s3 = [s3, s4];
      s2 = s3;
    } else {
      peg$currPos = s2;
      s2 = peg$FAILED;
    }
    if (s2 !== peg$FAILED) {
      s1 = input.substring(s1, peg$currPos);
    } else {
      s1 = s2;
    }
    if (s1 !== peg$FAILED) {
      s2 = peg$parseDurationUnit();
      if (s2 !== peg$FAILED) {
        peg$savedPos = s0;
        s0 = peg$f224(s1, s2);
      } else {
        peg$currPos = s0;
        s0 = peg$FAILED;
      }
    } else {
      peg$currPos = s0;
      s0 = peg$FAILED;
    }
    if (s0 === peg$FAILED) {
      s0 = peg$currPos;
      s1 = peg$currPos;
      s2 = peg$currPos;
      s3 = [];
      s4 = input.charAt(peg$currPos);
      if (peg$r0.test(s4)) {
        peg$currPos++;
      } else {
        s4 = peg$FAILED;
        if (peg$silentFails === 0) {
          peg$fail(peg$e58);
        }
      }
      if (s4 !== peg$FAILED) {
        while (s4 !== peg$FAILED) {
          s3.push(s4);
          s4 = input.charAt(peg$currPos);
          if (peg$r0.test(s4)) {
            peg$currPos++;
          } else {
            s4 = peg$FAILED;
            if (peg$silentFails === 0) {
              peg$fail(peg$e58);
            }
          }
        }
      } else {
        s3 = peg$FAILED;
      }
      if (s3 !== peg$FAILED) {
        s4 = peg$currPos;
        if (input.charCodeAt(peg$currPos) === 46) {
          s5 = peg$c115;
          peg$currPos++;
        } else {
          s5 = peg$FAILED;
          if (peg$silentFails === 0) {
            peg$fail(peg$e119);
          }
        }
        if (s5 !== peg$FAILED) {
          s6 = [];
          s7 = input.charAt(peg$currPos);
          if (peg$r0.test(s7)) {
            peg$currPos++;
          } else {
            s7 = peg$FAILED;
            if (peg$silentFails === 0) {
              peg$fail(peg$e58);
            }
          }
          if (s7 !== peg$FAILED) {
            while (s7 !== peg$FAILED) {
              s6.push(s7);
              s7 = input.charAt(peg$currPos);
              if (peg$r0.test(s7)) {
                peg$currPos++;
              } else {
                s7 = peg$FAILED;
                if (peg$silentFails === 0) {
                  peg$fail(peg$e58);
                }
              }
            }
          } else {
            s6 = peg$FAILED;
          }
          if (s6 !== peg$FAILED) {
            s5 = [s5, s6];
            s4 = s5;
          } else {
            peg$currPos = s4;
            s4 = peg$FAILED;
          }
        } else {
          peg$currPos = s4;
          s4 = peg$FAILED;
        }
        if (s4 === peg$FAILED) {
          s4 = null;
        }
        s3 = [s3, s4];
        s2 = s3;
      } else {
        peg$currPos = s2;
        s2 = peg$FAILED;
      }
      if (s2 !== peg$FAILED) {
        s1 = input.substring(s1, peg$currPos);
      } else {
        s1 = s2;
      }
      if (s1 !== peg$FAILED) {
        if (input.charCodeAt(peg$currPos) === 46) {
          s2 = peg$c115;
          peg$currPos++;
        } else {
          s2 = peg$FAILED;
          if (peg$silentFails === 0) {
            peg$fail(peg$e119);
          }
        }
        if (s2 !== peg$FAILED) {
          s3 = peg$parseDurationUnitDot();
          if (s3 !== peg$FAILED) {
            peg$savedPos = s0;
            s0 = peg$f225(s1, s3);
          } else {
            peg$currPos = s0;
            s0 = peg$FAILED;
          }
        } else {
          peg$currPos = s0;
          s0 = peg$FAILED;
        }
      } else {
        peg$currPos = s0;
        s0 = peg$FAILED;
      }
    }
    return s0;
  }
  function peg$parseDurationUnit() {
    var s0, s1, s2, s3;
    s0 = peg$currPos;
    if (input.substr(peg$currPos, 2) === peg$c134) {
      s1 = peg$c134;
      peg$currPos += 2;
    } else {
      s1 = peg$FAILED;
      if (peg$silentFails === 0) {
        peg$fail(peg$e140);
      }
    }
    if (s1 !== peg$FAILED) {
      peg$savedPos = s0;
      s1 = peg$f226();
    }
    s0 = s1;
    if (s0 === peg$FAILED) {
      s0 = peg$currPos;
      if (input.substr(peg$currPos, 7) === peg$c135) {
        s1 = peg$c135;
        peg$currPos += 7;
      } else {
        s1 = peg$FAILED;
        if (peg$silentFails === 0) {
          peg$fail(peg$e141);
        }
      }
      if (s1 !== peg$FAILED) {
        peg$savedPos = s0;
        s1 = peg$f227();
      }
      s0 = s1;
      if (s0 === peg$FAILED) {
        s0 = peg$currPos;
        if (input.substr(peg$currPos, 7) === peg$c136) {
          s1 = peg$c136;
          peg$currPos += 7;
        } else {
          s1 = peg$FAILED;
          if (peg$silentFails === 0) {
            peg$fail(peg$e142);
          }
        }
        if (s1 !== peg$FAILED) {
          peg$savedPos = s0;
          s1 = peg$f228();
        }
        s0 = s1;
        if (s0 === peg$FAILED) {
          s0 = peg$currPos;
          if (input.substr(peg$currPos, 5) === peg$c137) {
            s1 = peg$c137;
            peg$currPos += 5;
          } else {
            s1 = peg$FAILED;
            if (peg$silentFails === 0) {
              peg$fail(peg$e143);
            }
          }
          if (s1 !== peg$FAILED) {
            peg$savedPos = s0;
            s1 = peg$f229();
          }
          s0 = s1;
          if (s0 === peg$FAILED) {
            s0 = peg$currPos;
            if (input.substr(peg$currPos, 4) === peg$c138) {
              s1 = peg$c138;
              peg$currPos += 4;
            } else {
              s1 = peg$FAILED;
              if (peg$silentFails === 0) {
                peg$fail(peg$e144);
              }
            }
            if (s1 !== peg$FAILED) {
              peg$savedPos = s0;
              s1 = peg$f230();
            }
            s0 = s1;
            if (s0 === peg$FAILED) {
              s0 = peg$currPos;
              if (input.charCodeAt(peg$currPos) === 115) {
                s1 = peg$c139;
                peg$currPos++;
              } else {
                s1 = peg$FAILED;
                if (peg$silentFails === 0) {
                  peg$fail(peg$e145);
                }
              }
              if (s1 !== peg$FAILED) {
                s2 = peg$currPos;
                peg$silentFails++;
                s3 = peg$parseIdentChar();
                peg$silentFails--;
                if (s3 === peg$FAILED) {
                  s2 = void 0;
                } else {
                  peg$currPos = s2;
                  s2 = peg$FAILED;
                }
                if (s2 !== peg$FAILED) {
                  peg$savedPos = s0;
                  s0 = peg$f231();
                } else {
                  peg$currPos = s0;
                  s0 = peg$FAILED;
                }
              } else {
                peg$currPos = s0;
                s0 = peg$FAILED;
              }
              if (s0 === peg$FAILED) {
                s0 = peg$currPos;
                if (input.charCodeAt(peg$currPos) === 109) {
                  s1 = peg$c140;
                  peg$currPos++;
                } else {
                  s1 = peg$FAILED;
                  if (peg$silentFails === 0) {
                    peg$fail(peg$e146);
                  }
                }
                if (s1 !== peg$FAILED) {
                  s2 = peg$currPos;
                  peg$silentFails++;
                  s3 = peg$parseIdentChar();
                  peg$silentFails--;
                  if (s3 === peg$FAILED) {
                    s2 = void 0;
                  } else {
                    peg$currPos = s2;
                    s2 = peg$FAILED;
                  }
                  if (s2 !== peg$FAILED) {
                    peg$savedPos = s0;
                    s0 = peg$f232();
                  } else {
                    peg$currPos = s0;
                    s0 = peg$FAILED;
                  }
                } else {
                  peg$currPos = s0;
                  s0 = peg$FAILED;
                }
                if (s0 === peg$FAILED) {
                  s0 = peg$currPos;
                  if (input.charCodeAt(peg$currPos) === 104) {
                    s1 = peg$c141;
                    peg$currPos++;
                  } else {
                    s1 = peg$FAILED;
                    if (peg$silentFails === 0) {
                      peg$fail(peg$e147);
                    }
                  }
                  if (s1 !== peg$FAILED) {
                    s2 = peg$currPos;
                    peg$silentFails++;
                    s3 = peg$parseIdentChar();
                    peg$silentFails--;
                    if (s3 === peg$FAILED) {
                      s2 = void 0;
                    } else {
                      peg$currPos = s2;
                      s2 = peg$FAILED;
                    }
                    if (s2 !== peg$FAILED) {
                      peg$savedPos = s0;
                      s0 = peg$f233();
                    } else {
                      peg$currPos = s0;
                      s0 = peg$FAILED;
                    }
                  } else {
                    peg$currPos = s0;
                    s0 = peg$FAILED;
                  }
                  if (s0 === peg$FAILED) {
                    s0 = peg$currPos;
                    if (input.charCodeAt(peg$currPos) === 100) {
                      s1 = peg$c142;
                      peg$currPos++;
                    } else {
                      s1 = peg$FAILED;
                      if (peg$silentFails === 0) {
                        peg$fail(peg$e148);
                      }
                    }
                    if (s1 !== peg$FAILED) {
                      s2 = peg$currPos;
                      peg$silentFails++;
                      s3 = peg$parseIdentChar();
                      peg$silentFails--;
                      if (s3 === peg$FAILED) {
                        s2 = void 0;
                      } else {
                        peg$currPos = s2;
                        s2 = peg$FAILED;
                      }
                      if (s2 !== peg$FAILED) {
                        peg$savedPos = s0;
                        s0 = peg$f234();
                      } else {
                        peg$currPos = s0;
                        s0 = peg$FAILED;
                      }
                    } else {
                      peg$currPos = s0;
                      s0 = peg$FAILED;
                    }
                  }
                }
              }
            }
          }
        }
      }
    }
    return s0;
  }
  function peg$parseDurationUnitDot() {
    var s0, s1, s2, s3;
    s0 = peg$currPos;
    if (input.substr(peg$currPos, 2) === peg$c134) {
      s1 = peg$c134;
      peg$currPos += 2;
    } else {
      s1 = peg$FAILED;
      if (peg$silentFails === 0) {
        peg$fail(peg$e140);
      }
    }
    if (s1 !== peg$FAILED) {
      s2 = peg$currPos;
      peg$silentFails++;
      s3 = peg$parseIdentChar();
      peg$silentFails--;
      if (s3 === peg$FAILED) {
        s2 = void 0;
      } else {
        peg$currPos = s2;
        s2 = peg$FAILED;
      }
      if (s2 !== peg$FAILED) {
        peg$savedPos = s0;
        s0 = peg$f235();
      } else {
        peg$currPos = s0;
        s0 = peg$FAILED;
      }
    } else {
      peg$currPos = s0;
      s0 = peg$FAILED;
    }
    if (s0 === peg$FAILED) {
      s0 = peg$currPos;
      if (input.substr(peg$currPos, 7) === peg$c135) {
        s1 = peg$c135;
        peg$currPos += 7;
      } else {
        s1 = peg$FAILED;
        if (peg$silentFails === 0) {
          peg$fail(peg$e141);
        }
      }
      if (s1 !== peg$FAILED) {
        s2 = peg$currPos;
        peg$silentFails++;
        s3 = peg$parseIdentChar();
        peg$silentFails--;
        if (s3 === peg$FAILED) {
          s2 = void 0;
        } else {
          peg$currPos = s2;
          s2 = peg$FAILED;
        }
        if (s2 !== peg$FAILED) {
          peg$savedPos = s0;
          s0 = peg$f236();
        } else {
          peg$currPos = s0;
          s0 = peg$FAILED;
        }
      } else {
        peg$currPos = s0;
        s0 = peg$FAILED;
      }
      if (s0 === peg$FAILED) {
        s0 = peg$currPos;
        if (input.substr(peg$currPos, 6) === peg$c143) {
          s1 = peg$c143;
          peg$currPos += 6;
        } else {
          s1 = peg$FAILED;
          if (peg$silentFails === 0) {
            peg$fail(peg$e149);
          }
        }
        if (s1 !== peg$FAILED) {
          s2 = peg$currPos;
          peg$silentFails++;
          s3 = peg$parseIdentChar();
          peg$silentFails--;
          if (s3 === peg$FAILED) {
            s2 = void 0;
          } else {
            peg$currPos = s2;
            s2 = peg$FAILED;
          }
          if (s2 !== peg$FAILED) {
            peg$savedPos = s0;
            s0 = peg$f237();
          } else {
            peg$currPos = s0;
            s0 = peg$FAILED;
          }
        } else {
          peg$currPos = s0;
          s0 = peg$FAILED;
        }
        if (s0 === peg$FAILED) {
          s0 = peg$currPos;
          if (input.substr(peg$currPos, 7) === peg$c136) {
            s1 = peg$c136;
            peg$currPos += 7;
          } else {
            s1 = peg$FAILED;
            if (peg$silentFails === 0) {
              peg$fail(peg$e142);
            }
          }
          if (s1 !== peg$FAILED) {
            s2 = peg$currPos;
            peg$silentFails++;
            s3 = peg$parseIdentChar();
            peg$silentFails--;
            if (s3 === peg$FAILED) {
              s2 = void 0;
            } else {
              peg$currPos = s2;
              s2 = peg$FAILED;
            }
            if (s2 !== peg$FAILED) {
              peg$savedPos = s0;
              s0 = peg$f238();
            } else {
              peg$currPos = s0;
              s0 = peg$FAILED;
            }
          } else {
            peg$currPos = s0;
            s0 = peg$FAILED;
          }
          if (s0 === peg$FAILED) {
            s0 = peg$currPos;
            if (input.substr(peg$currPos, 6) === peg$c144) {
              s1 = peg$c144;
              peg$currPos += 6;
            } else {
              s1 = peg$FAILED;
              if (peg$silentFails === 0) {
                peg$fail(peg$e150);
              }
            }
            if (s1 !== peg$FAILED) {
              s2 = peg$currPos;
              peg$silentFails++;
              s3 = peg$parseIdentChar();
              peg$silentFails--;
              if (s3 === peg$FAILED) {
                s2 = void 0;
              } else {
                peg$currPos = s2;
                s2 = peg$FAILED;
              }
              if (s2 !== peg$FAILED) {
                peg$savedPos = s0;
                s0 = peg$f239();
              } else {
                peg$currPos = s0;
                s0 = peg$FAILED;
              }
            } else {
              peg$currPos = s0;
              s0 = peg$FAILED;
            }
            if (s0 === peg$FAILED) {
              s0 = peg$currPos;
              if (input.substr(peg$currPos, 5) === peg$c137) {
                s1 = peg$c137;
                peg$currPos += 5;
              } else {
                s1 = peg$FAILED;
                if (peg$silentFails === 0) {
                  peg$fail(peg$e143);
                }
              }
              if (s1 !== peg$FAILED) {
                s2 = peg$currPos;
                peg$silentFails++;
                s3 = peg$parseIdentChar();
                peg$silentFails--;
                if (s3 === peg$FAILED) {
                  s2 = void 0;
                } else {
                  peg$currPos = s2;
                  s2 = peg$FAILED;
                }
                if (s2 !== peg$FAILED) {
                  peg$savedPos = s0;
                  s0 = peg$f240();
                } else {
                  peg$currPos = s0;
                  s0 = peg$FAILED;
                }
              } else {
                peg$currPos = s0;
                s0 = peg$FAILED;
              }
              if (s0 === peg$FAILED) {
                s0 = peg$currPos;
                if (input.substr(peg$currPos, 4) === peg$c145) {
                  s1 = peg$c145;
                  peg$currPos += 4;
                } else {
                  s1 = peg$FAILED;
                  if (peg$silentFails === 0) {
                    peg$fail(peg$e151);
                  }
                }
                if (s1 !== peg$FAILED) {
                  s2 = peg$currPos;
                  peg$silentFails++;
                  s3 = peg$parseIdentChar();
                  peg$silentFails--;
                  if (s3 === peg$FAILED) {
                    s2 = void 0;
                  } else {
                    peg$currPos = s2;
                    s2 = peg$FAILED;
                  }
                  if (s2 !== peg$FAILED) {
                    peg$savedPos = s0;
                    s0 = peg$f241();
                  } else {
                    peg$currPos = s0;
                    s0 = peg$FAILED;
                  }
                } else {
                  peg$currPos = s0;
                  s0 = peg$FAILED;
                }
                if (s0 === peg$FAILED) {
                  s0 = peg$currPos;
                  if (input.substr(peg$currPos, 4) === peg$c138) {
                    s1 = peg$c138;
                    peg$currPos += 4;
                  } else {
                    s1 = peg$FAILED;
                    if (peg$silentFails === 0) {
                      peg$fail(peg$e144);
                    }
                  }
                  if (s1 !== peg$FAILED) {
                    s2 = peg$currPos;
                    peg$silentFails++;
                    s3 = peg$parseIdentChar();
                    peg$silentFails--;
                    if (s3 === peg$FAILED) {
                      s2 = void 0;
                    } else {
                      peg$currPos = s2;
                      s2 = peg$FAILED;
                    }
                    if (s2 !== peg$FAILED) {
                      peg$savedPos = s0;
                      s0 = peg$f242();
                    } else {
                      peg$currPos = s0;
                      s0 = peg$FAILED;
                    }
                  } else {
                    peg$currPos = s0;
                    s0 = peg$FAILED;
                  }
                  if (s0 === peg$FAILED) {
                    s0 = peg$currPos;
                    if (input.substr(peg$currPos, 3) === peg$c146) {
                      s1 = peg$c146;
                      peg$currPos += 3;
                    } else {
                      s1 = peg$FAILED;
                      if (peg$silentFails === 0) {
                        peg$fail(peg$e152);
                      }
                    }
                    if (s1 !== peg$FAILED) {
                      s2 = peg$currPos;
                      peg$silentFails++;
                      s3 = peg$parseIdentChar();
                      peg$silentFails--;
                      if (s3 === peg$FAILED) {
                        s2 = void 0;
                      } else {
                        peg$currPos = s2;
                        s2 = peg$FAILED;
                      }
                      if (s2 !== peg$FAILED) {
                        peg$savedPos = s0;
                        s0 = peg$f243();
                      } else {
                        peg$currPos = s0;
                        s0 = peg$FAILED;
                      }
                    } else {
                      peg$currPos = s0;
                      s0 = peg$FAILED;
                    }
                    if (s0 === peg$FAILED) {
                      s0 = peg$currPos;
                      if (input.charCodeAt(peg$currPos) === 115) {
                        s1 = peg$c139;
                        peg$currPos++;
                      } else {
                        s1 = peg$FAILED;
                        if (peg$silentFails === 0) {
                          peg$fail(peg$e145);
                        }
                      }
                      if (s1 !== peg$FAILED) {
                        s2 = peg$currPos;
                        peg$silentFails++;
                        s3 = peg$parseIdentChar();
                        peg$silentFails--;
                        if (s3 === peg$FAILED) {
                          s2 = void 0;
                        } else {
                          peg$currPos = s2;
                          s2 = peg$FAILED;
                        }
                        if (s2 !== peg$FAILED) {
                          peg$savedPos = s0;
                          s0 = peg$f244();
                        } else {
                          peg$currPos = s0;
                          s0 = peg$FAILED;
                        }
                      } else {
                        peg$currPos = s0;
                        s0 = peg$FAILED;
                      }
                      if (s0 === peg$FAILED) {
                        s0 = peg$currPos;
                        if (input.charCodeAt(peg$currPos) === 109) {
                          s1 = peg$c140;
                          peg$currPos++;
                        } else {
                          s1 = peg$FAILED;
                          if (peg$silentFails === 0) {
                            peg$fail(peg$e146);
                          }
                        }
                        if (s1 !== peg$FAILED) {
                          s2 = peg$currPos;
                          peg$silentFails++;
                          s3 = peg$parseIdentChar();
                          peg$silentFails--;
                          if (s3 === peg$FAILED) {
                            s2 = void 0;
                          } else {
                            peg$currPos = s2;
                            s2 = peg$FAILED;
                          }
                          if (s2 !== peg$FAILED) {
                            peg$savedPos = s0;
                            s0 = peg$f245();
                          } else {
                            peg$currPos = s0;
                            s0 = peg$FAILED;
                          }
                        } else {
                          peg$currPos = s0;
                          s0 = peg$FAILED;
                        }
                        if (s0 === peg$FAILED) {
                          s0 = peg$currPos;
                          if (input.charCodeAt(peg$currPos) === 104) {
                            s1 = peg$c141;
                            peg$currPos++;
                          } else {
                            s1 = peg$FAILED;
                            if (peg$silentFails === 0) {
                              peg$fail(peg$e147);
                            }
                          }
                          if (s1 !== peg$FAILED) {
                            s2 = peg$currPos;
                            peg$silentFails++;
                            s3 = peg$parseIdentChar();
                            peg$silentFails--;
                            if (s3 === peg$FAILED) {
                              s2 = void 0;
                            } else {
                              peg$currPos = s2;
                              s2 = peg$FAILED;
                            }
                            if (s2 !== peg$FAILED) {
                              peg$savedPos = s0;
                              s0 = peg$f246();
                            } else {
                              peg$currPos = s0;
                              s0 = peg$FAILED;
                            }
                          } else {
                            peg$currPos = s0;
                            s0 = peg$FAILED;
                          }
                          if (s0 === peg$FAILED) {
                            s0 = peg$currPos;
                            if (input.charCodeAt(peg$currPos) === 100) {
                              s1 = peg$c142;
                              peg$currPos++;
                            } else {
                              s1 = peg$FAILED;
                              if (peg$silentFails === 0) {
                                peg$fail(peg$e148);
                              }
                            }
                            if (s1 !== peg$FAILED) {
                              s2 = peg$currPos;
                              peg$silentFails++;
                              s3 = peg$parseIdentChar();
                              peg$silentFails--;
                              if (s3 === peg$FAILED) {
                                s2 = void 0;
                              } else {
                                peg$currPos = s2;
                                s2 = peg$FAILED;
                              }
                              if (s2 !== peg$FAILED) {
                                peg$savedPos = s0;
                                s0 = peg$f247();
                              } else {
                                peg$currPos = s0;
                                s0 = peg$FAILED;
                              }
                            } else {
                              peg$currPos = s0;
                              s0 = peg$FAILED;
                            }
                          }
                        }
                      }
                    }
                  }
                }
              }
            }
          }
        }
      }
    }
    return s0;
  }
  function peg$parseIdentifier() {
    var s0, s1, s2;
    s0 = peg$currPos;
    s1 = peg$currPos;
    peg$silentFails++;
    s2 = peg$parseReservedWord();
    peg$silentFails--;
    if (s2 === peg$FAILED) {
      s1 = void 0;
    } else {
      peg$currPos = s1;
      s1 = peg$FAILED;
    }
    if (s1 !== peg$FAILED) {
      s2 = peg$parseIdentifierName();
      if (s2 !== peg$FAILED) {
        peg$savedPos = s0;
        s0 = peg$f248(s2);
      } else {
        peg$currPos = s0;
        s0 = peg$FAILED;
      }
    } else {
      peg$currPos = s0;
      s0 = peg$FAILED;
    }
    return s0;
  }
  function peg$parseQualifiedName() {
    var s0, s1, s2, s3, s4, s5;
    s0 = peg$currPos;
    s1 = peg$parseIdentifier();
    if (s1 !== peg$FAILED) {
      s2 = [];
      s3 = peg$currPos;
      if (input.charCodeAt(peg$currPos) === 46) {
        s4 = peg$c115;
        peg$currPos++;
      } else {
        s4 = peg$FAILED;
        if (peg$silentFails === 0) {
          peg$fail(peg$e119);
        }
      }
      if (s4 !== peg$FAILED) {
        s5 = peg$parseIdentifier();
        if (s5 !== peg$FAILED) {
          s4 = [s4, s5];
          s3 = s4;
        } else {
          peg$currPos = s3;
          s3 = peg$FAILED;
        }
      } else {
        peg$currPos = s3;
        s3 = peg$FAILED;
      }
      if (s3 !== peg$FAILED) {
        while (s3 !== peg$FAILED) {
          s2.push(s3);
          s3 = peg$currPos;
          if (input.charCodeAt(peg$currPos) === 46) {
            s4 = peg$c115;
            peg$currPos++;
          } else {
            s4 = peg$FAILED;
            if (peg$silentFails === 0) {
              peg$fail(peg$e119);
            }
          }
          if (s4 !== peg$FAILED) {
            s5 = peg$parseIdentifier();
            if (s5 !== peg$FAILED) {
              s4 = [s4, s5];
              s3 = s4;
            } else {
              peg$currPos = s3;
              s3 = peg$FAILED;
            }
          } else {
            peg$currPos = s3;
            s3 = peg$FAILED;
          }
        }
      } else {
        s2 = peg$FAILED;
      }
      if (s2 !== peg$FAILED) {
        peg$savedPos = s0;
        s0 = peg$f249(s1, s2);
      } else {
        peg$currPos = s0;
        s0 = peg$FAILED;
      }
    } else {
      peg$currPos = s0;
      s0 = peg$FAILED;
    }
    if (s0 === peg$FAILED) {
      s0 = peg$currPos;
      s1 = peg$parseIdentifier();
      if (s1 !== peg$FAILED) {
        peg$savedPos = s0;
        s1 = peg$f250(s1);
      }
      s0 = s1;
    }
    return s0;
  }
  function peg$parseIdentifierName() {
    var s0, s1, s2, s3, s4;
    peg$silentFails++;
    s0 = peg$currPos;
    s1 = peg$currPos;
    s2 = input.charAt(peg$currPos);
    if (peg$r6.test(s2)) {
      peg$currPos++;
    } else {
      s2 = peg$FAILED;
      if (peg$silentFails === 0) {
        peg$fail(peg$e154);
      }
    }
    if (s2 !== peg$FAILED) {
      s3 = [];
      s4 = peg$parseIdentChar();
      while (s4 !== peg$FAILED) {
        s3.push(s4);
        s4 = peg$parseIdentChar();
      }
      s2 = [s2, s3];
      s1 = s2;
    } else {
      peg$currPos = s1;
      s1 = peg$FAILED;
    }
    if (s1 !== peg$FAILED) {
      s0 = input.substring(s0, peg$currPos);
    } else {
      s0 = s1;
    }
    peg$silentFails--;
    if (s0 === peg$FAILED) {
      s1 = peg$FAILED;
      if (peg$silentFails === 0) {
        peg$fail(peg$e153);
      }
    }
    return s0;
  }
  function peg$parseIdentChar() {
    var s0;
    s0 = input.charAt(peg$currPos);
    if (peg$r7.test(s0)) {
      peg$currPos++;
    } else {
      s0 = peg$FAILED;
      if (peg$silentFails === 0) {
        peg$fail(peg$e155);
      }
    }
    return s0;
  }
  function peg$parseReservedWord() {
    var s0, s1, s2, s3;
    s0 = peg$currPos;
    if (input.substr(peg$currPos, 6) === peg$c0) {
      s1 = peg$c0;
      peg$currPos += 6;
    } else {
      s1 = peg$FAILED;
      if (peg$silentFails === 0) {
        peg$fail(peg$e0);
      }
    }
    if (s1 === peg$FAILED) {
      if (input.substr(peg$currPos, 6) === peg$c26) {
        s1 = peg$c26;
        peg$currPos += 6;
      } else {
        s1 = peg$FAILED;
        if (peg$silentFails === 0) {
          peg$fail(peg$e26);
        }
      }
      if (s1 === peg$FAILED) {
        if (input.substr(peg$currPos, 8) === peg$c35) {
          s1 = peg$c35;
          peg$currPos += 8;
        } else {
          s1 = peg$FAILED;
          if (peg$silentFails === 0) {
            peg$fail(peg$e35);
          }
        }
        if (s1 === peg$FAILED) {
          if (input.substr(peg$currPos, 4) === peg$c10) {
            s1 = peg$c10;
            peg$currPos += 4;
          } else {
            s1 = peg$FAILED;
            if (peg$silentFails === 0) {
              peg$fail(peg$e10);
            }
          }
          if (s1 === peg$FAILED) {
            if (input.substr(peg$currPos, 4) === peg$c12) {
              s1 = peg$c12;
              peg$currPos += 4;
            } else {
              s1 = peg$FAILED;
              if (peg$silentFails === 0) {
                peg$fail(peg$e12);
              }
            }
            if (s1 === peg$FAILED) {
              if (input.substr(peg$currPos, 5) === peg$c39) {
                s1 = peg$c39;
                peg$currPos += 5;
              } else {
                s1 = peg$FAILED;
                if (peg$silentFails === 0) {
                  peg$fail(peg$e39);
                }
              }
              if (s1 === peg$FAILED) {
                if (input.substr(peg$currPos, 6) === peg$c41) {
                  s1 = peg$c41;
                  peg$currPos += 6;
                } else {
                  s1 = peg$FAILED;
                  if (peg$silentFails === 0) {
                    peg$fail(peg$e41);
                  }
                }
                if (s1 === peg$FAILED) {
                  if (input.substr(peg$currPos, 13) === peg$c49) {
                    s1 = peg$c49;
                    peg$currPos += 13;
                  } else {
                    s1 = peg$FAILED;
                    if (peg$silentFails === 0) {
                      peg$fail(peg$e49);
                    }
                  }
                  if (s1 === peg$FAILED) {
                    if (input.substr(peg$currPos, 14) === peg$c51) {
                      s1 = peg$c51;
                      peg$currPos += 14;
                    } else {
                      s1 = peg$FAILED;
                      if (peg$silentFails === 0) {
                        peg$fail(peg$e51);
                      }
                    }
                    if (s1 === peg$FAILED) {
                      if (input.substr(peg$currPos, 10) === peg$c32) {
                        s1 = peg$c32;
                        peg$currPos += 10;
                      } else {
                        s1 = peg$FAILED;
                        if (peg$silentFails === 0) {
                          peg$fail(peg$e32);
                        }
                      }
                      if (s1 === peg$FAILED) {
                        if (input.substr(peg$currPos, 8) === peg$c55) {
                          s1 = peg$c55;
                          peg$currPos += 8;
                        } else {
                          s1 = peg$FAILED;
                          if (peg$silentFails === 0) {
                            peg$fail(peg$e55);
                          }
                        }
                        if (s1 === peg$FAILED) {
                          if (input.substr(peg$currPos, 8) === peg$c63) {
                            s1 = peg$c63;
                            peg$currPos += 8;
                          } else {
                            s1 = peg$FAILED;
                            if (peg$silentFails === 0) {
                              peg$fail(peg$e64);
                            }
                          }
                          if (s1 === peg$FAILED) {
                            if (input.substr(peg$currPos, 10) === peg$c69) {
                              s1 = peg$c69;
                              peg$currPos += 10;
                            } else {
                              s1 = peg$FAILED;
                              if (peg$silentFails === 0) {
                                peg$fail(peg$e70);
                              }
                            }
                            if (s1 === peg$FAILED) {
                              if (input.substr(peg$currPos, 6) === peg$c37) {
                                s1 = peg$c37;
                                peg$currPos += 6;
                              } else {
                                s1 = peg$FAILED;
                                if (peg$silentFails === 0) {
                                  peg$fail(peg$e37);
                                }
                              }
                              if (s1 === peg$FAILED) {
                                if (input.substr(peg$currPos, 4) === peg$c131) {
                                  s1 = peg$c131;
                                  peg$currPos += 4;
                                } else {
                                  s1 = peg$FAILED;
                                  if (peg$silentFails === 0) {
                                    peg$fail(peg$e137);
                                  }
                                }
                                if (s1 === peg$FAILED) {
                                  if (input.substr(peg$currPos, 5) === peg$c132) {
                                    s1 = peg$c132;
                                    peg$currPos += 5;
                                  } else {
                                    s1 = peg$FAILED;
                                    if (peg$silentFails === 0) {
                                      peg$fail(peg$e138);
                                    }
                                  }
                                  if (s1 === peg$FAILED) {
                                    if (input.substr(peg$currPos, 4) === peg$c133) {
                                      s1 = peg$c133;
                                      peg$currPos += 4;
                                    } else {
                                      s1 = peg$FAILED;
                                      if (peg$silentFails === 0) {
                                        peg$fail(peg$e139);
                                      }
                                    }
                                    if (s1 === peg$FAILED) {
                                      if (input.substr(peg$currPos, 3) === peg$c106) {
                                        s1 = peg$c106;
                                        peg$currPos += 3;
                                      } else {
                                        s1 = peg$FAILED;
                                        if (peg$silentFails === 0) {
                                          peg$fail(peg$e107);
                                        }
                                      }
                                      if (s1 === peg$FAILED) {
                                        if (input.substr(peg$currPos, 2) === peg$c104) {
                                          s1 = peg$c104;
                                          peg$currPos += 2;
                                        } else {
                                          s1 = peg$FAILED;
                                          if (peg$silentFails === 0) {
                                            peg$fail(peg$e105);
                                          }
                                        }
                                        if (s1 === peg$FAILED) {
                                          if (input.substr(peg$currPos, 3) === peg$c113) {
                                            s1 = peg$c113;
                                            peg$currPos += 3;
                                          } else {
                                            s1 = peg$FAILED;
                                            if (peg$silentFails === 0) {
                                              peg$fail(peg$e117);
                                            }
                                          }
                                          if (s1 === peg$FAILED) {
                                            if (input.substr(peg$currPos, 7) === peg$c53) {
                                              s1 = peg$c53;
                                              peg$currPos += 7;
                                            } else {
                                              s1 = peg$FAILED;
                                              if (peg$silentFails === 0) {
                                                peg$fail(peg$e53);
                                              }
                                            }
                                            if (s1 === peg$FAILED) {
                                              if (input.substr(peg$currPos, 3) === peg$c108) {
                                                s1 = peg$c108;
                                                peg$currPos += 3;
                                              } else {
                                                s1 = peg$FAILED;
                                                if (peg$silentFails === 0) {
                                                  peg$fail(peg$e109);
                                                }
                                              }
                                              if (s1 === peg$FAILED) {
                                                if (input.substr(
                                                  peg$currPos,
                                                  3
                                                ) === peg$c116) {
                                                  s1 = peg$c116;
                                                  peg$currPos += 3;
                                                } else {
                                                  s1 = peg$FAILED;
                                                  if (peg$silentFails === 0) {
                                                    peg$fail(peg$e120);
                                                  }
                                                }
                                                if (s1 === peg$FAILED) {
                                                  if (input.substr(
                                                    peg$currPos,
                                                    6
                                                  ) === peg$c117) {
                                                    s1 = peg$c117;
                                                    peg$currPos += 6;
                                                  } else {
                                                    s1 = peg$FAILED;
                                                    if (peg$silentFails === 0) {
                                                      peg$fail(peg$e121);
                                                    }
                                                  }
                                                  if (s1 === peg$FAILED) {
                                                    if (input.substr(
                                                      peg$currPos,
                                                      3
                                                    ) === peg$c118) {
                                                      s1 = peg$c118;
                                                      peg$currPos += 3;
                                                    } else {
                                                      s1 = peg$FAILED;
                                                      if (peg$silentFails === 0) {
                                                        peg$fail(peg$e122);
                                                      }
                                                    }
                                                    if (s1 === peg$FAILED) {
                                                      if (input.substr(
                                                        peg$currPos,
                                                        3
                                                      ) === peg$c75) {
                                                        s1 = peg$c75;
                                                        peg$currPos += 3;
                                                      } else {
                                                        s1 = peg$FAILED;
                                                        if (peg$silentFails === 0) {
                                                          peg$fail(peg$e76);
                                                        }
                                                      }
                                                      if (s1 === peg$FAILED) {
                                                        if (input.substr(
                                                          peg$currPos,
                                                          3
                                                        ) === peg$c120) {
                                                          s1 = peg$c120;
                                                          peg$currPos += 3;
                                                        } else {
                                                          s1 = peg$FAILED;
                                                          if (peg$silentFails === 0) {
                                                            peg$fail(peg$e124);
                                                          }
                                                        }
                                                        if (s1 === peg$FAILED) {
                                                          if (input.substr(
                                                            peg$currPos,
                                                            4
                                                          ) === peg$c121) {
                                                            s1 = peg$c121;
                                                            peg$currPos += 4;
                                                          } else {
                                                            s1 = peg$FAILED;
                                                            if (peg$silentFails === 0) {
                                                              peg$fail(
                                                                peg$e125
                                                              );
                                                            }
                                                          }
                                                          if (s1 === peg$FAILED) {
                                                            if (input.substr(
                                                              peg$currPos,
                                                              7
                                                            ) === peg$c43) {
                                                              s1 = peg$c43;
                                                              peg$currPos += 7;
                                                            } else {
                                                              s1 = peg$FAILED;
                                                              if (peg$silentFails === 0) {
                                                                peg$fail(
                                                                  peg$e43
                                                                );
                                                              }
                                                            }
                                                            if (s1 === peg$FAILED) {
                                                              if (input.substr(
                                                                peg$currPos,
                                                                10
                                                              ) === peg$c59) {
                                                                s1 = peg$c59;
                                                                peg$currPos += 10;
                                                              } else {
                                                                s1 = peg$FAILED;
                                                                if (peg$silentFails === 0) {
                                                                  peg$fail(
                                                                    peg$e60
                                                                  );
                                                                }
                                                              }
                                                              if (s1 === peg$FAILED) {
                                                                if (input.substr(
                                                                  peg$currPos,
                                                                  6
                                                                ) === peg$c60) {
                                                                  s1 = peg$c60;
                                                                  peg$currPos += 6;
                                                                } else {
                                                                  s1 = peg$FAILED;
                                                                  if (peg$silentFails === 0) {
                                                                    peg$fail(
                                                                      peg$e61
                                                                    );
                                                                  }
                                                                }
                                                                if (s1 === peg$FAILED) {
                                                                  if (input.substr(
                                                                    peg$currPos,
                                                                    6
                                                                  ) === peg$c56) {
                                                                    s1 = peg$c56;
                                                                    peg$currPos += 6;
                                                                  } else {
                                                                    s1 = peg$FAILED;
                                                                    if (peg$silentFails === 0) {
                                                                      peg$fail(
                                                                        peg$e56
                                                                      );
                                                                    }
                                                                  }
                                                                  if (s1 === peg$FAILED) {
                                                                    if (input.substr(
                                                                      peg$currPos,
                                                                      5
                                                                    ) === peg$c61) {
                                                                      s1 = peg$c61;
                                                                      peg$currPos += 5;
                                                                    } else {
                                                                      s1 = peg$FAILED;
                                                                      if (peg$silentFails === 0) {
                                                                        peg$fail(
                                                                          peg$e62
                                                                        );
                                                                      }
                                                                    }
                                                                    if (s1 === peg$FAILED) {
                                                                      if (input.substr(
                                                                        peg$currPos,
                                                                        11
                                                                      ) === peg$c62) {
                                                                        s1 = peg$c62;
                                                                        peg$currPos += 11;
                                                                      } else {
                                                                        s1 = peg$FAILED;
                                                                        if (peg$silentFails === 0) {
                                                                          peg$fail(
                                                                            peg$e63
                                                                          );
                                                                        }
                                                                      }
                                                                      if (s1 === peg$FAILED) {
                                                                        if (input.substr(
                                                                          peg$currPos,
                                                                          8
                                                                        ) === peg$c88) {
                                                                          s1 = peg$c88;
                                                                          peg$currPos += 8;
                                                                        } else {
                                                                          s1 = peg$FAILED;
                                                                          if (peg$silentFails === 0) {
                                                                            peg$fail(
                                                                              peg$e89
                                                                            );
                                                                          }
                                                                        }
                                                                        if (s1 === peg$FAILED) {
                                                                          if (input.substr(
                                                                            peg$currPos,
                                                                            9
                                                                          ) === peg$c87) {
                                                                            s1 = peg$c87;
                                                                            peg$currPos += 9;
                                                                          } else {
                                                                            s1 = peg$FAILED;
                                                                            if (peg$silentFails === 0) {
                                                                              peg$fail(
                                                                                peg$e88
                                                                              );
                                                                            }
                                                                          }
                                                                          if (s1 === peg$FAILED) {
                                                                            if (input.substr(
                                                                              peg$currPos,
                                                                              5
                                                                            ) === peg$c91) {
                                                                              s1 = peg$c91;
                                                                              peg$currPos += 5;
                                                                            } else {
                                                                              s1 = peg$FAILED;
                                                                              if (peg$silentFails === 0) {
                                                                                peg$fail(
                                                                                  peg$e92
                                                                                );
                                                                              }
                                                                            }
                                                                            if (s1 === peg$FAILED) {
                                                                              if (input.substr(
                                                                                peg$currPos,
                                                                                6
                                                                              ) === peg$c92) {
                                                                                s1 = peg$c92;
                                                                                peg$currPos += 6;
                                                                              } else {
                                                                                s1 = peg$FAILED;
                                                                                if (peg$silentFails === 0) {
                                                                                  peg$fail(
                                                                                    peg$e93
                                                                                  );
                                                                                }
                                                                              }
                                                                              if (s1 === peg$FAILED) {
                                                                                if (input.substr(
                                                                                  peg$currPos,
                                                                                  5
                                                                                ) === peg$c89) {
                                                                                  s1 = peg$c89;
                                                                                  peg$currPos += 5;
                                                                                } else {
                                                                                  s1 = peg$FAILED;
                                                                                  if (peg$silentFails === 0) {
                                                                                    peg$fail(
                                                                                      peg$e90
                                                                                    );
                                                                                  }
                                                                                }
                                                                                if (s1 === peg$FAILED) {
                                                                                  if (input.substr(
                                                                                    peg$currPos,
                                                                                    4
                                                                                  ) === peg$c45) {
                                                                                    s1 = peg$c45;
                                                                                    peg$currPos += 4;
                                                                                  } else {
                                                                                    s1 = peg$FAILED;
                                                                                    if (peg$silentFails === 0) {
                                                                                      peg$fail(
                                                                                        peg$e45
                                                                                      );
                                                                                    }
                                                                                  }
                                                                                  if (s1 === peg$FAILED) {
                                                                                    if (input.substr(
                                                                                      peg$currPos,
                                                                                      4
                                                                                    ) === peg$c90) {
                                                                                      s1 = peg$c90;
                                                                                      peg$currPos += 4;
                                                                                    } else {
                                                                                      s1 = peg$FAILED;
                                                                                      if (peg$silentFails === 0) {
                                                                                        peg$fail(
                                                                                          peg$e91
                                                                                        );
                                                                                      }
                                                                                    }
                                                                                    if (s1 === peg$FAILED) {
                                                                                      if (input.substr(
                                                                                        peg$currPos,
                                                                                        6
                                                                                      ) === peg$c73) {
                                                                                        s1 = peg$c73;
                                                                                        peg$currPos += 6;
                                                                                      } else {
                                                                                        s1 = peg$FAILED;
                                                                                        if (peg$silentFails === 0) {
                                                                                          peg$fail(
                                                                                            peg$e74
                                                                                          );
                                                                                        }
                                                                                      }
                                                                                      if (s1 === peg$FAILED) {
                                                                                        if (input.substr(
                                                                                          peg$currPos,
                                                                                          4
                                                                                        ) === peg$c78) {
                                                                                          s1 = peg$c78;
                                                                                          peg$currPos += 4;
                                                                                        } else {
                                                                                          s1 = peg$FAILED;
                                                                                          if (peg$silentFails === 0) {
                                                                                            peg$fail(
                                                                                              peg$e79
                                                                                            );
                                                                                          }
                                                                                        }
                                                                                        if (s1 === peg$FAILED) {
                                                                                          if (input.substr(
                                                                                            peg$currPos,
                                                                                            7
                                                                                          ) === peg$c6) {
                                                                                            s1 = peg$c6;
                                                                                            peg$currPos += 7;
                                                                                          } else {
                                                                                            s1 = peg$FAILED;
                                                                                            if (peg$silentFails === 0) {
                                                                                              peg$fail(
                                                                                                peg$e6
                                                                                              );
                                                                                            }
                                                                                          }
                                                                                          if (s1 === peg$FAILED) {
                                                                                            if (input.substr(
                                                                                              peg$currPos,
                                                                                              4
                                                                                            ) === peg$c7) {
                                                                                              s1 = peg$c7;
                                                                                              peg$currPos += 4;
                                                                                            } else {
                                                                                              s1 = peg$FAILED;
                                                                                              if (peg$silentFails === 0) {
                                                                                                peg$fail(
                                                                                                  peg$e7
                                                                                                );
                                                                                              }
                                                                                            }
                                                                                          }
                                                                                        }
                                                                                      }
                                                                                    }
                                                                                  }
                                                                                }
                                                                              }
                                                                            }
                                                                          }
                                                                        }
                                                                      }
                                                                    }
                                                                  }
                                                                }
                                                              }
                                                            }
                                                          }
                                                        }
                                                      }
                                                    }
                                                  }
                                                }
                                              }
                                            }
                                          }
                                        }
                                      }
                                    }
                                  }
                                }
                              }
                            }
                          }
                        }
                      }
                    }
                  }
                }
              }
            }
          }
        }
      }
    }
    if (s1 !== peg$FAILED) {
      s2 = peg$currPos;
      peg$silentFails++;
      s3 = peg$parseIdentChar();
      peg$silentFails--;
      if (s3 === peg$FAILED) {
        s2 = void 0;
      } else {
        peg$currPos = s2;
        s2 = peg$FAILED;
      }
      if (s2 !== peg$FAILED) {
        s1 = [s1, s2];
        s0 = s1;
      } else {
        peg$currPos = s0;
        s0 = peg$FAILED;
      }
    } else {
      peg$currPos = s0;
      s0 = peg$FAILED;
    }
    return s0;
  }
  function peg$parse_() {
    var s0, s1;
    peg$silentFails++;
    s0 = [];
    s1 = peg$parseWhitespaceChar();
    if (s1 === peg$FAILED) {
      s1 = peg$parseComment();
    }
    while (s1 !== peg$FAILED) {
      s0.push(s1);
      s1 = peg$parseWhitespaceChar();
      if (s1 === peg$FAILED) {
        s1 = peg$parseComment();
      }
    }
    peg$silentFails--;
    s1 = peg$FAILED;
    if (peg$silentFails === 0) {
      peg$fail(peg$e156);
    }
    return s0;
  }
  function peg$parse__() {
    var s0, s1;
    peg$silentFails++;
    s0 = [];
    s1 = peg$parseWhitespaceChar();
    if (s1 === peg$FAILED) {
      s1 = peg$parseComment();
    }
    if (s1 !== peg$FAILED) {
      while (s1 !== peg$FAILED) {
        s0.push(s1);
        s1 = peg$parseWhitespaceChar();
        if (s1 === peg$FAILED) {
          s1 = peg$parseComment();
        }
      }
    } else {
      s0 = peg$FAILED;
    }
    peg$silentFails--;
    if (s0 === peg$FAILED) {
      s1 = peg$FAILED;
      if (peg$silentFails === 0) {
        peg$fail(peg$e157);
      }
    }
    return s0;
  }
  function peg$parseWhitespaceChar() {
    var s0;
    s0 = input.charAt(peg$currPos);
    if (peg$r8.test(s0)) {
      peg$currPos++;
    } else {
      s0 = peg$FAILED;
      if (peg$silentFails === 0) {
        peg$fail(peg$e158);
      }
    }
    return s0;
  }
  function peg$parseComment() {
    var s0, s1, s2, s3, s4, s5;
    s0 = peg$currPos;
    if (input.substr(peg$currPos, 2) === peg$c147) {
      s1 = peg$c147;
      peg$currPos += 2;
    } else {
      s1 = peg$FAILED;
      if (peg$silentFails === 0) {
        peg$fail(peg$e159);
      }
    }
    if (s1 !== peg$FAILED) {
      s2 = [];
      s3 = input.charAt(peg$currPos);
      if (peg$r9.test(s3)) {
        peg$currPos++;
      } else {
        s3 = peg$FAILED;
        if (peg$silentFails === 0) {
          peg$fail(peg$e160);
        }
      }
      while (s3 !== peg$FAILED) {
        s2.push(s3);
        s3 = input.charAt(peg$currPos);
        if (peg$r9.test(s3)) {
          peg$currPos++;
        } else {
          s3 = peg$FAILED;
          if (peg$silentFails === 0) {
            peg$fail(peg$e160);
          }
        }
      }
      peg$savedPos = s0;
      s0 = peg$f251();
    } else {
      peg$currPos = s0;
      s0 = peg$FAILED;
    }
    if (s0 === peg$FAILED) {
      s0 = peg$currPos;
      if (input.charCodeAt(peg$currPos) === 35) {
        s1 = peg$c148;
        peg$currPos++;
      } else {
        s1 = peg$FAILED;
        if (peg$silentFails === 0) {
          peg$fail(peg$e161);
        }
      }
      if (s1 !== peg$FAILED) {
        s2 = [];
        s3 = input.charAt(peg$currPos);
        if (peg$r9.test(s3)) {
          peg$currPos++;
        } else {
          s3 = peg$FAILED;
          if (peg$silentFails === 0) {
            peg$fail(peg$e160);
          }
        }
        while (s3 !== peg$FAILED) {
          s2.push(s3);
          s3 = input.charAt(peg$currPos);
          if (peg$r9.test(s3)) {
            peg$currPos++;
          } else {
            s3 = peg$FAILED;
            if (peg$silentFails === 0) {
              peg$fail(peg$e160);
            }
          }
        }
        peg$savedPos = s0;
        s0 = peg$f252();
      } else {
        peg$currPos = s0;
        s0 = peg$FAILED;
      }
      if (s0 === peg$FAILED) {
        s0 = peg$currPos;
        if (input.substr(peg$currPos, 2) === peg$c149) {
          s1 = peg$c149;
          peg$currPos += 2;
        } else {
          s1 = peg$FAILED;
          if (peg$silentFails === 0) {
            peg$fail(peg$e162);
          }
        }
        if (s1 !== peg$FAILED) {
          s2 = [];
          s3 = peg$currPos;
          s4 = peg$currPos;
          peg$silentFails++;
          if (input.substr(peg$currPos, 2) === peg$c150) {
            s5 = peg$c150;
            peg$currPos += 2;
          } else {
            s5 = peg$FAILED;
            if (peg$silentFails === 0) {
              peg$fail(peg$e163);
            }
          }
          peg$silentFails--;
          if (s5 === peg$FAILED) {
            s4 = void 0;
          } else {
            peg$currPos = s4;
            s4 = peg$FAILED;
          }
          if (s4 !== peg$FAILED) {
            if (input.length > peg$currPos) {
              s5 = input.charAt(peg$currPos);
              peg$currPos++;
            } else {
              s5 = peg$FAILED;
              if (peg$silentFails === 0) {
                peg$fail(peg$e164);
              }
            }
            if (s5 !== peg$FAILED) {
              s4 = [s4, s5];
              s3 = s4;
            } else {
              peg$currPos = s3;
              s3 = peg$FAILED;
            }
          } else {
            peg$currPos = s3;
            s3 = peg$FAILED;
          }
          while (s3 !== peg$FAILED) {
            s2.push(s3);
            s3 = peg$currPos;
            s4 = peg$currPos;
            peg$silentFails++;
            if (input.substr(peg$currPos, 2) === peg$c150) {
              s5 = peg$c150;
              peg$currPos += 2;
            } else {
              s5 = peg$FAILED;
              if (peg$silentFails === 0) {
                peg$fail(peg$e163);
              }
            }
            peg$silentFails--;
            if (s5 === peg$FAILED) {
              s4 = void 0;
            } else {
              peg$currPos = s4;
              s4 = peg$FAILED;
            }
            if (s4 !== peg$FAILED) {
              if (input.length > peg$currPos) {
                s5 = input.charAt(peg$currPos);
                peg$currPos++;
              } else {
                s5 = peg$FAILED;
                if (peg$silentFails === 0) {
                  peg$fail(peg$e164);
                }
              }
              if (s5 !== peg$FAILED) {
                s4 = [s4, s5];
                s3 = s4;
              } else {
                peg$currPos = s3;
                s3 = peg$FAILED;
              }
            } else {
              peg$currPos = s3;
              s3 = peg$FAILED;
            }
          }
          if (input.substr(peg$currPos, 2) === peg$c150) {
            s3 = peg$c150;
            peg$currPos += 2;
          } else {
            s3 = peg$FAILED;
            if (peg$silentFails === 0) {
              peg$fail(peg$e163);
            }
          }
          if (s3 !== peg$FAILED) {
            peg$savedPos = s0;
            s0 = peg$f253();
          } else {
            peg$currPos = s0;
            s0 = peg$FAILED;
          }
        } else {
          peg$currPos = s0;
          s0 = peg$FAILED;
        }
      }
    }
    return s0;
  }
  function loc() {
    const l = location();
    return {
      file: options.filename || "<input>",
      line: l.start.line,
      column: l.start.column,
      endLine: l.end.line,
      endColumn: l.end.column
    };
  }
  function buildBinaryChain(head, tail) {
    return tail.reduce(
      (left, [, op, , right]) => ({
        kind: "BinaryExpr",
        operator: op,
        left,
        right,
        location: loc()
      }),
      head
    );
  }
  peg$result = peg$startRuleFunction();
  if (options.peg$library) {
    return (
      /** @type {any} */
      {
        peg$result,
        peg$currPos,
        peg$FAILED,
        peg$maxFailExpected,
        peg$maxFailPos
      }
    );
  }
  if (peg$result !== peg$FAILED && peg$currPos === input.length) {
    return peg$result;
  } else {
    if (peg$result !== peg$FAILED && peg$currPos < input.length) {
      peg$fail(peg$endExpectation());
    }
    throw peg$buildStructuredError(
      peg$maxFailExpected,
      peg$maxFailPos < input.length ? input.charAt(peg$maxFailPos) : null,
      peg$maxFailPos < input.length ? peg$computeLocation(peg$maxFailPos, peg$maxFailPos + 1) : peg$computeLocation(peg$maxFailPos, peg$maxFailPos)
    );
  }
}

// src/grammar/index.ts
function parsePeggy(source, filename) {
  try {
    const ast = peg$parse(source, {
      filename: filename ?? "<input>"
    });
    return {
      success: true,
      domain: ast,
      errors: []
    };
  } catch (err) {
    const peggyErr = err;
    const loc = peggyErr.location ? {
      file: filename ?? "<input>",
      line: peggyErr.location.start.line,
      column: peggyErr.location.start.column,
      endLine: peggyErr.location.end.line,
      endColumn: peggyErr.location.end.column
    } : {
      file: filename ?? "<input>",
      line: 1,
      column: 1,
      endLine: 1,
      endColumn: 1
    };
    const message = peggyErr.message ?? "Parse error";
    return {
      success: false,
      domain: void 0,
      errors: [
        {
          severity: "error",
          code: "E_PEGGY_PARSE",
          message,
          location: loc,
          source: "peggy-parser"
        }
      ]
    };
  }
}

// src/versioning.ts
var CURRENT_ISL_VERSION = "0.2";
var SUPPORTED_VERSIONS = ["0.1", "0.2"];
var VERSION_COMPATIBILITY = {
  "0.1": {
    version: "0.1",
    compatibleWith: ["0.1", "0.2"],
    migrationRequired: true,
    migrationNotes: "v0.1 specs should be migrated to v0.2 for best compatibility"
  },
  "0.2": {
    version: "0.2",
    compatibleWith: ["0.2"],
    migrationRequired: false
  }
};
function isSupportedVersion(version) {
  if (!version) return false;
  return SUPPORTED_VERSIONS.includes(version);
}
function areVersionsCompatible(sourceVersion, targetVersion) {
  if (!sourceVersion) {
    return true;
  }
  if (!isSupportedVersion(sourceVersion)) {
    return false;
  }
  const compat = VERSION_COMPATIBILITY[sourceVersion];
  return compat.compatibleWith.includes(targetVersion);
}
function getMigrationWarnings(sourceVersion, targetVersion = CURRENT_ISL_VERSION) {
  const warnings = [];
  if (!sourceVersion) {
    warnings.push(
      `No islVersion directive found. Assuming version ${CURRENT_ISL_VERSION}. Consider adding '#islVersion "${CURRENT_ISL_VERSION}"' at the top of your spec.`
    );
    return warnings;
  }
  if (!isSupportedVersion(sourceVersion)) {
    warnings.push(
      `Unknown ISL version "${sourceVersion}". Supported versions: ${SUPPORTED_VERSIONS.join(", ")}`
    );
    return warnings;
  }
  const compat = VERSION_COMPATIBILITY[sourceVersion];
  if (compat.migrationRequired && sourceVersion !== targetVersion) {
    warnings.push(
      `ISL version ${sourceVersion} migration to ${targetVersion} recommended. ` + (compat.migrationNotes ?? "")
    );
  }
  return warnings;
}
var MIGRATION_RULES_V01_TO_V02 = [
  {
    fromVersion: "0.1",
    toVersion: "0.2",
    description: "Add islVersion directive if missing",
    transform: (content) => {
      if (content.match(/^#?\s*islVersion\s+["']/im)) {
        return content;
      }
      const lines = content.split("\n");
      let insertIndex = 0;
      while (insertIndex < lines.length) {
        const line = lines[insertIndex]?.trim() ?? "";
        if (line && !line.startsWith("#!") && !line.match(/^#\s*islVersion/i)) {
          break;
        }
        insertIndex++;
      }
      lines.splice(insertIndex, 0, '#islVersion "0.2"');
      return lines.join("\n");
    }
  },
  {
    fromVersion: "0.1",
    toVersion: "0.2",
    description: "Update deprecated syntax patterns",
    transform: (content) => {
      return content;
    }
  }
];
function migrateISL(content, fromVersion, toVersion = CURRENT_ISL_VERSION) {
  if (!fromVersion || fromVersion === toVersion) {
    return { migrated: content, appliedRules: [] };
  }
  if (!isSupportedVersion(fromVersion)) {
    throw new Error(`Unsupported source version: ${fromVersion}`);
  }
  const appliedRules = [];
  let migrated = content;
  if (fromVersion === "0.1" && toVersion === "0.2") {
    for (const rule of MIGRATION_RULES_V01_TO_V02) {
      const before = migrated;
      migrated = rule.transform(migrated);
      if (before !== migrated) {
        appliedRules.push(rule.description);
      }
    }
  }
  return { migrated, appliedRules };
}

// src/unparse.ts
function asTyped(value) {
  return value;
}
var INDENT = "  ";
function unparse(domain) {
  const lines = [];
  lines.push(`domain ${id(domain.name)} {`);
  lines.push(`${INDENT}version: ${str(domain.version)}`);
  if (domain.owner) {
    lines.push(`${INDENT}owner: ${str(domain.owner)}`);
  }
  if (domain.title) {
    lines.push(`${INDENT}title: ${str(domain.title)}`);
  }
  if (domain.description) {
    lines.push(`${INDENT}description: ${str(domain.description)}`);
  }
  if (domain.tenancy && domain.tenancy !== "multi-tenant") {
    lines.push(`${INDENT}tenancy: "${domain.tenancy}"`);
  }
  for (const u of domain.uses ?? []) {
    lines.push("");
    lines.push(unparseUse(u));
  }
  for (const imp of domain.imports ?? []) {
    lines.push("");
    lines.push(unparseImport(imp));
  }
  for (const t of domain.types ?? []) {
    lines.push("");
    lines.push(unparseType(t));
  }
  for (const e of domain.entities ?? []) {
    lines.push("");
    lines.push(unparseEntity(e));
  }
  for (const rel of domain.relationships ?? []) {
    lines.push("");
    lines.push(unparseRelationship(rel));
  }
  for (const b of domain.behaviors ?? []) {
    lines.push("");
    lines.push(unparseBehavior(b));
  }
  for (const inv of domain.invariants ?? []) {
    lines.push("");
    lines.push(unparseInvariantBlock(inv));
  }
  for (const p of domain.policies ?? []) {
    lines.push("");
    lines.push(unparsePolicy(p));
  }
  for (const v of domain.views ?? []) {
    lines.push("");
    lines.push(unparseView(v));
  }
  for (const a of domain.aggregates ?? []) {
    lines.push("");
    lines.push(unparseAggregate(a));
  }
  for (const q of domain.queries ?? []) {
    lines.push("");
    lines.push(unparseQuery(q));
  }
  for (const j of domain.jobs ?? []) {
    lines.push("");
    lines.push(unparseJob(j));
  }
  for (const n of domain.notifications ?? []) {
    lines.push("");
    lines.push(unparseNotification(n));
  }
  if (domain.roles && (domain.roles.roles ?? []).length > 0) {
    lines.push("");
    lines.push(unparseRolesDecl(domain.roles));
  }
  for (const l of domain.ledgers ?? []) {
    lines.push("");
    lines.push(unparseLedger(l));
  }
  for (const s of domain.scenarios ?? []) {
    lines.push("");
    lines.push(unparseScenarioBlock(s));
  }
  for (const c of domain.chaos ?? []) {
    lines.push("");
    lines.push(unparseChaosBlock(c));
  }
  if (domain.integrations && (domain.integrations.services ?? []).length > 0) {
    lines.push("");
    lines.push(unparseIntegrations(domain.integrations));
  }
  for (const screen of domain.screens ?? []) {
    lines.push("");
    lines.push(unparseScreen(screen));
  }
  for (const design of domain.designs ?? []) {
    lines.push("");
    const body = (design.properties ?? []).map((p) => `${INDENT}${p.name.name}: ${str(p.value)}`);
    lines.push([`design ${id(design.name)} {`, ...body, "}"].join("\n"));
  }
  if (domain.auth && (domain.auth.providers ?? []).length > 0) {
    lines.push("");
    lines.push(unparseAuth(domain.auth));
  }
  if (domain.config) {
    lines.push("");
    lines.push(unparseConfig(domain.config));
  }
  for (const ev of domain.events ?? []) {
    lines.push("");
    lines.push(unparseEvent(ev));
  }
  for (const h of domain.handlers ?? []) {
    lines.push("");
    lines.push(unparseHandler(h));
  }
  for (const st of domain.storage ?? []) {
    lines.push("");
    lines.push(unparseStorage(st));
  }
  for (const wf of domain.workflows ?? []) {
    lines.push("");
    lines.push(unparseWorkflow(wf));
  }
  for (const api of domain.apis ?? []) {
    lines.push("");
    lines.push(unparseApi(api));
  }
  lines.push("}");
  return lines.join("\n");
}
function indentBlock(text) {
  return text.split("\n").map((l) => l.length > 0 ? `${INDENT}${l}` : l).join("\n");
}
function unparseAuth(a) {
  return `auth { ${(a.providers ?? []).map((p) => id(p.name)).join(", ")} }`;
}
function unparseConfig(c) {
  const lines = [`config${c.name ? ` ${id(c.name)}` : ""} {`];
  for (const entry of c.entries ?? []) {
    lines.push(`${INDENT}${unparseConfigEntry(entry)}`);
  }
  lines.push("}");
  return lines.join("\n");
}
function unparseConfigEntry(e) {
  let out = `${id(e.key)}: `;
  const hasDefault = e.defaultValue !== void 0;
  if (e.source === "env" || e.source === "secret") {
    out += `${e.source}(${str(e.reference)})`;
    if (hasDefault) out += ` = ${expr(e.defaultValue)}`;
  } else if (e.reference.value === "" && hasDefault) {
    out += expr(e.defaultValue);
  } else {
    out += str(e.reference);
    if (hasDefault) out += ` = ${expr(e.defaultValue)}`;
  }
  const implicitRequired = (e.source === "env" || e.source === "secret") && !hasDefault;
  if (e.required !== implicitRequired) out += e.required ? " [required]" : " [optional]";
  return out;
}
function unparseEvent(ev) {
  const lines = [`event ${id(ev.name)} {`];
  if (ev.description) lines.push(`${INDENT}description: ${str(ev.description)}`);
  for (const f of ev.payload ?? []) lines.push(unparseField(f));
  lines.push("}");
  return lines.join("\n");
}
function unparseHandler(h) {
  const name = h.name ? ` -> ${id(h.name)}` : "";
  return `handler ${h.async ? "async " : ""}${id(h.event)}${name} {
${INDENT}${expr(h.action)}
}`;
}
function unparseInputBlock(input) {
  const lines = [`${INDENT}input {`];
  for (const f of input.fields ?? []) {
    lines.push(unparseField(f).replace(/^ {2}/, INDENT + INDENT));
  }
  lines.push(`${INDENT}}`);
  return lines;
}
function unparseStorage(st) {
  const lines = [`storage ${id(st.entity)} {`];
  lines.push(`${INDENT}engine: ${str(st.engine)}`);
  if (st.table) lines.push(`${INDENT}table: ${str(st.table)}`);
  if (st.collection) lines.push(`${INDENT}collection: ${str(st.collection)}`);
  if ((st.indexes ?? []).length > 0) {
    lines.push(`${INDENT}indexes {`);
    for (const ix of st.indexes) {
      lines.push(
        `${INDENT}${INDENT}${ix.unique ? "unique " : ""}${ix.fields.map((f) => id(f)).join(", ")}`
      );
    }
    lines.push(`${INDENT}}`);
  }
  if ((st.migrations ?? []).length > 0) {
    lines.push(`${INDENT}migrations {`);
    for (const m of st.migrations) {
      lines.push(`${INDENT}${INDENT}${str(m.version)} {`);
      if (m.description) lines.push(`${INDENT}${INDENT}${INDENT}description: ${str(m.description)}`);
      for (const [label, body] of [
        ["up", m.up],
        ["down", m.down]
      ]) {
        if ((body ?? []).length === 0) continue;
        lines.push(`${INDENT}${INDENT}${INDENT}${label} {`);
        for (const e of body) lines.push(`${INDENT}${INDENT}${INDENT}${INDENT}- ${expr(e)}`);
        lines.push(`${INDENT}${INDENT}${INDENT}}`);
      }
      lines.push(`${INDENT}${INDENT}}`);
    }
    lines.push(`${INDENT}}`);
  }
  if ((st.seeds ?? []).length > 0) {
    lines.push(`${INDENT}seeds {`);
    for (const seed of st.seeds) {
      lines.push(`${INDENT}${INDENT}${str(seed.name)} {`);
      for (const e of seed.data ?? []) lines.push(`${INDENT}${INDENT}${INDENT}- ${expr(e)}`);
      lines.push(`${INDENT}${INDENT}}`);
    }
    lines.push(`${INDENT}}`);
  }
  lines.push("}");
  return lines.join("\n");
}
function unparseWorkflow(wf) {
  const lines = [`workflow ${id(wf.name)} {`];
  if (wf.description) lines.push(`${INDENT}description: ${str(wf.description)}`);
  if (wf.input && (wf.input.fields ?? []).length > 0) lines.push(...unparseInputBlock(wf.input));
  for (const step of wf.steps ?? []) lines.push(...unparseWorkflowStep(step));
  if (wf.onFailure) lines.push(`${INDENT}on_failure: ${expr(wf.onFailure)}`);
  if (wf.timeout) lines.push(`${INDENT}timeout: ${duration(wf.timeout)}`);
  lines.push("}");
  return lines.join("\n");
}
function unparseWorkflowStep(step) {
  const mods = [];
  if (step.timeout) mods.push(`timeout: ${duration(step.timeout)}`);
  if (step.retry) mods.push(`retry: ${step.retry.maxAttempts}`);
  if (step.rollback) mods.push(`rollback: ${expr(step.rollback)}`);
  if (step.parallel) mods.push("parallel");
  if (step.foreach) mods.push(`foreach: ${expr(step.foreach)}`);
  if (step.awaitCondition) {
    mods.push(
      `await ${expr(step.awaitCondition)}${step.awaitTimeout ? ` within ${duration(step.awaitTimeout)}` : ""}`
    );
  }
  if ((step.dependsOn ?? []).length > 0) mods.push(`dependsOn: [${step.dependsOn.join(", ")}]`);
  const head = `${INDENT}step ${step.order} ${expr(step.action)}`;
  if (mods.length === 0) return [head];
  return [`${head} {`, ...mods.map((m) => `${INDENT}${INDENT}${m}`), `${INDENT}}`];
}
function unparseApi(api) {
  const lines = [`api${api.name ? ` ${id(api.name)}` : ""} {`];
  if (api.basePath) lines.push(`${INDENT}basePath: ${str(api.basePath)}`);
  for (const m of api.middleware ?? []) lines.push(`${INDENT}middleware: ${expr(m)}`);
  for (const ep of api.endpoints ?? []) lines.push(indentBlock(unparseEndpoint(ep)));
  lines.push("}");
  return lines.join("\n");
}
function unparseEndpoint(ep) {
  const method = ep.method === "WEBSOCKET" ? "websocket" : ep.method;
  const head = `${method} ${str(ep.path)}${ep.behavior ? ` -> ${id(ep.behavior)}` : ""}`;
  const body = [];
  if (ep.description) body.push(`description: ${str(ep.description)}`);
  if (ep.auth) body.push(`auth: ${expr(ep.auth)}`);
  for (const m of ep.middleware ?? []) body.push(`middleware: ${expr(m)}`);
  for (const [label, fields] of [
    ["params", ep.params],
    ["headers", ep.headers]
  ]) {
    if ((fields ?? []).length === 0) continue;
    body.push(`${label} {`);
    for (const f of fields) body.push(unparseField(f));
    body.push("}");
  }
  if (ep.body) body.push(`body: ${typeDef(ep.body)}`);
  if (ep.response) body.push(`response: ${typeDef(ep.response)}`);
  if (body.length === 0) return head;
  return [`${head} {`, ...body.map((l) => `${INDENT}${l}`), "}"].join("\n");
}
function unparseUse(u) {
  const mod = u.module.kind === "StringLiteral" ? str(u.module) : id(u.module);
  let out = `use ${mod}`;
  if (u.version) out += ` @ ${str(u.version)}`;
  if (u.alias) out += ` as ${id(u.alias)}`;
  return out;
}
function unparseImport(imp) {
  const items = (imp.items ?? []).map(
    (i) => i.alias ? `${id(i.name)} as ${id(i.alias)}` : id(i.name)
  );
  return `imports { ${items.join(", ")} } from ${str(imp.from)}`;
}
function unparseType(t) {
  if (t.definition.kind === "EnumType") {
    const variants = (t.definition.variants ?? []).map((v) => {
      if (v.value) return `${id(v.name)} = ${expr(v.value)}`;
      return id(v.name);
    });
    return `enum ${id(t.name)} {
${INDENT}${variants.join("\n" + INDENT)}
}`;
  }
  const def = typeDef(t.definition);
  const annots = (t.annotations ?? []).map(
    (a) => a.value ? `${id(a.name)}: ${expr(a.value)}` : id(a.name)
  );
  const annotStr = annots.length ? ` [${annots.join(", ")}]` : "";
  return `type ${id(t.name)} = ${def}${annotStr}`;
}
function unparseEntity(e) {
  const annots = (e.annotations ?? []).map(
    (a) => a.value ? `${id(a.name)}: ${expr(a.value)}` : id(a.name)
  );
  const annotStr = annots.length ? ` [${annots.join(", ")}]` : "";
  const lines = [`entity ${id(e.name)}${annotStr} {`];
  for (const f of e.fields ?? []) {
    lines.push(unparseField(f));
  }
  if ((e.invariants ?? []).length > 0) {
    lines.push(`${INDENT}invariants {`);
    for (const inv of e.invariants) {
      lines.push(`${INDENT}${INDENT}- ${expr(inv)}`);
    }
    lines.push(`${INDENT}}`);
  }
  if (e.lifecycle && (e.lifecycle.transitions ?? []).length > 0) {
    lines.push(`${INDENT}lifecycle {`);
    for (const t of e.lifecycle.transitions) {
      const prefix = t.forbidden ? "forbid " : "";
      lines.push(`${INDENT}${INDENT}${prefix}${id(t.from)} -> ${id(t.to)}`);
    }
    lines.push(`${INDENT}}`);
  }
  if (e.permissions && (e.permissions.rules ?? []).length > 0) {
    lines.push(`${INDENT}permissions {`);
    for (const r of e.permissions.rules) {
      lines.push(`${INDENT}${INDENT}${r.action}: ${unparseRoleExpr(r.allow)}`);
    }
    lines.push(`${INDENT}}`);
  }
  lines.push("}");
  return lines.join("\n");
}
function unparseRolesDecl(r) {
  const names = (r.roles ?? []).map((rd) => id(rd.name)).join(", ");
  return `roles { ${names} }`;
}
function unparseRoleExpr(e) {
  if (e.none && (e.roles ?? []).length === 0 && !e.owner && (e.related ?? []).length === 0 && !e.tenant) {
    return "none";
  }
  const parts = (e.roles ?? []).map((r) => id(r));
  if (e.owner) parts.push("owner");
  if (e.tenant) parts.push("tenant");
  for (const f of e.related ?? []) parts.push(`related(${id(f)})`);
  if (e.none) parts.push("none");
  return parts.join(" | ");
}
function unparseRelationship(rel) {
  const lines = [`relationship ${id(rel.name)} {`];
  lines.push(`${INDENT}source: ${id(rel.source)}`);
  lines.push(`${INDENT}target: ${id(rel.target)}`);
  lines.push(`${INDENT}cardinality: ${rel.cardinality}`);
  if (rel.optional) lines.push(`${INDENT}optional: true`);
  if (rel.sourceField) lines.push(`${INDENT}source_field: ${id(rel.sourceField)}`);
  if (rel.targetField) lines.push(`${INDENT}target_field: ${id(rel.targetField)}`);
  if (rel.associationEntity) lines.push(`${INDENT}association: ${id(rel.associationEntity)}`);
  lines.push("}");
  return lines.join("\n");
}
function unparseIntegrations(block) {
  const services = block.services ?? [];
  const rich = services.some(
    (service) => service.type !== void 0 || service.direction !== void 0 || service.capability !== void 0 || (service.requires ?? []).length > 0 || service.event !== void 0 || service.action !== void 0
  );
  if (!rich) {
    const names = services.map((service) => id(service.name)).join(", ");
    return `integrations { ${names} }`;
  }
  const lines = ["integrations {"];
  for (const service of services) {
    lines.push(unparseProvider(service));
  }
  lines.push("}");
  return lines.join("\n");
}
function unparseProvider(service) {
  const rich = service.type !== void 0 || service.direction !== void 0 || service.capability !== void 0 || (service.requires ?? []).length > 0 || service.event !== void 0 || service.action !== void 0;
  if (!rich) return `${INDENT}${id(service.name)}`;
  const lines = [`${INDENT}${id(service.name)} {`];
  if (service.type) lines.push(`${INDENT}${INDENT}type: ${id(service.type)}`);
  if (service.direction) lines.push(`${INDENT}${INDENT}direction: ${id(service.direction)}`);
  if (service.capability) lines.push(`${INDENT}${INDENT}capability: ${str(service.capability)}`);
  if ((service.requires ?? []).length > 0) {
    lines.push(
      `${INDENT}${INDENT}requires: { ${(service.requires ?? []).map((item) => id(item)).join(", ")} }`
    );
  }
  if (service.event) lines.push(`${INDENT}${INDENT}event: ${str(service.event)}`);
  if (service.action) lines.push(`${INDENT}${INDENT}action: ${id(service.action)}`);
  lines.push(`${INDENT}}`);
  return lines.join("\n");
}
function unparseScreen(screen) {
  const lines = [`screen ${id(screen.name)} {`];
  if (screen.description) lines.push(`${INDENT}description: ${str(screen.description)}`);
  if (screen.route) lines.push(`${INDENT}route: ${str(screen.route)}`);
  if (screen.layout) lines.push(`${INDENT}layout: ${id(screen.layout)}`);
  if (screen.audience) lines.push(`${INDENT}audience: ${id(screen.audience)}`);
  if (screen.authentication) lines.push(`${INDENT}authentication: ${id(screen.authentication)}`);
  if (screen.visibility) lines.push(`${INDENT}visibility: ${id(screen.visibility)}`);
  if (screen.contextEntity) lines.push(`${INDENT}entity: ${id(screen.contextEntity)}`);
  if ((screen.allowedActions ?? []).length > 0) {
    lines.push(
      `${INDENT}allowed_actions: [${(screen.allowedActions ?? []).map((action) => id(action)).join(", ")}]`
    );
  }
  for (const component of screen.components ?? []) {
    lines.push(unparseComponent(component));
  }
  if ((screen.navigation ?? []).length > 0) {
    lines.push(`${INDENT}navigation {`);
    for (const item of screen.navigation) {
      const target = item.target.kind === "StringLiteral" ? str(item.target) : id(item.target);
      lines.push(`${INDENT}${INDENT}${str(item.label)} -> ${target}`);
    }
    lines.push(`${INDENT}}`);
  }
  lines.push("}");
  return lines.join("\n");
}
function unparseComponent(component) {
  const lines = [`${INDENT}component ${id(component.name)} {`];
  lines.push(`${INDENT}${INDENT}type: ${component.type}`);
  if (component.behavior) lines.push(`${INDENT}${INDENT}behavior: ${id(component.behavior)}`);
  if (component.entity) lines.push(`${INDENT}${INDENT}entity: ${id(component.entity)}`);
  if (component.fields.length > 0) {
    lines.push(`${INDENT}${INDENT}fields {`);
    for (const field2 of component.fields) {
      lines.push(`${INDENT}${INDENT}${INDENT}${unparseScreenField(field2)}`);
    }
    lines.push(`${INDENT}${INDENT}}`);
  }
  if (component.submit) lines.push(`${INDENT}${INDENT}submit: ${str(component.submit)}`);
  if ((component.style ?? []).length > 0) {
    lines.push(`${INDENT}${INDENT}style {`);
    for (const prop of component.style ?? []) {
      lines.push(`${INDENT}${INDENT}${INDENT}${prop.name.name}: ${str(prop.value)}`);
    }
    lines.push(`${INDENT}${INDENT}}`);
  }
  if (component.refreshOn) lines.push(`${INDENT}${INDENT}refresh_on: [${component.refreshOn.map((e) => id(e)).join(", ")}]`);
  lines.push(`${INDENT}}`);
  return lines.join("\n");
}
function unparseScreenField(field2) {
  const typeToken = field2.inputType?.value ?? "String";
  const required = field2.required ? " [required]" : "";
  return `${id(field2.name)}: ${typeToken}${required}`;
}
function unparseField(f) {
  const baseType = f.type.kind === "OptionalType" ? f.type.inner : f.type;
  const typeStr = f.optional ? `${typeDef(baseType)}?` : typeDef(f.type);
  const annots = (f.annotations ?? []).map(
    (a) => a.value ? `${id(a.name)}: ${expr(a.value)}` : id(a.name)
  );
  const annotStr = annots.length ? ` [${annots.join(", ")}]` : "";
  const def = f.defaultValue ? ` = ${expr(f.defaultValue)}` : "";
  return `${INDENT}${id(f.name)}: ${typeStr}${annotStr}${def}`;
}
function unparseBehavior(b) {
  const annots = (b.annotations ?? []).map(
    (a) => a.value ? `${id(a.name)}: ${expr(a.value)}` : id(a.name)
  );
  const annotStr = annots.length ? ` ${annots.map((a) => `[${a}]`).join(" ")}` : "";
  const lines = [`behavior ${id(b.name)}${annotStr} {`];
  if (b.description) {
    lines.push(`${INDENT}description: ${str(b.description)}`);
  }
  if (b.actors && b.actors.length > 0) {
    lines.push(`${INDENT}actors {`);
    for (const a of b.actors) {
      const constraints = (a.constraints ?? []).map((c) => expr(c)).join(", ");
      lines.push(`${INDENT}${INDENT}${id(a.name)} { ${constraints} }`);
    }
    lines.push(`${INDENT}}`);
  }
  if (b.input && (b.input.fields ?? []).length > 0) {
    lines.push(`${INDENT}input {`);
    for (const f of b.input.fields) {
      lines.push(unparseField(f).replace(/^  /, INDENT + INDENT));
    }
    lines.push(`${INDENT}}`);
  }
  if (b.output) {
    lines.push(`${INDENT}output {`);
    lines.push(`${INDENT}${INDENT}success: ${typeDef(b.output.success)}`);
    if (b.output.errors && b.output.errors.length > 0) {
      lines.push(`${INDENT}${INDENT}errors {`);
      for (const err of b.output.errors) {
        const whenStr = err.when ? ` when: ${str(err.when)}` : "";
        const retry = err.retriable ? ` retriable: ${err.retriable}` : "";
        const retryAfter = err.retryAfter ? ` retry_after: ${expr(err.retryAfter)}` : "";
        lines.push(`${INDENT}${INDENT}${INDENT}${id(err.name)} {${whenStr}${retry}${retryAfter}}`);
      }
      lines.push(`${INDENT}${INDENT}}`);
    }
    lines.push(`${INDENT}}`);
  }
  if ((b.preconditions ?? []).length > 0) {
    lines.push(`${INDENT}preconditions {`);
    for (const p of b.preconditions) {
      lines.push(`${INDENT}${INDENT}- ${expr(p)}`);
    }
    lines.push(`${INDENT}}`);
  }
  if ((b.postconditions ?? []).length > 0) {
    lines.push(`${INDENT}postconditions {`);
    for (const block of b.postconditions) {
      const cond = typeof block.condition === "string" ? block.condition : block.condition.name;
      lines.push(`${INDENT}${INDENT}${cond} implies {`);
      for (const pred of block.predicates ?? []) {
        lines.push(`${INDENT}${INDENT}${INDENT}- ${expr(pred)}`);
      }
      lines.push(`${INDENT}${INDENT}}`);
    }
    lines.push(`${INDENT}}`);
  }
  if ((b.invariants ?? []).length > 0) {
    lines.push(`${INDENT}invariants {`);
    for (const inv of b.invariants) {
      lines.push(`${INDENT}${INDENT}- ${expr(inv)}`);
    }
    lines.push(`${INDENT}}`);
  }
  if ((b.temporal ?? []).length > 0) {
    lines.push(`${INDENT}temporal {`);
    for (const t of b.temporal) {
      let spec = t.operator === "within" && t.duration ? "within" : t.operator;
      if (t.duration) spec += ` ${t.operator === "within" ? "" : "within "}${duration(t.duration)}`;
      if (t.percentile) spec += ` (p${t.percentile})`;
      const bareResponse = t.operator === "response" && t.predicate?.kind === "BooleanLiteral" && t.predicate.value === true;
      if (!bareResponse) spec += `: ${expr(t.predicate)}`;
      lines.push(`${INDENT}${INDENT}${spec}`);
    }
    lines.push(`${INDENT}}`);
  }
  if ((b.security ?? []).length > 0 || b.approvalPolicy) {
    lines.push(`${INDENT}security {`);
    for (const s of b.security ?? []) {
      const when = s.when ? ` when ${expr(s.when)}` : "";
      lines.push(`${INDENT}${INDENT}${s.type} ${expr(s.details)}${when}`);
    }
    if (b.approvalPolicy) {
      const expires = b.approvalPolicy.expiresAfter ? `  expires_after: ${duration(b.approvalPolicy.expiresAfter)}` : "";
      lines.push(`${INDENT}${INDENT}approval { by: ${id(b.approvalPolicy.by)}${expires} }`);
    }
    lines.push(`${INDENT}}`);
  }
  if ((b.compliance ?? []).length > 0) {
    lines.push(`${INDENT}compliance {`);
    for (const c of b.compliance) {
      const reqs = (c.requirements ?? []).map((r) => expr(r)).join(", ");
      lines.push(`${INDENT}${INDENT}${id(c.standard)} { ${reqs} }`);
    }
    lines.push(`${INDENT}}`);
  }
  if (b.observability) {
    const obs = unparseObservability(b.observability);
    if (obs) lines.push(obs);
  }
  lines.push("}");
  return lines.join("\n");
}
function unparseObservability(o) {
  const lines = [];
  if ((o.metrics ?? []).length > 0) {
    lines.push(`${INDENT}${INDENT}metrics {`);
    for (const m of o.metrics) {
      const labels = (m.labels ?? []).length > 0 ? ` by [${m.labels.map((l) => id(l)).join(", ")}]` : "";
      lines.push(`${INDENT}${INDENT}${INDENT}${id(m.name)}(${m.type})${labels}`);
    }
    lines.push(`${INDENT}${INDENT}}`);
  }
  if ((o.traces ?? []).length > 0) {
    lines.push(`${INDENT}${INDENT}traces {`);
    for (const t of o.traces) lines.push(`${INDENT}${INDENT}${INDENT}span ${str(t.name)}`);
    lines.push(`${INDENT}${INDENT}}`);
  }
  if ((o.logs ?? []).length > 0) {
    lines.push(`${INDENT}${INDENT}logs {`);
    for (const l of o.logs) {
      let spec = `${l.condition === "always" ? "" : `on ${l.condition}`}: level ${l.level}`;
      if ((l.include ?? []).length > 0) spec += ` include [${l.include.map((i) => id(i)).join(", ")}]`;
      if ((l.exclude ?? []).length > 0) spec += ` exclude [${l.exclude.map((i) => id(i)).join(", ")}]`;
      lines.push(`${INDENT}${INDENT}${INDENT}${spec}`);
    }
    lines.push(`${INDENT}${INDENT}}`);
  }
  if (lines.length === 0) return "";
  return [`${INDENT}observability {`, ...lines, `${INDENT}}`].join("\n");
}
function unparseInvariantBlock(inv) {
  const lines = [`invariants ${id(inv.name)} {`];
  if (inv.description) lines.push(`${INDENT}description: ${str(inv.description)}`);
  if (inv.scope && inv.scope !== "global") lines.push(`${INDENT}scope: ${inv.scope}`);
  for (const p of inv.predicates ?? []) {
    lines.push(`${INDENT}- ${expr(p)}`);
  }
  lines.push("}");
  return lines.join("\n");
}
function unparsePolicy(p) {
  const lines = [`policy ${id(p.name)} {`];
  const target = p.appliesTo.target === "all" ? "all" : p.appliesTo.target.map((t) => id(t)).join(", ");
  lines.push(`${INDENT}applies_to: ${target}`);
  lines.push(`${INDENT}rules {`);
  for (const r of p.rules ?? []) {
    const cond = r.condition ? `${statementExpr(r.condition)}: ` : "default: ";
    lines.push(`${INDENT}${INDENT}${cond}${expr(r.action)}`);
  }
  lines.push(`${INDENT}}`);
  lines.push("}");
  return lines.join("\n");
}
function unparseView(v) {
  const entityName = qualName(v.forEntity?.name);
  const lines = [`view ${id(v.name)} {`];
  if (entityName) {
    lines.push(`${INDENT}for: ${entityName}`);
  }
  if (v.display) {
    lines.push(`${INDENT}display: ${JSON.stringify(v.display)}`);
  }
  if (v.description !== void 0) {
    lines.push(`${INDENT}description: ${JSON.stringify(v.description)}`);
  }
  if (v.params !== void 0) {
    lines.push(`${INDENT}params {`);
    for (const p of v.params) {
      lines.push(`${INDENT}${INDENT}${id(p.name)}: ${id(p.type)}${p.required ? "" : "?"}`);
    }
    lines.push(`${INDENT}}`);
  }
  if (v.filter !== void 0) {
    lines.push(`${INDENT}filter: ${expr(v.filter)}`);
  }
  if (v.sort !== void 0 && v.sort.length > 0) {
    lines.push(`${INDENT}sort: ${v.sort.map((s) => `${id(s.field)} ${s.direction}`).join(", ")}`);
  }
  if (v.limit !== void 0) {
    lines.push(`${INDENT}limit: ${expr(v.limit)}`);
  }
  if ((v.fields ?? []).length > 0) {
    lines.push(`${INDENT}fields {`);
    for (const f of v.fields) {
      lines.push(`${INDENT}${INDENT}${id(f.name)}: ${typeDef(f.type)} = ${expr(f.computation)}`);
    }
    lines.push(`${INDENT}}`);
  }
  if (v.consistency) {
    lines.push(`${INDENT}consistency { ${v.consistency.mode} }`);
  }
  if (v.cache) {
    const inv = (v.cache.invalidateOn ?? []).length > 0 ? expr(v.cache.invalidateOn[0]) : "";
    lines.push(
      `${INDENT}cache { ttl: ${duration(v.cache.ttl)}${inv ? ` invalidate_on: ${inv}` : ""} }`
    );
  }
  lines.push("}");
  return lines.join("\n");
}
function unparseAggregate(a) {
  const entityName = qualName(a.forEntity?.name);
  const lines = [`aggregate ${id(a.name)} {`];
  if (entityName) {
    lines.push(`${INDENT}for: ${entityName}`);
  }
  if ((a.measures ?? []).length > 0) {
    const measures = a.measures.map((m) => m.field ? `${m.fn}(${id(m.field)})` : m.fn).join(", ");
    lines.push(`${INDENT}measure: ${measures}`);
  }
  if (a.groupBy) {
    lines.push(`${INDENT}group_by: ${id(a.groupBy)}`);
  }
  if (a.filter) {
    lines.push(`${INDENT}filter: ${expr(a.filter)}`);
  }
  lines.push("}");
  return lines.join("\n");
}
function unparseQuery(q) {
  const entityName = qualName(q.forEntity?.name);
  const lines = [`query ${id(q.name)} {`];
  if (entityName) lines.push(`${INDENT}for: ${entityName}`);
  if (q.filter) lines.push(`${INDENT}filter: ${expr(q.filter)}`);
  if ((q.filterBy ?? []).length > 0) {
    lines.push(`${INDENT}filter_by: ${q.filterBy.map((field2) => id(field2)).join(", ")}`);
  }
  lines.push("}");
  return lines.join("\n");
}
function unparseJob(j) {
  const entityName = qualName(j.forEntity?.name);
  const lines = [`job ${id(j.name)} {`];
  if (entityName) lines.push(`${INDENT}for: ${entityName}`);
  lines.push(`${INDENT}schedule: ${id(j.schedule)}`);
  if (j.cadence) lines.push(`${INDENT}cadence: ${id(j.cadence)}`);
  if (j.action) lines.push(`${INDENT}action: ${id(j.action)}`);
  lines.push("}");
  return lines.join("\n");
}
function unparseNotification(n) {
  const entityName = n.forEntity ? qualName(n.forEntity.name) : "";
  const lines = [`notification ${id(n.name)} {`];
  if (entityName) lines.push(`${INDENT}for: ${entityName}`);
  lines.push(`${INDENT}to: ${id(n.to)}`);
  if (n.event) lines.push(`${INDENT}event: ${id(n.event)}`);
  lines.push("}");
  return lines.join("\n");
}
function unparseLedger(l) {
  const lines = [`ledger ${id(l.name)} {`];
  if ((l.accounts ?? []).length > 0) {
    lines.push(`${INDENT}account ${l.accounts.map((a) => id(a)).join(", ")}`);
  }
  for (const m of l.movements ?? []) {
    lines.push(
      `${INDENT}movement ${id(m.name)} { debit: ${id(m.debit)}, credit: ${id(m.credit)} }`
    );
  }
  lines.push("}");
  return lines.join("\n");
}
function unparseScenarioBlock(s) {
  const lines = [`scenarios ${id(s.behaviorName)} {`];
  for (const sc of s.scenarios ?? []) {
    lines.push(unparseScenario(sc));
  }
  lines.push("}");
  return lines.join("\n");
}
function unparseScenario(sc) {
  const lines = [`scenario ${str(sc.name)} {`];
  if ((sc.given ?? []).length > 0) {
    lines.push(`${INDENT}given {`);
    for (const stmt of sc.given) {
      lines.push(`${INDENT}${INDENT}${stmtToStr(stmt)}`);
    }
    lines.push(`${INDENT}}`);
  }
  if ((sc.when ?? []).length > 0) {
    lines.push(`${INDENT}when {`);
    for (const stmt of sc.when) {
      lines.push(`${INDENT}${INDENT}${stmtToStr(stmt)}`);
    }
    lines.push(`${INDENT}}`);
  }
  if ((sc.then ?? []).length > 0) {
    lines.push(`${INDENT}then {`);
    for (const ex of sc.then) {
      lines.push(`${INDENT}${INDENT}${statementExpr(ex)}`);
    }
    lines.push(`${INDENT}}`);
  }
  lines.push("}");
  return lines.join("\n");
}
function stmtToStr(stmt) {
  if (stmt.kind === "AssignmentStmt" && stmt.target && stmt.value) {
    return `${id(stmt.target)} = ${expr(stmt.value)}`;
  }
  if (stmt.kind === "CallStmt" && stmt.call) {
    return expr(stmt.call);
  }
  return "";
}
function unparseChaosBlock(c) {
  const lines = [`chaos ${id(c.behaviorName)} {`];
  for (const sc of c.scenarios ?? []) {
    lines.push(unparseChaosScenario(sc));
  }
  lines.push("}");
  return lines.join("\n");
}
function unparseChaosScenario(sc) {
  const lines = [`scenario ${str(sc.name)} {`];
  if ((sc.inject ?? []).length > 0) {
    lines.push(`${INDENT}inject {`);
    for (const inj of sc.inject) {
      const targetExpr = inj.target;
      const injStr = targetExpr ? expr(targetExpr) : "database_failure()";
      lines.push(`${INDENT}${INDENT}${injStr}`);
    }
    lines.push(`${INDENT}}`);
  }
  if ((sc.when ?? []).length > 0) {
    lines.push(`${INDENT}when {`);
    for (const stmt of sc.when) {
      lines.push(`${INDENT}${INDENT}${stmtToStr(stmt)}`);
    }
    lines.push(`${INDENT}}`);
  }
  if ((sc.then ?? []).length > 0) {
    lines.push(`${INDENT}then {`);
    for (const ex of sc.then) {
      lines.push(`${INDENT}${INDENT}${statementExpr(ex)}`);
    }
    lines.push(`${INDENT}}`);
  }
  const thenExprs = sc.then ?? [];
  const allExpectations = sc.expectations ?? [];
  const splitAt = allExpectations.length - thenExprs.length;
  const tailIsDerived = splitAt >= 0 && thenExprs.every((t, i) => {
    const c = allExpectations[splitAt + i].condition;
    return t === c || sameShape(t, c);
  });
  const expectations = tailIsDerived ? allExpectations.slice(0, splitAt) : allExpectations;
  if (expectations.length > 0) {
    lines.push(`${INDENT}expect {`);
    for (const ex of expectations) {
      lines.push(`${INDENT}${INDENT}${statementExpr(ex.condition)}`);
    }
    lines.push(`${INDENT}}`);
  }
  lines.push("}");
  return lines.join("\n");
}
function statementExpr(e) {
  const bare = leadingBareBinary(e);
  if (bare !== void 0) return bare;
  const s = expr(e);
  const x = asTyped(e);
  const wrapped = x?.kind === "BinaryExpr" || x?.kind === "ConditionalExpr" || x?.kind === "UnaryExpr" && x.operator !== "-";
  return wrapped && s.startsWith("(") && s.endsWith(")") ? s.slice(1, -1) : s;
}
var BINARY_BINDING = {
  or: 1,
  and: 2,
  implies: 3,
  iff: 3,
  "==": 4,
  "!=": 4,
  "<": 5,
  ">": 5,
  "<=": 5,
  ">=": 5,
  in: 5,
  "+": 6,
  "-": 6,
  "*": 7,
  "/": 7,
  "%": 7
};
function leadingBareBinary(e) {
  const x = asTyped(e);
  if (x?.kind !== "BinaryExpr") return void 0;
  const left = asTyped(x.left);
  const op = x.operator;
  const tighter = left?.kind === "BinaryExpr" && (BINARY_BINDING[left.operator] ?? 0) >= (BINARY_BINDING[op] ?? 99);
  const leftText = tighter ? leadingBareBinary(x.left) : expr(x.left);
  return `${leftText} ${op} ${expr(x.right)}`;
}
function sameShape(a, b) {
  const strip = (v) => JSON.stringify(v, (k, val) => k === "location" ? void 0 : val);
  return strip(a) === strip(b);
}
function typeDef(t) {
  if (!t || typeof t !== "object") return "unknown";
  const x = asTyped(t);
  switch (x.kind) {
    case "PrimitiveType":
      return x.name ?? "String";
    case "ReferenceType": {
      const n = x.name;
      return n?.parts?.map((p) => p.name).join(".") ?? "unknown";
    }
    case "ListType":
      return `List<${typeDef(x.element)}>`;
    case "MapType":
      return `Map<${typeDef(x.key)}, ${typeDef(x.value)}>`;
    case "OptionalType":
      return `${typeDef(x.inner)}?`;
    case "ConstrainedType": {
      const base = typeDef(x.base);
      const constraints = (x.constraints ?? []).map(
        (c) => `${c.name}: ${expr(c.value)}`
      );
      return `${base} { ${constraints.join(" ")} }`;
    }
    case "StructType": {
      const fields = (x.fields ?? []).map((f) => {
        const inner = f.type.kind === "OptionalType" ? f.type.inner : f.type;
        const typeStr = f.optional && f.type.kind !== "StructType" ? `${typeDef(inner)}?` : typeDef(f.type);
        return `${id(f.name)}: ${typeStr}`;
      });
      return `{ ${fields.join(" ")} }`;
    }
    case "EnumType": {
      const variants = (x.variants ?? []).map((v) => v.name.name);
      return variants.join(" | ");
    }
    case "UnionType": {
      const uv = x.variants ?? [];
      const parts = uv.map((v) => {
        if (v.fields.length > 0 && v.memberType?.kind === "StructType" && v.name.name !== "_") {
          const inner2 = v.fields.map((f) => {
            const base = f.type.kind === "OptionalType" ? f.type.inner : f.type;
            const typeStr = f.optional ? `${typeDef(base)}?` : typeDef(f.type);
            return `${id(f.name)}: ${typeStr}`;
          }).join(", ");
          return `${id(v.name)} { ${inner2} }`;
        }
        if (v.memberType) {
          return typeDef(v.memberType);
        }
        if (v.fields.length > 0) {
          const fields = v.fields.map((f) => {
            const base = f.type.kind === "OptionalType" ? f.type.inner : f.type;
            const typeStr = f.optional ? `${typeDef(base)}?` : typeDef(f.type);
            return `${id(f.name)}: ${typeStr}`;
          });
          return `{ ${fields.join(" ")} }`;
        }
        return id(v.name);
      });
      const inner = parts.join(" | ");
      const needsLeadingPipe = uv.some((v) => v.fields.length > 0 && v.name.name !== "_");
      return needsLeadingPipe ? `| ${inner}` : inner;
    }
    default:
      return "unknown";
  }
}
function expr(e) {
  if (!e || typeof e !== "object") return "";
  const x = asTyped(e);
  switch (x.kind) {
    case "Identifier":
      return x.name ?? "";
    case "QualifiedName": {
      const parts = x.parts ?? [];
      return parts.map((p) => p.name).join(".");
    }
    case "StringLiteral":
      return str(x);
    case "NumberLiteral": {
      const text = String(x.value);
      return x.isFloat === true && /^-?\d+$/.test(text) ? `${text}.0` : text;
    }
    case "BooleanLiteral":
      return x.value ? "true" : "false";
    case "NullLiteral":
      return "null";
    case "DurationLiteral":
      return duration(x);
    case "BinaryExpr":
      return `(${expr(x.left)} ${x.operator} ${expr(x.right)})`;
    case "UnaryExpr":
      return `(${x.operator} ${expr(x.operand)})`;
    case "MemberExpr":
      return `${expr(x.object)}.${x.property?.name}`;
    case "CallExpr": {
      const names = x.argumentNames ?? [];
      const args = (x.arguments ?? []).map((a, i) => names[i] ? `${names[i]}: ${expr(a)}` : expr(a)).join(", ");
      return `${expr(x.callee)}(${args})`;
    }
    case "IndexExpr":
      return `${expr(x.object)}[${expr(x.index)}]`;
    case "OldExpr":
      return `old(${expr(x.expression)})`;
    case "ResultExpr":
      return x.property ? `result.${x.property.name}` : "result";
    case "InputExpr":
      return `input.${x.property?.name}`;
    case "QuantifierExpr": {
      const v = x.variable;
      const collection = expr(x.collection);
      const predicate = expr(x.predicate);
      if ((v?.name ?? "_") === "_" && predicate === collection) return `${x.quantifier}(${collection})`;
      return `${x.quantifier}(${collection}, ${v?.name ?? "_"} => ${predicate})`;
    }
    case "ConditionalExpr":
      return `(${expr(x.condition)} ? ${expr(x.thenBranch)} : ${expr(x.elseBranch)})`;
    case "LambdaExpr": {
      const params = (x.params ?? []).map((p) => p.name).join(", ");
      return `(${params}) => ${expr(x.body)}`;
    }
    case "ListExpr": {
      const elts = (x.elements ?? []).map(expr).join(", ");
      return `[${elts}]`;
    }
    case "MapExpr": {
      const entries = (x.entries ?? []).map(
        (en) => `${expr(en.key)}: ${expr(en.value)}`
      );
      return `{ ${entries.join(", ")} }`;
    }
    default:
      return `[${x.kind}]`;
  }
}
function id(node) {
  if (!node) return "";
  return node.name ?? "";
}
function qualName(node) {
  if (!node?.parts) return "";
  return node.parts.map((p) => p.name).join(".");
}
function str(node) {
  if (!node) return '""';
  const v = node.value ?? "";
  return `"${String(v).replace(/\\/g, "\\\\").replace(/"/g, '\\"').replace(/\n/g, "\\n").replace(/\r/g, "\\r").replace(/\t/g, "\\t")}"`;
}
function duration(node) {
  if (!node) return "0s";
  return `${node.value}.${node.unit}`;
}

// src/fuzzer/rng.ts
var SeededRandom = class {
  state;
  constructor(seed) {
    this.state = seed >>> 0;
    if (this.state === 0) this.state = 2654435769;
  }
  /** Next float in [0, 1). */
  next() {
    this.state = Math.imul(this.state, 1664525) + 1013904223 >>> 0;
    return this.state / 4294967296;
  }
  int(min, max) {
    if (max < min) return min;
    return Math.floor(this.next() * (max - min + 1)) + min;
  }
  pick(arr) {
    if (arr.length === 0) {
      throw new Error("SeededRandom.pick: empty array");
    }
    return arr[this.int(0, arr.length - 1)];
  }
  pickMaybe(arr) {
    if (arr.length === 0) return void 0;
    return arr[this.int(0, arr.length - 1)];
  }
  bool(probability = 0.5) {
    return this.next() < probability;
  }
  /** Shuffle a copy (Fisher–Yates). */
  shuffle(arr) {
    const out = arr.slice();
    for (let i = out.length - 1; i > 0; i--) {
      const j = this.int(0, i);
      [out[i], out[j]] = [out[j], out[i]];
    }
    return out;
  }
};
function deriveSeed(seed, index) {
  let x = seed >>> 0 ^ Math.imul(index + 1, 2654435769);
  x ^= x >>> 16;
  x = Math.imul(x, 2146121005);
  x ^= x >>> 15;
  x = Math.imul(x, 2221713035);
  x ^= x >>> 16;
  return x >>> 0;
}
function createRng(seed) {
  return new SeededRandom(seed);
}

// src/fuzzer/ast-factory.ts
var FUZZ_LOC = {
  file: "<fuzz>",
  line: 1,
  column: 1,
  endLine: 1,
  endColumn: 1
};
function ident(name) {
  return { kind: "Identifier", name, location: FUZZ_LOC };
}
function str2(value) {
  return { kind: "StringLiteral", value, location: FUZZ_LOC };
}
function num(value, isFloat = !Number.isInteger(value)) {
  return { kind: "NumberLiteral", value, isFloat, location: FUZZ_LOC };
}
function bool(value) {
  return { kind: "BooleanLiteral", value, location: FUZZ_LOC };
}
function nul() {
  return { kind: "NullLiteral", location: FUZZ_LOC };
}
function primitive(name) {
  return { kind: "PrimitiveType", name, location: FUZZ_LOC };
}
function refType(name) {
  return {
    kind: "ReferenceType",
    name: qname(name),
    location: FUZZ_LOC
  };
}
function qname(dotted) {
  return {
    kind: "QualifiedName",
    parts: dotted.split(".").map(ident),
    location: FUZZ_LOC
  };
}
function field(name, type, opts = {}) {
  return {
    kind: "Field",
    name: ident(name),
    type,
    optional: opts.optional ?? false,
    annotations: opts.annotations ?? [],
    defaultValue: opts.defaultValue,
    location: FUZZ_LOC
  };
}
function annot(name, value) {
  return {
    kind: "Annotation",
    name: ident(name),
    value,
    location: FUZZ_LOC
  };
}
var PARSER_PRIMITIVES = [
  "String",
  "Int",
  "Decimal",
  "Boolean",
  "Timestamp",
  "UUID",
  "Duration",
  "Date",
  "Money",
  "File"
];
function scalarType(name) {
  if (PARSER_PRIMITIVES.includes(name)) {
    return primitive(name);
  }
  return refType(name);
}
function isNumericScalar(name) {
  return name === "Int" || name === "Decimal" || name === "Float" || name === "Duration";
}
function isBooleanScalar(name) {
  return name === "Boolean";
}

// src/fuzzer/productions.ts
var PEGGY_GENERATIVE_RULES = [
  "Program",
  "Domain",
  "DomainMember",
  "VersionField",
  "OwnerField",
  "TypeDeclaration",
  "EnumDeclaration",
  "EnumVariant",
  "TypeDefinition",
  "UnionTypeDef",
  "SingleTypeDef",
  "BaseTypeDef",
  "PrimitiveTypeName",
  "ConstraintBlock",
  "ConstraintItem",
  "EntityDecl",
  "EntityMember",
  "FieldDecl",
  "AnnotationList",
  "AnnotationItem",
  "InvariantsSection",
  "LifecycleSection",
  "Transition",
  "BehaviorDecl",
  "BehaviorSection",
  "ActorsSection",
  "InputSection",
  "OutputSection",
  "ErrorDecl",
  "PreconditionsSection",
  "PostconditionsSection",
  "PostconditionEntry",
  "InvariantBlock",
  "PolicyDecl",
  "PolicyTarget",
  "PolicyRule",
  "ViewDecl",
  "ViewFieldItem",
  "ScenarioBlock",
  "ScenarioItem",
  "GivenBlock",
  "WhenBlock",
  "ThenBlock",
  "Statement",
  "ChaosBlock",
  "Expression",
  "OrExpr",
  "AndExpr",
  "ImpliesExpr",
  "EqualityExpr",
  "ComparisonExpr",
  "AdditiveExpr",
  "MultiplicativeExpr",
  "UnaryExpr",
  "PostfixExpr",
  "PrimaryExpr",
  "QuantifierName",
  "LambdaExpr",
  "StringLit",
  "NumberLit",
  "BoolLit",
  "NullLit"
];
var AST_KINDS = [
  "Domain",
  "TypeDeclaration",
  "PrimitiveType",
  "ConstrainedType",
  "Constraint",
  "EnumType",
  "EnumVariant",
  "StructType",
  "UnionType",
  "UnionVariant",
  "ListType",
  "MapType",
  "OptionalType",
  "ReferenceType",
  "Field",
  "Annotation",
  "Entity",
  "LifecycleSpec",
  "LifecycleTransition",
  "RolesDecl",
  "RoleDecl",
  "PermissionsBlock",
  "PermissionRule",
  "RoleExpr",
  "Behavior",
  "ActorSpec",
  "InputSpec",
  "OutputSpec",
  "ErrorSpec",
  "PostconditionBlock",
  "InvariantBlock",
  "Policy",
  "PolicyTarget",
  "PolicyRule",
  "View",
  "ViewField",
  "ConsistencySpec",
  "Aggregate",
  "AggregateMeasure",
  "QueryDecl",
  "JobDecl",
  "NotificationDecl",
  "LedgerDecl",
  "LedgerMovement",
  "ScenarioBlock",
  "Scenario",
  "ChaosBlock",
  "ChaosScenario",
  "AssignmentStmt",
  "CallStmt",
  "Identifier",
  "QualifiedName",
  "StringLiteral",
  "NumberLiteral",
  "BooleanLiteral",
  "NullLiteral",
  "BinaryExpr",
  "UnaryExpr",
  "CallExpr",
  "MemberExpr",
  "IndexExpr",
  "QuantifierExpr",
  "ConditionalExpr",
  "OldExpr",
  "ResultExpr",
  "InputExpr",
  "LambdaExpr",
  "ListExpr"
];
var RARE_FEATURES = [
  "nested-list-map",
  "nested-struct",
  "nested-optional-list",
  "union-struct-arms",
  "union-scalars",
  "quantifier-precondition",
  "conditional-expr",
  "index-expr",
  "member-chain",
  "lifecycle-plus-status-enum",
  "roles-permissions-policy",
  "view-plus-aggregate",
  "ledger-plus-entity",
  "deep-binary-bool",
  "list-entity-success",
  "cross-entity-references"
];

// src/fuzzer/generate.ts
function fire(env, id2) {
  env.coverage.add(id2);
}
function feature(env, id2) {
  env.features.add(id2);
}
function want(env, p) {
  return env.forceRare || env.rng.bool(p);
}
var SCALARS = ["String", "Int", "Decimal", "Boolean", "Timestamp", "UUID", "Float"];
function nextTypeName(env) {
  return `Typ${env.typeCounter++}`;
}
function nextEntityName(env) {
  return `Ent${env.entityCounter++}`;
}
function nextBehaviorName(env) {
  return `Beh${env.behaviorCounter++}`;
}
function binary(op, left, right) {
  return { kind: "BinaryExpr", operator: op, left, right, location: FUZZ_LOC };
}
function inputExpr(fieldName) {
  return { kind: "InputExpr", property: ident(fieldName), location: FUZZ_LOC };
}
function resultExpr(fieldName) {
  return {
    kind: "ResultExpr",
    property: fieldName ? ident(fieldName) : void 0,
    location: FUZZ_LOC
  };
}
function member(object, property) {
  return {
    kind: "MemberExpr",
    object,
    property: ident(property),
    location: FUZZ_LOC
  };
}
function defaultForScalar(name, rng) {
  if (name === "Boolean") return bool(rng.bool());
  if (name === "Int") return num(rng.int(0, 20), false);
  if (name === "Decimal" || name === "Float") return num(rng.int(0, 50), true);
  if (name === "String") return str2(`s${rng.int(0, 99)}`);
  return void 0;
}
function wrapType(env, inner, depth) {
  if (depth <= 0) return inner;
  const roll = env.rng.next();
  if (roll < 0.34) {
    fire(env, "ListType");
    fire(env, "BaseTypeDef");
    if (inner.kind === "MapType") feature(env, "nested-list-map");
    return { kind: "ListType", element: wrapType(env, inner, depth - 1), location: FUZZ_LOC };
  }
  if (roll < 0.55) {
    fire(env, "MapType");
    fire(env, "BaseTypeDef");
    return {
      kind: "MapType",
      key: primitive("String"),
      value: wrapType(env, inner, depth - 1),
      location: FUZZ_LOC
    };
  }
  if (roll < 0.75) {
    if (inner.kind === "StructType") return inner;
    fire(env, "OptionalType");
    fire(env, "SingleTypeDef");
    if (inner.kind === "ListType") feature(env, "nested-optional-list");
    return { kind: "OptionalType", inner, location: FUZZ_LOC };
  }
  return inner;
}
function constrainedScalar(env, base) {
  fire(env, "ConstrainedType");
  fire(env, "ConstraintBlock");
  fire(env, "ConstraintItem");
  fire(env, "Constraint");
  const constraints = [];
  if (base === "String") {
    constraints.push({
      kind: "Constraint",
      name: "min_length",
      value: num(1, false),
      location: FUZZ_LOC
    });
    if (env.rng.bool(0.5)) {
      constraints.push({
        kind: "Constraint",
        name: "max_length",
        value: num(env.rng.int(8, 80), false),
        location: FUZZ_LOC
      });
    }
  } else if (isNumericScalar(base)) {
    constraints.push({
      kind: "Constraint",
      name: "min",
      value: num(0, base !== "Int"),
      location: FUZZ_LOC
    });
    if (env.rng.bool(0.5)) {
      constraints.push({
        kind: "Constraint",
        name: "max",
        value: num(env.rng.int(10, 1e3), base !== "Int"),
        location: FUZZ_LOC
      });
    }
  } else {
    return scalarType(base);
  }
  return {
    kind: "ConstrainedType",
    base: scalarType(base),
    constraints,
    location: FUZZ_LOC
  };
}
function genStructFields(env, depth, count) {
  const fields = [];
  const used = /* @__PURE__ */ new Set();
  for (let i = 0; i < count; i++) {
    let name = `sf${i}`;
    while (used.has(name)) name = `sf${i}_${env.rng.int(0, 99)}`;
    used.add(name);
    const scalar = env.rng.pick(SCALARS);
    let type = scalarType(scalar);
    fire(env, "PrimitiveTypeName");
    fire(env, "FieldDecl");
    fire(env, "Field");
    if (depth > 0 && env.rng.bool(0.35)) {
      type = wrapType(env, type, Math.min(depth, 2));
    }
    if (depth > 1 && env.rng.bool(0.25)) {
      feature(env, "nested-struct");
      fire(env, "StructType");
      type = {
        kind: "StructType",
        fields: genStructFields(env, depth - 1, env.rng.int(1, 2)),
        location: FUZZ_LOC
      };
    }
    fields.push(
      field(name, type, {
        // RD parser: struct types take no trailing `?` postfix (`parsePostfixType`).
        optional: env.rng.bool(0.2) && type.kind !== "StructType"
      })
    );
  }
  return fields;
}
function emitForcedRareTypes(env) {
  if (!env.forceRare) return;
  fire(env, "TypeDeclaration");
  fire(env, "ListType");
  fire(env, "MapType");
  fire(env, "BaseTypeDef");
  feature(env, "nested-list-map");
  env.types.push({
    kind: "TypeDeclaration",
    name: ident(nextTypeName(env)),
    definition: {
      kind: "ListType",
      element: {
        kind: "MapType",
        key: primitive("String"),
        value: primitive("Int"),
        location: FUZZ_LOC
      },
      location: FUZZ_LOC
    },
    annotations: [],
    location: FUZZ_LOC
  });
  fire(env, "OptionalType");
  fire(env, "SingleTypeDef");
  feature(env, "nested-optional-list");
  env.types.push({
    kind: "TypeDeclaration",
    name: ident(nextTypeName(env)),
    definition: {
      kind: "OptionalType",
      inner: {
        kind: "ListType",
        element: primitive("String"),
        location: FUZZ_LOC
      },
      location: FUZZ_LOC
    },
    annotations: [],
    location: FUZZ_LOC
  });
}
function genTypeDeclarations(env, count) {
  const out = [];
  for (let i = 0; i < count; i++) {
    const name = nextTypeName(env);
    const kindRoll = env.rng.next();
    if (kindRoll < 0.28) {
      fire(env, "EnumDeclaration");
      fire(env, "EnumType");
      fire(env, "EnumVariant");
      const n = env.rng.int(2, 5);
      const variants = Array.from({ length: n }, (_, k) => `Var${name}_${k}`);
      env.enums.push({ name, variants });
      out.push({
        kind: "TypeDeclaration",
        name: ident(name),
        definition: {
          kind: "EnumType",
          variants: variants.map((v) => ({
            kind: "EnumVariant",
            name: ident(v),
            location: FUZZ_LOC
          })),
          location: FUZZ_LOC
        },
        annotations: [],
        location: FUZZ_LOC
      });
    } else if (kindRoll < 0.5) {
      fire(env, "TypeDeclaration");
      fire(env, "StructType");
      const fields = genStructFields(env, env.maxTypeDepth, env.rng.int(2, 4));
      env.structs.push({
        name,
        fields: fields.map((f) => ({
          name: f.name.name,
          typeName: typeHead(f.type),
          optional: f.optional,
          numeric: isNumericScalar(typeHead(f.type)) && !isCollectionType(f.type),
          boolean: isBooleanScalar(typeHead(f.type)) && !isCollectionType(f.type),
          collection: isCollectionType(f.type)
        }))
      });
      out.push({
        kind: "TypeDeclaration",
        name: ident(name),
        definition: { kind: "StructType", fields, location: FUZZ_LOC },
        annotations: [],
        location: FUZZ_LOC
      });
    } else if (kindRoll < 0.68) {
      fire(env, "TypeDeclaration");
      fire(env, "UnionTypeDef");
      fire(env, "UnionType");
      fire(env, "UnionVariant");
      if (env.rng.bool(0.5)) {
        feature(env, "union-scalars");
        const a = env.rng.pick(SCALARS);
        let b = env.rng.pick(SCALARS);
        if (b === a) b = a === "String" ? "Int" : "String";
        out.push({
          kind: "TypeDeclaration",
          name: ident(name),
          definition: {
            kind: "UnionType",
            variants: [
              {
                kind: "UnionVariant",
                name: ident("_"),
                fields: [],
                memberType: scalarType(a),
                location: FUZZ_LOC
              },
              {
                kind: "UnionVariant",
                name: ident("_"),
                fields: [],
                memberType: scalarType(b),
                location: FUZZ_LOC
              }
            ],
            location: FUZZ_LOC
          },
          annotations: [],
          location: FUZZ_LOC
        });
      } else {
        feature(env, "union-struct-arms");
        const leftFields = [field("ok", primitive("Boolean")), field("value", primitive("String"))];
        const rightFields = [field("ok", primitive("Boolean")), field("code", primitive("Int"))];
        out.push({
          kind: "TypeDeclaration",
          name: ident(name),
          definition: {
            kind: "UnionType",
            variants: [
              {
                kind: "UnionVariant",
                name: ident("Ok"),
                fields: leftFields,
                memberType: { kind: "StructType", fields: leftFields, location: FUZZ_LOC },
                location: FUZZ_LOC
              },
              {
                kind: "UnionVariant",
                name: ident("Err"),
                fields: rightFields,
                memberType: { kind: "StructType", fields: rightFields, location: FUZZ_LOC },
                location: FUZZ_LOC
              }
            ],
            location: FUZZ_LOC
          },
          annotations: [],
          location: FUZZ_LOC
        });
      }
    } else if (kindRoll < 0.84) {
      fire(env, "TypeDeclaration");
      fire(env, "TypeDefinition");
      const base = env.rng.pick(["String", "Int", "Decimal"]);
      out.push({
        kind: "TypeDeclaration",
        name: ident(name),
        definition: constrainedScalar(env, base),
        annotations: [],
        location: FUZZ_LOC
      });
    } else {
      fire(env, "TypeDeclaration");
      fire(env, "nested-list-map");
      feature(env, "nested-list-map");
      const inner = wrapType(
        env,
        scalarType(env.rng.pick(["Int", "String", "UUID"])),
        env.maxTypeDepth
      );
      out.push({
        kind: "TypeDeclaration",
        name: ident(name),
        definition: inner,
        annotations: [],
        location: FUZZ_LOC
      });
    }
    env.types.push(out[out.length - 1]);
  }
  return out;
}
function isCollectionType(t) {
  return t.kind === "ListType" || t.kind === "MapType";
}
function typeHead(t) {
  switch (t.kind) {
    case "PrimitiveType":
      return t.name;
    case "ReferenceType":
      return t.name.parts[0]?.name ?? "String";
    case "ListType":
      return typeHead(t.element);
    case "OptionalType":
      return typeHead(t.inner);
    case "ConstrainedType":
      return typeHead(t.base);
    case "MapType":
      return "Map";
    case "StructType":
      return "Struct";
    case "EnumType":
      return t.variants[0]?.name.name ?? "Enum";
    case "UnionType":
      return t.variants[0]?.name.name ?? "Union";
    default:
      return "String";
  }
}
function pickFieldType(env) {
  const roll = env.rng.next();
  if (roll < 0.12 && env.enums.length > 0) {
    const en = env.rng.pick(env.enums);
    return {
      type: refType(en.name),
      info: {
        typeName: en.name,
        optional: false,
        numeric: false,
        boolean: false,
        enumVariants: en.variants
      }
    };
  }
  if (roll < 0.2 && env.structs.length > 0) {
    const st = env.rng.pick(env.structs);
    return {
      type: refType(st.name),
      info: { typeName: st.name, optional: false, numeric: false, boolean: false }
    };
  }
  if (roll < 0.32 && env.types.length > 0) {
    const t = env.rng.pick(env.types);
    return {
      type: refType(t.name.name),
      info: { typeName: t.name.name, optional: false, numeric: false, boolean: false }
    };
  }
  const scalar = env.rng.pick(SCALARS);
  let type = scalarType(scalar);
  fire(env, "PrimitiveTypeName");
  const optional = env.rng.bool(0.18);
  if (want(env, 0.2)) {
    type = wrapType(env, type, 1);
  }
  if (optional) {
    fire(env, "OptionalType");
  }
  const wrapped = isCollectionType(type);
  return {
    type,
    info: {
      typeName: scalar,
      optional,
      numeric: isNumericScalar(scalar) && !wrapped,
      boolean: isBooleanScalar(scalar) && !wrapped,
      collection: wrapped
    }
  };
}
function genEntity(env, withLifecycle) {
  fire(env, "EntityDecl");
  fire(env, "Entity");
  fire(env, "EntityMember");
  const name = nextEntityName(env);
  const fields = [];
  const infos = [];
  const idField = field("id", primitive("UUID"), {
    annotations: [annot("primary"), annot("unique")]
  });
  fire(env, "AnnotationList");
  fire(env, "AnnotationItem");
  fire(env, "Annotation");
  fields.push(idField);
  infos.push({
    name: "id",
    typeName: "UUID",
    optional: false,
    numeric: false,
    boolean: false
  });
  fields.push(field("qty", primitive("Int")));
  infos.push({
    name: "qty",
    typeName: "Int",
    optional: false,
    numeric: true,
    boolean: false
  });
  fields.push(field("flag", primitive("Boolean")));
  infos.push({
    name: "flag",
    typeName: "Boolean",
    optional: false,
    numeric: false,
    boolean: true
  });
  const nExtra = env.rng.int(2, 6);
  for (let i = 0; i < nExtra; i++) {
    const fname = `fld${i}`;
    const picked = pickFieldType(env);
    const annotations = [];
    const def = defaultForScalar(picked.info.typeName, env.rng);
    if (def && env.rng.bool(0.25) && !picked.info.optional && !picked.info.collection) {
      annotations.push(annot("default", def));
    }
    if (picked.info.enumVariants && env.rng.bool(0.4)) {
      annotations.push(annot("default", ident(picked.info.enumVariants[0])));
    }
    fields.push(
      field(fname, picked.type, {
        optional: picked.info.optional,
        annotations
      })
    );
    infos.push({ name: fname, ...picked.info });
  }
  if (env.entities.length > 0 && want(env, 0.7)) {
    const target = env.rng.pick(env.entities);
    const fkName = `${target.name.charAt(0).toLowerCase()}${target.name.slice(1)}Id`;
    fields.push(
      field(fkName, primitive("UUID"), {
        annotations: [annot("references", str2(`${target.name}.id`))]
      })
    );
    infos.push({
      name: fkName,
      typeName: "UUID",
      optional: false,
      numeric: false,
      boolean: false
    });
    feature(env, "cross-entity-references");
  }
  let lifecycle = void 0;
  if (withLifecycle) {
    fire(env, "LifecycleSection");
    fire(env, "LifecycleSpec");
    fire(env, "Transition");
    fire(env, "LifecycleTransition");
    feature(env, "lifecycle-plus-status-enum");
    const enumName = `${name}Status`;
    const variants = ["Draft", "Active", "Closed"];
    env.enums.push({ name: enumName, variants });
    env.types.push({
      kind: "TypeDeclaration",
      name: ident(enumName),
      definition: {
        kind: "EnumType",
        variants: variants.map((v) => ({
          kind: "EnumVariant",
          name: ident(v),
          location: FUZZ_LOC
        })),
        location: FUZZ_LOC
      },
      annotations: [],
      location: FUZZ_LOC
    });
    fields.push(field("status", refType(enumName)));
    infos.push({
      name: "status",
      typeName: enumName,
      optional: false,
      numeric: false,
      boolean: false,
      enumVariants: variants
    });
    lifecycle = {
      kind: "LifecycleSpec",
      transitions: [
        {
          kind: "LifecycleTransition",
          from: ident("Draft"),
          to: ident("Active"),
          location: FUZZ_LOC
        },
        {
          kind: "LifecycleTransition",
          from: ident("Active"),
          to: ident("Closed"),
          location: FUZZ_LOC
        }
      ],
      location: FUZZ_LOC
    };
  }
  const invariants = [];
  const numericField = infos.find((f) => f.numeric && !f.collection);
  if (numericField && (env.forceRare || env.rng.bool(0.5))) {
    fire(env, "InvariantsSection");
    const qty = ident(numericField.name);
    const zero = num(0, numericField.typeName !== "Int");
    const one = num(1, numericField.typeName !== "Int");
    invariants.push(binary(">=", qty, zero));
    fire(env, "ComparisonExpr");
    fire(env, "AdditiveExpr");
    fire(env, "BinaryExpr");
    fire(env, "PrimaryExpr");
    invariants.push(binary(">=", binary("-", qty, zero), zero));
    fire(env, "MultiplicativeExpr");
    invariants.push(binary(">=", binary("*", qty, one), zero));
  }
  let permissions = void 0;
  if (env.roles.length > 0 && want(env, 0.5)) {
    fire(env, "PermissionsBlock");
    fire(env, "PermissionRule");
    fire(env, "RoleExpr");
    feature(env, "roles-permissions-policy");
    permissions = {
      kind: "PermissionsBlock",
      rules: [
        {
          kind: "PermissionRule",
          action: "read",
          allow: {
            kind: "RoleExpr",
            roles: [ident(env.rng.pick(env.roles))],
            owner: false,
            related: [],
            location: FUZZ_LOC
          },
          location: FUZZ_LOC
        },
        {
          kind: "PermissionRule",
          action: "write",
          allow: {
            kind: "RoleExpr",
            roles: [ident(env.roles[0])],
            owner: false,
            related: [],
            location: FUZZ_LOC
          },
          location: FUZZ_LOC
        }
      ],
      location: FUZZ_LOC
    };
  }
  env.entities.push({ name, fields: infos });
  return {
    kind: "Entity",
    name: ident(name),
    annotations: [],
    fields,
    invariants,
    lifecycle,
    permissions,
    location: FUZZ_LOC
  };
}
function boolExprOverFields(env, fields, scope) {
  fire(env, "Expression");
  const boolField = fields.find((f) => f.boolean && !f.collection);
  const numField = fields.find((f) => f.numeric && !f.collection);
  const strField = fields.find((f) => f.typeName === "String" && !f.collection);
  const enumField = fields.find((f) => f.enumVariants && f.enumVariants.length > 0);
  const atom = () => {
    const ref = (name) => inputExpr(name) ;
    const options = [];
    if (boolField) {
      options.push(binary("==", ref(boolField.name), bool(true)));
      fire(env, "EqualityExpr");
    }
    if (numField) {
      options.push(binary(">", ref(numField.name), num(0, numField.typeName !== "Int")));
      fire(env, "ComparisonExpr");
    }
    if (strField) {
      options.push(binary("!=", ref(strField.name), str2("")));
    }
    if (enumField) {
      options.push(binary("==", ref(enumField.name), ident(enumField.enumVariants[0])));
    }
    if (options.length === 0) {
      options.push(bool(true));
      fire(env, "BoolLit");
    }
    return env.rng.pick(options);
  };
  let expr2 = atom();
  if (want(env, 0.6)) {
    fire(env, "AndExpr");
    fire(env, "deep-binary-bool");
    feature(env, "deep-binary-bool");
    expr2 = binary("and", expr2, atom());
    fire(env, "BinaryExpr");
  }
  if (want(env, 0.35)) {
    fire(env, "OrExpr");
    expr2 = binary("or", expr2, atom());
  }
  if (want(env, 0.2)) {
    fire(env, "UnaryExpr");
    expr2 = { kind: "UnaryExpr", operator: "not", operand: expr2, location: FUZZ_LOC };
  }
  if (want(env, 0.2)) {
    fire(env, "ImpliesExpr");
    expr2 = binary("implies", atom(), atom());
  }
  if (want(env, 0.25)) {
    fire(env, "ConditionalExpr");
    feature(env, "conditional-expr");
    expr2 = {
      kind: "ConditionalExpr",
      condition: atom(),
      thenBranch: bool(true),
      elseBranch: atom(),
      location: FUZZ_LOC
    };
  }
  return expr2;
}
function genBehavior(env, entity) {
  fire(env, "BehaviorDecl");
  fire(env, "Behavior");
  fire(env, "BehaviorSection");
  fire(env, "InputSection");
  fire(env, "OutputSection");
  fire(env, "InputSpec");
  fire(env, "OutputSpec");
  const name = nextBehaviorName(env);
  const inputCount = env.rng.int(1, 3);
  const inputFields = [];
  const inputInfo = [];
  for (let i = 0; i < inputCount; i++) {
    const fname = `in${i}`;
    const picked = pickFieldType(env);
    inputFields.push(field(fname, picked.type, { optional: picked.info.optional }));
    inputInfo.push({ name: fname, ...picked.info });
  }
  const listSuccess = want(env, 0.25);
  const successType = listSuccess ? { kind: "ListType", element: refType(entity.name), location: FUZZ_LOC } : refType(entity.name);
  if (listSuccess) {
    feature(env, "list-entity-success");
    fire(env, "ListType");
  }
  const preconditions = [];
  if (inputInfo.length > 0) {
    fire(env, "PreconditionsSection");
    preconditions.push(boolExprOverFields(env, inputInfo));
    fire(env, "InputExpr");
    if (want(env, 0.35)) {
      const stringScalar = inputInfo.find((f) => f.typeName === "String" && !f.collection);
      if (stringScalar) {
        fire(env, "QuantifierExpr");
        fire(env, "QuantifierName");
        fire(env, "LambdaExpr");
        feature(env, "quantifier-precondition");
        preconditions.push({
          kind: "QuantifierExpr",
          quantifier: "all",
          variable: ident("item"),
          collection: {
            kind: "ListExpr",
            elements: [inputExpr(stringScalar.name)],
            location: FUZZ_LOC
          },
          predicate: binary("!=", ident("item"), str2("")),
          location: FUZZ_LOC
        });
        fire(env, "ListExpr");
      }
    }
  }
  const postconditions = [];
  fire(env, "PostconditionsSection");
  fire(env, "PostconditionEntry");
  fire(env, "PostconditionBlock");
  fire(env, "ResultExpr");
  postconditions.push({
    kind: "PostconditionBlock",
    condition: "success",
    predicates: [binary("!=", resultExpr(), { kind: "NullLiteral", location: FUZZ_LOC })],
    location: FUZZ_LOC
  });
  fire(env, "NullLit");
  if (want(env, 0.4)) {
    fire(env, "OldExpr");
    postconditions[0].predicates.push(
      binary("==", resultExpr(), {
        kind: "OldExpr",
        expression: resultExpr(),
        location: FUZZ_LOC
      })
    );
  }
  let actors;
  if (env.rng.bool(0.4)) {
    fire(env, "ActorsSection");
    fire(env, "ActorSpec");
    actors = [
      {
        kind: "ActorSpec",
        // Persona token, not a roles {} name. actors { Rol0 } is ISL_T123
        // (codegen never reads actors). extras/behavior-surface.isl uses Worker.
        name: ident("Worker"),
        constraints: [],
        location: FUZZ_LOC
      }
    ];
  }
  const errors = env.rng.bool(0.35) ? [
    {
      kind: "ErrorSpec",
      name: ident("Denied"),
      when: str2("not allowed"),
      retriable: false,
      location: FUZZ_LOC
    }
  ] : [];
  if (errors.length) fire(env, "ErrorDecl");
  fire(env, "ErrorSpec");
  env.behaviors.push({ name, input: inputInfo, success: entity.name });
  return {
    kind: "Behavior",
    name: ident(name),
    actors,
    input: { kind: "InputSpec", fields: inputFields, location: FUZZ_LOC },
    output: {
      kind: "OutputSpec",
      success: successType,
      errors,
      location: FUZZ_LOC
    },
    preconditions,
    postconditions,
    invariants: [],
    temporal: [],
    security: [],
    compliance: [],
    location: FUZZ_LOC
  };
}
function stripPermissionsCoveredByPolicy(entities, policies) {
  if (policies.length === 0) return;
  let appliesToAll = false;
  const named = /* @__PURE__ */ new Set();
  for (const policy of policies) {
    const target = policy.appliesTo.target;
    if (target === "all") appliesToAll = true;
    else {
      for (const id2 of target) named.add(id2.name);
    }
  }
  for (const entity of entities) {
    if (appliesToAll || named.has(entity.name.name)) {
      entity.permissions = void 0;
    }
  }
}
function genPolicy(env, entity) {
  fire(env, "PolicyDecl");
  fire(env, "Policy");
  fire(env, "PolicyTarget");
  fire(env, "PolicyRule");
  const boolField = entity.fields.find((f) => f.boolean && !f.collection);
  const condition = boolField ? binary("==", member(ident(entity.name), boolField.name), bool(true)) : void 0;
  if (condition) {
    fire(env, "MemberExpr");
    feature(env, "member-chain");
  }
  const targetAll = !env.forceRare && env.entities.length > 1 && env.rng.bool(0.35);
  return {
    kind: "Policy",
    name: ident(`Pol${entity.name}`),
    appliesTo: {
      kind: "PolicyTarget",
      target: targetAll ? "all" : [ident(entity.name)],
      location: FUZZ_LOC
    },
    rules: [
      ...condition ? [
        {
          kind: "PolicyRule",
          condition,
          action: ident("allow"),
          location: FUZZ_LOC
        }
      ] : [],
      {
        kind: "PolicyRule",
        condition: void 0,
        action: ident("deny"),
        location: FUZZ_LOC
      }
    ],
    location: FUZZ_LOC
  };
}
function genView(env, entity) {
  fire(env, "ViewDecl");
  fire(env, "View");
  fire(env, "ViewFieldItem");
  fire(env, "ViewField");
  fire(env, "ConsistencySpec");
  const numeric = entity.fields.find((f) => f.numeric && !f.collection);
  const fieldName = numeric?.name ?? "id";
  const fieldType = numeric ? scalarType(numeric.typeName) : primitive("UUID");
  return {
    kind: "View",
    name: ident(`Vew${entity.name}`),
    forEntity: refType(entity.name),
    fields: [
      {
        kind: "ViewField",
        name: ident("metric0"),
        type: fieldType,
        computation: member(ident(entity.name), fieldName),
        location: FUZZ_LOC
      }
    ],
    consistency: { kind: "ConsistencySpec", mode: "eventual", location: FUZZ_LOC },
    location: FUZZ_LOC
  };
}
function genAggregate(env, entity) {
  fire(env, "Aggregate");
  fire(env, "AggregateMeasure");
  const numeric = entity.fields.find((f) => f.numeric && !f.collection);
  const measures = numeric ? [
    {
      kind: "AggregateMeasure",
      fn: "count",
      location: FUZZ_LOC
    },
    {
      kind: "AggregateMeasure",
      fn: "sum",
      field: ident(numeric.name),
      location: FUZZ_LOC
    }
  ] : [{ kind: "AggregateMeasure", fn: "count", location: FUZZ_LOC }];
  return {
    kind: "Aggregate",
    name: ident(`Agg${entity.name}`),
    forEntity: refType(entity.name),
    measures,
    groupBy: entity.fields.find((f) => f.enumVariants)?.name ? ident(entity.fields.find((f) => f.enumVariants).name) : void 0,
    location: FUZZ_LOC
  };
}
function genLedger(env) {
  fire(env, "LedgerDecl");
  fire(env, "LedgerMovement");
  feature(env, "ledger-plus-entity");
  return {
    kind: "LedgerDecl",
    name: ident("Led0"),
    accounts: [ident("Acc0"), ident("Acc1"), ident("Acc2")],
    movements: [
      {
        kind: "LedgerMovement",
        name: ident("Mov0"),
        debit: ident("Acc0"),
        credit: ident("Acc1"),
        location: FUZZ_LOC
      }
    ],
    location: FUZZ_LOC
  };
}
function genInvariant(env, entity) {
  fire(env, "InvariantBlock");
  const numeric = entity.fields.find((f) => f.numeric && !f.collection);
  const pred = numeric ? binary(">=", member(ident(entity.name), numeric.name), num(0, numeric.typeName !== "Int")) : bool(true);
  fire(env, "MemberExpr");
  return {
    kind: "InvariantBlock",
    name: ident(`Inv${entity.name}`),
    scope: "global",
    predicates: [pred],
    location: FUZZ_LOC
  };
}
function genScenario(env, behaviorName, input) {
  fire(env, "ScenarioBlock");
  fire(env, "ScenarioItem");
  fire(env, "Scenario");
  fire(env, "GivenBlock");
  fire(env, "WhenBlock");
  fire(env, "ThenBlock");
  fire(env, "Statement");
  fire(env, "AssignmentStmt");
  fire(env, "CallStmt");
  fire(env, "CallExpr");
  fire(env, "StringLit");
  fire(env, "NumberLit");
  const args = input.map((f) => {
    if (f.boolean) return bool(true);
    if (f.numeric) return num(1, f.typeName !== "Int");
    if (f.enumVariants) return ident(f.enumVariants[0]);
    if (f.typeName === "UUID") return str2("00000000-0000-4000-8000-000000000001");
    return str2("x");
  });
  return {
    kind: "ScenarioBlock",
    behaviorName: ident(behaviorName),
    scenarios: [
      {
        kind: "Scenario",
        name: str2("happy path"),
        given: [
          {
            kind: "AssignmentStmt",
            target: ident("n"),
            value: num(0, false),
            location: FUZZ_LOC
          }
        ],
        when: [
          {
            kind: "AssignmentStmt",
            target: ident("got"),
            value: {
              kind: "CallExpr",
              callee: ident(behaviorName),
              arguments: args,
              location: FUZZ_LOC
            },
            location: FUZZ_LOC
          }
        ],
        then: [binary("!=", ident("got"), { kind: "NullLiteral", location: FUZZ_LOC })],
        location: FUZZ_LOC
      }
    ],
    location: FUZZ_LOC
  };
}
function generateIslContract(rng, options = {}) {
  const forceRare = options.forceRare ?? rng.bool(0.35);
  const env = {
    rng,
    coverage: /* @__PURE__ */ new Set(),
    features: /* @__PURE__ */ new Set(),
    forceRare,
    maxTypeDepth: options.maxTypeDepth ?? (forceRare ? 3 : 2),
    types: [],
    enums: [],
    structs: [],
    entities: [],
    behaviors: [],
    roles: [],
    typeCounter: 0,
    entityCounter: 0,
    behaviorCounter: 0
  };
  fire(env, "Program");
  fire(env, "Domain");
  fire(env, "DomainMember");
  fire(env, "VersionField");
  fire(env, "Identifier");
  fire(env, "QualifiedName");
  const domainName = `Fuzz${rng.int(0, 9999)}`;
  const maxEntities = options.maxEntities ?? rng.int(forceRare ? 3 : 1, forceRare ? 5 : 4);
  const maxBehaviors = options.maxBehaviors ?? rng.int(1, forceRare ? 4 : 3);
  if (want(env, 0.6) || forceRare) {
    fire(env, "RolesDecl");
    fire(env, "RoleDecl");
    env.roles = ["Rol0", "Rol1"];
  }
  const typeCount = rng.int(forceRare ? 3 : 1, forceRare ? 6 : 4);
  emitForcedRareTypes(env);
  genTypeDeclarations(env, typeCount);
  const entities = [];
  for (let i = 0; i < maxEntities; i++) {
    entities.push(genEntity(env, forceRare && i === 0 || rng.bool(0.35)));
  }
  const types = env.types.slice();
  const behaviors = [];
  for (let i = 0; i < Math.min(maxBehaviors, env.entities.length); i++) {
    behaviors.push(genBehavior(env, env.entities[i % env.entities.length]));
  }
  const policies = [];
  if (env.entities.length > 0 && (forceRare || rng.bool(0.55))) {
    policies.push(genPolicy(env, env.entities[0]));
    feature(env, "roles-permissions-policy");
  }
  stripPermissionsCoveredByPolicy(entities, policies);
  const views = [];
  const aggregates = [];
  if (env.entities.length > 0 && (forceRare || rng.bool(0.5))) {
    views.push(genView(env, env.entities[0]));
    aggregates.push(genAggregate(env, env.entities[0]));
    feature(env, "view-plus-aggregate");
  }
  const invariants = [];
  if (env.entities.length > 0 && (forceRare || rng.bool(0.5))) {
    invariants.push(genInvariant(env, env.entities[0]));
  }
  const ledgers = [];
  if (forceRare || rng.bool(0.3)) {
    ledgers.push(genLedger(env));
  }
  const scenarios = [];
  if (env.behaviors.length > 0 && (forceRare || rng.bool(0.55))) {
    const b = env.behaviors[0];
    scenarios.push(genScenario(env, b.name, b.input));
  }
  const chaos = [];
  if (want(env, 0.3) && env.entities[0]) {
    const listField = env.entities[0].fields[0];
    if (listField) {
      fire(env, "IndexExpr");
      fire(env, "PostfixExpr");
      feature(env, "index-expr");
    }
  }
  const domain = {
    kind: "Domain",
    name: ident(domainName),
    version: str2("1.0.0"),
    owner: rng.bool(0.3) ? (fire(env, "OwnerField"), str2("fuzz-owner")) : void 0,
    tenancy: rng.bool(0.15) ? "single-tenant" : void 0,
    uses: [],
    imports: [],
    types,
    entities,
    behaviors,
    invariants,
    policies,
    views,
    aggregates,
    roles: env.roles.length > 0 ? {
      kind: "RolesDecl",
      roles: env.roles.map((r) => ({
        kind: "RoleDecl",
        name: ident(r),
        location: FUZZ_LOC
      })),
      location: FUZZ_LOC
    } : void 0,
    ledgers,
    scenarios,
    chaos,
    apis: [],
    storage: [],
    workflows: [],
    events: [],
    handlers: [],
    screens: [],
    location: FUZZ_LOC
  };
  if (env.features.has("index-expr") && domain.invariants.length > 0) {
    const first = domain.invariants[0];
    first.predicates.push({
      kind: "BinaryExpr",
      operator: ">",
      left: {
        kind: "IndexExpr",
        object: {
          kind: "ListExpr",
          elements: [num(1, false), num(2, false)],
          location: FUZZ_LOC
        },
        index: num(0, false),
        location: FUZZ_LOC
      },
      right: num(0, false),
      location: FUZZ_LOC
    });
  }
  const source = unparse(domain);
  return {
    domain,
    source,
    coverage: [...env.coverage].sort(),
    features: [...env.features].sort()
  };
}
function generateIslContractFromSeed(seed, options) {
  return generateIslContract(new SeededRandom(seed), options);
}

// src/index.ts
function parse2(source, filename) {
  const parser = new StatementParser(filename);
  return parser.parse(source);
}
var parseLegacy = parse2;
async function parseFile(path) {
  try {
    const source = await fs.readFile(path, "utf-8");
    return parse2(source, path);
  } catch (error) {
    return {
      success: false,
      errors: [
        {
          severity: "error",
          code: "E001",
          message: error instanceof Error ? error.message : "Failed to read file",
          location: {
            file: path,
            line: 1,
            column: 1,
            endLine: 1,
            endColumn: 1
          },
          source: "parser"
        }
      ]
    };
  }
}
function createParser() {
  return {
    parse: parse2,
    parseFile
  };
}
var index_default = {
  parse: parse2,
  parseFile,
  createParser
};

export { AST_KINDS, CURRENT_ISL_VERSION, DEFAULT_FUZZ_LIMITS, DEFAULT_PARSER_LIMITS, DURATION_UNITS, ErrorCode, ErrorCollector, FUZZ_LOC, KEYWORDS, Lexer, PEGGY_GENERATIVE_RULES, PRECEDENCE, ParseError, StatementParser as Parser, ParserLimitError, RARE_FEATURES, SECONDARY_SYNC_TOKENS, SHORT_UNIT_MAP, SUPPORTED_VERSIONS, SYNC_TOKENS, SeededRandom, VERSION_COMPATIBILITY, annot, areVersionsCompatible, batchFuzzParse, bool, buildCorpusFromDir, checkParserLimits, createErrorMessage, createLocation, createParser, createRng, createToken, index_default as default, deriveSeed, duplicateDefinition, expectedToken, field, formatLocation, fuzzParse, generateFuzzReport, generateIslContract, generateIslContractFromSeed, getMigrationWarnings, ident, isPrimitiveType, isSupportedVersion, loadCorpus, mergeLocations, migrateISL, missingClosingDelimiter, nul, num, parse2 as parse, parseFile, parseFuzzy, parseLegacy, parsePeggy, primitive, refType, saveCorpus, scalarType, str2 as str, tokenize, unclosedBlock, unexpectedToken, unknownKeyword, unparse };
//# sourceMappingURL=index.js.map
//# sourceMappingURL=index.js.map