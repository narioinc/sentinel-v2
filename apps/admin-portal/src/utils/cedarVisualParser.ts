export interface SchemaAttribute {
  name: string;
  type: string;
  optional: boolean;
}

export interface SchemaEntity {
  name: string;
  namespace: string;
  fullName: string;
  memberOf: string[];
  attributes: SchemaAttribute[];
  role: "principal" | "resource" | "group" | "both" | "entity";
}

export interface SchemaAction {
  name: string;
  namespace: string;
  principals: string[];
  resources: string[];
  memberOf: string[];
  contextAttributes: SchemaAttribute[];
}

export interface ParsedCedarSchema {
  namespaces: string[];
  entities: SchemaEntity[];
  actions: SchemaAction[];
  commonTypes: { name: string; definition: string }[];
  format: "cedarschema" | "json" | "empty";
  parseWarning?: string;
}

export interface PolicyCondition {
  kind: "when" | "unless";
  raw: string;
  clauses: string[];
}

export interface ParsedCedarPolicy {
  index: number;
  id: string;
  effect: "permit" | "forbid";
  annotations: Record<string, string>;
  principalRaw: string;
  principalLabel: string;
  actionRaw: string;
  actions: string[]; // empty => any action
  resourceRaw: string;
  resourceLabel: string;
  conditions: PolicyCondition[];
  startLine: number;
  endLine: number;
  rawText: string;
}

export type MatrixCellStatus =
  | "none"
  | "permit"
  | "permit-conditional"
  | "forbid"
  | "forbid-conditional"
  | "permit-with-forbid";

export interface AccessMatrixCell {
  status: MatrixCellStatus;
  permits: ParsedCedarPolicy[];
  forbids: ParsedCedarPolicy[];
}

export interface AccessMatrixRow {
  principalKey: string;
  principalLabel: string;
  isWildcard: boolean;
  cells: Record<string, AccessMatrixCell>;
}

export interface AccessMatrixColumn {
  actionName: string;
  resources: string[];
}

export interface AccessMatrixModel {
  rows: AccessMatrixRow[];
  columns: AccessMatrixColumn[];
}

export type PolicyDiffStatus = "added" | "removed" | "modified" | "unchanged";

export interface PolicyFieldChange {
  field: "effect" | "principal" | "actions" | "resource" | "conditions";
  before: string;
  after: string;
}

export interface PolicyDiffEntry {
  id: string;
  status: PolicyDiffStatus;
  before?: ParsedCedarPolicy;
  after?: ParsedCedarPolicy;
  changes: PolicyFieldChange[];
}

export interface PolicyDiffSummary {
  entries: PolicyDiffEntry[];
  addedCount: number;
  removedCount: number;
  modifiedCount: number;
  unchangedCount: number;
  removedForbidGuardrails: string[];
  addedWildcardPermits: string[];
}

// ---------------------------------------------------------------------------
// Comment stripping (preserving line count for line-number accuracy)
// ---------------------------------------------------------------------------
function stripCommentsPreserveLines(input: string): string {
  let out = "";
  let i = 0;
  let inString = false;
  while (i < input.length) {
    const ch = input[i];
    const next = input[i + 1];
    if (inString) {
      out += ch;
      if (ch === "\\" && i + 1 < input.length) {
        out += input[i + 1];
        i += 2;
        continue;
      }
      if (ch === '"') inString = false;
      i++;
      continue;
    }
    if (ch === '"') {
      inString = true;
      out += ch;
      i++;
      continue;
    }
    if (ch === "/" && next === "/") {
      while (i < input.length && input[i] !== "\n") {
        out += " ";
        i++;
      }
      continue;
    }
    if (ch === "/" && next === "*") {
      out += "  ";
      i += 2;
      while (i < input.length && !(input[i] === "*" && input[i + 1] === "/")) {
        out += input[i] === "\n" ? "\n" : " ";
        i++;
      }
      if (i < input.length) {
        out += "  ";
        i += 2;
      }
      continue;
    }
    out += ch;
    i++;
  }
  return out;
}

function findMatchingBrace(text: string, openIndex: number, openChar = "{", closeChar = "}"): number {
  let depth = 0;
  let inString = false;
  for (let i = openIndex; i < text.length; i++) {
    const ch = text[i];
    if (inString) {
      if (ch === "\\") {
        i++;
        continue;
      }
      if (ch === '"') inString = false;
      continue;
    }
    if (ch === '"') {
      inString = true;
      continue;
    }
    if (ch === openChar) depth++;
    else if (ch === closeChar) {
      depth--;
      if (depth === 0) return i;
    }
  }
  return -1;
}

function splitTopLevel(text: string, delimiter: string): string[] {
  const parts: string[] = [];
  let current = "";
  let paren = 0;
  let brace = 0;
  let bracket = 0;
  let inString = false;
  for (let i = 0; i < text.length; i++) {
    const ch = text[i];
    if (inString) {
      current += ch;
      if (ch === "\\" && i + 1 < text.length) {
        current += text[i + 1];
        i++;
        continue;
      }
      if (ch === '"') inString = false;
      continue;
    }
    if (ch === '"') {
      inString = true;
      current += ch;
      continue;
    }
    if (ch === "(") paren++;
    else if (ch === ")") paren = Math.max(0, paren - 1);
    else if (ch === "{") brace++;
    else if (ch === "}") brace = Math.max(0, brace - 1);
    else if (ch === "[") bracket++;
    else if (ch === "]") bracket = Math.max(0, bracket - 1);

    if (
      paren === 0 &&
      brace === 0 &&
      bracket === 0 &&
      text.slice(i, i + delimiter.length) === delimiter
    ) {
      parts.push(current.trim());
      current = "";
      i += delimiter.length - 1;
      continue;
    }
    current += ch;
  }
  if (current.trim()) parts.push(current.trim());
  return parts;
}

function parseAttributesBlock(blockBody: string): SchemaAttribute[] {
  const attrs: SchemaAttribute[] = [];
  const entries = splitTopLevel(blockBody, ",");
  for (const entry of entries) {
    if (!entry) continue;
    const colonIdx = entry.indexOf(":");
    if (colonIdx === -1) continue;
    let rawName = entry.slice(0, colonIdx).trim();
    const rawType = entry.slice(colonIdx + 1).trim();
    const optional = rawName.endsWith("?");
    if (optional) rawName = rawName.slice(0, -1).trim();
    rawName = rawName.replace(/^"|"$/g, "");
    if (rawName) {
      attrs.push({ name: rawName, type: rawType || "Unknown", optional });
    }
  }
  return attrs;
}

function parseBracketList(raw: string): string[] {
  return raw
    .split(",")
    .map((s) => {
      const t = s.trim();
      return t.startsWith('"') && t.endsWith('"') && t.length >= 2 ? t.slice(1, -1) : t;
    })
    .filter(Boolean);
}

function stripNamespacePrefix(name: string): string {
  const idx = name.lastIndexOf("::");
  return idx >= 0 ? name.slice(idx + 2) : name;
}

// ---------------------------------------------------------------------------
// Cedar Schema Parser (supports both .cedarschema DSL & Cedar JSON schema)
// ---------------------------------------------------------------------------
function parseCedarJsonSchema(raw: string): ParsedCedarSchema {
  const parsed = JSON.parse(raw) as Record<string, any>;
  const namespaces: string[] = [];
  const entities: SchemaEntity[] = [];
  const actions: SchemaAction[] = [];
  const commonTypes: { name: string; definition: string }[] = [];

  for (const [ns, nsObj] of Object.entries(parsed)) {
    if (!nsObj || typeof nsObj !== "object") continue;
    namespaces.push(ns || "(global)");
    const entityTypes = nsObj.entityTypes || {};
    for (const [eName, eDef] of Object.entries<any>(entityTypes)) {
      const attrs: SchemaAttribute[] = [];
      const shapeAttrs = eDef?.shape?.attributes || {};
      for (const [aName, aDef] of Object.entries<any>(shapeAttrs)) {
        const typeStr =
          aDef?.type === "Entity"
            ? aDef.name || "Entity"
            : aDef?.type === "Set"
              ? `Set<${aDef?.element?.name || aDef?.element?.type || "Any"}>`
              : aDef?.type || "Any";
        attrs.push({ name: aName, type: typeStr, optional: aDef?.required === false });
      }
      entities.push({
        name: eName,
        namespace: ns,
        fullName: ns ? `${ns}::${eName}` : eName,
        memberOf: Array.isArray(eDef?.memberOfTypes) ? eDef.memberOfTypes : [],
        attributes: attrs,
        role: "entity"
      });
    }
    const actionDefs = nsObj.actions || {};
    for (const [aName, aDef] of Object.entries<any>(actionDefs)) {
      const ctxAttrs: SchemaAttribute[] = [];
      const ctxShape = aDef?.appliesTo?.context?.attributes || {};
      for (const [cName, cDef] of Object.entries<any>(ctxShape)) {
        ctxAttrs.push({
          name: cName,
          type: cDef?.name || cDef?.type || "Any",
          optional: cDef?.required === false
        });
      }
      actions.push({
        name: aName,
        namespace: ns,
        principals: Array.isArray(aDef?.appliesTo?.principalTypes) ? aDef.appliesTo.principalTypes : [],
        resources: Array.isArray(aDef?.appliesTo?.resourceTypes) ? aDef.appliesTo.resourceTypes : [],
        memberOf: Array.isArray(aDef?.memberOf) ? aDef.memberOf.map((m: any) => m?.id || String(m)) : [],
        contextAttributes: ctxAttrs
      });
    }
    const ctDefs = nsObj.commonTypes || {};
    for (const [ctName, ctDef] of Object.entries<any>(ctDefs)) {
      commonTypes.push({ name: ctName, definition: JSON.stringify(ctDef) });
    }
  }

  classifyEntityRoles(entities, actions);
  return { namespaces, entities, actions, commonTypes, format: "json" };
}

function classifyEntityRoles(entities: SchemaEntity[], actions: SchemaAction[]) {
  const principalSet = new Set<string>();
  const resourceSet = new Set<string>();
  const parentSet = new Set<string>();

  for (const a of actions) {
    a.principals.forEach((p) => principalSet.add(stripNamespacePrefix(p)));
    a.resources.forEach((r) => resourceSet.add(stripNamespacePrefix(r)));
  }
  for (const e of entities) {
    e.memberOf.forEach((m) => parentSet.add(stripNamespacePrefix(m)));
  }

  for (const e of entities) {
    const isP = principalSet.has(e.name);
    const isR = resourceSet.has(e.name);
    if (isP && isR) e.role = "both";
    else if (isP) e.role = "principal";
    else if (isR) e.role = "resource";
    else if (parentSet.has(e.name)) e.role = "group";
    else e.role = "entity";
  }
}

function parseNamespaceBody(
  ns: string,
  body: string,
  entities: SchemaEntity[],
  actions: SchemaAction[],
  commonTypes: { name: string; definition: string }[]
) {
  const statements = splitTopLevel(body, ";");
  for (const rawStmt of statements) {
    const stmt = rawStmt.trim();
    if (!stmt) continue;

    // type Foo = { ... }
    if (/^type\s+/i.test(stmt)) {
      const m = stmt.match(/^type\s+([A-Za-z0-9_]+)\s*=\s*([\s\S]+)$/);
      if (m) {
        commonTypes.push({ name: m[1], definition: m[2].trim() });
      }
      continue;
    }

    // entity Name1, Name2 [in [Parent1, Parent2]] [=] [{ attrs }]
    if (/^entity\s+/i.test(stmt)) {
      let rest = stmt.replace(/^entity\s+/i, "").trim();
      let attrBlock = "";
      const braceIdx = rest.indexOf("{");
      if (braceIdx !== -1) {
        const endBrace = findMatchingBrace(rest, braceIdx);
        if (endBrace !== -1) {
          attrBlock = rest.slice(braceIdx + 1, endBrace);
          rest = rest.slice(0, braceIdx).replace(/=\s*$/, "").trim();
        }
      }
      let memberOf: string[] = [];
      const inMatch = rest.match(/\bin\s*\[([^\]]*)\]/);
      if (inMatch) {
        memberOf = parseBracketList(inMatch[1]);
        rest = rest.slice(0, inMatch.index).trim();
      } else {
        const singleInMatch = rest.match(/\bin\s+([A-Za-z0-9_:]+)\s*$/);
        if (singleInMatch) {
          memberOf = [singleInMatch[1].trim()];
          rest = rest.slice(0, singleInMatch.index).trim();
        }
      }
      const attrs = attrBlock ? parseAttributesBlock(attrBlock) : [];
      const entityNames = rest
        .split(",")
        .map((n) => n.trim())
        .filter(Boolean);
      for (const eName of entityNames) {
        entities.push({
          name: eName,
          namespace: ns,
          fullName: ns ? `${ns}::${eName}` : eName,
          memberOf: [...memberOf],
          attributes: attrs.map((a) => ({ ...a })),
          role: "entity"
        });
      }
      continue;
    }

    // action "A", "B" [in [...]] [appliesTo { principal: [...], resource: [...], context: { ... } }]
    if (/^action\s+/i.test(stmt)) {
      let rest = stmt.replace(/^action\s+/i, "").trim();
      let appliesToBody = "";
      const appliesIdx = rest.search(/\bappliesTo\s*\{/);
      if (appliesIdx !== -1) {
        const openBrace = rest.indexOf("{", appliesIdx);
        const closeBrace = findMatchingBrace(rest, openBrace);
        if (closeBrace !== -1) {
          appliesToBody = rest.slice(openBrace + 1, closeBrace);
        }
        rest = rest.slice(0, appliesIdx).trim();
      }

      let memberOf: string[] = [];
      const inIdx = rest.search(/\bin\s*\[/);
      if (inIdx !== -1) {
        const openBr = rest.indexOf("[", inIdx);
        const closeBr = findMatchingBrace(rest, openBr, "[", "]");
        if (closeBr !== -1) {
          memberOf = parseBracketList(rest.slice(openBr + 1, closeBr));
        }
        rest = rest.slice(0, inIdx).trim();
      }

      const actionNames: string[] = [];
      const quoted = [...rest.matchAll(/"([^"]+)"/g)].map((m) => m[1]);
      if (quoted.length > 0) {
        actionNames.push(...quoted);
      } else {
        rest
          .split(",")
          .map((s) => s.trim())
          .filter(Boolean)
          .forEach((s) => actionNames.push(s));
      }

      let principals: string[] = [];
      let resources: string[] = [];
      let contextAttributes: SchemaAttribute[] = [];

      if (appliesToBody) {
        const pMatch = appliesToBody.match(/principal\s*:\s*\[([^\]]*)\]/);
        if (pMatch) principals = parseBracketList(pMatch[1]);
        const rMatch = appliesToBody.match(/resource\s*:\s*\[([^\]]*)\]/);
        if (rMatch) resources = parseBracketList(rMatch[1]);
        const cMatch = appliesToBody.match(/context\s*:\s*\{/);
        if (cMatch && cMatch.index !== undefined) {
          const openC = appliesToBody.indexOf("{", cMatch.index);
          const closeC = findMatchingBrace(appliesToBody, openC);
          if (closeC !== -1) {
            contextAttributes = parseAttributesBlock(appliesToBody.slice(openC + 1, closeC));
          }
        }
      }

      for (const aName of actionNames) {
        actions.push({
          name: aName,
          namespace: ns,
          principals: [...principals],
          resources: [...resources],
          memberOf: [...memberOf],
          contextAttributes: contextAttributes.map((c) => ({ ...c }))
        });
      }
    }
  }
}

export function parseCedarSchema(source: string): ParsedCedarSchema {
  const trimmed = (source || "").trim();
  if (!trimmed) {
    return { namespaces: [], entities: [], actions: [], commonTypes: [], format: "empty" };
  }

  if (trimmed.startsWith("{")) {
    try {
      return parseCedarJsonSchema(trimmed);
    } catch (err) {
      return {
        namespaces: [],
        entities: [],
        actions: [],
        commonTypes: [],
        format: "json",
        parseWarning: `Invalid JSON schema: ${(err as Error).message}`
      };
    }
  }

  const cleaned = stripCommentsPreserveLines(trimmed);
  const namespaces: string[] = [];
  const entities: SchemaEntity[] = [];
  const actions: SchemaAction[] = [];
  const commonTypes: { name: string; definition: string }[] = [];

  let cursor = 0;
  let foundNamespace = false;
  const nsRegex = /\bnamespace\s+([A-Za-z0-9_:]+)\s*\{/g;
  let match: RegExpExecArray | null;
  while ((match = nsRegex.exec(cleaned)) !== null) {
    if (match.index < cursor) continue;
    foundNamespace = true;
    const nsName = match[1];
    const openBrace = cleaned.indexOf("{", match.index);
    const closeBrace = findMatchingBrace(cleaned, openBrace);
    if (closeBrace === -1) break;
    namespaces.push(nsName);
    const body = cleaned.slice(openBrace + 1, closeBrace);
    parseNamespaceBody(nsName, body, entities, actions, commonTypes);
    cursor = closeBrace + 1;
    nsRegex.lastIndex = cursor;
  }

  if (!foundNamespace) {
    namespaces.push("(default)");
    parseNamespaceBody("", cleaned, entities, actions, commonTypes);
  }

  classifyEntityRoles(entities, actions);
  return { namespaces, entities, actions, commonTypes, format: "cedarschema" };
}

// ---------------------------------------------------------------------------
// Cedar Policy Parser
// ---------------------------------------------------------------------------
function lineNumberAt(text: string, index: number): number {
  let line = 1;
  for (let i = 0; i < index && i < text.length; i++) {
    if (text[i] === "\n") line++;
  }
  return line;
}

function formatScopeLabel(raw: string, keyword: "principal" | "resource"): string {
  const s = raw.trim().replace(/\s+/g, " ");
  if (s === keyword) return `Any ${keyword === "principal" ? "Principal" : "Resource"}`;
  const stripped = s.replace(new RegExp(`^${keyword}\\s+`), "");
  // Make namespace prefixes compact while preserving EntityType::"id"
  return stripped.replace(/\b[A-Za-z0-9_]+::([A-Za-z0-9_]+::"[^"]+")/g, "$1").replace(/\b[A-Za-z0-9_]+::([A-Za-z0-9_]+)\b/g, "$1");
}

function extractActionsFromClause(rawAction: string): string[] {
  const s = rawAction.trim();
  if (s === "action") return [];
  const names = [...s.matchAll(/Action::"([^"]+)"/g)].map((m) => m[1]);
  if (names.length > 0) return Array.from(new Set(names));
  const quoted = [...s.matchAll(/"([^"]+)"/g)].map((m) => m[1]);
  return Array.from(new Set(quoted));
}

export function parseCedarPolicies(source: string): ParsedCedarPolicy[] {
  if (!source || !source.trim()) return [];
  const cleaned = stripCommentsPreserveLines(source);
  const policies: ParsedCedarPolicy[] = [];

  let i = 0;
  let policyIdx = 0;

  while (i < cleaned.length) {
    // Skip whitespace
    while (i < cleaned.length && /\s/.test(cleaned[i])) i++;
    if (i >= cleaned.length) break;

    const startOffset = i;
    const annotations: Record<string, string> = {};

    // Collect leading @key("value") annotations
    while (cleaned[i] === "@") {
      const annMatch = cleaned.slice(i).match(/^@([A-Za-z0-9_]+)\s*\(\s*"((?:[^"\\]|\\.)*)"\s*\)/);
      if (!annMatch) break;
      annotations[annMatch[1]] = annMatch[2];
      i += annMatch[0].length;
      while (i < cleaned.length && /\s/.test(cleaned[i])) i++;
    }

    // Expect permit or forbid
    const effMatch = cleaned.slice(i).match(/^(permit|forbid)\s*\(/);
    if (!effMatch) {
      // Advance to next semicolon or newline to recover gracefully
      const nextSemi = cleaned.indexOf(";", i);
      if (nextSemi === -1) break;
      i = nextSemi + 1;
      continue;
    }

    const effect = effMatch[1] as "permit" | "forbid";
    const openParen = i + effMatch[0].length - 1;
    const closeParen = findMatchingBrace(cleaned, openParen, "(", ")");
    if (closeParen === -1) break;

    const headRaw = cleaned.slice(openParen + 1, closeParen).trim();
    const headParts = splitTopLevel(headRaw, ",");
    const principalRaw = (headParts[0] || "principal").trim();
    const actionRaw = (headParts[1] || "action").trim();
    const resourceRaw = (headParts[2] || "resource").trim();

    i = closeParen + 1;
    const conditions: PolicyCondition[] = [];

    // Parse zero or more when { ... } / unless { ... } blocks until ';'
    while (i < cleaned.length) {
      while (i < cleaned.length && /\s/.test(cleaned[i])) i++;
      if (cleaned[i] === ";") {
        i++;
        break;
      }
      const condMatch = cleaned.slice(i).match(/^(when|unless)\s*\{/);
      if (condMatch) {
        const kind = condMatch[1] as "when" | "unless";
        const openB = i + condMatch[0].length - 1;
        const closeB = findMatchingBrace(cleaned, openB, "{", "}");
        if (closeB === -1) {
          i = cleaned.length;
          break;
        }
        const condRaw = source.slice(openB + 1, closeB).trim();
        const clauses = splitTopLevel(condRaw, "&&")
          .map((c) => c.replace(/\s+/g, " ").trim())
          .filter(Boolean);
        conditions.push({ kind, raw: condRaw, clauses });
        i = closeB + 1;
        continue;
      }
      // Unexpected token: advance to ';'
      const nextSemi = cleaned.indexOf(";", i);
      if (nextSemi === -1) {
        i = cleaned.length;
        break;
      }
      i = nextSemi + 1;
      break;
    }

    const endOffset = Math.max(startOffset, i - 1);
    policyIdx++;
    policies.push({
      index: policyIdx,
      id: annotations.id || `policy-${policyIdx}`,
      effect,
      annotations,
      principalRaw,
      principalLabel: formatScopeLabel(principalRaw, "principal"),
      actionRaw,
      actions: extractActionsFromClause(actionRaw),
      resourceRaw,
      resourceLabel: formatScopeLabel(resourceRaw, "resource"),
      conditions,
      startLine: lineNumberAt(source, startOffset),
      endLine: lineNumberAt(source, endOffset),
      rawText: source.slice(startOffset, endOffset + 1).trim()
    });
  }

  return policies;
}

// ---------------------------------------------------------------------------
// Access Matrix Builder ("Who Can Do What")
// ---------------------------------------------------------------------------
export function buildAccessMatrix(
  schema: ParsedCedarSchema,
  policies: ParsedCedarPolicy[]
): AccessMatrixModel {
  // Build ordered list of actions from schema + any actions referenced in policies
  const actionMap = new Map<string, Set<string>>();
  for (const a of schema.actions) {
    if (!actionMap.has(a.name)) actionMap.set(a.name, new Set());
    a.resources.forEach((r) => actionMap.get(a.name)!.add(stripNamespacePrefix(r)));
  }
  for (const p of policies) {
    for (const aName of p.actions) {
      if (!actionMap.has(aName)) actionMap.set(aName, new Set());
    }
  }

  const columns: AccessMatrixColumn[] = Array.from(actionMap.entries()).map(([actionName, resSet]) => ({
    actionName,
    resources: Array.from(resSet)
  }));

  // Distinct principal scopes from policies
  const principalOrder: { key: string; label: string; isWildcard: boolean }[] = [];
  const seenPrincipals = new Set<string>();
  for (const p of policies) {
    const key = p.principalLabel;
    if (!seenPrincipals.has(key)) {
      seenPrincipals.add(key);
      principalOrder.push({
        key,
        label: p.principalLabel,
        isWildcard: p.principalRaw.trim() === "principal"
      });
    }
  }
  // Put specific roles/users first, wildcard "Any Principal" last
  principalOrder.sort((a, b) => Number(a.isWildcard) - Number(b.isWildcard));

  const rows: AccessMatrixRow[] = principalOrder.map((pr) => {
    const cells: Record<string, AccessMatrixCell> = {};
    for (const col of columns) {
      const permits: ParsedCedarPolicy[] = [];
      const forbids: ParsedCedarPolicy[] = [];

      for (const pol of policies) {
        // Does this policy apply to this row's principal?
        // Wildcard policies ("principal") apply to every principal row (and to the Any Principal row itself)
        const polAppliesToPrincipal =
          pol.principalLabel === pr.key || pol.principalRaw.trim() === "principal";
        if (!polAppliesToPrincipal) continue;

        // Does this policy apply to this column's action?
        const polAppliesToAction = pol.actions.length === 0 || pol.actions.includes(col.actionName);
        if (!polAppliesToAction) continue;

        if (pol.effect === "permit") permits.push(pol);
        else forbids.push(pol);
      }

      const hasUncondForbid = forbids.some((f) => f.conditions.length === 0);
      const hasCondForbid = forbids.some((f) => f.conditions.length > 0);
      const hasUncondPermit = permits.some((p) => p.conditions.length === 0);
      const hasCondPermit = permits.some((p) => p.conditions.length > 0);

      let status: MatrixCellStatus = "none";
      if (hasUncondForbid) {
        status = "forbid";
      } else if (forbids.length > 0 && permits.length > 0) {
        status = "permit-with-forbid";
      } else if (hasCondForbid) {
        status = "forbid-conditional";
      } else if (hasUncondPermit) {
        status = "permit";
      } else if (hasCondPermit) {
        status = "permit-conditional";
      }

      cells[col.actionName] = { status, permits, forbids };
    }

    return {
      principalKey: pr.key,
      principalLabel: pr.label,
      isWildcard: pr.isWildcard,
      cells
    };
  });

  return { rows, columns };
}

// ---------------------------------------------------------------------------
// Policy Diff Engine (Visual Rule Diff for 4-Eyes & Version Comparison)
// ---------------------------------------------------------------------------
function formatConditionsSignature(pol: ParsedCedarPolicy): string {
  if (pol.conditions.length === 0) return "(none)";
  return pol.conditions
    .map((c) => `${c.kind} { ${c.clauses.join(" && ")} }`)
    .join(" ");
}

function formatActionsSignature(pol: ParsedCedarPolicy): string {
  return pol.actions.length === 0 ? "Any Action (*)" : pol.actions.join(", ");
}

export function diffCedarPolicies(
  basePolicies: ParsedCedarPolicy[],
  targetPolicies: ParsedCedarPolicy[]
): PolicyDiffSummary {
  const baseById = new Map<string, ParsedCedarPolicy>();
  for (const p of basePolicies) baseById.set(p.id, p);

  const targetById = new Map<string, ParsedCedarPolicy>();
  for (const p of targetPolicies) targetById.set(p.id, p);

  const entries: PolicyDiffEntry[] = [];
  const removedForbidGuardrails: string[] = [];
  const addedWildcardPermits: string[] = [];

  // Process target policies in order (added, modified, unchanged)
  for (const after of targetPolicies) {
    const before = baseById.get(after.id);
    if (!before) {
      entries.push({ id: after.id, status: "added", after, changes: [] });
      if (
        after.effect === "permit" &&
        after.principalRaw.trim() === "principal" &&
        after.conditions.length === 0
      ) {
        addedWildcardPermits.push(after.id);
      }
      continue;
    }

    const changes: PolicyFieldChange[] = [];
    if (before.effect !== after.effect) {
      changes.push({
        field: "effect",
        before: before.effect.toUpperCase(),
        after: after.effect.toUpperCase()
      });
    }
    if (before.principalLabel !== after.principalLabel) {
      changes.push({
        field: "principal",
        before: before.principalLabel,
        after: after.principalLabel
      });
    }
    const beforeActions = formatActionsSignature(before);
    const afterActions = formatActionsSignature(after);
    if (beforeActions !== afterActions) {
      changes.push({ field: "actions", before: beforeActions, after: afterActions });
    }
    if (before.resourceLabel !== after.resourceLabel) {
      changes.push({
        field: "resource",
        before: before.resourceLabel,
        after: after.resourceLabel
      });
    }
    const beforeConds = formatConditionsSignature(before);
    const afterConds = formatConditionsSignature(after);
    if (beforeConds !== afterConds) {
      changes.push({ field: "conditions", before: beforeConds, after: afterConds });
    }

    if (changes.length > 0) {
      entries.push({ id: after.id, status: "modified", before, after, changes });
    } else {
      entries.push({ id: after.id, status: "unchanged", before, after, changes: [] });
    }
  }

  // Removed policies
  for (const before of basePolicies) {
    if (!targetById.has(before.id)) {
      entries.push({ id: before.id, status: "removed", before, changes: [] });
      if (before.effect === "forbid") {
        removedForbidGuardrails.push(before.id);
      }
    }
  }

  // Sort: removed & modified & added first, unchanged last
  const order: Record<PolicyDiffStatus, number> = {
    removed: 0,
    modified: 1,
    added: 2,
    unchanged: 3
  };
  entries.sort((a, b) => order[a.status] - order[b.status]);

  return {
    entries,
    addedCount: entries.filter((e) => e.status === "added").length,
    removedCount: entries.filter((e) => e.status === "removed").length,
    modifiedCount: entries.filter((e) => e.status === "modified").length,
    unchangedCount: entries.filter((e) => e.status === "unchanged").length,
    removedForbidGuardrails,
    addedWildcardPermits
  };
}
