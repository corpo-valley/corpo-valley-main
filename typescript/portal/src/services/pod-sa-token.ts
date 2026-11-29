// Project pods never call the Kubernetes API, so they must not carry a
// ServiceAccount token. The three workload generators (manifests.ts,
// postgres.ts, garage.ts) emit POD_SPEC_NO_SA_TOKEN_LINE as the FIRST key of the
// pod spec; this module holds that line plus the pure, byte-preserving edit the
// startup backfill (sa-token-backfill.ts) uses to add it to manifests that were
// generated before the generators emitted it.
//
// Why an insertion and not a regeneration: a live project's manifests carry the
// image tag the Build workflow pinned and whatever the owner tuned (the
// `resources:` blocks at least). Re-running a generator would have to carry all
// of that forward; inserting one line cannot disturb it. Removing the inserted
// line gives back the original text exactly, and for an unedited file the
// result is what a current generator would have written.
//
// HOSTILE INPUT. The files this runs on are tenant-controlled (a project owner
// can push anything to main) and it runs inside the portal process at every
// start, so it must be cheap on any input:
//   - a file above MAX_MANIFEST_BYTES, or with a line above MAX_LINE_LENGTH, is
//     refused before any parsing;
//   - every regular expression below is anchored at the start of a short line
//     and has no adjacent quantifiers over overlapping character classes; the
//     value of the field is read with indexOf / trim, not a regex. Keep it that
//     way: an unanchored or `.*?…\s*$` pattern here is a portal-wide outage
//     (every project Ingress authenticates through the portal).

export const POD_SPEC_NO_SA_TOKEN_LINE = '      automountServiceAccountToken: false';

// Generated manifests are a few KB. Anything near this is not one.
export const MAX_MANIFEST_BYTES = 256 * 1024;
// The longest generated line is ~100 characters.
export const MAX_LINE_LENGTH = 1000;

const FIELD = 'automountServiceAccountToken';
const FIELD_KEY = `      ${FIELD}:`;

export type WorkloadKind = 'Deployment' | 'StatefulSet';

export interface WorkloadExpectation {
  kind: WorkloadKind;
  // metadata.name the generator gives the workload: the project slug for the
  // app Deployment, `postgres` / `garage` for the capability StatefulSets.
  name: string;
}

export type SaTokenEdit =
  // The field was added; `content` is the input plus exactly one line.
  | { status: 'updated'; content: string }
  // Already `automountServiceAccountToken: false` on the pod spec. No-op.
  | { status: 'already' }
  // Not a file this module is willing to edit. `reason` is for the log.
  | { status: 'skipped'; reason: string };

function indentOf(line: string): number {
  let i = 0;
  while (i < line.length && line.charCodeAt(i) === 32) i++;
  return i;
}

function isBlank(c: number): boolean {
  return c === 32 || c === 9;
}

// A line that carries no structure: blank, or a whole-line comment.
function isBlankOrComment(line: string): boolean {
  let i = 0;
  while (i < line.length && isBlank(line.charCodeAt(i))) i++;
  return i === line.length || line[i] === '#';
}

// `key:` followed only by blanks (a block mapping header), at exactly `prefix`.
function isHeader(line: string, prefix: string): boolean {
  if (!line.startsWith(prefix)) return false;
  for (let i = prefix.length; i < line.length; i++) if (!isBlank(line.charCodeAt(i))) return false;
  return true;
}

// The scalar after `      automountServiceAccountToken:` with surrounding blanks
// and a trailing ` # comment` removed, or null when the line is not that key.
// Linear in the line length (exported for the timing test).
export function automountValue(line: string): string | null {
  if (!line.startsWith(FIELD_KEY)) return null;
  let rest = line.slice(FIELD_KEY.length);
  // A YAML comment starts at a `#` that follows a blank (or starts the value).
  let from = 0;
  for (;;) {
    const hash = rest.indexOf('#', from);
    if (hash < 0) break;
    if (hash === 0 || isBlank(rest.charCodeAt(hash - 1))) { rest = rest.slice(0, hash); break; }
    from = hash + 1;
  }
  return rest.trim();
}

// True when a quoted scalar is still open at the end of the line, i.e. the
// value continues on the next line and that line's indentation means nothing.
// Deliberately crude (an apostrophe in an unquoted value also counts): a false
// positive only makes the caller skip the file.
function leavesQuoteOpen(line: string): boolean {
  let quote = 0;
  for (let i = 0; i < line.length; i++) {
    const c = line.charCodeAt(i);
    if (quote === 0) {
      if (c === 34 || c === 39) quote = c;
      else if (c === 35 && (i === 0 || isBlank(line.charCodeAt(i - 1)))) return false; // comment
    } else if (quote === 34 && c === 92) {
      i++; // escaped character inside a double-quoted scalar
    } else if (c === quote) {
      quote = 0;
    }
  }
  return quote !== 0;
}

// Add `automountServiceAccountToken: false` to the pod spec of the ONE expected
// workload in a generated manifest, changing nothing else.
//
// This is deliberately not a YAML parser and it refuses rather than guesses:
// the file must have the exact block layout the generators emit (two-space
// indentation, top-level `spec:`, `template:` at indent 2, its `spec:` at
// indent 4, pod-spec keys at indent 6). Anything it cannot be certain about is
// reported as `skipped` and left for a human: tabs, flow style, a re-indented
// or restructured file, several workloads of the kind, a different workload
// name, a quoted scalar that spans lines, a YAML merge key in the pod spec, the
// field set to something other than `false`, or the field's name appearing
// anywhere this function did not expect it.
export function ensureNoServiceAccountToken(content: string, expect: WorkloadExpectation): SaTokenEdit {
  if (typeof content !== 'string') return { status: 'skipped', reason: 'no text content' };
  if (content.length === 0) return { status: 'skipped', reason: 'empty file' };
  if (content.length > MAX_MANIFEST_BYTES) {
    return { status: 'skipped', reason: `file is larger than ${MAX_MANIFEST_BYTES} bytes` };
  }
  // Preserve the file's own line endings: split on \n only and keep any \r as
  // part of the line, then mirror it on the inserted line.
  const raw = content.split('\n');
  const lines: string[] = new Array(raw.length);
  for (let i = 0; i < raw.length; i++) {
    const l = raw[i];
    if (l.length > MAX_LINE_LENGTH) {
      return { status: 'skipped', reason: `line ${i + 1} is longer than ${MAX_LINE_LENGTH} characters` };
    }
    lines[i] = l.endsWith('\r') ? l.slice(0, -1) : l;
  }

  // Document boundaries: any line that begins with a `---` or `...` marker.
  const isMarker = (l: string) =>
    (l.startsWith('---') || l.startsWith('...')) && (l.length === 3 || isBlank(l.charCodeAt(3)));
  const docs: Array<{ start: number; end: number }> = [];
  let start = 0;
  for (let i = 0; i < lines.length; i++) {
    if (isMarker(lines[i])) {
      docs.push({ start, end: i });
      start = i + 1;
    }
  }
  docs.push({ start, end: lines.length });

  const kindPrefix = 'kind:';
  const isKind = (l: string) => l.startsWith(kindPrefix) && isBlank(l.charCodeAt(kindPrefix.length))
    && l.slice(kindPrefix.length).trim() === expect.kind;
  const matching = docs.filter((d) => {
    for (let i = d.start; i < d.end; i++) if (isKind(lines[i])) return true;
    return false;
  });
  if (matching.length === 0) return { status: 'skipped', reason: `no ${expect.kind} document` };
  if (matching.length > 1) return { status: 'skipped', reason: `${matching.length} ${expect.kind} documents (expected one)` };
  const doc = matching[0];

  // Whole-document checks that make indentation trustworthy below.
  for (let i = doc.start; i < doc.end; i++) {
    const l = lines[i];
    if (isBlankOrComment(l)) continue;
    const ind = indentOf(l);
    if (ind < l.length && l.charCodeAt(ind) === 9) return { status: 'skipped', reason: 'tab indentation' };
    if (leavesQuoteOpen(l)) return { status: 'skipped', reason: `line ${i + 1} has a quoted value that continues on the next line` };
  }

  // The top-level key a line belongs to: the nearest indent-0 line above it.
  const topLevelKeyAbove = (index: number): string | null => {
    for (let i = index - 1; i >= doc.start; i--) {
      const l = lines[i];
      if (isBlankOrComment(l)) continue;
      if (indentOf(l) === 0) return l;
    }
    return null;
  };

  // metadata.name must be the generator's name for this workload: the first
  // indent-2 `name:` under the top-level `metadata:`.
  let name: string | null = null;
  for (let i = doc.start; i < doc.end; i++) {
    if (!isHeader(lines[i], 'metadata:')) continue;
    for (let j = i + 1; j < doc.end; j++) {
      const l = lines[j];
      if (isBlankOrComment(l)) continue;
      if (indentOf(l) < 2) break;
      if (l.startsWith('  name:') && isBlank(l.charCodeAt(7))) {
        const v = l.slice(7).trim();
        const unquoted = v.length >= 2 && (v[0] === '"' || v[0] === "'") && v[v.length - 1] === v[0] ? v.slice(1, -1) : v;
        if (/^[A-Za-z0-9.-]+$/.test(unquoted)) name = unquoted;
        break;
      }
    }
    break;
  }
  if (name !== expect.name) {
    return { status: 'skipped', reason: `${expect.kind} is named ${name === null ? '(unreadable)' : JSON.stringify(name)}, expected ${JSON.stringify(expect.name)}` };
  }

  // `  template:` (the pod template) must appear exactly once at indent 2, as a
  // child of the top-level `spec:`.
  const templates: number[] = [];
  for (let i = doc.start; i < doc.end; i++) {
    if (isHeader(lines[i], '  template:')) templates.push(i);
  }
  if (templates.length !== 1) return { status: 'skipped', reason: `expected one "  template:" line, found ${templates.length}` };
  const top = topLevelKeyAbove(templates[0]);
  if (top === null || !isHeader(top, 'spec:')) {
    return { status: 'skipped', reason: '"  template:" is not directly under the top-level "spec:"' };
  }

  // Its `    spec:` — the pod spec header — is the one indent-4 `spec:` inside
  // the template block (after the indent-4 `metadata:` block).
  let specLine = -1;
  for (let i = templates[0] + 1; i < doc.end; i++) {
    const l = lines[i];
    if (isBlankOrComment(l)) continue;
    if (indentOf(l) < 4) break; // left the template block
    if (isHeader(l, '    spec:')) {
      if (specLine >= 0) return { status: 'skipped', reason: 'pod template has more than one "    spec:" line' };
      specLine = i;
    }
  }
  if (specLine < 0) return { status: 'skipped', reason: 'pod template has no block-style "    spec:" line' };

  // Walk the pod spec block: everything more indented than its header.
  let firstKeyIndent = -1;
  let hasContainers = false;
  let field: string | null = null;
  let fieldLine = -1;
  for (let i = specLine + 1; i < doc.end; i++) {
    const l = lines[i];
    if (isBlankOrComment(l)) continue;
    const ind = indentOf(l);
    if (ind <= 4) break;
    if (firstKeyIndent < 0) firstKeyIndent = ind;
    if (ind === 6) {
      if (l.startsWith('      <<')) return { status: 'skipped', reason: 'pod spec uses a YAML merge key (<<)' };
      if (isHeader(l, '      containers:')) hasContainers = true;
      const v = automountValue(l);
      if (v !== null) {
        if (field !== null) return { status: 'skipped', reason: 'automountServiceAccountToken appears more than once' };
        field = v;
        fieldLine = i;
      }
    }
  }
  if (firstKeyIndent !== 6) return { status: 'skipped', reason: 'pod spec is not indented the way the generator writes it' };
  if (!hasContainers) return { status: 'skipped', reason: 'pod spec has no block-style "      containers:" list' };

  // The field's name anywhere else in the FILE (outside whole-line comments)
  // means there is structure here this function did not understand: a key at
  // another depth, a second key after a value that continued at low indent,
  // text in a block scalar. Never insert next to that.
  for (let i = 0; i < lines.length; i++) {
    if (i === fieldLine) continue;
    const l = lines[i];
    if (!isBlankOrComment(l) && l.includes(FIELD)) {
      return { status: 'skipped', reason: `automountServiceAccountToken appears in an unexpected position (line ${i + 1})` };
    }
  }

  if (field !== null) {
    if (field === 'false') return { status: 'already' };
    return { status: 'skipped', reason: `automountServiceAccountToken is explicitly set to ${JSON.stringify(field.slice(0, 40))}` };
  }

  const eol = raw[specLine].endsWith('\r') ? '\r' : '';
  const out = raw.slice(0, specLine + 1)
    .concat([POD_SPEC_NO_SA_TOKEN_LINE + eol])
    .concat(raw.slice(specLine + 1));
  return { status: 'updated', content: out.join('\n') };
}

// Every `image:` value in a manifest (block style), in file order. Used by the
// backfill to check a capability StatefulSet is on the platform's current
// image before touching it. Linear; same size limits as the edit above.
export function manifestImages(content: string): string[] {
  const out: string[] = [];
  if (typeof content !== 'string' || content.length > MAX_MANIFEST_BYTES) return out;
  for (const rawLine of content.split('\n')) {
    if (rawLine.length > MAX_LINE_LENGTH) continue;
    const l = rawLine.trim();
    if (!l.startsWith('image:')) continue;
    let v = l.slice(6);
    const hash = v.indexOf(' #');
    if (hash >= 0) v = v.slice(0, hash);
    v = v.trim();
    if (v.length >= 2 && (v[0] === '"' || v[0] === "'") && v[v.length - 1] === v[0]) v = v.slice(1, -1);
    out.push(v);
  }
  return out;
}
