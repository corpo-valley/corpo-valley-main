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
// line gives back the original bytes exactly, and the result is what a current
// generator would have written for the same project.

export const POD_SPEC_NO_SA_TOKEN_LINE = '      automountServiceAccountToken: false';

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
  return line.length - line.replace(/^ +/, '').length;
}

// A line that carries no structure: blank, or a whole-line comment.
function isBlankOrComment(line: string): boolean {
  return /^[ \t]*(#.*)?$/.test(line);
}

// Add `automountServiceAccountToken: false` to the pod spec of the ONE expected
// workload in a generated manifest, changing nothing else.
//
// UNTRUSTED INPUT: `content` is a hand-editable repo file. This is deliberately
// not a YAML parser and it refuses rather than guesses: the file must have the
// exact block layout the generators emit (two-space indentation, `template:` at
// indent 2, its `spec:` at indent 4, pod-spec keys at indent 6). Anything else
// (tabs, flow style, a re-indented or restructured file, several workloads of
// the kind, a different workload name, the field already set to something other
// than `false`) is reported as `skipped` and left for a human.
export function ensureNoServiceAccountToken(content: string, expect: WorkloadExpectation): SaTokenEdit {
  if (content.length === 0) return { status: 'skipped', reason: 'empty file' };
  // Preserve the file's own line endings: split on \n only and keep any \r as
  // part of the line, then mirror it on the inserted line.
  const lines = content.split('\n');
  const strip = (l: string) => (l.endsWith('\r') ? l.slice(0, -1) : l);

  // Document boundaries: a `---` line starts a new document.
  const docs: Array<{ start: number; end: number }> = [];
  let start = 0;
  for (let i = 0; i < lines.length; i++) {
    if (/^---[ \t]*$/.test(strip(lines[i]))) {
      docs.push({ start, end: i });
      start = i + 1;
    }
  }
  docs.push({ start, end: lines.length });

  const kindRe = new RegExp(`^kind:[ \\t]+${expect.kind}[ \\t]*$`);
  const matching = docs.filter((d) => {
    for (let i = d.start; i < d.end; i++) if (kindRe.test(strip(lines[i]))) return true;
    return false;
  });
  if (matching.length === 0) return { status: 'skipped', reason: `no ${expect.kind} document` };
  if (matching.length > 1) return { status: 'skipped', reason: `${matching.length} ${expect.kind} documents (expected one)` };
  const doc = matching[0];

  for (let i = doc.start; i < doc.end; i++) {
    if (/^[ ]*\t/.test(lines[i])) return { status: 'skipped', reason: 'tab indentation' };
  }

  // metadata.name must be the generator's name for this workload. The first
  // indent-2 `name:` after the top-level `metadata:` is metadata.name.
  let name: string | null = null;
  for (let i = doc.start; i < doc.end; i++) {
    if (!/^metadata:[ \t]*$/.test(strip(lines[i]))) continue;
    for (let j = i + 1; j < doc.end; j++) {
      const l = strip(lines[j]);
      if (isBlankOrComment(l)) continue;
      if (indentOf(l) < 2) break;
      const m = /^  name:[ \t]+["']?([A-Za-z0-9.-]+)["']?[ \t]*$/.exec(l);
      if (m) { name = m[1]; break; }
    }
    break;
  }
  if (name !== expect.name) {
    return { status: 'skipped', reason: `${expect.kind} is named ${name === null ? '(unreadable)' : JSON.stringify(name)}, expected ${JSON.stringify(expect.name)}` };
  }

  // `  template:` (the pod template) must appear exactly once at indent 2.
  const templates: number[] = [];
  for (let i = doc.start; i < doc.end; i++) {
    if (/^  template:[ \t]*$/.test(strip(lines[i]))) templates.push(i);
  }
  if (templates.length !== 1) return { status: 'skipped', reason: `expected one "  template:" line, found ${templates.length}` };

  // Its `    spec:` — the pod spec header — is the first indent-4 `spec:` inside
  // the template block (after the indent-4 `metadata:` block).
  let specLine = -1;
  for (let i = templates[0] + 1; i < doc.end; i++) {
    const l = strip(lines[i]);
    if (isBlankOrComment(l)) continue;
    if (indentOf(l) < 4) break; // left the template block
    if (/^    spec:[ \t]*$/.test(l)) { specLine = i; break; }
  }
  if (specLine < 0) return { status: 'skipped', reason: 'pod template has no block-style "    spec:" line' };

  // Walk the pod spec block: everything more indented than its header.
  let podEnd = doc.end;
  let firstKeyIndent = -1;
  let hasContainers = false;
  let field: string | null = null;
  for (let i = specLine + 1; i < doc.end; i++) {
    const l = strip(lines[i]);
    if (isBlankOrComment(l)) continue;
    const ind = indentOf(l);
    if (ind <= 4) { podEnd = i; break; }
    if (firstKeyIndent < 0) firstKeyIndent = ind;
    if (ind === 6) {
      if (/^      containers:[ \t]*$/.test(l)) hasContainers = true;
      const m = /^      automountServiceAccountToken:[ \t]*(.*?)[ \t]*$/.exec(l);
      if (m) {
        if (field !== null) return { status: 'skipped', reason: 'automountServiceAccountToken appears more than once' };
        field = m[1];
      }
    }
  }
  if (firstKeyIndent !== 6) return { status: 'skipped', reason: 'pod spec is not indented the way the generator writes it' };
  if (!hasContainers) return { status: 'skipped', reason: 'pod spec has no block-style "      containers:" list' };

  if (field !== null) {
    // Strip a trailing comment before comparing the scalar.
    const value = field.replace(/[ \t]+#.*$/, '');
    if (value === 'false') return { status: 'already' };
    return { status: 'skipped', reason: `automountServiceAccountToken is explicitly set to ${JSON.stringify(value)}` };
  }
  // The key anywhere else inside the pod spec (deeper, or in an odd form we
  // did not recognise) means a hand-edit this function does not understand.
  for (let i = specLine + 1; i < podEnd; i++) {
    const l = strip(lines[i]);
    if (!isBlankOrComment(l) && /automountServiceAccountToken/.test(l)) {
      return { status: 'skipped', reason: 'automountServiceAccountToken appears in an unexpected position' };
    }
  }

  const eol = lines[specLine].endsWith('\r') ? '\r' : '';
  const out = lines.slice(0, specLine + 1)
    .concat([POD_SPEC_NO_SA_TOKEN_LINE + eol])
    .concat(lines.slice(specLine + 1));
  return { status: 'updated', content: out.join('\n') };
}
