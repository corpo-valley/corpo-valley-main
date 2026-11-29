import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { buildDeploymentYaml, extractPinnedTag, projectImageLineRe } from './manifests';
import { buildPostgresManifest } from './postgres';
import { buildGarageManifest } from './garage';
import { CV_REGISTRY } from './platform-config';
import type { Capabilities } from './templates';
import { ensureNoServiceAccountToken, POD_SPEC_NO_SA_TOKEN_LINE, SaTokenEdit } from './pod-sa-token';

const BASE = { owner: 'alice', repo: 'shop', slug: 'shop' };
const WEB_ONLY: Capabilities = { website: true, database: false, storage: false, mcp: false, shared: false };
const ALL: Capabilities = { website: true, database: true, storage: true, mcp: true, shared: true };
const TAG = '20260101120000';
const IMG = `${CV_REGISTRY}/alice/shop`;
const LINE = POD_SPEC_NO_SA_TOKEN_LINE + '\n';

const DEPLOY = { kind: 'Deployment', name: 'shop' } as const;
const PG = { kind: 'StatefulSet', name: 'postgres' } as const;
const GARAGE = { kind: 'StatefulSet', name: 'garage' } as const;

// A manifest as a portal from before this change generated it: today's output
// without the one line.
function legacy(current: string): string {
  assert.equal(current.split(LINE).length, 2, 'generator emits the line exactly once');
  return current.replace(LINE, '');
}
function pin(yaml: string, tag: string): string {
  return yaml.replace(projectImageLineRe(), `$1:${tag}`);
}
function updated(edit: SaTokenEdit): string {
  assert.equal(edit.status, 'updated', JSON.stringify(edit));
  return (edit as { content: string }).content;
}
function skipped(edit: SaTokenEdit, re: RegExp): void {
  assert.equal(edit.status, 'skipped', JSON.stringify(edit).slice(0, 200));
  assert.match((edit as { reason: string }).reason, re);
}

// ── generators ───────────────────────────────────────────────────────────

test('all three generators put the field first in the pod spec', () => {
  for (const yaml of [
    buildDeploymentYaml({ ...BASE, caps: WEB_ONLY }),
    buildDeploymentYaml({ ...BASE, caps: ALL }),
    buildPostgresManifest('shop'),
    buildGarageManifest('shop'),
  ]) {
    assert.ok(yaml.includes(`    spec:\n${LINE}      securityContext:\n`), yaml.slice(0, 400));
    assert.equal(yaml.match(/automountServiceAccountToken/g)?.length, 1);
  }
});

test('generator output is already migrated (the backfill is a no-op on it)', () => {
  assert.deepEqual(ensureNoServiceAccountToken(buildDeploymentYaml({ ...BASE, caps: ALL }), DEPLOY), { status: 'already' });
  assert.deepEqual(ensureNoServiceAccountToken(buildPostgresManifest('shop'), PG), { status: 'already' });
  assert.deepEqual(ensureNoServiceAccountToken(buildGarageManifest('shop'), GARAGE), { status: 'already' });
});

test('the baked-in project template carries the field where the generator puts it', () => {
  const template = readFileSync(resolve(__dirname, '../../../../community-center/k8s/deployment.yaml'), 'utf8');
  assert.equal(template.match(/^\s*automountServiceAccountToken:/gm)?.length, 1);
  const rendered = template.replace(/\{\{CV_REGISTRY\}\}/g, CV_REGISTRY).replace(/\{\{OWNER\}\}/g, 'alice')
    .replace(/\{\{REPO\}\}/g, 'shop').replace(/\{\{SLUG\}\}/g, 'shop');
  // Same key, same indent, same value as the generator: the edit recognises it.
  assert.ok(rendered.includes('\n' + LINE));
  assert.deepEqual(ensureNoServiceAccountToken(rendered, DEPLOY), { status: 'already' });
  // And with the field taken out, the backfill would put it back first in the
  // pod spec — i.e. template and generator agree on the pod-spec layout.
  const without = rendered.replace(LINE, '');
  assert.ok(updated(ensureNoServiceAccountToken(without, DEPLOY)).includes(`    spec:\n${LINE}`));
});

// ── the edit ─────────────────────────────────────────────────────────────

test('a pre-change manifest becomes exactly what the generator writes today', () => {
  for (const [current, expect] of [
    [buildDeploymentYaml({ ...BASE, caps: WEB_ONLY }), DEPLOY],
    [buildDeploymentYaml({ ...BASE, caps: ALL }), DEPLOY],
    [buildPostgresManifest('shop'), PG],
    [buildGarageManifest('shop'), GARAGE],
  ] as const) {
    assert.equal(updated(ensureNoServiceAccountToken(legacy(current), expect)), current);
  }
});

test('tenant edits survive byte-for-byte: only one line is added', () => {
  let doc = pin(legacy(buildDeploymentYaml({ ...BASE, caps: ALL })), TAG);
  // Owner-tuned resources on one container, an extra env var, a replica bump,
  // an annotation, a trailing comment and an extra document.
  doc = doc.replace('              memory: 256Mi', '              memory: 1536Mi')
    .replace('              cpu: 50m', '              cpu: 333m')
    .replace('          env:\n', '          env:\n            - name: FEATURE_FLAG\n              value: "on"   # mine\n')
    .replace('  replicas: 1', '  replicas: 2')
    .replace('      labels:\n', '      annotations:\n        team/owner: "alice"\n      labels:\n')
    + '# keep: see runbook\n---\napiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: extra\ndata:\n  spec: "template:"\n';
  const out = updated(ensureNoServiceAccountToken(doc, DEPLOY));

  // Exactly one line added, in the pod spec, and removing it restores the input.
  assert.equal(out.length, doc.length + LINE.length);
  assert.equal(out.replace(LINE, ''), doc);
  assert.ok(out.includes(`    spec:\n${LINE}      securityContext:\n`));
  // The things an owner cares about are still there.
  assert.equal(extractPinnedTag(out), TAG);
  assert.equal(out.match(new RegExp(`image: ${IMG.replace(/[.]/g, '\\.')}:${TAG}`, 'g'))?.length, 4);
  for (const kept of ['memory: 1536Mi', 'cpu: 333m', 'name: FEATURE_FLAG', 'value: "on"   # mine',
    'replicas: 2', 'team/owner: "alice"', '# keep: see runbook', 'name: extra']) {
    assert.ok(out.includes(kept), kept);
  }
  // Second pass: nothing to do.
  assert.deepEqual(ensureNoServiceAccountToken(out, DEPLOY), { status: 'already' });
});

test('postgres / garage: tuned resources and storage size survive; the Service document is untouched', () => {
  for (const [build, expect] of [[buildPostgresManifest, PG], [buildGarageManifest, GARAGE]] as const) {
    const doc = legacy(build('shop')).replace('              memory: 512Mi', '              memory: 3Gi')
      .replace(/storage: \S+\n$/, 'storage: 9Gi\n');
    const out = updated(ensureNoServiceAccountToken(doc, expect));
    assert.equal(out.replace(LINE, ''), doc);
    assert.ok(out.includes('memory: 3Gi') && out.endsWith('storage: 9Gi\n'));
    const service = (s: string) => s.slice(0, s.indexOf('kind: StatefulSet'));
    assert.equal(service(out), service(doc));
  }
});

test('line endings and a missing trailing newline are preserved', () => {
  const lf = legacy(buildDeploymentYaml({ ...BASE, caps: WEB_ONLY }));
  const crlf = lf.replace(/\n/g, '\r\n');
  const out = updated(ensureNoServiceAccountToken(crlf, DEPLOY));
  assert.equal(out.replace(POD_SPEC_NO_SA_TOKEN_LINE + '\r\n', ''), crlf);
  assert.ok(!/[^\r]\n/.test(out), 'no bare LF introduced');

  const noEol = lf.replace(/\n$/, '');
  assert.equal(updated(ensureNoServiceAccountToken(noEol, DEPLOY)).replace(LINE, ''), noEol);
});

test('a trailing comment on an existing false value is still "already"', () => {
  const doc = buildDeploymentYaml({ ...BASE, caps: WEB_ONLY }).replace(LINE, POD_SPEC_NO_SA_TOKEN_LINE + '   # no API access\n');
  assert.deepEqual(ensureNoServiceAccountToken(doc, DEPLOY), { status: 'already' });
  // ...wherever in the pod spec the owner moved it.
  const moved = legacy(buildDeploymentYaml({ ...BASE, caps: WEB_ONLY })).replace('      volumes:\n', `${LINE}      volumes:\n`);
  assert.deepEqual(ensureNoServiceAccountToken(moved, DEPLOY), { status: 'already' });
});

// ── refusing instead of guessing ─────────────────────────────────────────

test('skips a file that sets the field to anything but false', () => {
  const base = legacy(buildDeploymentYaml({ ...BASE, caps: WEB_ONLY }));
  for (const v of ['true', '"false"', 'yes', '']) {
    const doc = base.replace('    spec:\n', `    spec:\n      automountServiceAccountToken: ${v}\n`);
    skipped(ensureNoServiceAccountToken(doc, DEPLOY), /explicitly set/);
  }
});

test('skips files that do not have the generated layout', () => {
  const base = legacy(buildDeploymentYaml({ ...BASE, caps: WEB_ONLY }));
  const cases: Array<[string, string, RegExp]> = [
    ['empty', '', /empty/],
    ['not a Deployment', 'apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: shop\n', /no Deployment document/],
    ['another workload name', base.replace('  name: shop\n', '  name: other\n'), /named "other"/],
    ['two Deployments', base + base, /2 Deployment documents/],
    ['tab indentation', base.replace('      containers:', '\t  containers:'), /tab/],
    ['re-indented (4 spaces)', base.split('\n').map((l) => l.replace(/^( +)/, '$1$1')).join('\n'), /unreadable/],
    ['flow-style template', base.replace(/  template:[\s\S]*$/, '  template: {metadata: {labels: {app: shop}}, spec: {containers: []}}\n'), /template:/],
    ['pod spec without containers', base.replace('      containers:\n', '      initContainers:\n'), /containers/],
    ['field nested somewhere odd', base.replace('      volumes:\n', '      volumes:\n        # x\n        - automountServiceAccountToken: false\n'), /unexpected position/],
    ['field twice', base.replace('    spec:\n', `    spec:\n${LINE}`).replace('      volumes:\n', `${LINE}      volumes:\n`), /more than once/],
  ];
  for (const [label, doc, re] of cases) {
    const edit = ensureNoServiceAccountToken(doc, DEPLOY);
    assert.equal(edit.status, 'skipped', label);
    assert.match((edit as { reason: string }).reason, re, label);
  }
  // A StatefulSet file is not a Deployment, and the other way round.
  skipped(ensureNoServiceAccountToken(legacy(buildPostgresManifest('shop')), DEPLOY), /no Deployment/);
  skipped(ensureNoServiceAccountToken(legacy(buildPostgresManifest('shop')), GARAGE), /named "postgres"/);
});

test('"spec:" / "template:" text in values, comments or other documents cannot move the insertion', () => {
  const base = legacy(buildDeploymentYaml({ ...BASE, caps: WEB_ONLY }));
  const doc = '# template:\n#     spec:\n---\napiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: shop\ndata:\n  template: |\n    spec:\n      containers:\n'
    + base.replace('          env:\n', '          env:\n            - name: NOTE\n              value: "    spec:"\n');
  const out = updated(ensureNoServiceAccountToken(doc, DEPLOY));
  assert.equal(out.replace(LINE, ''), doc);
  assert.ok(out.includes(`        app: shop\n    spec:\n${LINE}      securityContext:\n`));
});
