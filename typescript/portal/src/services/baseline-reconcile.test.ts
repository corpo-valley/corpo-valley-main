import { test } from 'node:test';
import assert from 'node:assert/strict';
import { K8sApiError, TenantBaselineObject } from './k8s';
import {
  reconcileNamespaceBaselines, namespaceLabelPatch, sameSpec, resetBaselineReconcileMemory,
  BaselineReconcileDeps,
} from './baseline-reconcile';

const LABELS = {
  'corpo-valley.com/tenant': 'true',
  'pod-security.kubernetes.io/enforce': 'baseline',
  'pod-security.kubernetes.io/warn': 'restricted',
  'pod-security.kubernetes.io/audit': 'restricted',
};
const EGRESS = { podSelector: {}, policyTypes: ['Egress'], egress: [{ to: [{ podSelector: {} }] }] };
const INGRESS = { podSelector: {}, policyTypes: ['Ingress'], ingress: [{ from: [{ podSelector: {} }] }] };

function desired(slug: string): TenantBaselineObject[] {
  const np = `/apis/networking.k8s.io/v1/namespaces/${slug}/networkpolicies`;
  return [
    { kind: 'NetworkPolicy', name: 'cv-tenant-egress-baseline', collection: np, body: { metadata: { name: 'cv-tenant-egress-baseline' }, spec: EGRESS } },
    { kind: 'NetworkPolicy', name: 'cv-tenant-ingress-baseline', collection: np, body: { metadata: { name: 'cv-tenant-ingress-baseline' }, spec: INGRESS } },
    { kind: 'ResourceQuota', name: 'cv-tenant-quota', collection: `/api/v1/namespaces/${slug}/resourcequotas`, body: { metadata: { name: 'cv-tenant-quota' }, spec: { hard: { pods: '12' } } } },
    { kind: 'LimitRange', name: 'cv-tenant-limits', collection: `/api/v1/namespaces/${slug}/limitranges`, body: { metadata: { name: 'cv-tenant-limits' }, spec: { limits: [] } } },
  ];
}

// An in-memory API server keyed by object path. `fail` maps "<VERB> <path>" to
// the error that call throws.
function cluster(initial: Record<string, any>, slugs: Array<string | { slug: string; status: string }>) {
  const objects = new Map<string, any>(Object.entries(initial));
  const calls: string[] = [];
  const logs: string[] = [];
  const fail = new Map<string, Error>();
  const maybeFail = (key: string) => { const e = fail.get(key); if (e) throw e; };
  const deps: BaselineReconcileDeps = {
    k8sEnabled: () => true,
    listProjects: async () => slugs.map((s) => (typeof s === 'string' ? { slug: s, status: 'ready' } : s)),
    desiredLabels: () => LABELS,
    argoNamespace: () => 'cv-projects-argocd',
    argoProject: () => 'projects',
    desiredObjects: async (slug) => desired(slug),
    get: async (path) => {
      calls.push(`GET ${path}`);
      maybeFail(`GET ${path}`);
      return objects.get(path) ?? null;
    },
    create: async (collection, body: any) => {
      const path = `${collection}/${body.metadata.name}`;
      calls.push(`POST ${path}`);
      maybeFail(`POST ${path}`);
      if (objects.has(path)) return 'exists';
      objects.set(path, JSON.parse(JSON.stringify(body)));
      return 'created';
    },
    patchNamespaceLabels: async (name, labels) => {
      const path = `/api/v1/namespaces/${name}`;
      calls.push(`PATCH ${path} ${JSON.stringify(labels)}`);
      maybeFail(`PATCH ${path}`);
      const ns = objects.get(path);
      ns.metadata.labels = { ...ns.metadata.labels, ...labels };
    },
    log: (m) => logs.push(`log ${m}`),
    warn: (m) => logs.push(`warn ${m}`),
    error: (m) => logs.push(`error ${m}`),
  };
  const writes = () => calls.filter((c) => !c.startsWith('GET '));
  return { deps, objects, calls, logs, fail, writes };
}

const NS = (slug: string, labels: Record<string, string> | null = LABELS): Record<string, any> =>
  ({ [`/api/v1/namespaces/${slug}`]: { metadata: { name: slug, labels: labels ? { ...labels } : undefined } } });
const NP = (slug: string, name: string) => `/apis/networking.k8s.io/v1/namespaces/${slug}/networkpolicies/${name}`;
const APP = (slug: string, dest = slug, project = 'projects'): Record<string, any> =>
  ({ [`/apis/argoproj.io/v1alpha1/namespaces/cv-projects-argocd/applications/${slug}`]: { spec: { project, destination: { namespace: dest } } } });
const full = (slug: string): Record<string, any> => ({
  ...NS(slug),
  [NP(slug, 'cv-tenant-egress-baseline')]: { spec: EGRESS },
  [NP(slug, 'cv-tenant-ingress-baseline')]: { spec: INGRESS },
  [`/api/v1/namespaces/${slug}/resourcequotas/cv-tenant-quota`]: { spec: { hard: { pods: '99' } } },
  [`/api/v1/namespaces/${slug}/limitranges/cv-tenant-limits`]: { spec: { limits: [{ type: 'Container' }] } },
});

test('a namespace sealed before the ingress baseline existed gets it, and nothing else is touched', async () => {
  resetBaselineReconcileMemory();
  const init = full('old');
  delete init[NP('old', 'cv-tenant-ingress-baseline')];
  const before = JSON.parse(JSON.stringify(init));
  const c = cluster(init, ['old']);
  const r = await reconcileNamespaceBaselines(c.deps);

  assert.deepEqual(r.created, ['old/NetworkPolicy/cv-tenant-ingress-baseline']);
  assert.deepEqual([r.namespaces, r.labelled, r.drifted, r.errors, r.aborted], [1, [], [], 0, false]);
  assert.deepEqual(c.objects.get(NP('old', 'cv-tenant-ingress-baseline')).spec, INGRESS);
  // Existing objects are byte-for-byte what they were — including a quota an
  // admin raised (pods: 99), which this sweep must not reset.
  for (const [path, obj] of Object.entries(before)) assert.deepEqual(c.objects.get(path), obj, path);
  // No write other than creates; never a delete or an update of the policies.
  assert.ok(c.writes().every((w) => w.startsWith('POST ')), c.writes().join('\n'));
});

test('a fully sealed namespace is a no-op, run after run', async () => {
  resetBaselineReconcileMemory();
  const c = cluster(full('ok'), ['ok']);
  const before = JSON.stringify([...c.objects]);
  for (let i = 0; i < 2; i++) {
    const r = await reconcileNamespaceBaselines(c.deps);
    assert.deepEqual([r.created, r.labelled, r.drifted, r.errors, r.aborted], [[], [], [], 0, false]);
  }
  assert.equal(JSON.stringify([...c.objects]), before);
  assert.deepEqual(c.logs, []);
});

test('a bare namespace gets the complete baseline; a second sweep changes nothing', async () => {
  resetBaselineReconcileMemory();
  // No tenant label (sealed before the label existed): adopted because the
  // projects ArgoCD deploys this project into it.
  const c = cluster({ ...NS('bare', null), ...APP('bare') }, ['bare']);
  const r = await reconcileNamespaceBaselines(c.deps);
  assert.deepEqual(r.created, [
    'bare/NetworkPolicy/cv-tenant-egress-baseline', 'bare/NetworkPolicy/cv-tenant-ingress-baseline',
    'bare/ResourceQuota/cv-tenant-quota', 'bare/LimitRange/cv-tenant-limits',
  ]);
  assert.equal(r.labelled.length, 4);
  assert.deepEqual(c.objects.get('/api/v1/namespaces/bare').metadata.labels, LABELS);
  const r2 = await reconcileNamespaceBaselines(c.deps);
  assert.deepEqual([r2.created, r2.labelled], [[], []]);
});

test('NetworkPolicy drift is reported once and NOT rewritten', async () => {
  resetBaselineReconcileMemory();
  const init = full('edited');
  // An operator tightened egress for this project and loosened ingress.
  const tightened = { podSelector: {}, policyTypes: ['Egress'], egress: [] };
  const loosened = { ...INGRESS, ingress: [...INGRESS.ingress, { from: [{ ipBlock: { cidr: '10.9.0.0/16' } }] }] };
  init[NP('edited', 'cv-tenant-egress-baseline')] = { spec: tightened };
  init[NP('edited', 'cv-tenant-ingress-baseline')] = { spec: loosened };
  const c = cluster(init, ['edited']);

  const r = await reconcileNamespaceBaselines(c.deps);
  assert.deepEqual(r.drifted, ['edited/cv-tenant-egress-baseline', 'edited/cv-tenant-ingress-baseline']);
  assert.deepEqual(r.created, []);
  assert.deepEqual(c.objects.get(NP('edited', 'cv-tenant-egress-baseline')).spec, tightened);
  assert.deepEqual(c.objects.get(NP('edited', 'cv-tenant-ingress-baseline')).spec, loosened);
  assert.equal(c.writes().filter((w) => w.includes('networkpolicies')).length, 0);
  assert.equal(c.logs.filter((l) => l.startsWith('warn')).length, 2);

  assert.equal(r.newlyDrifted, 2);
  // Still drifted next sweep: counted, but not logged again and not "new",
  // so the caller's summary line stays quiet.
  c.logs.length = 0;
  const r2 = await reconcileNamespaceBaselines(c.deps);
  assert.equal(r2.drifted.length, 2);
  assert.equal(r2.newlyDrifted, 0);
  assert.deepEqual(c.logs, []);
});

test('sameSpec ignores key order and undefined, not content or array order', () => {
  assert.ok(sameSpec({ a: 1, b: { c: [1, 2], d: undefined } }, { b: { c: [1, 2] }, a: 1 }));
  assert.ok(!sameSpec({ a: [1, 2] }, { a: [2, 1] }));
  assert.ok(!sameSpec({ a: 1 }, { a: 1, b: 2 }));
  assert.ok(!sameSpec(undefined, { a: 1 }));
});

test('labels: missing ones are added, a weaker Pod Security level is raised, a stricter one is kept', () => {
  assert.deepEqual(namespaceLabelPatch(undefined, LABELS), LABELS);
  assert.deepEqual(namespaceLabelPatch({ ...LABELS }, LABELS), {});
  assert.deepEqual(
    namespaceLabelPatch({ ...LABELS, 'pod-security.kubernetes.io/enforce': 'privileged', 'pod-security.kubernetes.io/warn': 'baseline' }, LABELS),
    { 'pod-security.kubernetes.io/enforce': 'baseline', 'pod-security.kubernetes.io/warn': 'restricted' },
  );
  // Operator hardened this namespace beyond the baseline: do not weaken it.
  assert.deepEqual(namespaceLabelPatch({ ...LABELS, 'pod-security.kubernetes.io/enforce': 'restricted' }, LABELS), {});
  // An unrecognised level is not trusted.
  assert.deepEqual(namespaceLabelPatch({ ...LABELS, 'pod-security.kubernetes.io/enforce': 'whatever' }, LABELS),
    { 'pod-security.kubernetes.io/enforce': 'baseline' });
  // Unrelated labels are never mentioned in the patch (merge-patch keeps them).
  assert.deepEqual(namespaceLabelPatch({ ...LABELS, team: 'x', 'corpo-valley.com/tenant': 'false' }, LABELS),
    { 'corpo-valley.com/tenant': 'true' });
});

test('only the labels that need changing are patched', async () => {
  resetBaselineReconcileMemory();
  const init = full('lab');
  init['/api/v1/namespaces/lab'].metadata.labels = { 'corpo-valley.com/tenant': 'true', 'pod-security.kubernetes.io/enforce': 'restricted', keep: 'me' };
  const c = cluster(init, ['lab']);
  const r = await reconcileNamespaceBaselines(c.deps);
  assert.equal(r.labelled.length, 2);
  assert.deepEqual(c.objects.get('/api/v1/namespaces/lab').metadata.labels, {
    'corpo-valley.com/tenant': 'true', 'pod-security.kubernetes.io/enforce': 'restricted', keep: 'me',
    'pod-security.kubernetes.io/warn': 'restricted', 'pod-security.kubernetes.io/audit': 'restricted',
  });
});

test('API unavailable: the sweep stops at the first failure and writes nothing', async () => {
  for (const err of [new Error('connect ECONNREFUSED'), new Error('k8s API request timed out after 15000 ms'),
    new K8sApiError(503, { message: 'apiserver not ready' }), new K8sApiError(429, { message: 'too many requests' }),
    new K8sApiError(0, { message: 'k8s integration disabled' })]) {
    resetBaselineReconcileMemory();
    const c = cluster({ ...NS('a'), ...NS('b') }, ['a', 'b']);
    c.fail.set('GET /api/v1/namespaces/a', err);
    const r = await reconcileNamespaceBaselines(c.deps);
    assert.equal(r.aborted, true);
    assert.deepEqual(c.calls, ['GET /api/v1/namespaces/a']);
    assert.equal(c.logs.filter((l) => l.startsWith('error')).length, 1);
  }
  // Mid-namespace too.
  resetBaselineReconcileMemory();
  const c = cluster({ ...NS('a'), ...NS('b') }, ['a', 'b']);
  c.fail.set(`POST ${NP('a', 'cv-tenant-egress-baseline')}`, new Error('socket hang up'));
  const r = await reconcileNamespaceBaselines(c.deps);
  assert.equal(r.aborted, true);
  assert.deepEqual(r.created, []);
  assert.ok(!c.calls.some((x) => x.includes('/namespaces/b')));
});

test('a 403 on one object is logged and the sweep carries on', async () => {
  resetBaselineReconcileMemory();
  const c = cluster({ ...NS('a'), ...NS('b') }, ['a', 'b']);
  c.fail.set(`GET ${NP('a', 'cv-tenant-egress-baseline')}`,
    new K8sApiError(403, { message: 'networkpolicies.networking.k8s.io "cv-tenant-egress-baseline" is forbidden: User "system:serviceaccount:cv-portal:portal" cannot get resource "networkpolicies"' }));
  const r = await reconcileNamespaceBaselines(c.deps);
  assert.equal(r.aborted, false);
  assert.equal(r.errors, 1);
  assert.equal(r.created.length, 7); // everything except the one refused read
  assert.ok(c.logs.some((l) => l.startsWith('error') && l.includes('cannot get resource')), c.logs.join('\n'));
});

test('projects without a namespace, being provisioned, or being deleted are left alone', async () => {
  resetBaselineReconcileMemory();
  const init = { ...NS('gone-soon'), ...NS('new') };
  init['/api/v1/namespaces/gone-soon'].metadata.deletionTimestamp = '2026-11-29T00:00:00Z';
  const c = cluster(init, ['nons', 'gone-soon', { slug: 'new', status: 'provisioning' }]);
  const r = await reconcileNamespaceBaselines(c.deps);
  assert.deepEqual([r.namespaces, r.created, r.labelled, r.errors], [0, [], [], 0]);
  assert.deepEqual(c.writes(), []);
  // The sweep never creates a namespace.
  assert.ok(!c.objects.has('/api/v1/namespaces/nons'));
  assert.equal(c.logs.filter((l) => l.includes('no namespace')).length, 1);
  await reconcileNamespaceBaselines(c.deps);
  assert.equal(c.logs.filter((l) => l.includes('no namespace')).length, 1, 'reported once');
});

test('no-op when the Kubernetes client is disabled (local dev)', async () => {
  const c = cluster({}, ['a']);
  c.deps.k8sEnabled = () => false;
  c.deps.listProjects = async () => { throw new Error('must not be called'); };
  const r = await reconcileNamespaceBaselines(c.deps);
  assert.deepEqual(r, { namespaces: 0, created: [], labelled: [], drifted: [], newlyDrifted: 0, unrecognised: [], errors: 0, aborted: false });
});

// ── which namespaces count as a project's ────────────────────────────────

test('only ready projects are reconciled: a failed project\'s same-named namespace is not touched', async () => {
  resetBaselineReconcileMemory();
  // Labelled and all, but the project row is `failed`.
  const c = cluster({ ...NS('halfway') }, [{ slug: 'halfway', status: 'failed' }]);
  const r = await reconcileNamespaceBaselines(c.deps);
  assert.deepEqual([r.namespaces, r.created, r.labelled, r.unrecognised], [0, [], [], []]);
  assert.deepEqual(c.calls, []);
});

test('an unrelated namespace that merely shares a ready project\'s name is left completely alone', async () => {
  resetBaselineReconcileMemory();
  const cases: Array<[string, Record<string, any>]> = [
    ['no label, no Application', { ...NS('billing', null) }],
    ['label present but not "true"', { ...NS('billing', { 'corpo-valley.com/tenant': 'false' }) }],
    ['Application deploys elsewhere', { ...NS('billing', null), ...APP('billing', 'somewhere-else') }],
    ['Application in another AppProject', { ...NS('billing', null), ...APP('billing', 'billing', 'default') }],
  ];
  for (const [label, init] of cases) {
    resetBaselineReconcileMemory();
    const before = JSON.stringify(init);
    const c = cluster(init, ['billing']);
    const r = await reconcileNamespaceBaselines(c.deps);
    assert.deepEqual([r.namespaces, r.created, r.labelled, r.unrecognised, r.errors], [0, [], [], ['billing'], 0], label);
    assert.deepEqual(c.writes(), [], label);
    assert.equal(JSON.stringify(Object.fromEntries(c.objects)), before, label);
    assert.equal(c.logs.filter((l) => l.startsWith('warn') && l.includes('not treating it')).length, 1, label);
    // Reported once, not on every sweep.
    await reconcileNamespaceBaselines(c.deps);
    assert.equal(c.logs.filter((l) => l.includes('not treating it')).length, 1, label);
  }
});

test('a labelled namespace needs no ArgoCD lookup', async () => {
  resetBaselineReconcileMemory();
  const c = cluster(full('ok'), ['ok']);
  await reconcileNamespaceBaselines(c.deps);
  assert.ok(!c.calls.some((x) => x.includes('argoproj.io')));
});

test('a legacy unlabelled namespace with a matching Application is adopted and gains the tenant label', async () => {
  resetBaselineReconcileMemory();
  const init = { ...full('legacy'), ...APP('legacy') };
  init['/api/v1/namespaces/legacy'].metadata.labels = { 'pod-security.kubernetes.io/enforce': 'baseline' };
  delete init[NP('legacy', 'cv-tenant-ingress-baseline')];
  const c = cluster(init, ['legacy']);
  const r = await reconcileNamespaceBaselines(c.deps);
  assert.equal(r.namespaces, 1);
  assert.deepEqual(r.created, ['legacy/NetworkPolicy/cv-tenant-ingress-baseline']);
  assert.equal(c.objects.get('/api/v1/namespaces/legacy').metadata.labels['corpo-valley.com/tenant'], 'true');
  // Next sweep: recognised by the label, nothing left to do.
  c.calls.length = 0;
  const r2 = await reconcileNamespaceBaselines(c.deps);
  assert.deepEqual([r2.created, r2.labelled], [[], []]);
  assert.ok(!c.calls.some((x) => x.includes('argoproj.io')));
});

test('a failed ArgoCD lookup for an unlabelled namespace does nothing to it', async () => {
  resetBaselineReconcileMemory();
  const c = cluster({ ...NS('x', null), ...APP('x') }, ['x']);
  c.fail.set('GET /apis/argoproj.io/v1alpha1/namespaces/cv-projects-argocd/applications/x',
    new K8sApiError(403, { message: 'applications.argoproj.io "x" is forbidden' }));
  const r = await reconcileNamespaceBaselines(c.deps);
  assert.deepEqual([r.namespaces, r.errors, r.aborted], [0, 1, false]);
  assert.deepEqual(c.writes(), []);
});
