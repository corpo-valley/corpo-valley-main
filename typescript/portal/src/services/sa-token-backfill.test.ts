import { test } from 'node:test';
import assert from 'node:assert/strict';
import { buildDeploymentYaml, extractPinnedTag, projectImageLineRe } from './manifests';
import { buildPostgresManifest } from './postgres';
import { buildGarageManifest } from './garage';
import type { Capabilities } from './templates';
import { POD_SPEC_NO_SA_TOKEN_LINE } from './pod-sa-token';
import { POSTGRES_IMAGE, GARAGE_IMAGE } from './platform-config';
import type { RepoTextFile } from './gitea';
import {
  backfillNoSaToken, saTokenBackfillIncomplete, capabilityImageBlocker, SaTokenBackfillDeps,
  SA_TOKEN_BACKFILL_MESSAGE,
} from './sa-token-backfill';

const ALL: Capabilities = { website: true, database: true, storage: true, mcp: true, shared: false };
const WEB: Capabilities = { website: true, database: false, storage: false, mcp: false, shared: false };
const LINE = POD_SPEC_NO_SA_TOKEN_LINE + '\n';
const TAG = '20261129053934';
const legacy = (s: string) => s.replace(LINE, '');
const pin = (s: string) => s.replace(projectImageLineRe(), `$1:${TAG}`);

interface Commit { repo: string; message: string; paths: string[] }

// An in-memory Gitea: repo → path → { content, sha }. A write bumps the sha and
// is refused when the caller's sha is stale, like the real contents API.
function harness(repos: Record<string, Record<string, string>>, projects: Array<{ slug: string; status?: string; gitea_repo: string | null }>) {
  const store = new Map<string, Map<string, { content: string; sha: string }>>();
  for (const [repo, files] of Object.entries(repos)) {
    store.set(repo, new Map(Object.entries(files).map(([p, c]) => [p, { content: c, sha: `${p}@0` }])));
  }
  const commits: Commit[] = [];
  const events: string[] = [];
  const logs: string[] = [];
  const failGet = new Set<string>();
  const inFlight = new Set<string>();
  const unusable = new Map<string, string>();
  const deps: SaTokenBackfillDeps = {
    giteaEnabled: () => true,
    listProjects: async () => projects.map((p) => ({ status: 'ready', ...p })),
    getFile: async ({ owner, repo, path }): Promise<RepoTextFile> => {
      if (failGet.has(`${owner}/${repo}`)) throw new Error('Gitea API 502: bad gateway');
      const special = unusable.get(`${owner}/${repo}:${path}`);
      if (special) return { kind: 'unusable', reason: special };
      const f = store.get(`${owner}/${repo}`)?.get(path);
      return f ? { kind: 'file', ...f } : { kind: 'absent' };
    },
    capabilityImages: () => ({ postgres: POSTGRES_IMAGE, garage: GARAGE_IMAGE }),
    updateFiles: async ({ owner, repo, message, files }) => {
      const r = store.get(`${owner}/${repo}`)!;
      for (const f of files) {
        if (r.get(f.path)?.sha !== f.sha) throw new Error(`Gitea API 409: sha mismatch for ${f.path}`);
      }
      for (const f of files) r.set(f.path, { content: f.content, sha: `${f.path}@${commits.length + 1}` });
      commits.push({ repo: `${owner}/${repo}`, message, paths: files.map((f) => f.path) });
      events.push(`commit ${owner}/${repo}`);
    },
    buildInFlight: async ({ owner, repo }) => inFlight.has(`${owner}/${repo}`),
    sleep: async (ms) => { events.push(`sleep ${ms}`); },
    log: (m) => logs.push(`log ${m}`),
    warn: (m) => logs.push(`warn ${m}`),
    error: (m) => logs.push(`error ${m}`),
  };
  const read = (repo: string, path: string) => store.get(repo)!.get(path)!.content;
  return { deps, commits, events, logs, failGet, inFlight, unusable, read, store };
}

const shopFiles = () => ({
  'k8s/deployment.yaml': pin(legacy(buildDeploymentYaml({ owner: 'alice', repo: 'shop', slug: 'shop', caps: ALL }))),
  'k8s/postgres.yaml': legacy(buildPostgresManifest('shop')),
  'k8s/garage.yaml': legacy(buildGarageManifest('shop')),
  'k8s/service.yaml': 'kind: Service\n',
});

test('migrates all of a project\'s workload manifests in ONE [skip ci] commit', async () => {
  const before = shopFiles();
  const h = harness({ 'alice/shop': before }, [{ slug: 'shop', gitea_repo: 'alice/shop' }]);
  const r = await backfillNoSaToken(h.deps, { spacingMs: 1000 });

  assert.deepEqual(r, { updated: 1, unchanged: 0, skippedFiles: 0, deferred: 0, errors: 0 });
  assert.equal(saTokenBackfillIncomplete(r), false);
  assert.equal(h.commits.length, 1);
  assert.deepEqual(h.commits[0].paths, ['k8s/deployment.yaml', 'k8s/postgres.yaml', 'k8s/garage.yaml']);
  assert.equal(h.commits[0].message, SA_TOKEN_BACKFILL_MESSAGE);
  // The template's Build and Scan workflows skip on this marker.
  assert.ok(h.commits[0].message.includes('[skip ci]'));

  for (const path of ['k8s/deployment.yaml', 'k8s/postgres.yaml', 'k8s/garage.yaml'] as const) {
    const after = h.read('alice/shop', path);
    assert.equal(after.replace(LINE, ''), before[path], `${path}: only the one line was added`);
    assert.ok(after.includes(LINE));
  }
  // The result is what today's generators write; the pin is intact.
  assert.equal(h.read('alice/shop', 'k8s/postgres.yaml'), buildPostgresManifest('shop'));
  assert.equal(h.read('alice/shop', 'k8s/garage.yaml'), buildGarageManifest('shop'));
  assert.equal(extractPinnedTag(h.read('alice/shop', 'k8s/deployment.yaml')), TAG);
  assert.equal(h.read('alice/shop', 'k8s/service.yaml'), 'kind: Service\n');
});

test('a second run is a no-op: no commit, nothing logged', async () => {
  const h = harness({ 'alice/shop': shopFiles() }, [{ slug: 'shop', gitea_repo: 'alice/shop' }]);
  await backfillNoSaToken(h.deps, { spacingMs: 0 });
  h.logs.length = 0;
  const r = await backfillNoSaToken(h.deps, { spacingMs: 0 });
  assert.deepEqual(r, { updated: 0, unchanged: 1, skippedFiles: 0, deferred: 0, errors: 0 });
  assert.equal(h.commits.length, 1);
  assert.deepEqual(h.logs, []);
});

test('website-only project: absent postgres/garage files are simply not there', async () => {
  const h = harness(
    { 'bob/blog': { 'k8s/deployment.yaml': legacy(buildDeploymentYaml({ owner: 'bob', repo: 'blog', slug: 'blog', caps: WEB })) } },
    [{ slug: 'blog', gitea_repo: 'bob/blog' }],
  );
  const r = await backfillNoSaToken(h.deps, { spacingMs: 0 });
  assert.equal(r.updated, 1);
  assert.deepEqual(h.commits[0].paths, ['k8s/deployment.yaml']);
});

test('a hand-rewritten file is skipped and logged; the project\'s other files still migrate', async () => {
  const files = shopFiles();
  const custom = 'apiVersion: apps/v1\nkind: Deployment\nmetadata: {name: shop}\nspec: {template: {spec: {containers: []}}}\n';
  files['k8s/deployment.yaml'] = custom;
  const h = harness({ 'alice/shop': files }, [{ slug: 'shop', gitea_repo: 'alice/shop' }]);
  const r = await backfillNoSaToken(h.deps, { spacingMs: 0 });
  assert.deepEqual(r, { updated: 1, unchanged: 0, skippedFiles: 1, deferred: 0, errors: 0 });
  // A skip is a standing condition, not something a retry can fix.
  assert.equal(saTokenBackfillIncomplete(r), false);
  assert.deepEqual(h.commits[0].paths, ['k8s/postgres.yaml', 'k8s/garage.yaml']);
  assert.equal(h.read('alice/shop', 'k8s/deployment.yaml'), custom);
  assert.ok(h.logs.some((l) => l.startsWith('warn shop: left k8s/deployment.yaml unchanged')), h.logs.join('\n'));
});

test('projects are spaced out: a pause between commits, none before the first or for no-ops', async () => {
  const h = harness(
    {
      'a/one': { 'k8s/deployment.yaml': legacy(buildDeploymentYaml({ owner: 'a', repo: 'one', slug: 'one', caps: WEB })) },
      'a/two': { 'k8s/deployment.yaml': buildDeploymentYaml({ owner: 'a', repo: 'two', slug: 'two', caps: WEB }) },
      'a/three': { 'k8s/deployment.yaml': legacy(buildDeploymentYaml({ owner: 'a', repo: 'three', slug: 'three', caps: WEB })) },
    },
    [{ slug: 'one', gitea_repo: 'a/one' }, { slug: 'two', gitea_repo: 'a/two' }, { slug: 'three', gitea_repo: 'a/three' }],
  );
  const r = await backfillNoSaToken(h.deps, { spacingMs: 7000 });
  assert.deepEqual([r.updated, r.unchanged], [2, 1]);
  assert.deepEqual(h.events, ['commit a/one', 'sleep 7000', 'commit a/three']);
});

test('a project with a build in flight is deferred, then picked up on the next run', async () => {
  const h = harness({ 'alice/shop': shopFiles() }, [{ slug: 'shop', gitea_repo: 'alice/shop' }]);
  h.inFlight.add('alice/shop');
  const r1 = await backfillNoSaToken(h.deps, { spacingMs: 0 });
  assert.deepEqual(r1, { updated: 0, unchanged: 0, skippedFiles: 0, deferred: 1, errors: 0 });
  assert.equal(saTokenBackfillIncomplete(r1), true);
  assert.equal(h.commits.length, 0);

  h.inFlight.clear();
  const r2 = await backfillNoSaToken(h.deps, { spacingMs: 0 });
  assert.equal(r2.updated, 1);
  assert.equal(saTokenBackfillIncomplete(r2), false);
});

test('one project failing does not stop the others, and marks the run incomplete', async () => {
  const h = harness(
    {
      'a/one': { 'k8s/deployment.yaml': legacy(buildDeploymentYaml({ owner: 'a', repo: 'one', slug: 'one', caps: WEB })) },
      'a/two': { 'k8s/deployment.yaml': legacy(buildDeploymentYaml({ owner: 'a', repo: 'two', slug: 'two', caps: WEB })) },
    },
    [{ slug: 'one', gitea_repo: 'a/one' }, { slug: 'two', gitea_repo: 'a/two' }],
  );
  h.failGet.add('a/one');
  const r = await backfillNoSaToken(h.deps, { spacingMs: 0 });
  assert.deepEqual(r, { updated: 1, unchanged: 0, skippedFiles: 0, deferred: 0, errors: 1 });
  assert.equal(saTokenBackfillIncomplete(r), true);
  assert.deepEqual(h.commits.map((c) => c.repo), ['a/two']);
  // The unreadable repo was not written to.
  assert.ok(!h.read('a/one', 'k8s/deployment.yaml').includes(LINE));
});

test('a stale sha (lost race with another writer) fails that project without a partial write', async () => {
  const h = harness({ 'alice/shop': shopFiles() }, [{ slug: 'shop', gitea_repo: 'alice/shop' }]);
  const realGet = h.deps.getFile;
  h.deps.getFile = async (o) => {
    const f = await realGet(o);
    // Someone else commits garage.yaml right after we read it.
    if (f.kind === 'file' && o.path === 'k8s/garage.yaml') h.store.get('alice/shop')!.get(o.path)!.sha = 'moved';
    return f;
  };
  const r = await backfillNoSaToken(h.deps, { spacingMs: 0 });
  assert.equal(r.errors, 1);
  assert.equal(h.commits.length, 0);
  assert.ok(!h.read('alice/shop', 'k8s/deployment.yaml').includes(LINE));
});

test('skips projects that are provisioning or have no repo; no-op when Gitea is off', async () => {
  const files = { 'k8s/deployment.yaml': legacy(buildDeploymentYaml({ owner: 'a', repo: 'one', slug: 'one', caps: WEB })) };
  const h = harness({ 'a/one': files }, [
    { slug: 'one', gitea_repo: 'a/one', status: 'provisioning' },
    { slug: 'norepo', gitea_repo: null },
  ]);
  assert.deepEqual(await backfillNoSaToken(h.deps, { spacingMs: 0 }),
    { updated: 0, unchanged: 0, skippedFiles: 0, deferred: 0, errors: 0 });
  assert.equal(h.commits.length, 0);

  const off = harness({ 'a/one': files }, [{ slug: 'one', gitea_repo: 'a/one' }]);
  off.deps.giteaEnabled = () => false;
  off.deps.listProjects = async () => { throw new Error('must not be called'); };
  assert.equal((await backfillNoSaToken(off.deps)).updated, 0);
});

// ── capability image pin (admission would refuse the update) ─────────────

test('a Postgres / Garage manifest on a non-current image is skipped; the Deployment still migrates', async () => {
  const files = shopFiles();
  const oldPg = files['k8s/postgres.yaml'].replace(`image: ${POSTGRES_IMAGE}`, 'image: postgres:15-alpine');
  const oldGarage = files['k8s/garage.yaml'].replace(`image: ${GARAGE_IMAGE}`, 'image: ghcr.io/corpo-valley/corpo-valley-garage:v0.0.1');
  assert.notEqual(oldPg, files['k8s/postgres.yaml']);
  assert.notEqual(oldGarage, files['k8s/garage.yaml']);
  files['k8s/postgres.yaml'] = oldPg;
  files['k8s/garage.yaml'] = oldGarage;
  const h = harness({ 'alice/shop': files }, [{ slug: 'shop', gitea_repo: 'alice/shop' }]);

  const r = await backfillNoSaToken(h.deps, { spacingMs: 0 });
  assert.deepEqual(r, { updated: 1, unchanged: 0, skippedFiles: 2, deferred: 0, errors: 0 });
  // Not "pending forever": a skip does not keep the backfill alive.
  assert.equal(saTokenBackfillIncomplete(r), false);
  assert.deepEqual(h.commits[0].paths, ['k8s/deployment.yaml']);
  assert.equal(h.read('alice/shop', 'k8s/postgres.yaml'), oldPg);
  assert.equal(h.read('alice/shop', 'k8s/garage.yaml'), oldGarage);
  const warns = h.logs.filter((l) => l.startsWith('warn'));
  assert.equal(warns.length, 2);
  assert.match(warns[0], /k8s\/postgres\.yaml unchanged \(image "postgres:15-alpine" is not the platform's current .*admission policy.*refresh the capability/);
  assert.match(warns[1], /k8s\/garage\.yaml unchanged .*v0\.0\.1/);

  // Run again: still skipped, still no commit to those files.
  const r2 = await backfillNoSaToken(h.deps, { spacingMs: 0 });
  assert.deepEqual(r2, { updated: 0, unchanged: 1, skippedFiles: 2, deferred: 0, errors: 0 });
  assert.equal(h.commits.length, 1);
});

test('an already-migrated capability manifest on an old image is not reported at all', async () => {
  const files = shopFiles();
  files['k8s/postgres.yaml'] = buildPostgresManifest('shop').replace(`image: ${POSTGRES_IMAGE}`, 'image: postgres:15-alpine');
  const h = harness({ 'alice/shop': files }, [{ slug: 'shop', gitea_repo: 'alice/shop' }]);
  const r = await backfillNoSaToken(h.deps, { spacingMs: 0 });
  assert.equal(r.skippedFiles, 0);
  assert.deepEqual(h.commits[0].paths, ['k8s/deployment.yaml', 'k8s/garage.yaml']);
});

test('capabilityImageBlocker: every image line must be the current pin', () => {
  assert.equal(capabilityImageBlocker(buildPostgresManifest('shop'), POSTGRES_IMAGE), null);
  assert.match(capabilityImageBlocker(buildPostgresManifest('shop'), 'postgres:99')!, /not the platform's current "postgres:99"/);
  assert.match(capabilityImageBlocker('kind: StatefulSet\n', POSTGRES_IMAGE)!, /no readable image/);
  // A second container on another image also blocks.
  assert.ok(capabilityImageBlocker(buildPostgresManifest('shop') + '          image: busybox\n', POSTGRES_IMAGE));
});

// ── things at the path that are not editable text ────────────────────────

test('a directory, symlink, oversized or non-UTF-8 file is skipped with its reason and never written', async () => {
  for (const reason of ['path is a directory', 'path is a symlink, not a file', 'file is larger than 262144 bytes',
    'content is not valid UTF-8', 'no inline content']) {
    const h = harness({ 'alice/shop': shopFiles() }, [{ slug: 'shop', gitea_repo: 'alice/shop' }]);
    h.unusable.set('alice/shop:k8s/deployment.yaml', reason);
    const r = await backfillNoSaToken(h.deps, { spacingMs: 0 });
    assert.deepEqual(r, { updated: 1, unchanged: 0, skippedFiles: 1, deferred: 0, errors: 0 }, reason);
    assert.equal(saTokenBackfillIncomplete(r), false, 'a skip must not keep the backfill running');
    assert.deepEqual(h.commits[0].paths, ['k8s/postgres.yaml', 'k8s/garage.yaml']);
    assert.ok(h.logs.some((l) => l.startsWith('warn shop: left k8s/deployment.yaml unchanged') && l.includes(reason)), h.logs.join('\n'));
  }
  // All three unusable: no commit, no error, not incomplete.
  const h = harness({ 'alice/shop': shopFiles() }, [{ slug: 'shop', gitea_repo: 'alice/shop' }]);
  for (const p of ['deployment', 'postgres', 'garage']) h.unusable.set(`alice/shop:k8s/${p}.yaml`, 'path is a directory');
  const r = await backfillNoSaToken(h.deps, { spacingMs: 0 });
  assert.deepEqual(r, { updated: 0, unchanged: 1, skippedFiles: 3, deferred: 0, errors: 0 });
  assert.equal(h.commits.length, 0);
});

// ── build-in-flight check fails closed ───────────────────────────────────

test('when the build check itself fails the project is deferred, not committed', async () => {
  const h = harness({ 'alice/shop': shopFiles() }, [{ slug: 'shop', gitea_repo: 'alice/shop' }]);
  h.deps.buildInFlight = async () => { throw new Error('The operation was aborted due to timeout'); };
  const r = await backfillNoSaToken(h.deps, { spacingMs: 0 });
  assert.deepEqual(r, { updated: 0, unchanged: 0, skippedFiles: 0, deferred: 1, errors: 0 });
  assert.equal(saTokenBackfillIncomplete(r), true);
  assert.equal(h.commits.length, 0);
  assert.ok(h.logs.some((l) => l.includes('could not tell whether a build is running')));
});
