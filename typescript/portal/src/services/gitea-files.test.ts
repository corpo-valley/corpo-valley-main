import { test } from 'node:test';
import assert from 'node:assert/strict';

// gitea.ts reads its configuration at module load, so set it before requiring.
process.env.GITEA_URL = 'http://gitea.test';
process.env.GITEA_ADMIN_USER = 'cvportal';
process.env.GITEA_ADMIN_TOKEN = 'test-token';
// eslint-disable-next-line @typescript-eslint/no-var-requires
const gitea = require('./gitea') as typeof import('./gitea');

interface Seen { url: string; init: RequestInit }

function stubFetch(respond: (seen: Seen) => { status: number; body: unknown } | Promise<never>): Seen[] {
  const seen: Seen[] = [];
  (globalThis as any).fetch = async (url: string, init: RequestInit = {}) => {
    const s = { url: String(url), init };
    seen.push(s);
    const r = await respond(s);
    return new Response(r.body === undefined ? '' : JSON.stringify(r.body), { status: r.status });
  };
  return seen;
}
const b64 = (s: string | Buffer) => Buffer.from(s as any).toString('base64');
const FILE = { owner: 'alice', repo: 'shop', path: 'k8s/deployment.yaml', maxBytes: 1000 };

// ── updateRepoFiles ──────────────────────────────────────────────────────

test('updateRepoFiles: one POST to the contents collection, every file an sha-guarded update', async () => {
  const seen = stubFetch(() => ({ status: 201, body: { commit: { sha: 'abc' } } }));
  const signal = AbortSignal.timeout(5000);
  await gitea.updateRepoFiles({
    owner: 'alice', repo: 'shop', message: 'platform: something', signal,
    files: [
      { path: 'k8s/deployment.yaml', content: 'a: 1\n', sha: 'sha-d' },
      { path: 'k8s/postgres.yaml', content: 'b: ü\n', sha: 'sha-p' },
    ],
  });
  assert.equal(seen.length, 1);
  assert.equal(seen[0].url, 'http://gitea.test/api/v1/repos/alice/shop/contents');
  assert.equal(seen[0].init.method, 'POST');
  assert.equal(seen[0].init.signal, signal);
  const headers = seen[0].init.headers as Record<string, string>;
  assert.equal(headers.Authorization, 'Basic ' + b64('cvportal:test-token'));
  assert.equal(headers['Content-Type'], 'application/json');
  const body = JSON.parse(String(seen[0].init.body));
  assert.equal(body.branch, 'main');
  assert.equal(body.message, 'platform: something');
  assert.deepEqual(body.files, [
    { operation: 'update', path: 'k8s/deployment.yaml', content: b64('a: 1\n'), sha: 'sha-d' },
    { operation: 'update', path: 'k8s/postgres.yaml', content: b64('b: ü\n'), sha: 'sha-p' },
  ]);
  assert.equal(body.author.name, 'cvportal');
  assert.equal(body.committer.name, 'cvportal');
});

test('updateRepoFiles: an sha conflict surfaces as a GiteaApiError; no files means no request', async () => {
  let seen = stubFetch(() => ({ status: 409, body: { message: 'sha does not match [given: x, expected: y]' } }));
  await assert.rejects(
    gitea.updateRepoFiles({ owner: 'a', repo: 'r', message: 'm', files: [{ path: 'p', content: 'c', sha: 'x' }] }),
    (err: any) => err instanceof gitea.GiteaApiError && err.status === 409 && /sha does not match/.test(err.message),
  );
  assert.equal(seen.length, 1);
  seen = stubFetch(() => ({ status: 201, body: {} }));
  await gitea.updateRepoFiles({ owner: 'a', repo: 'r', message: 'm', files: [] });
  assert.equal(seen.length, 0);
});

// ── getRepoTextFile ──────────────────────────────────────────────────────

test('getRepoTextFile: a UTF-8 file comes back as text with its sha', async () => {
  const text = 'name: café ☕\n';
  const seen = stubFetch(() => ({ status: 200, body: { type: 'file', encoding: 'base64', size: Buffer.byteLength(text), content: b64(text), sha: 's1' } }));
  assert.deepEqual(await gitea.getRepoTextFile(FILE), { kind: 'file', content: text, sha: 's1' });
  assert.equal(seen[0].url, 'http://gitea.test/api/v1/repos/alice/shop/contents/k8s/deployment.yaml?ref=main');
});

test('getRepoTextFile: bytes that are not UTF-8 are refused instead of being decoded lossily', async () => {
  // "caf\xe9" in Latin-1. toString('utf8') would turn 0xE9 into U+FFFD and a
  // write-back would then change the file.
  const latin1 = Buffer.from([0x63, 0x61, 0x66, 0xe9, 0x0a]);
  assert.notEqual(Buffer.from(latin1.toString('utf8'), 'utf8').length, latin1.length);
  stubFetch(() => ({ status: 200, body: { type: 'file', encoding: 'base64', size: latin1.length, content: b64(latin1), sha: 's' } }));
  assert.deepEqual(await gitea.getRepoTextFile(FILE), { kind: 'unusable', reason: 'content is not valid UTF-8' });
  // A truncated multi-byte sequence too.
  const cut = Buffer.from('ok ☕', 'utf8').subarray(0, 5);
  stubFetch(() => ({ status: 200, body: { type: 'file', encoding: 'base64', size: cut.length, content: b64(cut), sha: 's' } }));
  assert.equal((await gitea.getRepoTextFile(FILE)).kind, 'unusable');
});

test('getRepoTextFile: directories, symlinks, submodules, uninlined and oversized blobs are unusable; 404 is absent', async () => {
  const cases: Array<[unknown, RegExp]> = [
    [[{ type: 'file', name: 'x' }], /directory/],
    [{ type: 'symlink', encoding: 'base64', content: b64('../x'), sha: 's', size: 4 }, /symlink/],
    [{ type: 'submodule', sha: 's', size: 0 }, /submodule/],
    [{ type: 'file', encoding: null, content: null, sha: 's', size: 10 }, /no inline content/],
    [{ type: 'file', encoding: 'base64', content: b64('x'), sha: 's', size: 5000 }, /larger than 1000 bytes/],
    // size field lying / missing: caught from the payload itself.
    [{ type: 'file', encoding: 'base64', content: b64('x'.repeat(5000)), sha: 's', size: 1 }, /larger than 1000 bytes/],
    [{ type: 'file', encoding: 'base64', content: b64('x'.repeat(1001)), sha: 's' }, /larger than 1000 bytes/],
    ['weird', /unexpected response/],
  ];
  for (const [body, re] of cases) {
    stubFetch(() => ({ status: 200, body }));
    const r = await gitea.getRepoTextFile(FILE);
    assert.equal(r.kind, 'unusable', JSON.stringify(body).slice(0, 80));
    assert.match((r as { reason: string }).reason, re);
  }
  stubFetch(() => ({ status: 404, body: { message: 'not found' } }));
  assert.deepEqual(await gitea.getRepoTextFile(FILE), { kind: 'absent' });
  stubFetch(() => ({ status: 502, body: { message: 'bad gateway' } }));
  await assert.rejects(gitea.getRepoTextFile(FILE), /502/);
});

test('getRepoTextFile: the caller\'s abort signal reaches fetch (a hung Gitea cannot hang the caller)', async () => {
  (globalThis as any).fetch = (_url: string, init: RequestInit = {}) => new Promise((_resolve, reject) => {
    init.signal!.addEventListener('abort', () => reject(init.signal!.reason));
  });
  const started = Date.now();
  // AbortSignal.timeout's timer is unref'd; hold the event loop open ourselves.
  const keepAlive = setTimeout(() => {}, 5000);
  try {
    await assert.rejects(gitea.getRepoTextFile({ ...FILE, signal: AbortSignal.timeout(50) }));
  } finally {
    clearTimeout(keepAlive);
  }
  assert.ok(Date.now() - started < 2000);
});
