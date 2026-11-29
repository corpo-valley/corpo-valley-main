// Backfill for `automountServiceAccountToken: false` on project pods. Runs on
// portal startup (see index.ts); idempotent.
//
// The generators write the field for every new project and on every
// regeneration, but a live project's k8s/deployment.yaml, k8s/postgres.yaml and
// k8s/garage.yaml are only rewritten when its capabilities change or a
// capability is re-enabled. Without this, existing projects would keep mounting
// a token until their owner happened to toggle something.
//
// For each project with a Gitea repo:
//   1. read the (up to) three generated workload manifests,
//   2. add the one line to each that lacks it (pod-sa-token.ts: a pure
//      insertion, so the pinned image tag, tuned `resources:` and every other
//      byte survive),
//   3. commit the changed files together, as ONE commit carrying `[skip ci]`.
//
// Conservative by design. A file that does not have the generator's layout, or
// that sets the field to anything but `false`, is logged and left alone; it is
// never regenerated from here.
//
// What a commit costs, and how that is bounded:
//   - `[skip ci]` is the template's existing convention (the pin commit uses
//     it): the Build and Scan workflows do not run, so no image is built, no
//     runner is used and the pinned tag does not move.
//   - ArgoCD does sync it, and the pod template changed, so the project's pods
//     are replaced once: a rolling update for the app, a restart for the
//     single-replica Postgres / Garage StatefulSets. That is the point of the
//     change and cannot be avoided; one commit per project keeps it to one
//     sync, and projects are spaced out so a platform with many projects does
//     not restart them all in the same instant.
//   - A build that is still running for the head of main would have its pin
//     refused once this commit moves the head ("sha mismatch"), leaving the
//     project on its previous image until the next push. Such a project is
//     deferred to the next sweep instead.

import type { Project } from './projects';
import { listAllProjects } from './projects';
import {
  giteaEnabled, getFile, updateRepoFiles, getBranchHead, getCommitStatus,
} from './gitea';
import { ensureNoServiceAccountToken, WorkloadKind } from './pod-sa-token';

export const SA_TOKEN_BACKFILL_MESSAGE =
  'platform: stop mounting a ServiceAccount token in project pods [skip ci]';

// Pause after each commit before moving to the next project.
const SPACING_MS = (() => {
  const n = parseInt(process.env.CV_SA_TOKEN_BACKFILL_SPACING_MS || '', 10);
  return Number.isFinite(n) && n >= 0 ? n : 5000;
})();

// A status check still `pending` this long after it last moved belongs to a
// build that is not coming back (lost runner); stop deferring to it.
const PENDING_BUILD_MAX_AGE_MS = 30 * 60 * 1000;

const LOG = '[sa-token-backfill]';

export interface SaTokenBackfillDeps {
  giteaEnabled(): boolean;
  listProjects(): Promise<Array<Pick<Project, 'slug' | 'status' | 'gitea_repo'>>>;
  getFile(opts: { owner: string; repo: string; path: string }): Promise<{ content: string; sha: string } | null>;
  updateFiles(opts: {
    owner: string; repo: string; message: string;
    files: Array<{ path: string; content: string; sha: string }>;
  }): Promise<void>;
  // True when a build for the current head of main has not finished.
  buildInFlight(opts: { owner: string; repo: string }): Promise<boolean>;
  sleep(ms: number): Promise<void>;
  log(message: string): void;
  warn(message: string): void;
  error(message: string): void;
}

async function buildInFlight(opts: { owner: string; repo: string }): Promise<boolean> {
  const head = await getBranchHead({ ...opts, branch: 'main' });
  if (!head?.sha) return false;
  const status = await getCommitStatus({ ...opts, sha: head.sha });
  if (!status) return false;
  const now = Date.now();
  return status.checks.some((c) => {
    if (c.state !== 'pending') return false;
    const at = c.updated_at ? Date.parse(c.updated_at) : NaN;
    return Number.isNaN(at) || now - at < PENDING_BUILD_MAX_AGE_MS;
  });
}

export const defaultSaTokenBackfillDeps: SaTokenBackfillDeps = {
  giteaEnabled,
  listProjects: listAllProjects,
  getFile,
  updateFiles: updateRepoFiles,
  buildInFlight,
  sleep: (ms) => new Promise((r) => setTimeout(r, ms)),
  log: (m) => console.log(`${LOG} ${m}`),
  warn: (m) => console.warn(`${LOG} ${m}`),
  error: (m) => console.error(`${LOG} ${m}`),
};

export interface SaTokenBackfillResult {
  // Projects that got a commit.
  updated: number;
  // Projects with nothing to do (every present manifest already has the field).
  unchanged: number;
  // Individual files left alone because they are not in the generated shape.
  skippedFiles: number;
  // Projects put off to the next sweep (a build is running).
  deferred: number;
  // Projects that failed (Gitea error); retried on the next sweep.
  errors: number;
}

// True when a later run could still make progress.
export function saTokenBackfillIncomplete(r: SaTokenBackfillResult): boolean {
  return r.deferred > 0 || r.errors > 0;
}

function workloadFiles(slug: string): Array<{ path: string; kind: WorkloadKind; name: string }> {
  return [
    { path: 'k8s/deployment.yaml', kind: 'Deployment', name: slug },
    { path: 'k8s/postgres.yaml', kind: 'StatefulSet', name: 'postgres' },
    { path: 'k8s/garage.yaml', kind: 'StatefulSet', name: 'garage' },
  ];
}

export async function backfillNoSaToken(
  deps: SaTokenBackfillDeps = defaultSaTokenBackfillDeps,
  opts: { spacingMs?: number } = {},
): Promise<SaTokenBackfillResult> {
  const result: SaTokenBackfillResult = { updated: 0, unchanged: 0, skippedFiles: 0, deferred: 0, errors: 0 };
  if (!deps.giteaEnabled()) return result;
  const spacingMs = opts.spacingMs ?? SPACING_MS;
  const projects = await deps.listProjects();

  let committed = false;
  for (const project of projects) {
    // A project still being provisioned gets its manifests from the current
    // generators; a project without a repo has nothing to migrate.
    if (!project.gitea_repo || project.status === 'provisioning') continue;
    const [owner, repo] = project.gitea_repo.split('/');
    if (!owner || !repo) continue;
    try {
      const changes: Array<{ path: string; content: string; sha: string }> = [];
      for (const f of workloadFiles(project.slug)) {
        // getFile: null on 404 (capability off / file absent), throws otherwise.
        const file = await deps.getFile({ owner, repo, path: f.path });
        if (!file) continue;
        const edit = ensureNoServiceAccountToken(file.content, { kind: f.kind, name: f.name });
        if (edit.status === 'updated') {
          changes.push({ path: f.path, content: edit.content, sha: file.sha });
        } else if (edit.status === 'skipped') {
          result.skippedFiles++;
          deps.warn(`${project.slug}: left ${f.path} unchanged (${edit.reason}); add ` +
            `"automountServiceAccountToken: false" to its pod spec by hand`);
        }
      }
      if (changes.length === 0) { result.unchanged++; continue; }

      if (await deps.buildInFlight({ owner, repo }).catch(() => false)) {
        result.deferred++;
        deps.log(`${project.slug}: a build is running for the head of main; will retry on the next sweep`);
        continue;
      }
      // Space out the commits (each one restarts that project's pods).
      if (committed && spacingMs > 0) await deps.sleep(spacingMs);
      await deps.updateFiles({ owner, repo, message: SA_TOKEN_BACKFILL_MESSAGE, files: changes });
      committed = true;
      result.updated++;
      deps.log(`${project.slug}: updated ${changes.map((c) => c.path).join(', ')}`);
    } catch (err: any) {
      // Best-effort: one project's failure does not abort the rest. A lost
      // race (another portal replica committed first, or the owner pushed) is
      // an sha conflict here and resolves itself on the next run.
      result.errors++;
      deps.error(`${project.slug}: failed: ${err?.message}`);
    }
  }
  if (result.updated || result.skippedFiles || result.deferred || result.errors) {
    deps.log(`done: ${result.updated} project(s) updated, ${result.unchanged} already current, ` +
      `${result.skippedFiles} file(s) skipped, ${result.deferred} deferred, ${result.errors} failed`);
  }
  return result;
}
