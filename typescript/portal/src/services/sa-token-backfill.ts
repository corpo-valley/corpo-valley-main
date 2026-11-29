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
// Conservative by design. A file is logged and left alone (never regenerated
// from here) when:
//   - it does not have the generator's layout, or sets the field to anything
//     but `false` (pod-sa-token.ts);
//   - it is not an editable UTF-8 text file: a directory, symlink or submodule
//     at the path, a file above the size cap, or bytes that would not survive a
//     decode / re-encode round trip (gitea.ts getRepoTextFile);
//   - it is a Postgres / Garage manifest whose `image:` is not the platform's
//     CURRENT capability image. The chart's cv-projects-postgres-bounds /
//     cv-projects-garage-bounds admission policies require the current image on
//     every UPDATE the projects ArgoCD makes, and a project keeps the image it
//     was enabled with until its owner refreshes the capability. Changing such
//     a file's pod template would make ArgoCD's update fail admission: the
//     Application would sit in a failed sync and the pod would keep its token
//     while this backfill reported success. Those projects need the capability
//     refreshed (which rewrites the manifest from the current generator, field
//     included); their k8s/deployment.yaml is still migrated here.
// A skipped file is a standing condition, not a failure: it does not keep the
// backfill marked incomplete.
//
// The files are tenant-controlled input read inside the portal process; see the
// HOSTILE INPUT note in pod-sa-token.ts. Every Gitea call made here carries a
// timeout so a hung Gitea cannot stall the sweep.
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
  giteaEnabled, getRepoTextFile, RepoTextFile, updateRepoFiles, getBranchHead, getCommitStatus,
} from './gitea';
import { POSTGRES_IMAGE, GARAGE_IMAGE } from './platform-config';
import {
  ensureNoServiceAccountToken, manifestImages, WorkloadKind, MAX_MANIFEST_BYTES,
} from './pod-sa-token';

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

// Upper bound on any single Gitea request made by the backfill.
const GITEA_TIMEOUT_MS = 20_000;
const timeout = () => AbortSignal.timeout(GITEA_TIMEOUT_MS);

const LOG = '[sa-token-backfill]';

export interface SaTokenBackfillDeps {
  giteaEnabled(): boolean;
  listProjects(): Promise<Array<Pick<Project, 'slug' | 'status' | 'gitea_repo'>>>;
  // The file at a path on main, classified (see gitea.ts getRepoTextFile).
  getFile(opts: { owner: string; repo: string; path: string }): Promise<RepoTextFile>;
  // The images the platform currently pins for the capability StatefulSets.
  capabilityImages(): { postgres: string; garage: string };
  updateFiles(opts: {
    owner: string; repo: string; message: string;
    files: Array<{ path: string; content: string; sha: string }>;
  }): Promise<void>;
  // True when a build for the current head of main has not finished. Throws
  // when that cannot be determined (the caller then defers the project).
  buildInFlight(opts: { owner: string; repo: string }): Promise<boolean>;
  sleep(ms: number): Promise<void>;
  log(message: string): void;
  warn(message: string): void;
  error(message: string): void;
}

async function buildInFlight(opts: { owner: string; repo: string }): Promise<boolean> {
  const head = await getBranchHead({ ...opts, branch: 'main', signal: timeout() });
  if (!head?.sha) return false;
  const status = await getCommitStatus({ ...opts, sha: head.sha, signal: timeout() });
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
  getFile: (o) => getRepoTextFile({ ...o, maxBytes: MAX_MANIFEST_BYTES, signal: timeout() }),
  capabilityImages: () => ({ postgres: POSTGRES_IMAGE, garage: GARAGE_IMAGE }),
  updateFiles: (o) => updateRepoFiles({ ...o, signal: timeout() }),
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
  // Individual files left alone (not in the generated shape, not editable
  // text, or a capability manifest on a non-current image). Not retried.
  skippedFiles: number;
  // Projects put off to the next sweep (a build is running).
  deferred: number;
  // Projects that failed (Gitea error); retried on the next sweep.
  errors: number;
}

// True when a later run could still make progress. Skipped files do not count:
// nothing about them changes by trying again.
export function saTokenBackfillIncomplete(r: SaTokenBackfillResult): boolean {
  return r.deferred > 0 || r.errors > 0;
}

interface WorkloadFile {
  path: string;
  kind: WorkloadKind;
  name: string;
  // Set for the capability StatefulSets: the one image the admission policy
  // accepts on an update.
  requiredImage?: string;
}

function workloadFiles(slug: string, images: { postgres: string; garage: string }): WorkloadFile[] {
  return [
    { path: 'k8s/deployment.yaml', kind: 'Deployment', name: slug },
    { path: 'k8s/postgres.yaml', kind: 'StatefulSet', name: 'postgres', requiredImage: images.postgres },
    { path: 'k8s/garage.yaml', kind: 'StatefulSet', name: 'garage', requiredImage: images.garage },
  ];
}

// Why a capability manifest must not be touched, or null when it may be.
export function capabilityImageBlocker(content: string, requiredImage: string): string | null {
  const images = manifestImages(content);
  if (images.length === 0) return 'no readable image: line';
  const other = images.find((i) => i !== requiredImage);
  if (other === undefined) return null;
  return `image ${JSON.stringify(other.slice(0, 120))} is not the platform's current ${JSON.stringify(requiredImage)}, ` +
    `so the admission policy would refuse ArgoCD's update of it`;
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
      for (const f of workloadFiles(project.slug, deps.capabilityImages())) {
        // Throws on a Gitea error; an absent file is a capability that is off.
        const file = await deps.getFile({ owner, repo, path: f.path });
        if (file.kind === 'absent') continue;
        const skip = (reason: string, advice: string) => {
          result.skippedFiles++;
          deps.warn(`${project.slug}: left ${f.path} unchanged (${reason}); ${advice}`);
        };
        const byHand = 'add "automountServiceAccountToken: false" to its pod spec by hand';
        if (file.kind === 'unusable') { skip(file.reason, byHand); continue; }
        const edit = ensureNoServiceAccountToken(file.content, { kind: f.kind, name: f.name });
        if (edit.status === 'skipped') { skip(edit.reason, byHand); continue; }
        if (edit.status === 'already') continue;
        if (f.requiredImage !== undefined) {
          const blocker = capabilityImageBlocker(file.content, f.requiredImage);
          if (blocker) {
            skip(blocker, 'refresh the capability from the portal to move it to the current image and gain the field');
            continue;
          }
        }
        changes.push({ path: f.path, content: edit.content, sha: file.sha });
      }
      if (changes.length === 0) { result.unchanged++; continue; }

      // Unknown counts as "running": committing under a live build would
      // strand its pin, while waiting one sweep costs nothing.
      let building: boolean;
      try {
        building = await deps.buildInFlight({ owner, repo });
      } catch (err: any) {
        result.deferred++;
        deps.warn(`${project.slug}: could not tell whether a build is running (${err?.message}); will retry on the next sweep`);
        continue;
      }
      if (building) {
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
