// Reconcile of the per-project containment baseline.
//
// applyNamespaceBaseline (k8s.ts) seals a namespace when its project is
// provisioned, with create-or-ignore. That is write-once: a namespace sealed
// before a baseline object existed (cv-tenant-ingress-baseline was added after
// the first projects were created) never gets it, and an object deleted later
// never comes back. This sweep makes the baseline a reconciled property: on
// portal startup and then periodically (index.ts), every existing project
// namespace is brought up to the full current baseline.
//
// What it does, per project namespace:
//   - Namespace labels: adds the tenant / Pod Security labels that are missing,
//     and raises a Pod Security level that is WEAKER than the baseline's. A
//     level an operator set stricter than the baseline is left alone.
//   - NetworkPolicies, ResourceQuota, LimitRange: creates the ones that are
//     missing.
//   - An existing NetworkPolicy whose spec differs from what the portal would
//     create today is REPORTED (one warning per policy until it matches again)
//     and not rewritten. See docs/decisions/2026-11-29-no-sa-token-and-baseline-reconcile.md
//     for why: a NetworkPolicy is an allow-list, so "resetting" one can as easily
//     re-open traffic an operator closed for one project as close a hole, and
//     the portal cannot tell a deliberate edit from stale state. Budgets
//     (ResourceQuota / LimitRange values) likewise stay with the admin
//     reconcile in routes/admin.ts, which is the place that corrects them.
//
// It never deletes anything, never creates a namespace, and never touches an
// object it did not find missing.
//
// Which namespaces it will act on. A namespace merely having the same name as a
// project slug is NOT enough: a `failed` project may never have had one, and an
// operator could later create an unrelated namespace with that name, which this
// sweep would then lock down. So a project is reconciled only when
//   1. its row is `ready`, and
//   2. the live namespace is recognisably that project's: it carries the tenant
//      label provisioning stamps (`corpo-valley.com/tenant: "true"`), OR — for a
//      namespace that predates the label — the projects ArgoCD has an
//      Application named after the slug, in the projects AppProject, deploying
//      into that namespace.
// Anything else is reported once and left alone.
//
// RBAC it needs (all already granted to the portal ServiceAccount by the chart):
// namespaces get+patch; networkpolicies get+create; resourcequotas create;
// limitranges create; applications.argoproj.io get in the projects ArgoCD
// namespace. No update/patch/delete on the baseline objects. The quota and the
// limit range are POSTed blind (409 = present) rather than read first, because
// the chart does not grant `get` on them.
//
// Failure behaviour: when the API server cannot be reached or is shedding load
// (network error, timeout, 429, 5xx) the sweep stops at once and reports
// `aborted`; the next sweep tries again. A 403 or other per-object error is
// logged and the sweep moves on.

import type { Project } from './projects';
import { listAllProjects } from './projects';
import {
  k8sEnabled, K8sApiError, TENANT_NS_LABELS, TenantBaselineObject,
  tenantBaselineObjects, k8sGetOrNull, k8sCreateIfAbsent, k8sPatchNamespaceLabels,
} from './k8s';

const LOG = '[baseline-reconcile]';

export interface BaselineReconcileDeps {
  k8sEnabled(): boolean;
  listProjects(): Promise<Array<Pick<Project, 'slug' | 'status'>>>;
  desiredLabels(): Record<string, string>;
  // Where the projects ArgoCD keeps its Applications, and their AppProject.
  argoNamespace(): string;
  argoProject(): string;
  desiredObjects(slug: string): Promise<TenantBaselineObject[]>;
  // GET an API path; null on 404.
  get(path: string): Promise<any | null>;
  // POST to a collection; 'exists' on 409.
  create(collection: string, body: unknown): Promise<'created' | 'exists'>;
  patchNamespaceLabels(name: string, labels: Record<string, string>): Promise<void>;
  log(message: string): void;
  warn(message: string): void;
  error(message: string): void;
}

export const defaultBaselineReconcileDeps: BaselineReconcileDeps = {
  k8sEnabled,
  listProjects: listAllProjects,
  desiredLabels: () => TENANT_NS_LABELS,
  argoNamespace: () => process.env.CV_PROJECTS_ARGOCD_NAMESPACE || 'cv-projects-argocd',
  argoProject: () => process.env.CV_PROJECTS_APPPROJECT || 'projects',
  desiredObjects: tenantBaselineObjects,
  get: k8sGetOrNull,
  create: k8sCreateIfAbsent,
  patchNamespaceLabels: k8sPatchNamespaceLabels,
  log: (m) => console.log(`${LOG} ${m}`),
  warn: (m) => console.warn(`${LOG} ${m}`),
  error: (m) => console.error(`${LOG} ${m}`),
};

export interface BaselineReconcileResult {
  // Project namespaces inspected.
  namespaces: number;
  // "<namespace>/<kind>/<name>" for every object created this sweep.
  created: string[];
  // "<namespace>: key=value" for every label set this sweep.
  labelled: string[];
  // "<namespace>/<name>" for every NetworkPolicy that differs from the baseline.
  drifted: string[];
  // How many of those were reported for the first time this sweep.
  newlyDrifted: number;
  // Namespaces named like a project but not recognisably the project's.
  unrecognised: string[];
  // Per-object failures (403 and the like).
  errors: number;
  // The API server was unreachable and the sweep stopped early.
  aborted: boolean;
}

const PSA_PREFIX = 'pod-security.kubernetes.io/';
const PSA_RANK: Record<string, number> = { privileged: 0, baseline: 1, restricted: 2 };

// The label changes a namespace needs. Pod Security levels only ever move UP:
// a missing, unknown or weaker level becomes the baseline's; an equal or
// stricter one is kept. Any other label is set when it is missing or different.
export function namespaceLabelPatch(
  live: Record<string, string> | undefined, desired: Record<string, string>,
): Record<string, string> {
  const patch: Record<string, string> = {};
  for (const [key, want] of Object.entries(desired)) {
    const have = live?.[key];
    if (have === want) continue;
    if (key.startsWith(PSA_PREFIX) && !key.endsWith('-version') && have !== undefined) {
      const haveRank = PSA_RANK[have];
      const wantRank = PSA_RANK[want];
      if (haveRank !== undefined && wantRank !== undefined && haveRank >= wantRank) continue;
    }
    patch[key] = want;
  }
  return patch;
}

// Order-insensitive-for-keys, order-sensitive-for-arrays JSON form, used to
// compare a live spec with the desired one.
function canonical(value: unknown): string {
  if (Array.isArray(value)) return `[${value.map(canonical).join(',')}]`;
  if (value && typeof value === 'object') {
    const o = value as Record<string, unknown>;
    return `{${Object.keys(o).filter((k) => o[k] !== undefined).sort()
      .map((k) => `${JSON.stringify(k)}:${canonical(o[k])}`).join(',')}}`;
  }
  return JSON.stringify(value);
}

export function sameSpec(live: unknown, desired: unknown): boolean {
  return canonical(live) === canonical(desired);
}

// The API server is not answering, or is asking us to back off (as opposed to
// answering "no").
function apiUnavailable(err: unknown): boolean {
  if (!(err instanceof K8sApiError)) return true; // socket error / timeout
  return err.status === 0 || err.status === 429 || err.status >= 500;
}

export const TENANT_LABEL = 'corpo-valley.com/tenant';

// Policies already reported as drifted, so a standing difference is logged
// once per process rather than on every sweep. Cleared when the policy matches.
const reportedDrift = new Set<string>();
// Namespaces already reported missing / unrecognised.
const reportedMissing = new Set<string>();
const reportedUnrecognised = new Set<string>();

export function resetBaselineReconcileMemory(): void {
  reportedDrift.clear();
  reportedMissing.clear();
  reportedUnrecognised.clear();
}

export async function reconcileNamespaceBaselines(
  deps: BaselineReconcileDeps = defaultBaselineReconcileDeps,
): Promise<BaselineReconcileResult> {
  const result: BaselineReconcileResult = {
    namespaces: 0, created: [], labelled: [], drifted: [], newlyDrifted: 0, unrecognised: [],
    errors: 0, aborted: false,
  };
  if (!deps.k8sEnabled()) return result;
  const projects = await deps.listProjects();

  // Returns false when the sweep must stop.
  const failed = (what: string, err: any): boolean => {
    if (apiUnavailable(err)) {
      result.aborted = true;
      deps.error(`Kubernetes API unavailable (${what}: ${err?.message}); stopping this sweep, will retry on the next one`);
      return false;
    }
    result.errors++;
    deps.error(`${what} failed: ${err?.message}`);
    return true;
  };

  for (const project of projects) {
    // Only fully provisioned projects. provisionProject seals the namespace
    // itself (do not race it), and a `failed` project may own no namespace.
    if (project.status !== 'ready') continue;
    const slug = project.slug;
    const nsPath = `/api/v1/namespaces/${encodeURIComponent(slug)}`;

    let ns: any;
    try {
      ns = await deps.get(nsPath);
    } catch (err) {
      if (!failed(`${slug}: get namespace`, err)) return result;
      continue;
    }
    if (!ns) {
      // No namespace (never sealed, or torn down). Creating one here would
      // resurrect a half-deleted project, so only say so.
      if (!reportedMissing.has(slug)) {
        reportedMissing.add(slug);
        deps.warn(`${slug}: project has no namespace; nothing to reconcile`);
      }
      continue;
    }
    reportedMissing.delete(slug);
    if (ns.metadata?.deletionTimestamp) continue; // being deleted

    // Is this namespace the project's? (See the header.)
    if (ns.metadata?.labels?.[TENANT_LABEL] !== 'true') {
      let app: any;
      try {
        app = await deps.get(`/apis/argoproj.io/v1alpha1/namespaces/${encodeURIComponent(deps.argoNamespace())}/applications/${encodeURIComponent(slug)}`);
      } catch (err) {
        if (!failed(`${slug}: get ArgoCD Application`, err)) return result;
        continue;
      }
      const adopted = !!app && app.spec?.destination?.namespace === slug && app.spec?.project === deps.argoProject();
      if (!adopted) {
        result.unrecognised.push(slug);
        if (!reportedUnrecognised.has(slug)) {
          reportedUnrecognised.add(slug);
          deps.warn(`${slug}: a namespace with this project's name exists but has no ${TENANT_LABEL}=true label and no ` +
            `projects ArgoCD Application deploys into it; not treating it as the project's namespace`);
        }
        continue;
      }
      deps.log(`${slug}: namespace predates the ${TENANT_LABEL} label; adopting it (its ArgoCD Application deploys into it)`);
    }
    reportedUnrecognised.delete(slug);
    result.namespaces++;

    const labelPatch = namespaceLabelPatch(ns.metadata?.labels, deps.desiredLabels());
    if (Object.keys(labelPatch).length > 0) {
      try {
        await deps.patchNamespaceLabels(slug, labelPatch);
        for (const [k, v] of Object.entries(labelPatch)) result.labelled.push(`${slug}: ${k}=${v}`);
      } catch (err) {
        if (!failed(`${slug}: patch namespace labels`, err)) return result;
      }
    }

    let objects: TenantBaselineObject[];
    try {
      objects = await deps.desiredObjects(slug);
    } catch (err: any) {
      result.errors++;
      deps.error(`${slug}: could not build the baseline objects: ${err?.message}`);
      continue;
    }
    for (const obj of objects) {
      const id = `${slug}/${obj.kind}/${obj.name}`;
      try {
        if (obj.kind === 'NetworkPolicy') {
          const live = await deps.get(`${obj.collection}/${encodeURIComponent(obj.name)}`);
          if (live) {
            const key = `${slug}/${obj.name}`;
            if (sameSpec(live.spec, obj.body.spec)) {
              reportedDrift.delete(key);
            } else {
              result.drifted.push(key);
              if (!reportedDrift.has(key)) {
                reportedDrift.add(key);
                result.newlyDrifted++;
                deps.warn(`${key}: NetworkPolicy differs from the current baseline and was left as it is ` +
                  `(the reconcile only creates missing objects). Review it with kubectl if the difference is not intended.`);
              }
            }
            continue;
          }
        }
        // Missing NetworkPolicy, or a quota / limit range (which need no read:
        // the create itself reports whether the object was already there).
        if (await deps.create(obj.collection, obj.body) === 'created') {
          result.created.push(id);
          deps.log(`${id}: was missing, created`);
        }
      } catch (err) {
        if (!failed(id, err)) return result;
      }
    }
  }
  return result;
}
