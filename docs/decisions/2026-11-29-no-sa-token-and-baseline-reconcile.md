# Project pods mount no ServiceAccount token; the namespace baseline is reconciled

**Date:** 2026-11-29 · **Status:** accepted

## Context

Until the production cluster started enforcing RBAC, three gaps in how the
portal contains a project went unnoticed. They share one cause: containment was
applied when a project was created and never revisited.

1. Every project pod (the app Deployment, and the per-project Postgres and
   Garage StatefulSets) mounted the namespace's default ServiceAccount token.
   Project workloads never call the Kubernetes API.
2. A live project's generated manifests are only rewritten when its
   capabilities change or a capability is re-enabled, so a change to the
   generators does not reach existing projects.
3. `applyNamespaceBaseline` is create-or-ignore and runs once, at provisioning.
   A namespace sealed before a baseline object existed never gets it: in
   production three of four projects had no `cv-tenant-ingress-baseline`.

## Decision

### No token

The three generators emit `automountServiceAccountToken: false` as the first key
of the pod spec, and the project template baked into the image
(`community-center/k8s/deployment.yaml`) carries the same field in the same
place. The line lives in one constant (`services/pod-sa-token.ts`) so the
generators, the backfill and the tests agree on it.

### Existing projects: an insertion, not a regeneration

A startup backfill (`services/sa-token-backfill.ts`) adds the line to each
existing project's `k8s/deployment.yaml`, `k8s/postgres.yaml` and
`k8s/garage.yaml`.

- It **inserts one line** and changes nothing else. A project's manifests carry
  the image tag its Build workflow pinned and whatever the owner tuned;
  regenerating them would mean carrying all of that forward correctly, while an
  insertion cannot disturb it. Removing the inserted line gives back the
  original bytes, and for an unedited file the result is exactly what the
  current generator writes.
- It **refuses rather than guesses**. The edit is not a YAML parser: it accepts
  only the block layout the generators emit and the workload name they use. A
  file that was restructured, a second workload of the same kind, or a pod spec
  that sets the field to something other than `false` is logged and left for a
  human.
- **One commit per project**, carrying `[skip ci]`, the template's existing
  convention (the image-pin commit uses it). The Build and Scan workflows do
  not run, so a platform-wide rollout builds no images and the pinned tag does
  not move. ArgoCD does sync the commit and the pods are replaced once, which is
  the purpose of the change; commits are spaced out
  (`CV_SA_TOKEN_BACKFILL_SPACING_MS`, default 5 s) so projects do not all
  restart in the same instant.
- A project whose head-of-main build is still running is **deferred**: the pin
  endpoint only pins the head of main, so moving the head under a running build
  would strand that build's image. If the portal cannot tell (Gitea error or
  timeout) the project is deferred too. Deferred and failed projects are retried
  on the backfill's own timer; once every project is done the backfill stops
  running. Skipped files are not retried.
- **A Postgres or Garage manifest on a non-current image is skipped.** The
  chart's `cv-projects-postgres-bounds` / `cv-projects-garage-bounds` admission
  policies require the StatefulSet image to equal the platform's current pin on
  every update the projects ArgoCD makes, and a project keeps the image it was
  enabled with until its owner refreshes the capability. Editing such a file's
  pod template would make ArgoCD's update fail admission: the Application would
  sit in a failed sync and the pod would keep its token while the backfill
  reported success. The backfill therefore leaves `k8s/postgres.yaml` /
  `k8s/garage.yaml` alone unless its `image:` is exactly the portal's
  `CV_POSTGRES_IMAGE` / `CV_GARAGE_IMAGE`, logs why, and still migrates that
  project's `k8s/deployment.yaml`. Refreshing the capability from the portal
  rewrites the manifest from the current generator, field included.
- **Only editable UTF-8 text is touched.** A directory, symlink or submodule at
  one of the paths, a file over 256 KB, or content that would not survive a
  decode and re-encode unchanged (for example a Latin-1 byte) is skipped.

### The backfill reads tenant-controlled files inside the portal

A project owner can push anything to `main`, the backfill runs at every portal
start, and every project Ingress authenticates through the portal. A file that
is expensive to process is therefore a way for one tenant to take every site
down. The edit is written for that:

- files over 256 KB and lines over 1000 characters are refused before parsing;
- the code that reads the file uses anchored prefix checks, `indexOf` and
  `trim`, with no backtracking-prone regular expression; a test feeds it 1 MB
  pathological lines and fails if any takes more than 300 ms;
- every Gitea request the backfill makes has a 20 s timeout, and the backfill
  and the baseline reconcile run under separate guards, so a hung Gitea cannot
  hold up the reconcile.

It also refuses any file where it cannot be certain the indentation scan saw
the whole pod spec: a quoted value that continues on the next line, a YAML
merge key in the pod spec, a `template:` that is not directly under the
top-level `spec:`, or the field's name appearing anywhere it did not expect.

### The baseline is reconciled

`services/baseline-reconcile.ts` runs at portal startup and then every
`CV_BASELINE_RECONCILE_INTERVAL_MS` (default 30 minutes, `0` disables the
timer). For every project that has a namespace it:

- adds missing tenant / Pod Security labels and raises a Pod Security level that
  is weaker than the baseline's (a stricter one is kept);
- creates whichever of the two NetworkPolicies, the ResourceQuota and the
  LimitRange are missing.

It never deletes, never creates a namespace, and never modifies an object that
exists.

### Which namespaces the reconcile acts on

A namespace having the same name as a project slug is not enough. A `failed`
project may never have had a namespace, and an operator could later create an
unrelated one with that name, which the sweep would then label as a tenant and
lock down. A project is reconciled only when

1. its row is `ready`, and
2. the live namespace carries `corpo-valley.com/tenant: "true"`, the label
   provisioning stamps.

The label is already the platform's definition of a project namespace: the
chart's `cv-platform-portal-write-bounds` admission policy refuses every write
the portal ServiceAccount makes in a namespace without it, including the write
that would add the label. A fallback for namespaces that predate the label
(adopt when a projects ArgoCD Application deploys into the namespace) was
built and tested against a real cluster, where that policy denied all of it,
so it was removed. An unlabelled namespace is logged once, with the
`kubectl label` command an operator can run after checking it is the
project's, and left alone. All four production project namespaces carried the
label when this was written, so nothing needs adopting there.

### This release turns on default-deny ingress where it was missing

The first start creates `cv-tenant-ingress-baseline` in every existing project
namespace that lacks it (three of four in production at the time of writing).
From that moment pods in those namespaces accept traffic only from:

- the ingress controller's namespace (`CV_INGRESS_NAMESPACE`, default `ingress`),
- the MCP gateway's namespace (`CV_MCP_GATEWAY_NAMESPACE`, default `cv-portal`),
- pods in the same namespace,
- the node CIDR (`CV_NODE_CIDR`), which is what lets kubelet probes through.

If `CV_INGRESS_NAMESPACE` or `CV_NODE_CIDR` is wrong for the cluster, those
projects lose their site or fail their probes as soon as the policy exists.
Check both against a project that already has the policy before deploying.

### NetworkPolicy drift is reported, not corrected

An existing baseline NetworkPolicy whose spec differs from what the portal would
create today is logged (once, until it matches again) and left as it is.

A NetworkPolicy is an allow-list. Overwriting one with the current baseline can
close a hole, but it can equally re-open traffic that an operator deliberately
closed for one project, or cut traffic an operator deliberately allowed, and the
portal has no way to tell a deliberate edit from stale state. It would also turn
a change to the CIDR settings into a silent rewrite of every tenant's policies
at the next restart. Creating what is missing is always safe; rewriting is a
decision an operator should make with the difference in front of them, which the
log line gives them.

ResourceQuota and LimitRange *values* are likewise left to the admin resource
reconcile (`reconcileTenantResources`), which is the existing place that
corrects them.

If automatic correction is wanted later, the safe form is to stamp each policy
with a hash of the spec the portal wrote and correct only policies whose live
spec still matches that hash (untouched by hand, but out of date).

## Consequences

- **RBAC.** The reconcile uses `get` and `patch` on namespaces, `get` and
  `create` on networkpolicies, and `create` on resourcequotas and limitranges.
  The chart already grants all of these to the portal ServiceAccount
  (`cv-projects-namespace-provisioner`, `cv-projects-reader`). The quota and limit range are created blind
  (a 409 means "present") because the chart grants no `get` on them. Not correcting
  drift is what keeps `update` / `patch` / `delete` on NetworkPolicies out of
  the portal's role.
- A deleted baseline object comes back within one sweep interval, not at once.
  `CV_BASELINE_RECONCILE_INTERVAL_MS=0` turns the timer off and leaves only the
  run at startup; the backfill's retry of unfinished projects does not depend
  on that timer.
- The first start of this release restarts every existing project's pods once
  (single-replica Postgres and Garage included).
- The Gitea copy of the project template is admin-owned after the first seed.
  It picks up the field when an admin resets the template; until then new
  projects are still correct, because provisioning regenerates
  `k8s/deployment.yaml` from the generator.
- An admission policy that **requires** the field is a separate, later step: it
  must wait until this backfill has run on every installation and the skipped
  files in its log have been dealt with.
