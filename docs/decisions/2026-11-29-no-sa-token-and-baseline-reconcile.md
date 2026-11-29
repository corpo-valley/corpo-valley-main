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
  would strand that build's image. Deferred and failed projects are retried on
  the periodic sweep; once every project is done the backfill stops running.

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
  (`cv-projects-namespace-provisioner`, `cv-projects-reader`). Not correcting
  drift is what keeps `update` / `patch` / `delete` on NetworkPolicies out of
  the portal's role.
- A deleted baseline object comes back within one sweep interval, not at once.
- The first start of this release restarts every existing project's pods once
  (single-replica Postgres and Garage included).
- The Gitea copy of the project template is admin-owned after the first seed.
  It picks up the field when an admin resets the template; until then new
  projects are still correct, because provisioning regenerates
  `k8s/deployment.yaml` from the generator.
- An admission policy that **requires** the field is a separate, later step: it
  must wait until this backfill has run on every installation and the skipped
  files in its log have been dealt with.
