# Moving a project's Garage from v1 to v2

This image ships Garage v2. Images up to and including `v0.16.3` ship Garage
v1 (`v0.12.0` and earlier: 1.0.1; `v0.16.3`: 1.3.1).

## What to know first

- Any v1.x volume upgrades straight to v2. No intermediate version is needed.
- Garage rewrites the metadata on the first v2 start. There is no downgrade:
  a v1 binary crash-loops on the volume afterwards
  (`Unable to decode entry of bucket_v2`). The only way back is a copy of
  `/data` taken before the upgrade.
- Bucket, access key, permissions, and objects carry over. Applications keep
  their `S3_*` settings.
- A running project keeps its image when the platform pin changes. It moves
  when the `image:` line in its `k8s/garage.yaml` changes. The portal writes
  the pinned image there whenever storage is enabled, so removing file storage
  (keeping the data volume) and adding it again also moves the project.
- Because a project member can do that from the Storage card, back up every
  project **before** the platform pin (`CV_GARAGE_IMAGE` and the
  `cv-projects-garage-bounds` policy) moves to a v2 image.

## 1. Back up every project (before the pin moves)

List the projects that have storage:

```sh
kubectl get statefulset -A -l corpo-valley.com/managed=garage
```

For each project `<slug>`:

```sh
# Stop Argo CD from restarting Garage while it is down.
kubectl -n cv-projects-argocd patch application <slug> --type merge \
  -p '{"spec":{"syncPolicy":{"automated":{"prune":true,"selfHeal":false}}}}'

kubectl -n <slug> scale statefulset garage --replicas=0
kubectl -n <slug> wait --for=delete pod/garage-0 --timeout=120s

# Helper pod on the same volume (uid/gid 1000, like Garage).
kubectl -n <slug> run garage-backup --image=alpine:3.24 --restart=Never \
  --overrides='{"spec":{"securityContext":{"runAsNonRoot":true,"runAsUser":1000,"runAsGroup":1000,"fsGroup":1000},"containers":[{"name":"garage-backup","image":"alpine:3.24","command":["sleep","3600"],"securityContext":{"allowPrivilegeEscalation":false,"capabilities":{"drop":["ALL"]}},"volumeMounts":[{"name":"data","mountPath":"/data"}]}],"volumes":[{"name":"data","persistentVolumeClaim":{"claimName":"data-garage-0"}}]}}'
kubectl -n <slug> wait --for=condition=Ready pod/garage-backup --timeout=120s

kubectl -n <slug> exec garage-backup -- tar -C /data -cf - meta blocks \
  > <slug>-garage-v1-$(date +%F).tar
tar -tf <slug>-garage-v1-*.tar | head     # must list meta/ and blocks/

kubectl -n <slug> delete pod garage-backup
kubectl -n <slug> scale statefulset garage --replicas=1
kubectl -n cv-projects-argocd patch application <slug> --type merge \
  -p '{"spec":{"syncPolicy":{"automated":{"prune":true,"selfHeal":true}}}}'
```

Keep the archive off the volume. It contains the project's access key, so
treat it as a secret.

If a project keeps writing between this backup and its upgrade, take a fresh
backup right before step 3.

## 2. Move the platform pin

Release this image, then set `tenant.capabilities.garage.image` in
corpo-valley-chart to the release tag and roll it out. New projects get v2
from this point. Existing projects keep running what they have.

## 3. Upgrade one project at a time

1. Note the object count and size: `kubectl -n <slug> exec garage-0 -- garage bucket info app`.
2. In the project's repository, change the `image:` line of `k8s/garage.yaml`
   to the pinned v2 image and commit to `main`. Leave the rest of the file and
   the sealed secret alone. Argo CD replaces the pod; the admission policy
   rejects any image other than the pin.
3. Check:

   ```sh
   kubectl -n <slug> rollout status statefulset garage
   kubectl -n <slug> logs garage-0 | grep entrypoint   # "already exists; ok." lines, then "bootstrap complete"
   kubectl -n <slug> exec garage-0 -- garage status    # Version column shows v2.x
   kubectl -n <slug> exec garage-0 -- garage bucket info app   # same object count and size as before
   ```

4. Open the project's `/files` page, download an existing file, and upload a
   new one.

Move to the next project only after these checks pass. Keep each backup until
the project has run on v2 without problems for a week.

## Rolling one project back

The policy pin now only admits the v2 image from Argo CD, so the rollback runs
with automated sync off for that project.

```sh
kubectl -n cv-projects-argocd patch application <slug> --type merge \
  -p '{"spec":{"syncPolicy":{"automated":null}}}'
kubectl -n <slug> scale statefulset garage --replicas=0
kubectl -n <slug> wait --for=delete pod/garage-0 --timeout=120s

# Start the helper pod as in step 1, then:
kubectl -n <slug> exec garage-backup -- sh -c 'cd /data && mkdir failed-v2 && mv meta blocks failed-v2/'
kubectl -n <slug> exec -i garage-backup -- tar -C /data -xf - < <slug>-garage-v1-<date>.tar
kubectl -n <slug> delete pod garage-backup

kubectl -n <slug> set image statefulset/garage garage=<the previous v1 image>
kubectl -n <slug> scale statefulset garage --replicas=1
```

Objects written after the backup are not in the restored volume; they stay in
`/data/failed-v2` and are only readable by a v2 binary. Leave automated sync
off for the project until it is ready to upgrade again. To roll the whole
platform back, revert the chart pin as well.
