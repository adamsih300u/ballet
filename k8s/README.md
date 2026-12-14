# Ballet coordinator on Kubernetes

Deploys the `ballet serve` coordinator to the cluster. Workers are **not** run
on K8s; point real worker machines at the exposed coordinator instead.

## What gets created (namespace `ballet`)

| File              | Resource                                                        |
|-------------------|-----------------------------------------------------------------|
| `namespace.yaml`  | `ballet` namespace                                              |
| `pvc.yaml`        | `ballet-state` PVC (1Gi, default StorageClass / Longhorn)       |
| `deployment.yaml` | `ballet-coordinator` (1 replica, pinned to amd64 nodes)         |
| `service.yaml`    | `ballet` ClusterIP on 8099                                      |
| `httpproxy.yaml`  | Contour HTTPProxy `ballet.pilbeams.net` (TLS via `tls/pilbeams`)|

The published image `ghcr.io/adamsih300u/ballet:latest` is **amd64-only**, so
the Deployment carries `nodeSelector: kubernetes.io/arch: amd64`. Publish a
multi-arch image to let it schedule on the arm64 nodes.

## Secret (not in git)

Tokens live in a Secret created imperatively so they never touch the repo:

```sh
kubectl -n ballet create secret generic ballet-secrets \
  --from-literal=BALLET_ADMIN_TOKEN="$(openssl rand -hex 24)" \
  --from-literal=BALLET_TOKEN="$(openssl rand -hex 24)"
```

- `BALLET_ADMIN_TOKEN` — password for the dashboard / `/api/*` (HTTP Basic, any username).
- `BALLET_TOKEN` — shared secret workers send as `X-Ballet-Token` on `/claim` and `/report`.

## Apply

```sh
kubectl apply -f k8s/namespace.yaml
# create the Secret (above) before the Deployment
kubectl apply -f k8s/pvc.yaml -f k8s/deployment.yaml -f k8s/service.yaml -f k8s/httpproxy.yaml
kubectl -n ballet rollout status deploy/ballet-coordinator
```

## Operate

```sh
# live progress
kubectl -n ballet logs -f deploy/ballet-coordinator

# rotate tokens: recreate the secret, then restart
kubectl -n ballet rollout restart deploy/ballet-coordinator

# roll to a freshly pushed image (tag is mutable, pull policy Always)
kubectl -n ballet rollout restart deploy/ballet-coordinator
```

TLS is terminated at Contour/Envoy; the coordinator speaks plain HTTP behind it.
The admin Basic Auth is the inner lock on an exposed dashboard.
