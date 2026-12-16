# Let's Encrypt wildcard TLS

This GitOps configuration requests one production Let's Encrypt certificate for `*.hattmo.com` and `hattmo.com`. cert-manager writes it to `default/hattmo-wildcard-tls`; both the public and private Envoy Gateways use that Secret. cert-manager renews it automatically. `*.hattmo.com` covers one subdomain label, not nested subdomains. DNS for each service must resolve to the desired gateway and the service needs an HTTPRoute and backend.

Argo CD tracks `main` with automatic sync, pruning and self-heal. **Merging this configuration changes both Gateways immediately**, without waiting for the new certificate. The existing private HTTPS listener can fail until all prerequisites are met and issuance completes. The old `selfsigned-cert` resource is removed. Public HTTPS is added without automatically attaching existing private routes. The public HTTPS listener only accepts routes from the `default` namespace; change `allowedRoutes` deliberately if public routes are needed from other namespaces.

## Prerequisites

- Confirm that the publicly authoritative `hattmo.com` zone is managed by Google Cloud DNS in GCP project `hattmo`. Google Domains nameserver names alone do not prove that. DNS-01 must be able to update the public authoritative zone; if not, configure the actual provider or a delegated challenge zone.
- Enable the Cloud DNS, IAM Service Account Credentials (`iamcredentials.googleapis.com`), and STS (`sts.googleapis.com`) APIs in GCP project `hattmo` (project number `475650832776`).
- Configure Workload Identity Federation pool `k0s-pool` and OIDC provider `k0s-provider` with the k0s cluster's OIDC issuer and JWKS.
- Grant `dns01-solver@hattmo.iam.gserviceaccount.com` Cloud DNS permissions (`roles/dns.admin` or a least-privilege custom role) and bind `roles/iam.workloadIdentityUser` to `principal://iam.googleapis.com/projects/475650832776/locations/global/workloadIdentityPools/k0s-pool/subject/system:serviceaccount:cert-manager:cert-manager`.
- cert-manager mounts a projected ServiceAccount token at `/var/run/secrets/gcp-wif/token` and reads non-secret WIF config from `ConfigMap/cert-manager/cert-manager-gcp-wif-config` via `GOOGLE_APPLICATION_CREDENTIALS`—no static GCP service account keys are stored in the cluster.
- On a freshly built cluster, ESO and cert-manager CRDs must be installed before their custom resources can sync. A cold-cluster bootstrap has not been verified.

## Validation after merge

1. Check the ClusterSecretStore and ExternalSecret Ready conditions; check that both ClusterIssuers are Ready, then inspect `Certificate/default/hattmo-wildcard` and its events. Do not print secrets or their data.
2. Confirm production issuance and renewal timing, then check both Gateway HTTPS listeners report Accepted, Programmed and ResolvedRefs, and test external TLS and HTTPRoute access against intended hostnames. Check actual client-facing DNS and firewall configuration.
3. Staging and production issuers are provided, but this configuration requests **production** immediately. Diagnose failures before repeated changes to avoid Let's Encrypt rate limits. Do not use a staging certificate for production.
