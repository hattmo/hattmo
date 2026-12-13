# Let's Encrypt wildcard TLS

This GitOps configuration requests one production Let's Encrypt certificate for `*.hattmo.com` and `hattmo.com`. cert-manager writes it to `default/hattmo-wildcard-tls`; both the public and private Envoy Gateways use that Secret. cert-manager renews it automatically. `*.hattmo.com` covers one subdomain label, not nested subdomains. DNS for each service must resolve to the desired gateway and the service needs an HTTPRoute and backend.

Argo CD tracks `main` with automatic sync, pruning and self-heal. **Merging this configuration changes both Gateways immediately**, without waiting for the new certificate. The existing private HTTPS listener can fail until all prerequisites are met and issuance completes. The old `selfsigned-cert` resource is removed. Public HTTPS is added without automatically attaching existing private routes. The public HTTPS listener only accepts routes from the `default` namespace; change `allowedRoutes` deliberately if public routes are needed from other namespaces.

## Prerequisites

- Confirm that the publicly authoritative `hattmo.com` zone is managed by Google Cloud DNS in GCP project `hattmo`. Google Domains nameserver names alone do not prove that. DNS-01 must be able to update the public authoritative zone; if not, configure the actual provider or a delegated challenge zone.
- Enable Cloud DNS and Secret Manager APIs. ESO's `gcp-secret-manager` ClusterSecretStore requires `external-secrets/gcpsm-secret`, key `secret-access-credentials`, to authenticate to Google Secret Manager. In project `hattmo`, `cert-manager-clouddns-key` must contain the Cloud DNS solver service account JSON; ESO copies it to `cert-manager/clouddns-dns01-solver-svc-acct`, key `key.json`. The ClusterSecretStore is restricted to `cert-manager` namespace. ClusterIssuers look for their solver Secret in the cert-manager cluster-resource namespace, normally `cert-manager`.
- Prefer workload identity federation on this self-hosted cluster where practical rather than long-lived service account keys. The checked-in store currently uses a static bootstrap credential. Protect and rotate credentials; keep keys out of Git, chat, logs, and shell history. Restrict the ESO reader to the specific secret and give the DNS solver the minimum required DNS permissions. ESO cannot fetch its own initial credential before it can authenticate.
- On a freshly built cluster, ESO and cert-manager CRDs must be installed before their custom resources can sync. A cold-cluster bootstrap has not been verified.

## Validation after merge

1. Check the ClusterSecretStore and ExternalSecret Ready conditions; check that both ClusterIssuers are Ready, then inspect `Certificate/default/hattmo-wildcard` and its events. Do not print secrets or their data.
2. Confirm production issuance and renewal timing, then check both Gateway HTTPS listeners report Accepted, Programmed and ResolvedRefs, and test external TLS and HTTPRoute access against intended hostnames. Check actual client-facing DNS and firewall configuration.
3. Staging and production issuers are provided, but this configuration requests **production** immediately. Diagnose failures before repeated changes to avoid Let's Encrypt rate limits. Do not use a staging certificate for production.
