---
codename: supermgmt
title: Proxmox setup through a node accepts a host whose API serves a publicly trusted certificate
type: fix
status: active
priority: P1
size: M
issue: 187
prs: [190]
related_issues: [45, 187]
depends_on: []
supersedes: []
related_specs: [proxmox-via-node]
created: 2026-12-18
updated: 2026-12-18
---

# Proxmox setup through a node accepts a host whose API serves a publicly trusted certificate

## Contexto / problema

`sm nodes setup <node> --proxmox` proves the PVE API through the relay before it records anything (spec `proxmox-via-node`). It verifies the certificate served on `127.0.0.1:8006` against the cluster root CA it read from the host, for the names `localhost`, `127.0.0.1` and the host name (`internal/app/setup_proxmox.go:224-240`).

A Proxmox host with an ACME certificate (Datacenter → ACME, the documented way to get a trusted certificate) does not serve `pve-ssl.pem` on 8006: `pveproxy` serves `/etc/pve/local/pveproxy-ssl.pem`, issued by a public CA for the host's public name. Setup then fails:

```
CAPABILITY_UNAVAILABLE: the Proxmox API certificate names none of localhost, 127.0.0.1 or devsrv; it names: devsrv01.autarqui.co
```

Seen on 2026-12-18 on two real hosts of one cluster: `devsrv` (PVE 9.1.1, Let's Encrypt `YR1`, SAN `devsrv01.autarqui.co`) and `devsrv02` (PVE 9.2.28, Let's Encrypt `YR2`, SAN `devsrv02.autarqui.co`). Every host of that cluster fails the same way, so the provider cannot be set up through any of them.

Go checks the name before the chain (`x509.Certificate.Verify`), so the error names the SANs whatever signed the certificate. Trying the leaf's own SANs against the cluster CA would still fail: a Let's Encrypt leaf does not chain to `pve-root-ca.pem`.

The failed run also left changes on the host: the instance's PVE user, roles and token are created before the TLS proof (`internal/runtimes/systemd/proxmox.go:90-116`). A re-run reuses them, so nothing is lost, but `docs/providers.md` says setup "changes nothing when a check fails", which reads as covering the proof.

## Scope

**Entra:**
- **The expected identity comes from the host, over the pinned connection.** Setup reads `/etc/pve/local/pveproxy-ssl.pem` through the same root step that reads the cluster CA (a new fixed template). When the file exists, the leaf the API serves on 8006 must be byte-identical to the file's first certificate; the peer never chooses its own name.
- **Which failures allow the fallback.** The cluster CA is tried first, exactly as today. Any certificate verification failure (wrong name or unknown authority) moves on to the system roots; a relay or handshake transport failure stops setup.
- **The fallback.** With the served leaf equal to the host's file, setup tries the leaf's DNS names in the order it lists them, at most `maxSANsShown`, skipping wildcards and anything that is not a valid host name, verifying the served chain against the system roots. The first name that verifies is recorded as `tls_server_name` and the trust as `system`. One handshake per tried name, with no credential.
- **System roots.** One pool source shared by setup and the provider resolver, loaded with `x509.SystemCertPool`. A load error is `CAPABILITY_UNAVAILABLE` naming the cause; it is never replaced by an empty pool.
- **Metadata.** `ProxmoxMeta.TLSTrust`, a typed value `cluster-ca` or `system`, written explicitly by every setup with `--proxmox`. Absent (metadata from before this change) reads as `cluster-ca`; any other value is refused at resolution. `CAPEM` is still recorded with trust `system`. The `setup_version` is unchanged: the field is additive.
- **Provider.** The relayed client verifies against the system roots when the trust is `system` and against the recorded CA otherwise. A `ca_file` in the provider block replaces both, and an empty or unreadable `ca_file` fails closed. The cached client is rebuilt when the effective trust changes.
- **Visible.** `sm nodes get` and the node view show the trust; the `node.setup` completion audit event records it next to the TLS name.
- **Errors.** When neither the cluster CA nor the system roots verify, setup fails naming the certificate's names and that neither verifies; it does not suggest `ca_file`, which a failed setup cannot use.
- **Docs.** `docs/providers.md`: the ACME case; the PVE user, roles and token are created before the TLS proof and reused by a re-run; an ACME renewal that keeps the recorded name needs nothing, one that drops it needs `sm nodes setup <node> --proxmox` again. ADR-0038 gets a dated amendment and its README row; `docs/specs/proxmox-via-node.md` item 6 and its TLS scenario point to this spec. `docs/manual-checks/proxmox-via-node.md` gets an ACME row.

**No entra:**
- A `--tls-server-name` flag for setup.
- Pinning the leaf or the intermediate at sync: both change at every ACME renewal. The leaf comparison happens only at setup.
- Rediscovering the name during sync or power actions: authenticated operations use only the recorded name and trust.
- Running the TLS discovery before creating the PVE identities: it needs the relay path the same step installs.
- The endpoint (non-relay) provider.

## Criterios de aceptación

### Scenario: a host with an ACME certificate is set up
- **Given** a PVE 9 node whose `pveproxy-ssl.pem` holds a leaf for `pve1.example.com` that chains to a root in the system pool and not to the cluster CA, and the API serves that leaf
- **When** `sm nodes setup pve1 --proxmox` is approved and runs
- **Then**
  - the job succeeds;
  - the recorded `tls_server_name` is `pve1.example.com` and the trust is `system`, and the completion audit event carries both;
  - the authenticated `GET /version` went through a relay verified against the system roots for that name;
  - `sm nodes get pve1` shows the name and the trust.

### Scenario: the cluster CA still wins when it verifies
- **Given** a node that serves the self-signed `pve-ssl.pem` naming `localhost`
- **When** setup runs
- **Then** it records `localhost` and trust `cluster-ca`, as before, and no handshake against the system roots happens

### Scenario: a matching name from the wrong issuer falls back
- **Given** a served leaf that names the host's short name but chains only to a public root
- **When** setup runs
- **Then** the cluster CA fails with an unknown authority, the fallback runs, and the trust is `system`

### Scenario: the peer cannot choose its own identity
- **Given** the API serves a publicly trusted leaf that differs from the first certificate of the host's `pveproxy-ssl.pem`, or the file is absent
- **When** the cluster CA does not verify it
- **Then** setup fails with `CAPABILITY_UNAVAILABLE` saying the served certificate is not the host's, and no request carrying the token is sent

### Scenario: a certificate no trust verifies is refused
- **Given** a served leaf equal to the host's file, chaining to a private CA in neither the cluster CA nor the system pool
- **When** setup runs
- **Then** it fails with `CAPABILITY_UNAVAILABLE` naming the certificate's names and that neither the cluster CA nor the system roots verify it, without suggesting `ca_file`, and no token is sent

### Scenario: only concrete DNS names are tried
- **Given** a leaf with IP SANs, a wildcard `*.example.com` and concrete DNS names
- **When** setup falls back
- **Then** only the concrete DNS names are tried, in order, at most `maxSANsShown`; a leaf with only a wildcard fails as in the previous scenario

### Scenario: the system pool cannot be loaded
- **Given** the machine running SuperMgmt fails to load its system roots
- **When** setup falls back, or a provider with trust `system` syncs
- **Then** it fails with `CAPABILITY_UNAVAILABLE` naming the cause; no empty pool is used

### Scenario: the provider follows the recorded trust
- **Given** a node recorded with trust `system`
- **When** the provider syncs or runs a power action
- **Then** TLS is verified against the system roots and the recorded name; adding a `ca_file` rebuilds the client against that CA; an empty or unreadable `ca_file` fails and never reuses the system-trusted client

### Scenario: renewal
- **Given** a node recorded with trust `system` for `pve1.example.com`
- **When** ACME renews the certificate with the same name, or with a set of names that no longer includes it
- **Then** with the same name, sync keeps working; without it, sync fails with a TLS error naming the provider, and `sm nodes setup pve1 --proxmox` records the new name

### Scenario: metadata from before this change
- **Given** Proxmox metadata with no trust field, or with an unknown trust value
- **When** the provider reads it
- **Then** a missing field behaves as `cluster-ca`, unchanged; an unknown value is refused; a setup without `--proxmox` keeps the recorded trust

## Notas técnicas / riesgos

- **Trust model.** The pinned SSH connection already reads the cluster CA from the host; it now also reads the leaf the host is configured to serve. The system roots then prove that leaf is valid for a name; the file proves it is the host's. Neither alone is enough: the file alone would accept any self-signed leaf, the roots alone let the peer choose its identity. The system roots are those of the machine running SuperMgmt; whether the Proxmox appliance container has them (`ca-certificates` on its Debian 13 template) is unverified and goes to the manual checklist.
- **Files:**
  - Fixed template: `internal/transport/ssh/templates/proxmox.go` (read `pveproxy-ssl.pem`, absent is not an error) and its catalog test.
  - Setup step: `internal/runtimes/systemd/proxmox.go` (`ProxmoxOutcome.ServedLeafPEM`), with the PEM parser fuzzed.
  - Discovery and proof: `internal/app/setup_proxmox.go`; handler wiring and audit payload: `internal/app/setup.go`.
  - Client: `internal/providers/proxmox/client.go` (`WithSystemRoots`, refused together with a CA, and neither).
  - Metadata: `internal/runtimes/runtime.go`.
  - Resolution and cache: `internal/app/proxmox_resolve.go`, `internal/app/proxmox_sync.go`.
  - View and CLI: `internal/api/wire/dto.go`, `internal/app/views.go`, `internal/cli/nodes.go`, `api/openapi.yaml`.
- **Testing:** unit tests over in-memory relays (`net.Pipe`) serving leaves signed by test CAs, with the system pool injected; the shared pool source is the seam.
- **Risk:** an operator whose certificate comes from a private CA still fails setup; supporting that is a separate change.

## Tasks (no autoritativo — el board manda)

- [ ] Template and setup step read the served leaf
- [ ] Client option, metadata field, shared pool source
- [ ] Discovery fallback, proof, resolution, cache, audit
- [ ] View, CLI, OpenAPI, docs, ADR-0038 amendment, proxmox-via-node spec, manual checklist
- [ ] Re-run on `devsrv` (real host) and record the result

## Referencias

- Spec `proxmox-via-node`, ADR-0038.
- Proxmox VE: `pveproxy-ssl.pem` overrides `pve-ssl.pem` on 8006 (Certificate Management).
