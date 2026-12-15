# Roadmap

Status as of 2026-12-15. SuperMgmt is **pre-alpha, with no stable release yet.** Five signed pre-releases are published, the latest [`v0.1.0-rc.5`](https://github.com/autarquico/supermgmt/releases/tag/v0.1.0-rc.5) (2026-11-17), which carries the fixes for the defects found on 2026-11-05. The installer of `v0.1.0-rc.1` ran on one clean Intel Mac in local mode (2026-10-15). On 2026-11-05 `v0.1.0-rc.4` was checked by hand on a real Proxmox VE 9.1.1 host and a real Cloudflare account ([results](docs/manual-checks/results-2026-11-05-rc4.md)); the 27 defects found are fixed, and the fixes have not been run on a real host. A clean Linux install from a published release is still open, so building from source stays the recommended path. The website is live at <https://autarquico.github.io/supermgmt/>. The code for the first version is written and merged, and waits for release-level review. What stands between it and a first release is mostly work that needs a person, a real host or a real account.

What is verified today, claim by claim, is on one page: [Project status](docs/project-status.md). This page says what is built, what is left and what is deliberately not built.

## Before the first release

These cannot be completed by code alone. The [release checklist](docs/release-checklist.md) holds the full list as numbered rows, each with an owner and a procedure; this table is the summary. Done so far: the release signing key, the tag runs of `v0.1.0-rc.1` to `v0.1.0-rc.4`, green nightly runs, a first clean-machine install on an Intel Mac, and a first partial run on a real Proxmox host and a real Cloudflare account; none of the rows below is complete.

| Item | Needed before | Owner |
|---|---|---|
| Release gate: a person checks a tag run (the latest is `v0.1.0-rc.5`: gates, notices, SBOM, provenance, channel pointer, yank), a clean-machine install from the published pre-release, a real Debian 13 VM, an Intel Mac, an upgrade from a signed release, the Homebrew tap, the GitHub repository settings, the legal reading of the notices, a read of the first week of nightly results ([checklist](docs/manual-checks/m6-release.md)) | First release | Maintainer |
| Real MCP clients (Claude Code and Claude Desktop over stdio, MCP Inspector against `/mcp`) and a real authorization server, including RFC 8707 `resource` at authorization and token exchange ([checklist](docs/manual-checks/m5-real-mcp-clients.md)); each row needs dated, versioned evidence | MCP acceptance, first version | Maintainer |
| Real-Proxmox run on a supported Proxmox VE 9.x host ([checklist](docs/manual-checks/m3-real-pve.md)); fills the real-host column of [Compatibility](docs/compatibility.md). Partly run on 9.1.1 with `v0.1.0-rc.4` (2026-11-05); left: the rows not run then (among them a guest recreated between two syncs and the clock-skew check) and a re-run with the fixes | Proxmox acceptance, first version | Maintainer |
| Server-mode checks: macOS keychain, Linux `secret-tool`, a real OIDC provider, a real reverse proxy, a real VM install ([checklist](docs/manual-checks/m2-handoff.md)) | Server-mode sign-off | Maintainer |
| Real-Cloudflare run for node tunnels ([checklist](docs/manual-checks/cloudflare-tunnel.md)). Partly run with `v0.1.0-rc.4` (2026-11-05): the pinned package key, Access admission and denial, the sandboxed node unit, One-time PIN owner login and teardown passed; left, among others: permission labels, the search for secrets across plans, audit events and backups, the refusal of a changed host key, abandoning an unfinished setup, rotation, restore, and a re-run with the fixes | Taking node tunnels out of experimental | Maintainer |
| Terminal emulators: the interactive handoff on real terminals ([checklist](docs/manual-checks/m1-handoff.md)) | TUI sign-off | Maintainer |
| Decision on a separate public client for the OIDC device flow (Dex leaks the client secret) | Production use of the device flow | Maintainer |
| Project name and trademark check (GitHub, registries, domain, trademark) | First public release | Maintainer |
| Licence confirmation (Apache-2.0 by default) and dependency licence scan | First public release | Maintainer |
| Dedicated security contact address | First release | Maintainer |

## What is built

Statuses: **implemented** (merged and tested, pending release-level review), **planned**, **not scheduled**.

| Area | Scope | Status |
|---|---|---|
| Core | Strict configuration, audit and redaction, SQLite and migrations, domain model, action catalog and policy engine, canonical plans and approvals, durable job engine, offline commands (`version`, `completion`, `config validate`, `doctor --offline`), CI | **Implemented** |
| Local daemon, SSH nodes and TUI | `sm daemon` with a Unix-socket API and typed client, local provider, agentless SSH nodes with `node.setup`, systemd and Docker discovery and logs, policy-gated service actions, the TUI and the CLI | **Implemented**; the terminal-emulator checklist is open |
| Server, client, auth and releases | HTTPS API, sessions and tokens, OIDC, client profiles, SSE, secrets store, signed release pipeline with checksums, SBOM and provenance, `install.sh`, backup and restore, join | **Implemented**; the server-mode checks, the outside verification of a release and the fingerprint in the release notes are open |
| Proxmox and the appliance installer | Proxmox discovery, power actions, restricted credentials, `sm install proxmox-lxc` with a rollback journal, upgrade and uninstall | **Implemented** against a simulated Proxmox host; partly run on a real Proxmox VE 9.1.1 host with `v0.1.0-rc.4`, the fixes since not re-run there |
| Apps, GitHub and deployments | GitHub connector, app manifest, CI-gated Docker Compose deployments, health checks, rollback | **Retired**: each project's CI/CD deploys it, and SuperMgmt operates what runs on the node ([decision](docs/adr/0043-operations-plane-not-a-deployer.md)) |
| MCP | MCP client registration, stdio bridge, remote MCP as an OAuth protected resource, read tools, plan submission, optional write tools off by default | **Implemented** against the Go SDK client, raw JSON-RPC goldens and a fake authorization server; the real-client run is open |
| Reach nodes from any network | A per-node transport: direct SSH, or a Cloudflare Tunnel with an Access service token, provisioned by SuperMgmt through the Cloudflare API (`sm nodes setup --tunnel`, `sm nodes tunnel disable`, `sm cloudflare rotate-access-token`), so the laptop running `sm` reaches its servers from any network without inbound ports. SSH stays end to end with the pinned host key, the dedicated user, policy and approvals unchanged. `cloudflared` runs on the node and on the machines that dial it (third-party, not SuperMgmt). See [Cloudflare](docs/cloudflare.md) | **Implemented**, experimental: tested against fakes in CI; the [real-account checklist](docs/manual-checks/cloudflare-tunnel.md) partly run with `v0.1.0-rc.4`, the fixes since not re-run there |
| Proxmox through its SSH node | `sm nodes setup --proxmox`: the Proxmox API reached over the host's SSH session, no open port 8006 and no hand-made token, direct or through Cloudflare Tunnel (#45) | **Implemented**, experimental: tested against fakes in CI; the [checklist](docs/manual-checks/proxmox-via-node.md) partly run on a real host with `v0.1.0-rc.4` |
| Add a node reachable only through a tunnel | `sm nodes add --tunnel`: one command on the laptop, one line on the node, the host key confirmed by fingerprint (#48) | **Implemented**, experimental: tested against fakes in CI; the [checklist](docs/manual-checks/node-enroll-tunnel.md) partly run with `v0.1.0-rc.4` |
| Publish a node port | `sm nodes expose` and its withdrawal: a port of a tunnel node at a hostname in your zone, public or behind Access (#50) | **Implemented**, experimental: tested against fakes only; the [checklist](docs/manual-checks/app-expose-tunnel.md) is not run |
| App panels | What runs on each node, grouped as apps: a Compose project and its containers (#97) | **Implemented**; the [real-host checklist](docs/manual-checks/app-panels.md) is not run |
| MCP node tools | An MCP client adds and sets up nodes; a person confirms the host key (#88) | **Implemented**; never tried with a real MCP client |
| Ask in natural language | `sm assistant`, in the terminal and the TUI: the operator's own `claude` CLI, limited to SuperMgmt's MCP tools, under the same policy and approvals (#90, #92). See [Ask in natural language](docs/assistant.md) | **Implemented**, experimental: tested against a fake `claude` CLI; a run against the real CLI with SuperMgmt's tools is not recorded |
| Admin recovery and identities | A one-time recovery code for a server without OIDC whose admin lost access; `sm identities list`, `disable` and `enable`, with recovery marked in the audit (#99, #107) | **Implemented** |
| Extra names in the self-signed certificate | `--tls-san` on `sm install server` and `sm install upgrade`, re-signing the leaf with the existing CA (#106) | **Implemented** |
| Hardening and release | Fuzz and race tests, security scans, compatibility matrix, migration tests, lifecycle tests across modes, the release gate | **Implemented**; the human rows of the release checklist are open |
| Website and documentation | A static site built from `docs/`, a getting-started path, TUI and policy guides, a generated CLI reference, one status page | **Implemented** and published: content from the latest release tag, site tooling from `main`, so a website fix never needs a release |

"Done" for the first version means: install without cloning, a one-command Proxmox LXC, agentless SSH nodes, Proxmox, systemd and Docker discovery, the TUI, an audit timeline, remote server mode, MCP with approvals, tested backup, restore, upgrade and uninstall, and signed releases.

### What CI has run

- `ci` on `main` at `90a2fc5`: every job passed ([run 38599733425](https://github.com/autarquico/supermgmt/actions/runs/38599733425)), including the lifecycle jobs on Ubuntu 24.04 amd64 and arm64 and macOS 15 arm64, the upgrade crash test and chain, and the deployment suite ([since retired](docs/adr/0043-operations-plane-not-a-deployer.md)), the MCP, appliance, fixture and website suites.
- `nightly`, first run, at `90a2fc5`: passed ([run 38604246178](https://github.com/autarquico/supermgmt/actions/runs/38604246178)): fuzzing shards, race stress, the TUI flake loop (90 runs on macOS) and the daemon-restart flake loop (150 runs).
- `ci` on `main` at `2ce10c7`: all 39 jobs passed on the first attempt ([run 43475546988](https://github.com/autarquico/supermgmt/actions/runs/43475546988)), the lifecycle legs on amd64, arm64 and macOS, `e2e-crash` and `e2e-chain` included.
- `nightly` on `9a1ecd8`, the `v0.1.0-rc.4` commit, before the tag ([run 41859718893](https://github.com/autarquico/supermgmt/actions/runs/41859718893)), and on `2ce10c7` ([run 43578547817](https://github.com/autarquico/supermgmt/actions/runs/43578547817), [run 43699644229](https://github.com/autarquico/supermgmt/actions/runs/43699644229)): passed. A run in between found one fuzz crasher, in the decoding of Cloudflare API errors ([run 42794868100](https://github.com/autarquico/supermgmt/actions/runs/42794868100)), fixed in [#116](https://github.com/autarquico/supermgmt/pull/116).
- `release` on the tags `v0.1.0-rc.1` to `v0.1.0-rc.4`: gates, build and the approved signing job passed ([rc.1](https://github.com/autarquico/supermgmt/actions/runs/38613847284), [rc.2](https://github.com/autarquico/supermgmt/actions/runs/38769881843), [rc.3](https://github.com/autarquico/supermgmt/actions/runs/40907058662), [rc.4](https://github.com/autarquico/supermgmt/actions/runs/41871169728)); `channels` was dispatched and approved once ([run 40914478241](https://github.com/autarquico/supermgmt/actions/runs/40914478241)). The published artefacts have not yet been verified from outside by a person.
- `pages`: the site is published from the latest release tag ([first run 38640604619](https://github.com/autarquico/supermgmt/actions/runs/38640604619)).

## Known limits, by area

Listed rather than hidden. Most are also on the [Project status](docs/project-status.md) page or in the [release checklist](docs/release-checklist.md#unresolved-items-and-stated-limitations).

### Local daemon, SSH nodes and TUI

- No automated node teardown (manual steps in [Security](docs/security.md)), and no standalone `sudoers.write` or `log_broker.install` jobs: re-run setup instead. Whether setup from a server works against a real node was not verified.
- SSH CA trust and per-node keys: not scheduled. `ssh.known_hosts_file` is only the file that goes into a backup.
- The local TUI polls in tiers; remote profiles use SSE. There is no `sm daemon install-user-unit`; a resident daemon is `sm install local --resident`.
- Scale: the 500-node target is shown with fakes and benchmarks, not with real nodes.
- Refusal of another local user on the socket is tested on Linux CI only; macOS relies on the same-UID test and a manual check.
- Terminal restore after an interactive handoff is covered by PTY tests and a manual checklist; real terminal emulators are not automated.
- lazydocker is offered only as `ssh -t ... lazydocker` on the node and is never installed.
- The local provider is read-only; macOS has no systemd.
- The Providers and Settings screens of the TUI are read-only.

### Server, client, auth and releases

- **Clean Debian VM acceptance: amended and deferred.** The CI gate is a Debian 13 container with systemd; a real VM run is not done.
- **Production signing and provenance: unverified by a person.** The release key exists and signed `v0.1.0-rc.1` to `v0.1.0-rc.4` in protected tag builds; nobody has yet verified a release's signatures, SBOM and provenance from outside (release checklist H2).
- Identity providers: Dex only, in the e2e suites in CI and by hand; no other provider tried. Dex puts the client secret in the device-flow verification URL; a dedicated public device client needs a new configuration key and a spec change.
- Cloudflare in front of a server: a guide only, never run against a real account. No edge assertion is consumed.
- Self-signed certificates: `--tls-san` adds names (a Tailscale IP, a second DNS name) at install or upgrade; there is no renewal command.
- macOS keychain and Linux `secret-tool` credential stores: unit-tested with fakes, manual checks pending.
- The orphan-key report in `sm doctor` is not built.
- The installer requires OpenSSH 8.2 or newer; the spec says 8.1.

### Proxmox and the appliance installer

- **One real Proxmox host was used, once.** CI verifies every Proxmox interaction against fakes built from the documentation; each assumption is a row of [Compatibility](docs/compatibility.md) and an item of the [real-host checklist](docs/manual-checks/m3-real-pve.md). On a Proxmox VE 9.1.1 host with `v0.1.0-rc.4` (2026-11-05) most rows passed, among them `/access/permissions` value semantics (non-propagating grants, deeper-ACL replacement), which verbs accept `timeout`, the storage listing, the template download, and an install (after a workaround for a defect since fixed), upgrade and uninstall of the appliance. Some rows were not run and 27 defects were found across the real-host and real-account checks; they are fixed, and the fixes have not been run on a real host ([results](docs/manual-checks/results-2026-11-05-rc4.md)).
- Proxmox VE 8.x and arm64 hosts are unsupported (Proxmox VE 8 reached upstream end of life in 2026-08).
- Proxmox roles carry no comment field, so rollback recognises them by name only; the token comment marker was confirmed in a real `pveum` listing (2026-11-05).
- A guest recreated with the same type, VMID and name between two syncs still receives an approved power action. Not run on a real host.
- The task-list filters `source=all` and `userfilter` were implemented from a finding's text; on a real host `userfilter` matched without the `!token` suffix, as the code assumes (2026-11-05).
- The appliance certificate is self-signed with no renewal (CA 10 years, leaf 5 years) and names the address the container had at install time. `sm doctor` checks its expiry and a manual re-issue is documented; a renewal command is not scheduled.
- A guest renamed in Proxmox bumps its `spec_revision`, so pending plans for it go stale.
- An `--allow-downgrade` upgrade to a binary that predates the hardening work leaves its audit record pending until a newer binary starts.
- The end-to-end suites (`TestM3_Appliance*`, `TestM3_Upgrade*`, `TestM3_Uninstall*`, CI jobs `e2e-appliance` and `e2e-upgrade`) run in Docker with a simulated Proxmox host; the upgrade fixture is an early server build (commit `e6d5577`), so the job needs the full history.

### MCP

- **No real MCP client and no real OAuth authorization server was used.** MCP is verified with the SDK's own client, hand-written raw JSON-RPC goldens and a fake authorization server (`oauthfake`: JWKS and introspection). Claude Code, Claude Desktop, MCP Inspector and a real authorization server (including RFC 8707 `resource` at authorization and at token exchange) stay **deferred** until the [checklist](docs/manual-checks/m5-real-mcp-clients.md) records dated, versioned evidence.
- Redaction in tool output is pattern-based (Bearer, Basic, PEM, SuperMgmt token formats, JWT-shaped values, `key=value` forms with sensitive keys, and sensitive keys in structured data). Arbitrary unknown secrets in remote text are not detected.
- By default MCP identities get no `service.logs`, so `infra_get_service_logs` is denied until a policy grants it.
- Protected-resource metadata is also served at the root well-known path as the spec names it; a strict RFC 9728 client that discovers through the root will reject it. Discovery through the `WWW-Authenticate` challenge is the supported path.
- JWT access tokens must carry `typ: at+jwt`; issuers that cannot emit it must use introspection. No dynamic client registration; clients are registered by an admin.
- No MCP resources or prompts, and no interactive exec (`mcp.allow_interactive_exec: true` is refused).
- A token consumed but not stored is recovered only by removing and re-adding the client.
- `views.go` returns nil slices and maps, which the SDK output-schema validation rejects; `tools_read.go` works around it.

### Hardening and release

- **No stable version is released;** the signed pre-releases `v0.1.0-rc.1` to `v0.1.0-rc.4` are. The [release checklist](docs/release-checklist.md) maps each of its 44 Appendix E rows (numbered 1 to 52) to tests and jobs and lists 21 human-gated rows (H1 to H22, H15 retired), all unchecked, each with an owner and a procedure.
- **Platforms.** Supported means CI runs every operation on that platform ([Compatibility](docs/compatibility.md#platforms-and-operations)): Ubuntu 24.04 amd64 and arm64 (server and local client) and macOS 15 arm64 (local client). Debian 13 is container-verified, the Proxmox appliance is fake-verified, Intel macOS is manual, and Debian as a local-client host and everything else are not claimed.
- A second, unexplained failure mode of the daemon-restart test (`TestM1_DaemonKilledMidRestartReconciles`), seen once.
- The residual of a TUI handoff that exits instantly; the case seen is fixed.
- 12 parsers have no fuzz target yet (the `exempt: gap:` rows of `scripts/fuzz-inventory.txt`); `sh scripts/fuzz.sh count` reports 81 targets.
- The migration fixture of the MCP stage has no OAuth access-token row; restore revocation is covered by `TestRestoreRevokesMCPCredentials`.

## Next, proposed

| Item | Scope | Status |
|---|---|---|
| ProxyJump or SSH bastion as a third node transport | A per-node transport that reaches a node through another host. Not started | **Planned**; spec not written |

## Not built, after the first version

- Proxmox `POST /providers`, promotion of discovered guests, snapshot, backup, console and task-history handlers.
- A metrics endpoint, a TLS renewal command.
- Linux packages (`.deb`, `.rpm`): a package manager's upgrade would bypass the upgrade protocol.
- MCP resources and prompts.
- Proxmox snapshot policy, other backup templates.

## Exploratory, not promises

None of these is scheduled and any may be dropped:

- Hetzner and OVH provider APIs; AWS, GCP and Azure connectors
- Cloudflare DNS management beyond the records node tunnels create (node tunnels are built, see above)
- Podman; Kubernetes read-only context
- Optional outbound node agent
- Headscale, Tailscale and WireGuard onboarding helpers
- Scheduled maintenance and security-only unattended updates
- Notification integrations
- External secret managers
- Multi-user teams and SSO refinements
- HA control plane, only if real demand justifies the complexity

## References

- Milestones and the definition of done: [`docs/spec/SUPERMGMT-SPEC.md`](docs/spec/SUPERMGMT-SPEC.md) §31 (milestones), §43 (definition of done), §44 (exploratory ideas), Appendix E (release rows, all unchecked).
- The areas above map to the spec's milestones: Core = M0 (`feat/m0-core`), Local daemon, SSH nodes and TUI = M1 (`feat/m1-local-ssh-tui`), Server, client, auth and releases = M2 (`feat/m2-server-auth-release`), Proxmox and the appliance installer = M3 (`feat/m3-proxmox-installer`), Apps, GitHub and deployments = M4 (`feat/m4-apps-deployments`), MCP = M5 (`feat/m5-mcp`), Hardening and release = M6 (`feat/m6-hardening`). The [changelog](CHANGELOG.md) is organised by milestone.
- Release checklist finding IDs for the Proxmox residuals above: SEC-7 (roles without a marker), SEC-9 (a guest recreated between two syncs), SEC-12 (task-list filters).
- Decisions: [ADR index](docs/adr/README.md).
