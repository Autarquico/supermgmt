---
codename: supermgmt
title: The TUI opens btop and bmon on a node directly
type: feature
status: active
priority: P2
size: M
issue: 191
prs: [192]
related_issues: [191]
depends_on: []
supersedes: []
related_specs: []
created: 2026-12-19
updated: 2026-12-19
---

# The TUI opens btop and bmon on a node directly

## Contexto / problema

From the Node screen the TUI opens a shell (`s`) and lazydocker (`d`) on the node (`internal/tui/screens.go:315-333`). `btop` exists as a session tool but opens only through the palette as `/ ssh <node> btop` (`docs/tui.md:115,129`), which is slow to reach for the most common look at a node.

`bmon`, a per-interface bandwidth monitor, is not a session tool. The tool set is closed in four places:
- the wire enum: `internal/api/wire/dto.go:260-267` and `api/openapi.yaml:1916,1923`;
- the remote argv: `internal/client/interactive.go:37`;
- the probe, which detects only `lazydocker btop tmux`: `internal/transport/ssh/templates/probe.go:80`;
- the `CHECK` on `interactive_sessions.tool`: `migrations/000002_m1.up.sql:67`, mirrored in `internal/database/repo_sessions.go:36`.

There is no CLI command for `btop` either: `sm ssh <node>` opens a shell and `sm docker <node>` lazydocker (`internal/cli/ssh.go`).

## Scope

**Entra:**
- **bmon is a session tool like btop.** The probe also detects `bmon`, discovery records `tool.bmon`, and the wire, OpenAPI, client argv and database set admit `bmon`. The remote command is the fixed literal `bmon`, with no shell and no arguments. SuperMgmt never installs it: `requireTool` (`internal/app/sessions.go:93-104`) already refuses a tool whose `tool.<name>` capability is absent, with `CAPABILITY_UNAVAILABLE`.
- **Migration.** A new migration rebuilds `interactive_sessions` with `bmon` added to the `CHECK`, keeping every row, column, constraint and index, following the rebuild pattern of `000010` and `000011`. `ProbeFormatVersion` stays 1: the `tools` section is still one name per line.
- **Node screen keys.** `t` opens btop and `b` opens bmon on the selected node, from the Node screen and from the Resources tree, like `s` and `d`. A Proxmox guest refuses them with the same message as `s`, `d` and `p`.
- **Direct palette commands.** `btop <node>` and `bmon <node>` open the tool and take exactly one argument, checked before the node is resolved. A Proxmox guest gets the same message as with the keys. `ssh <node> [tool]` is unchanged and also accepts `bmon`. The palette hint, the shortcut line, the Node and Resources key hints and Help list both, early enough to show at 80x24.
- **Missing tool.** When the node lacks `tool.btop` or `tool.bmon`, the TUI does not open a session: it says the tool is not installed, that SuperMgmt never installs it, and links its installation guide, as it does for lazydocker, with the link visible at 80 columns. An exit code 127 from the session, or the server refusing the session because the tool is not installed (a stale capability in the TUI), says the same; any other error keeps its current handling.
- **Docs.** `docs/tui.md` (palette table, sessions section, keys), `docs/security.md:146` (the fixed literals) and Help.

**No entra:**
- CLI commands `sm btop` / `sm bmon`.
- Arguments for either tool (interface, interval, config).
- Installing either tool on the node.
- MCP access: sessions stay human-only.
- A `tmux` key.

## Criterios de aceptación

### Scenario: b opens bmon on a node that has it
- **Given** a node with `node.ssh` and `tool.bmon`
- **When** the user presses `b` on its Node screen
- **Then** the TUI issues a session with tool `bmon`, runs `ssh -t -- <host> bmon` with the pinned host key, hands the terminal over and, when the session ends, says it is back from bmon on the node

### Scenario: t opens btop
- **Given** a node with `node.ssh` and `tool.btop`
- **When** the user presses `t` on its Node screen or in the Resources tree
- **Then** a btop session opens exactly as `/ ssh <node> btop` does today

### Scenario: direct palette commands
- **Given** the palette is open
- **When** the user runs `btop <node>` or `bmon <node>`, naming the node by ID, exact name or unique prefix
- **Then** the session opens as with the keys; a node that does not resolve gives the palette's usual node error, and the commands take exactly one argument

### Scenario: the tool is not installed
- **Given** a node whose probe did not find `bmon` (or `btop`)
- **When** the user presses `b` (or `t`) or runs the palette command
- **Then** no session is issued and the status line says the tool is not installed on the node, that SuperMgmt never installs it, and links its installation guide

### Scenario: a Proxmox guest
- **Given** a Proxmox guest with no SSH endpoint
- **When** the user presses `t` or `b`
- **Then** the TUI says it is a Proxmox guest with no SSH endpoint, as for `s`, `d` and `p`, and issues nothing

### Scenario: the probe detects bmon
- **Given** a node with `bmon` on its `PATH`
- **When** it is probed
- **Then** the node's capabilities include `tool.bmon` available; without it, `tool.bmon` is unavailable

### Scenario: the server refuses an absent tool
- **Given** a node without `tool.bmon`
- **When** a client asks the API to open a `bmon` session
- **Then** the API answers `CAPABILITY_UNAVAILABLE` "bmon is not installed on the node" and records no session

### Scenario: databases from earlier versions migrate
- **Given** a temporary copy of each earlier schema fixture (`test/fixtures/migrations/m1` to `m5`, never modified, ADR-0035) with issued, ended and abandoned interactive sessions seeded into it, and a database at schema 16 with the same sessions
- **When** the new binary migrates it
- **Then** every session row is kept unchanged in all its columns, the schema matches `schema.golden`, and a raw insert of a `bmon` session succeeds while an unknown tool is refused by the `CHECK`

## Notas técnicas / riesgos

- **Remote command.** The argv stays a fixed literal per tool (`internal/client/interactive.go`); `bmon` takes no user input. The security review checks the probe line and the argv table.
- **Existing nodes.** `tool.bmon` appears after the node's next probe; until then `b` says bmon is not installed. The not-installed text says nothing more precise than that.
- **Install guides.** btop: `https://github.com/aristocratos/btop#installation`; bmon: `https://github.com/tgraf/bmon#installation`.
- **Keys.** `t` and `b` are unused on the Node screen and the Resources tree today (`internal/tui/screens.go:315-333`).

## Tasks (no autoritativo — el board manda)

- [ ] T1 backend: probe, discovery, wire, OpenAPI, client argv, database set and migration, with their tests
- [ ] T2 frontend (TUI): keys `t`/`b`, palette `btop`/`bmon`, missing-tool notices, Help and goldens
- [ ] T3 qa: scenarios above, migration fixtures
- [ ] T4 docs: `docs/tui.md`, `docs/security.md`

## Referencias

- Issue #191
- `docs/tui.md` (Command palette, Sessions on a node)
- `docs/security.md:146`
