---
codename: supermgmt
title: internal/app tests migrate once and run in parallel; unit jobs run only unit tests
type: task
status: active
priority: P2
size: M
issue: 175
prs: []
related_issues: [175, 178]
depends_on: []
related_specs: []
created: 2026-12-16
updated: 2026-12-16
---

# internal/app tests migrate once and run in parallel; unit jobs run only unit tests

## Contexto / problema

The qa-steward audit of 2026-12-16 (epic #178) found that `internal/app` sets the length of every pull request's `race` job:
- In run 49802465976 the package took 892.5 s of the 16.2 min `race (ubuntu-latest)` job and 702 s on macOS, against 65 s without `-race`.
- `newFixture` (`internal/app/helpers_test.go:65-76`) opens a SQLite file in `t.TempDir()` and runs all 17 migrations for each test. 67 of the 83 test files build on it, and none of them calls `t.Parallel()`.
- `UNIT_PKGS` (`Makefile:52`) excludes only `test/integration/pty`. So the untagged tests in `test/integration` (21 of 36 files) and `test/install` (7 of 7) run in the six unit jobs (`test` and `race` on two OSes, plus the macOS legs).

## Scope

In scope:
- `internal/app/*_test.go`: a migrated template database built once per test binary and copied per fixture; `t.Parallel()` where the fixture is independent.
- `Makefile`: `UNIT_PKGS` excludes the integration packages that `integration-fixtures` already runs.

Out of scope:
- Production code. If a test cannot run in parallel because of production state (a package-level variable, the process environment), it stays serial and is listed in the PR.
- Moving business rules out of the database fixture (step 4 of the plan). It follows up only if the target is missed.
- `race (macos-latest)` on pull requests. That needs an amendment to ADR-0034 and is the maintainer's decision.

## Criterios de aceptación

### Scenario: a fixture starts from a migrated copy, not from migrations
- **Given** the `internal/app` test binary
- **When** any number of fixtures are created
- **Then** the migrations run once per binary. Each fixture opens its own copy of the migrated file, at the latest schema version, with the same fake clock as before (`epoch`). A change to one fixture's database is not visible to another.

### Scenario: the package's results do not depend on order or concurrency
- **Given** the change
- **When** `go test -race -count=3 -shuffle=on ./internal/app/` runs
- **Then** every run passes. A test that touches process-wide state (environment, a package variable, the working directory) does not call `t.Parallel()`.

### Scenario: the race job gets shorter
- **Given** the same machine before and after the change
- **When** `go test -race -count=1 ./internal/app/` runs
- **Then** the time falls by at least half. The target in CI is `race (ubuntu-latest)` under 8 min, against 16.2 min in run 49802465976. Both measurements are recorded in the PR.

### Scenario: the unit jobs stop repeating the integration tests that the fixture jobs already run
- **Given** the change
- **When** CI runs on a pull request that touches code
- **Then**:
  - `UNIT_PKGS` still discovers every package (`go list ./...`) and excludes only `test/integration`, `test/integration/tunnel` and `test/integration/pty`;
  - those untagged tests still run in both `integration-fixtures` legs, because `-tags=fixtures` also compiles untagged files (`Makefile:91`);
  - `test/integration/m1` stays in the unit jobs: it is the macOS evidence for "Local mode on Linux and macOS" (`docs/project-status.md:22`). So do `test/install`, `test/e2e`'s untagged tests and `test/specexamples`, which no other PR job runs;
  - no job is added, and `packaging/release/required-checks.txt` does not change;
  - comparing `go list` before and after shows exactly the excluded packages.

## Notas técnicas

- **Template.**
  - Migrate once with the fake clock at `epoch`, then write a self-contained file with `SnapshotTo` (`internal/database/backup.go:29-43`): no WAL handling.
  - Each fixture copies that file, mode 0600 (`open.go:78-84`), and opens the copy.
  - `Open` creates no application rows (`open.go:51-76`). `applied_at` takes the fake clock, so the rows match today's.
  - Every fixture that migrates its own database goes through one helper, which takes the clock as a parameter. That includes `instance_audit_test.go:24-39`, which uses its own clock; keep it.
  - Seeding, clocks, IDs and credentials stay per fixture (`helpers_test.go:68-89`).
- **Parallelism.**
  - Go package by package, file by file, measuring after each file.
  - `t.Setenv` and `t.Chdir` panic under `t.Parallel()`. Tests that use them, or that change package variables (`var` in `*_test.go` that a test reassigns), stay serial.
- **Lost:** `-race` on the untagged integration tests. They used to run under `race` in both legs. ADR-0034:24 requires `-race` on unit tests only. The PR says so.
