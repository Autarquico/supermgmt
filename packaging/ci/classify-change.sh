#!/usr/bin/env bash
# Classify a CI run (ci.yml, job changes). Prints code=true|false and appends it to
# $GITHUB_OUTPUT when set.
# code=false only when EVENT is pull_request and every file the pull request changes is
# documentation: a *.md at the root or under .github/, docs/** or site/**. A *.md elsewhere
# can be test data (test/fixtures/migrations/PROVENANCE.md). Renames count both paths. The
# checkout is GitHub's merge commit, so its first parent is the base branch. Anything else,
# including an error here, means true.
set -euo pipefail

code=true
if [ "${EVENT:-}" = pull_request ]; then
	files=$(git diff --name-only --no-renames HEAD^1 HEAD)
	# A here-string, not a pipe: with pipefail a large list makes grep -q's early exit fail printf.
	if [ -n "$files" ] && ! grep -qvE '^([^/]+\.md|\.github/.+\.md|docs/.*|site/.*)$' <<<"$files"; then
		code=false
	fi
fi
echo "code=$code"
if [ -n "${GITHUB_OUTPUT:-}" ]; then
	echo "code=$code" >>"$GITHUB_OUTPUT"
fi
