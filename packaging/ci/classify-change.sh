#!/usr/bin/env bash
# Classify a CI run (ci.yml, job changes). Prints code=true|false and appends it to
# $GITHUB_OUTPUT when set.
# code=false only when EVENT is pull_request and every file the pull request changes is
# documentation: *.md, docs/** or site/**. The checkout is GitHub's merge commit, so its
# first parent is the base branch. Anything else, including an error here, means true.
set -euo pipefail

code=true
if [ "${EVENT:-}" = pull_request ]; then
	files=$(git diff --name-only HEAD^1 HEAD)
	if [ -n "$files" ] && ! printf '%s\n' "$files" | grep -qvE '(\.md$|^docs/|^site/)'; then
		code=false
	fi
fi
echo "code=$code"
if [ -n "${GITHUB_OUTPUT:-}" ]; then
	echo "code=$code" >>"$GITHUB_OUTPUT"
fi
