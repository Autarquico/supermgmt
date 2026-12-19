#!/usr/bin/env bash
# The Linux Secret Service path with the real secret-tool, gnome-keyring and a D-Bus session
# (docs/manual-checks/m2-handoff.md, check 4). The keyring is unlocked non-interactively with a
# password on stdin, then the keyring-tagged test in internal/client runs inside the container.
# Needs Docker and Go on the host.
set -eu
HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
REPO=$(cd "$HERE/../.." && pwd)
IMAGE=supermgmt-keyring
OUT=$(mktemp -d)
trap 'rm -rf "$OUT"' EXIT

docker build -q -t "$IMAGE" -f "$HERE/Dockerfile.keyring" "$HERE" >/dev/null
(cd "$REPO" && CGO_ENABLED=0 GOOS=linux GOARCH="$(go env GOARCH)" go test -c -tags keyring -o "$OUT/client.test" ./internal/client)

# The container's own shell must not expand the inner script: single quotes on purpose.
docker run --rm -v "$OUT:/t:ro" "$IMAGE" sh -ec '
	export XDG_RUNTIME_DIR=/tmp/run HOME=/tmp/home
	mkdir -m 0700 "$XDG_RUNTIME_DIR" "$HOME"
	exec dbus-run-session -- sh -ec "
		printf %s test-password | gnome-keyring-daemon --unlock --components=secrets >/dev/null
		/t/client.test -test.v -test.count=1 -test.run TestSecretServiceRoundTrip
	"
'
