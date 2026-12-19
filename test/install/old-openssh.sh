#!/usr/bin/env bash
# install.sh on a host with OpenSSH older than 8.2 (docs/manual-checks/m2-handoff.md, check 1.4):
# exit 4 with the "OpenSSH 8.2 or newer" message, before any download. Needs Docker.
set -eu
HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
REPO=$(cd "$HERE/../.." && pwd)
IMAGE=supermgmt-install-buster

docker build -q -t "$IMAGE" -f "$HERE/Dockerfile.buster" "$HERE" >/dev/null

version=$(docker run --rm "$IMAGE" sh -c 'ssh -V 2>&1')
case $version in
	OpenSSH_7.*) echo "host: $version" ;;
	*) echo "FAIL: the image must carry OpenSSH 7.x, got: $version" >&2; exit 1 ;;
esac

# Nothing listens on the discard port: a download attempt would end in "download failed" (exit 5).
set +e
out=$(docker run --rm -v "$REPO/install.sh:/install.sh:ro" \
	-e SUPERMGMT_RELEASE_BASE_URL=http://127.0.0.1:9 -e SUPERMGMT_NONINTERACTIVE=1 -e SUPERMGMT_VERSION=v1.0.0 \
	"$IMAGE" sh /install.sh server 2>&1)
rc=$?
set -e
printf '%s\n' "$out"

[ "$rc" -eq 4 ] || { echo "FAIL: exit $rc, want 4" >&2; exit 1; }
case $out in *"OpenSSH 8.2 or newer is required"*) ;; *) echo "FAIL: the OpenSSH 8.2 message is missing" >&2; exit 1 ;; esac
case $out in *"download failed"*) echo "FAIL: install.sh tried to download before refusing" >&2; exit 1 ;; esac
echo "ok: exit 4 on OpenSSH 7.x before any download"
