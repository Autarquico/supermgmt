#!/bin/sh
# Print the SHA256 fingerprint of every release public key in the allowed_signers block of TRUST
# (install.sh, scripts/join.sh or a bare allowed_signers file), one per line. The release notes
# publish these (docs/manual-checks/m6-release.md section 1, step 3).
# Usage: key-fingerprints.sh TRUST
# Exit 1: no key found. Exit 2: unusable input.
set -eu

[ $# -eq 1 ] || { echo "usage: key-fingerprints.sh TRUST" >&2; exit 2; }
trust=$1
[ -f "$trust" ] || { echo "key-fingerprints: $trust does not exist" >&2; exit 2; }

if grep -q '^# BEGIN allowed_signers$' "$trust"; then
	signers=$(awk '$0 == "# END allowed_signers" { on = 0 } on { print } $0 == "# BEGIN allowed_signers" { on = 1 }' "$trust")
else
	signers=$(cat "$trust")
fi

found=0
# The key is the last two fields of an allowed_signers line: "<type> <base64>".
for key in $(printf '%s\n' "$signers" | awk 'NF >= 3 && $1 !~ /^#/ { print $(NF-1) "," $NF }'); do
	fingerprint=$(printf '%s %s\n' "${key%,*}" "${key#*,}" | ssh-keygen -lf - | awk '{ print $2 }')
	[ -n "$fingerprint" ] || { echo "key-fingerprints: unreadable key in $trust" >&2; exit 2; }
	echo "$fingerprint"
	found=1
done
[ "$found" = 1 ] || { echo "key-fingerprints: no key in $trust" >&2; exit 1; }
