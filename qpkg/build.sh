#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-or-later
# Builds the .qpkg from a clean checkout, on Ubuntu or Debian.
# Needs: go, git, make, gcc, patch, rsync, hexdump (package bsdextrautils), sudo.
set -euo pipefail
cd "$(dirname "$0")/.."

QDK_COMMIT=b4defae2a49fb61a1d2eb8705114e65694281ef5
VERSION=$(sed -n 's/^QPKG_VER="\(.*\)"/\1/p' qpkg/qpkg.cfg)
WORK=$(mktemp -d)
trap 'rm -rf "${WORK:?}"' EXIT

for t in amd64:x86_64 386:x86; do
	CGO_ENABLED=0 GOOS=linux GOARCH=${t%%:*} go build -mod=vendor -trimpath \
		-ldflags="-s -w -X main.version=$VERSION" -o "qpkg/shared/webftp-${t##*:}" .
done

# QNAP's packaging kit at a fixed version, with the two fixes this app needs.
git init -q "$WORK/QDK"
git -C "$WORK/QDK" fetch -q --depth 1 https://github.com/qnap-dev/QDK.git "$QDK_COMMIT"
git -C "$WORK/QDK" checkout -q FETCH_HEAD
patch -p0 -d "$WORK/QDK/shared" < qpkg/qdk-fixes.patch
make -s -C "$WORK/QDK/src"
export PATH="$WORK/QDK/src/bin:$PATH"

# qbuild only reads its settings from this place.
sudo mkdir -p /etc/config
printf 'QDK_VERSION=2.5.4\nQDK_PATH=%s\n' "$WORK/QDK/shared" | sudo tee /etc/config/qdk.conf >/dev/null
(cd qpkg && "$WORK/QDK/shared/bin/qbuild")

OUT="qpkg/build/WebFTP_$VERSION.qpkg"
# qbuild can leave files out without failing, so look inside the package.
SCRIPT_LEN=$(sed -n '1,200s/^script_len=\([0-9]*\)$/\1/p' <(head -c 20000 "$OUT") | head -1)
LIST=$(tail -c +$((SCRIPT_LEN + 20480 + 1)) "$OUT" | { tar tz 2>/dev/null || true; })
for f in WebFTP.sh webftp-x86_64 webftp-x86; do
	grep -qx "./$f" <<<"$LIST" || { echo "$f is missing from $OUT" >&2; exit 1; }
done
echo "Built $OUT"
