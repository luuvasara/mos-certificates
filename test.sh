#!/bin/sh
# Runs the checks and tests in containers:  MOS_ROOTFS=/path/to/mos-rootfs ./test.sh
# MOS_ROOTFS is a checkout of https://github.com/mos-nas/mos-rootfs: the test of a
# real nginx uses its init script and nginx.conf template.
# BUILD_HOST=user@host runs it there over SSH; BUILD_WRAP goes before docker, ex. "flock -w 3600 /tmp/build.lock".
# LIGHT_WRAP goes instead before the recreate test, which mostly waits.
set -eu
cd "$(dirname "$0")"
golang=golang:1.27-bookworm@sha256:d545147393d9f53226bb60624f0f53a6173493c9d3eb456ec800e15b9152036e
node=node:22-bookworm-slim@sha256:c88745c2d38bc82ba20d2bdfdb18423b1d2b8968dbcfc6dbae140044ed14b31e
limits="--memory=1500m --memory-swap=1500m"
: "${MOS_ROOTFS:?set MOS_ROOTFS to a checkout of mos-nas/mos-rootfs}"
on() { # a command, here or on the build host
	if [ -n "${BUILD_HOST:-}" ]; then ssh "$BUILD_HOST" "${BUILD_WRAP:-} $1"; else sh -c "${BUILD_WRAP:-} $1"; fi
}

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

# Go with jq, shellcheck and nginx, built once and then taken from the cache.
image=mos-certificates-test
printf 'FROM %s\nRUN apt-get update -qq && apt-get install -qq -y --no-install-recommends jq shellcheck\n' "$golang" >"$tmp/Dockerfile"
on "docker build -q $limits -t $image -" <"$tmp/Dockerfile" >/dev/null
nginx=mos-certificates-nginx
printf 'FROM debian:trixie-slim\nRUN apt-get update -qq && apt-get install -qq -y --no-install-recommends nginx openssl jq curl ca-certificates gettext-base iproute2 lsb-base sysvinit-utils\n' >"$tmp/Dockerfile.nginx"
on "docker build -q $limits -t $nginx -" <"$tmp/Dockerfile.nginx" >/dev/null

# Each archive is made first: in a pipe a failed tar would go unnoticed.
# no settings.json in the repository: the defaults are in the program, and a file here could replace saved settings
root=
[ ! -f settings.json ] || root=settings.json
tar -cf "$tmp/src.tar" go.mod release_test.go page/plugin.config.js page/vite.config.js $root main.go failpoint.go main_test.go cron internal functions maintainer.json plugins lab build.sh test.sh
on "docker run --rm -i $limits $image sh -euc 'mkdir /w; cd /w; tar x
		gofmt -d . >&2
		test -z \"\$(gofmt -l .)\"
		go vet ./...
		GOARCH=arm64 go vet ./...
		shellcheck -S warning functions build.sh test.sh lab/nginx.sh lab/recreate.sh lab/mutate.sh
		for f in maintainer.json plugins/*.json; do jq -e . \$f >/dev/null; done
		go test -p 2 -count=1 -v ./...
		sh lab/mutate.sh'" <"$tmp/src.tar"

# The program against a real nginx. No network in the container.
on "docker run --rm -i $limits $image sh -euc 'mkdir /w; cd /w; tar x
		CGO_ENABLED=0 go build -p 2 -o out/plain . >&2
		CGO_ENABLED=0 go build -p 2 -tags failpoint -o out/cut . >&2
		tar c out lab'" <"$tmp/src.tar" >"$tmp/bin.tar"
cp "$MOS_ROOTFS/rootfs_files/etc/init.d/nginx" "$tmp/init-nginx"
cp "$MOS_ROOTFS/rootfs_files/etc/nginx/mos.conf" "$tmp/mos.conf"
mkdir -p "$tmp/mos/etc/init.d" "$tmp/mos/etc/nginx"
mv "$tmp/init-nginx" "$tmp/mos/etc/init.d/nginx"
mv "$tmp/mos.conf" "$tmp/mos/etc/nginx/mos.conf"
tar -rf "$tmp/bin.tar" -C "$tmp" mos
light() { BUILD_WRAP=${LIGHT_WRAP:-${BUILD_WRAP:-}} on "$1"; }
on "docker run --rm -i $limits --network none --tmpfs /boot:size=1m $nginx bash -c 'mkdir /w; cd /w; tar x; exec bash lab/nginx.sh out/plain out/cut mos'" <"$tmp/bin.tar"
light "timeout -k 10 600 docker run --init --rm -i $limits --network none --tmpfs /boot:size=1m $nginx bash -c 'mkdir /w; cd /w; tar x; exec bash lab/recreate.sh out/cut mos'" <"$tmp/bin.tar"

# The page's own logic.
tar -cf "$tmp/page.tar" page/package.json page/src page/test
on "docker run --rm -i $limits $node sh -euc 'mkdir /w; cd /w; tar x; node --test page/test/*.test.js'" <"$tmp/page.tar"
