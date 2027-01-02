#!/bin/bash
# MOS's "Recreate certificates" (its init script: recreatecerts, then restart, as
# its API calls them) against the minute check, started at each point in between.
# Run by test.sh in a closed container:  recreate.sh PROGRAM-WITH-FAILPOINTS MOS_ROOTFS_FILES
# The points are lines added to a copy of MOS's init script.
set -u
command -v pidof >/dev/null || { echo "pidof is missing"; exit 2; }
[ -f /.dockerenv ] || { echo "only in a container: it overwrites /boot and /etc/nginx" >&2; exit 2; }
bin=$(realpath "$1") mos=$(realpath "$2")
pass=0 fail=0
ok() { if "${@:2}" >/tmp/last 2>&1; then pass=$((pass + 1)); echo "PASS $1"; else fail=$((fail + 1)); echo "FAIL $1"; sed 's/^/     /' /tmp/last; fi; }
not() { ! "$@"; }
# The check as cron starts it: with cron's short PATH, which has no /usr/sbin.
minute() { env -i HOME=/root LOGNAME=root SHELL=/bin/sh PATH=/usr/bin:/bin ${MOSCERT_NOT_BUSY:+"MOSCERT_NOT_BUSY=$MOSCERT_NOT_BUSY"} "$bin" check; }

ssl=/boot/config/system/ssl init=/etc/init.d/nginx
ln -sf bash /bin/sh # as MOS does
mkdir -p /boot/config /boot/optional/plugins/certificates /usr/local/lib/functions /var/lib/os_icons /var/www/mos-plugins /etc/nginx
echo '{"hostname":"nas","webui":{"https_enabled":true,"local_dns_searchname":"example.org"}}' >/boot/config/system.json
echo '{"interfaces":[]}' >/boot/config/network.json
: >/usr/local/lib/functions/mos-common
cp "$mos/etc/nginx/mos.conf" /etc/nginx/mos.conf
printf '#!/bin/sh\nexit 0\n' >/usr/local/sbin/resolvconf
chmod 755 /usr/local/sbin/resolvconf
echo '<title>MOS</title>' >/var/www/index.html

# at NAME: run the check here, once, if the test asks for it.
# shellcheck disable=SC2016
sed -e '/^start_nginx() {/i at() { if [ -f /tmp/at-$1 ]; then rm /tmp/at-$1; env PATH=/usr/bin:/bin '"$bin"' check >>/tmp/check.log 2>\&1; echo "$1" >>/tmp/reached; fi; }' \
	-e '/^  rm -f \/boot\/config\/system\/ssl\/nginx.key/a\  at removed' \
	-e '/openssl genrsa -out/a\  at key' \
	-e '/-out \/boot\/config\/system\/ssl\/nginx.csr/a\  at csr' \
	-e '/-extfile <(printf/,/> \/dev\/null 2>&1$/{/> \/dev\/null 2>&1$/a\  at crt
	}' \
	-e '/cp \/boot\/config\/system\/ssl\/nginx.crt/a\    at copied' \
	-e '/\$DAEMON_OPTS 2>\/dev\/null || return 2/a\  at started' \
	-e '/^        mos_generate_nginx_certs$/i\        at stopped' \
	-e '/^  restart)/,/;;/{/^      0|1)/a\        at restart-stopped
	}' \
	"$mos/etc/init.d/nginx" >$init
chmod 755 $init
points="stopped removed key csr crt copied started between restart-stopped"

served() { openssl s_client -connect 127.0.0.1:443 </dev/null 2>/dev/null | openssl x509 -noout -fingerprint -sha256 | cut -d= -f2; }
file_fp() { openssl x509 -in "${1:-$ssl/nginx.crt}" -noout -fingerprint -sha256 | cut -d= -f2; }
ours() { [ "$(served)" = "$(file_fp /tmp/a.pem)" ] && [ "$(file_fp)" = "$(file_fp /tmp/a.pem)" ]; }
minutes() { for _ in 1 2 3; do minute >>/tmp/check.log 2>&1; sleep 0.3; ours && [ "$("$bin" status | jq -r .mode)" = own ] && return; done; return 1; }
# Every nginx there is, also one that no pid file knows. pidof is in sysvinit-utils;
# the image has no pkill.
kill_nginx() {
	local p
	for _ in $(seq 1 50); do
		p=$(pidof nginx) || return 0
		# shellcheck disable=SC2086
		kill $p
		sleep 0.1
	done
	echo "nginx does not end: $p"
	return 1
}

# The stick here is a 1 MB tmpfs: full, it would be the harness that fails the writes.
room() { [ "$(df -k --output=avail /boot | tail -n 1)" -gt 200 ] || { df -k /boot; find /boot -type f -printf '%s %p\n'; return 1; }; }

# chosen: from scratch, with our certificate in use, so that one point cannot spoil the next.
chosen() {
	rm -f /tmp/at-* /tmp/reached
	: >/tmp/check.log
	: >/var/log/nginx/error.log
	kill_nginx || return 1
	rm -f /run/nginx.pid
	$init start >/dev/null 2>&1
	local inbox
	inbox=$("$bin" inbox | jq -r .path) && cp /tmp/a.pem "$inbox/upload-1" && cp /tmp/a.key "$inbox/upload-2"
	"$bin" use-upload nas.example.org anyway >/dev/null
	room && ours && [ "$("$bin" status | jq -r .mode)" = own ]
}
report() { minutes || { state; return 1; }; }
state() { echo "served $(served | cut -c1-23) files $(file_fp | cut -c1-23) pid $(cat /run/nginx.pid 2>/dev/null)"; "$bin" status | jq -c '{mode,problems}'; for p in $(pidof nginx); do tr '\0' ' ' </proc/$p/cmdline; echo " pid $p"; done | grep master; df -k /boot | tail -n 1; tail -n 5 /var/log/nginx/error.log; tail -n 4 /tmp/check.log | cut -c1-260; }
recreate() { $init recreatecerts; $1; $init restart; }
between() { if [ -f /tmp/at-between ]; then rm /tmp/at-between; minute >>/tmp/check.log 2>&1; echo between >>/tmp/reached; fi; }

$init start >/dev/null 2>&1
cd /tmp || exit 1
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 10 -subj /CN=nas.example.org -addext subjectAltName=DNS:nas.example.org \
	-addext basicConstraints=CA:FALSE -addext extendedKeyUsage=serverAuth -keyout a.key -out a.pem 2>/dev/null
ok "control: our certificate is served" chosen
recreate true >/dev/null 2>&1
ok "control: Recreate certificates replaces it" not ours
ok "with no check in between, the next one puts it back" report

# Twice: as it is (the check sees MOS's script at work and leaves it), and as a
# check that looked just before the script started (the test build's switch).
for early in "" 1; do
	export MOSCERT_NOT_BUSY=$early
	for p in $points; do
		at="'$p'${early:+, begun before the script}"
		ok "$at: from our certificate" chosen
		touch "/tmp/at-$p"
		recreate between >/dev/null 2>&1
		ok "control: the check ran at $at" grep -qx "$p" /tmp/reached
		ok "check at $at: ours is served within three minutes" report
	done
done
export MOSCERT_NOT_BUSY=

# nginx alive but its pid file gone or pointing elsewhere: a reload reaches nothing.
for stale in gone other; do
	ok "pid file $stale: from our certificate" chosen
	recreate true >/dev/null 2>&1
	if [ $stale = gone ]; then rm /run/nginx.pid; else sleep 600 & echo $! >/run/nginx.pid; fi
	ok "pid file $stale: ours is served within three minutes" report
done

# Truly at the same time.
for early in "" 1; do
	export MOSCERT_NOT_BUSY=$early
	bad=0
	ok "alongside${early:+, never looking for the script}: from our certificate" chosen
	for i in $(seq 1 5); do
		(recreate true >/dev/null 2>&1) &
		while kill -0 $! 2>/dev/null; do minute >>/tmp/check.log 2>&1; sleep "0.$((RANDOM % 4))"; done
		minutes || { bad=$((bad + 1)); echo "round $i"; state; chosen >/dev/null; }
	done
	ok "5 rounds with the check running alongside${early:+, never looking for the script}: none left wrong" test $bad = 0
done

echo "passed $pass, failed $fail"
[ "$fail" = 0 ]
