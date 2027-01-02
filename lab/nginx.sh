#!/bin/bash
# The whole program against a real nginx and MOS's own init script and nginx.conf
# template, in a closed container (no network). Run by test.sh, in debian trixie:
#   nginx.sh PROGRAM PROGRAM-WITH-FAILPOINTS MOS_ROOTFS_FILES
# MOS's files are used from a checkout of mos-nas/mos-rootfs and are not part of
# this repository. Each check has a control: a state in which it has to fail.
set -u
[ -f /.dockerenv ] || { echo "only in a container: it overwrites /boot and /etc/nginx" >&2; exit 2; }
bin=$(realpath "$1") cut=$(realpath "$2") mos=$(realpath "$3")
pass=0 fail=0
ok() { if "${@:2}" >/tmp/last 2>&1; then pass=$((pass + 1)); echo "PASS $1"; else fail=$((fail + 1)); echo "FAIL $1"; sed 's/^/     /' /tmp/last; fi; }
not() { ! "$@"; }
# The check as cron starts it: with cron's short PATH, which has no /usr/sbin.
minute() { env -i HOME=/root LOGNAME=root SHELL=/bin/sh PATH=/usr/bin:/bin ${MOSCERT_NOT_BUSY:+"MOSCERT_NOT_BUSY=$MOSCERT_NOT_BUSY"} "$bin" check; }

ssl=/boot/config/system/ssl
ln -sf bash /bin/sh # as MOS does
mkdir -p /boot/config /boot/optional/plugins/certificates /usr/local/lib/functions /var/lib/os_icons /var/www/mos-plugins /etc/nginx
echo '{"hostname":"nas","webui":{"https_enabled":true,"local_dns_searchname":"example.org"}}' >/boot/config/system.json
echo '{"interfaces":[]}' >/boot/config/network.json
: >/usr/local/lib/functions/mos-common
cp "$mos/etc/nginx/mos.conf" /etc/nginx/mos.conf
cp "$mos/etc/init.d/nginx" /etc/init.d/nginx
chmod 755 /etc/init.d/nginx
printf '#!/bin/sh\nexit 0\n' >/usr/local/sbin/resolvconf
chmod 755 /usr/local/sbin/resolvconf
echo '<title>MOS</title>' >/var/www/index.html

served() { openssl s_client -connect 127.0.0.1:443 -servername nas.example.org </dev/null 2>/dev/null | openssl x509 -noout -fingerprint -sha256 | cut -d= -f2; }
file_fp() { openssl x509 -in "${1:-$ssl/nginx.crt}" -noout -fingerprint -sha256 | cut -d= -f2; }
shows() { [ -n "$1" ] && [ "$(served)" = "$1" ]; }
mode() { "$bin" status | jq -r .mode; }
page() { curl -sf --capath /dev/null --cacert "$1" --resolve "$2:443:127.0.0.1" "https://$2/" | grep -q MOS; }

/etc/init.d/nginx start >/dev/null 2>&1
mosfp=$(file_fp)
ok "MOS's init script serves its own certificate" shows "$mosfp"
ok "control: that certificate is not for nas.local" not page $ssl/root/ca.crt nas.local

# An authority of our own stands in for a public one.
cd /tmp || exit 1
ec="-newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes"
# shellcheck disable=SC2086
{
	openssl req -x509 $ec -days 30 -subj "/CN=Test Root" -keyout root.key -out root.pem 2>/dev/null
	openssl req -x509 $ec -days 20 -subj "/CN=Test Mid" -CA root.pem -CAkey root.key -addext basicConstraints=critical,CA:TRUE -keyout mid.key -out mid.pem 2>/dev/null
	leaf() { openssl req -x509 $ec -days 10 -subj "/CN=$1" -CA mid.pem -CAkey mid.key -addext "subjectAltName=DNS:$1" -addext basicConstraints=CA:FALSE -addext extendedKeyUsage=serverAuth -keyout "$2.key" -out "$2.pem" 2>/dev/null; }
	leaf nas.example.org a
	leaf nas.example.org b
}
cat a.pem mid.pem >a-chain.pem
cat b.pem mid.pem >b-chain.pem
cp root.pem /usr/local/share/ca-certificates/test-root.crt
update-ca-certificates >/dev/null 2>&1

upload() { inbox=$("$1" inbox | jq -r .path) && cp "$2" "$inbox/upload-1" && cp "$3" "$inbox/upload-2"; }

upload "$bin" a-chain.pem b.key
ok "a key of another certificate is refused" bash -c "'$bin' use-upload nas.example.org | jq -e '.ok == false'"
ok "and nothing changed" shows "$mosfp"
upload "$bin" a.pem a.key
ok "a missing intermediate is asked about first" bash -c "'$bin' use-upload nas.example.org | jq -e '.needs_confirm and (.warnings | join(\" \") | test(\"not complete\"))'"
ok "and nothing changed until then" shows "$mosfp"
"$bin" use-upload nas.example.org anyway >/dev/null
ok "and used when asked anyway" shows "$(file_fp a.pem)"

upload "$bin" a-chain.pem a.key
"$bin" use-upload nas.example.org >use.json
ok "the uploaded certificate is served" shows "$(file_fp a.pem)"
ok "a client that knows the root gets the page" page root.pem nas.example.org
ok "control: one that knows only MOS's root does not" not page $ssl/root/ca.crt nas.example.org
ok "the uploaded files are gone" test ! -e /run/mos-certificates/inbox
pid=$(cat /run/nginx.pid)

upload "$bin" b-chain.pem b.key
"$bin" use-upload nas.example.org >/dev/null
ok "a second one replaces it by reload: same nginx process" bash -c "[ $pid = \$(cat /run/nginx.pid) ]"
ok "and is served" shows "$(file_fp b.pem)"

/etc/init.d/nginx stop >/dev/null 2>&1
ok "control: stopped, nothing is served" not shows "$(file_fp b.pem)"
/etc/init.d/nginx start >/dev/null 2>&1
ok "it survives a restart" shows "$(file_fp b.pem)"

/etc/init.d/nginx recreatecerts >/dev/null 2>&1
ok "control: Recreate certificates replaces it" not shows "$(file_fp b.pem)"
newmos=$(file_fp)
minute
ok "the next check puts it back" shows "$(file_fp b.pem)"

# A stick pulled during the write: the program stops between the renames.
for at in kept before-nginx.csr before-nginx.key before-nginx.crt written; do
	upload "$cut" a-chain.pem a.key
	MOSCERT_STOP_AT=$at "$cut" use-upload nas.example.org >/dev/null 2>&1
	ok "cut at $at: the program really stopped there" test $? = 99
	/etc/init.d/nginx stop >/dev/null 2>&1
	rm -rf /run/mos-certificates
	/etc/init.d/nginx start >/dev/null 2>&1
	minute
	ok "cut at $at: after the start a matching pair is served" bash -c "[ -n \"\$(openssl s_client -connect 127.0.0.1:443 </dev/null 2>/dev/null | openssl x509 -noout -subject | grep nas.example.org)\" ]"
	ok "cut at $at: and MOS's three files are there" test -s $ssl/nginx.crt -a -s $ssl/nginx.key -a -s $ssl/nginx.csr
	upload "$bin" b-chain.pem b.key
	"$bin" use-upload nas.example.org >/dev/null
done

# nginx refuses: the old one stays.
cp /etc/nginx/nginx.conf nginx.conf.good
echo 'nonsense;' >>/etc/nginx/nginx.conf
upload "$bin" a-chain.pem a.key
ok "nginx -t failing is an error" not "$bin" use-upload nas.example.org
ok "and the old certificate is still in the files" test "$(file_fp)" = "$(file_fp b.pem)"
cp nginx.conf.good /etc/nginx/nginx.conf
ok "and still served" shows "$(file_fp b.pem)"

"$bin" restore-mos >/dev/null
ok "back to MOS's certificate" shows "$newmos"
ok "and MOS mode" test "$(mode)" = ""
ok "no copy of the key is left" test ! -e $ssl/plugin-certificates/current.pem

# This server's own certificate.
"$bin" use-local nas.example.org >local.json
ok "the own certificate is used" test "$(mode)" = local
for name in nas nas.example.org nas.local localhost; do
	ok "MOS's root vouches for $name" page $ssl/root/ca.crt "$name"
done
ok "control: not for another name" not page $ssl/root/ca.crt other.lan
ok "openssl accepts the chain for a server" openssl verify -purpose sslserver -CAfile $ssl/root/ca.crt $ssl/nginx.crt
"$bin" remove
ok "uninstall leaves MOS's certificate served" shows "$newmos"
ok "and no kept key" test ! -e $ssl/plugin-certificates

# Nothing kept and nothing chosen: files that do not load are not the plugin's to
# replace, even when nginx cannot start. MOS makes new ones for a missing file.
: >$ssl/nginx.crt
/etc/init.d/nginx stop >/dev/null 2>&1
/etc/init.d/nginx start >/dev/null 2>&1
ok "control: with an empty certificate nginx does not start" not shows "$newmos"
minute
ok "the check leaves files it did not write as they are" test -e $ssl/nginx.crt -a ! -s $ssl/nginx.crt
rm -f $ssl/nginx.crt
/etc/init.d/nginx start >/dev/null 2>&1
ok "with the file gone MOS's init script makes new ones and nginx runs" shows "$(file_fp)"

# A full stick: nothing may change.
upload "$bin" a-chain.pem a.key
before=$(file_fp)
dd if=/dev/zero of=/boot/fill bs=1k >/dev/null 2>&1
ok "control: the stick is full" not dd if=/dev/zero of=/boot/fill2 bs=4k count=1
ok "a full stick is an error" not "$bin" use-upload nas.example.org
ok "the files are unchanged" test "$(file_fp)" = "$before"
ok "and still served" shows "$before"
rm -f /boot/fill /boot/fill2
ok "with room again it works" bash -c "'$bin' use-upload nas.example.org | jq -e .ok"

echo "passed $pass, failed $fail"
[ "$fail" = 0 ]
