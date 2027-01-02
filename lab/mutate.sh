#!/bin/sh
# The controls: each line below breaks one thing in the program; the tests must
# notice every one of them. Run in the Go container, from a copy of the tree.
set -u
src=$(pwd)
caught=0 missed=0
# A tree that fails by itself would "catch" every mutant.
if ! go test -p 2 -count=1 ./... >/tmp/mutant.log 2>&1; then
	tail -n 30 /tmp/mutant.log
	echo "the tests fail without any mutant: nothing was measured" >&2
	exit 1
fi
while IFS= read -r line; do
	file=${line%%~~*} rest=${line#*~~}
	from=${rest%%~~*} to=${rest#*~~}
	[ -n "$file" ] || continue
	rm -rf /tmp/mutant; cp -R "$src" /tmp/mutant
	F="$from" T="$to" perl -0pi -e 'BEGIN { for (@ENV{"F", "T"}) { s/\\n/\n/g; s/\\t/\t/g } } s/\Q$ENV{F}\E/$ENV{T}/' "/tmp/mutant/$file"
	if cmp -s "$src/$file" "/tmp/mutant/$file"; then
		echo "NOT APPLIED $file: $from"; missed=$((missed + 1))
	elif ! (cd /tmp/mutant && go test -p 2 -run NONE ./... >/tmp/mutant.log 2>&1); then
		echo "DOES NOT COMPILE $file: $from"; missed=$((missed + 1))
	elif (cd /tmp/mutant && go test -p 2 -count=1 ./... >/tmp/mutant.log 2>&1); then
		echo "SURVIVED $file: $from"; missed=$((missed + 1))
	else
		caught=$((caught + 1))
	fi
done <<'LIST'
internal/cert/check.go~~Key: p.keyPE[0]}~~Key: out.Bytes()}
internal/cert/check.go~~r.fail("The certificate ended on %s. Renew it first.", c.NotAfter.Format(date))~~
internal/cert/check.go~~k.N.BitLen() < 2048~~k.N.BitLen() < 1024
internal/cert/check.go~~r.NeedsConfirm = true~~
internal/cert/check.go~~served = served[:len(served)-1] // a client must have the root already~~
internal/cert/check.go~~r.fail("The private key is protected with a passphrase. " + decrypt)~~r.fail("%s", "The private key is protected with a passphrase. "+decrypt+string(f))
internal/cert/store.go~~return back(err)\n\t}\n\tstep("written")~~return err\n\t}\n\tstep("written")
internal/cert/store.go~~if err := e.apply(next); err != nil {\n\t\treturn back(err)~~if err := e.apply(next); err != nil {\n\t\treturn err
internal/cert/store.go~~if e.isMOS(oldLeaf) {~~if false && e.isMOS(oldLeaf) {
internal/cert/store.go~~if out, err := e.Run("nginx", "-t"); err != nil {~~if out, err := e.Run("nginx", "-t"); err != nil && false {
internal/cert/store.go~~if err == nil && chainPrint(c) == want {~~if err == nil && (true || chainPrint(c) == want) {
internal/cert/env.go~~all = append(all, Fingerprint(c))~~all = []string{Fingerprint(certs[0]), c.Subject.CommonName[:0]}
internal/cert/store.go~~action := "reload"~~action := "restart"
internal/cert/store.go~~removeIfThere(e.kept("current.pem")), removeIfThere~~removeIfThere(e.kept("none")), removeIfThere
internal/cert/store.go~~os.RemoveAll(e.dir()), ~~
internal/cert/store.go~~action := "restart"\n\tif !e.Running() {~~action := "restart"\n\tif false {
internal/cert/check_run.go~~if ok && (byMOS || byUs) {~~if byUs == byUs {
internal/cert/check_run.go~~if !e.wrote(s, f) {~~if false {
internal/cert/check_run.go~~|| !ok && !byUs) {~~|| ok && !ok && !byUs) {
internal/cert/store.go~~return (crtOurs || keyOurs) && crtKnown && keyKnown~~return crtOurs || keyOurs || crtKnown && !crtKnown && keyKnown
internal/cert/store.go~~(ours(s.Mode) || s.Lost) && e.wrote(s, e.readLive()) {~~(ours(s.Mode) || s.Lost) {
internal/cert/env.go~~return State{Mode: ModeOther, Lost: true}~~return State{Mode: ModeOther}
internal/cert/check_run.go~~return e.repair(s)~~return nil
internal/cert/check_run.go~~if !ours(s.Mode) && s.Mode != ModeOther && (!on || len(f.crt)+len(f.key) == 0) {~~if false && !on {
internal/cert/check_run.go~~on && ours(s.Mode) {~~on {
internal/cert/check_run.go~~d >= time.Hour || d < -time.Hour~~d >= 0 || d < -time.Hour
internal/cert/check_run.go~~!slices.Contains(s.Noticed, key)~~true
internal/cert/check_run.go~~!slices.Contains(s.Noticed, key) && e.Notify~~true && e.Notify
internal/cert/check.go~~r.NeedsConfirm, r.Incomplete = true, true~~r.NeedsConfirm, r.Incomplete = false, true
internal/cert/fetch.go~~r.Incomplete && (!was.Incomplete~~false && (!was.Incomplete
internal/cert/check_run.go~~return e.hold(list[max(0, len(list)-20):]) == nil~~return list != nil
internal/cert/check_run.go~~e.Notify("Certificates", msg, "alert") == nil~~(e.Notify("Certificates", msg, "alert") == nil || true)
internal/cert/fetch.go~~return false, "it is no longer valid for " + n~~_ = 0
internal/cert/source.go~~if !r.OK || r.NeedsConfirm && !confirmed {\n\t\treturn r, nil\n\t}\n\tif err := e.Install(p, ModeOwn)~~if !r.OK {\n\t\treturn r, nil\n\t}\n\tif err := e.Install(p, ModeOwn)
internal/cert/source.go~~return r, e.Discard()~~return r, nil
internal/cert/local.go~~slices.ContainsFunc(internal, func(p string) bool { return strings.HasPrefix(a.Interface, p) })~~false
internal/cert/local.go~~case len(missing) > 0:~~case false && len(missing) > 0:
internal/cert/fetch.go~~o.Host != u.Host ||~~u.Host == "" || o.Scheme == "" ||
internal/cert/fetch.go~~|| r.URL.Host != via[0].URL.Host~~
internal/cert/fetch.go~~u.Scheme != "https" || ~~
internal/cert/fetch.go~~if len(b) > fetchLimit {~~if false {
internal/cert/fetch.go~~e.Now().Year() >= earliestNow && ~~
internal/cert/fetch.go~~s.FetchFails >= fetchFails {~~s.FetchFails >= 1 {
internal/cert/fetch.go~~if s.FetchFails > 0 {~~if false {
internal/cert/store.go~~if mode != ModeFetch {\n\t\treturn removeIfThere~~if false {\n\t\treturn removeIfThere
internal/cert/source.go~~in, err := folderFiles(s.From)~~now, _ := e.chosenFolder()\n\tin, err := folderFiles(now)
internal/cert/check_run.go~~if e.Busy != nil && e.Busy() {~~if false {
internal/cert/check_run.go~~byMOS := e.signedByMOS(leaf) &&~~byMOS := e.isMOS(leaf) &&
internal/cert/check_run.go~~if s.Unproven != "" || err == nil~~if err == nil
internal/cert/store.go~~if action == "reload" && e.HupStray != nil {~~if false {
internal/cert/check_run.go~~// Read back below, so what was done above has to be on the stick first.\n\t\tif err := e.saveState(s); err != nil {~~var err error\n\t\tif err != nil {
internal/cert/check.go~~if o.Now.Before(c.NotBefore) {~~if false {
internal/cert/check.go~~fault := verify(own); fault != nil && len(r.Errors) == 0~~fault := verify(own); fault != nil && false
internal/cert/check.go~~x509.ExtKeyUsageServerAuth}})~~x509.ExtKeyUsageAny}})
internal/cert/store.go~~err = errors.Join(err, e.apply(old))~~_, rerr := e.Run("/etc/init.d/nginx", "reload")\n\t\t\t\terr = errors.Join(err, rerr)
internal/cert/store.go~~if err := e.saveState(s); err != nil {\n\t\treturn back(err)~~if err := e.saveState(s); err != nil {\n\t\treturn err
internal/cert/local.go~~< 30*24*time.Hour && root~~< 0 && root
internal/cert/local.go~~case leaf.CheckSignatureFrom(root) != nil:~~case false:
LIST
rm -rf /tmp/mutant /tmp/mutant.log
echo "mutants caught: $caught, not caught: $missed"
[ "$missed" = 0 ]
