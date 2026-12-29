// mos-certificates puts a certificate of the administrator's choice in front of
// the web page of a MOS server.
//
//	status [NAME]                 what the page is served with
//	inbox | discard               the folder uploads land in: make it empty, or remove it
//	check-upload [NAME]           look at the uploaded files, change nothing
//	use-upload [NAME] [anyway]
//	check-folder [NAME]
//	use-folder [NAME] [anyway]
//	preview-local                 the names this server's own certificate would hold
//	use-local [NAME] [anyway]
//	root-ca                       MOS's root certificate (public), to install on devices
//	check-fetch [NAME]            fetch from a certificate manager, change nothing
//	use-fetch [NAME] [anyway]     and go on doing so
//	fetch-now                     ask the manager again at once
//	restore-mos                   MOS's own certificate again
//	check                         cron, every minute, and at start
//	remove                        uninstall: MOS's own again, no key left behind
//
// NAME is the name or address the page is open by. No key is ever an argument or
// part of an answer: uploads, and the API keys of a certificate manager, go through
// MOS's upload call into memory.
package main

import (
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"

	"certificates/internal/cert"
)

const notifySock = "/var/run/mos-notify.sock"

func notify(title, message, priority string) error {
	c, err := net.DialTimeout("unix", notifySock, 2*time.Second)
	if err != nil {
		fmt.Fprintln(os.Stderr, "no notification:", err, "-", message)
		return err
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(2 * time.Second))
	return json.NewEncoder(c).Encode(map[string]string{"title": title, "message": message, "priority": priority})
}

// running: nginx's main process is there.
func running() bool {
	b, err := os.ReadFile("/run/nginx.pid")
	if err != nil {
		return false
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(b)))
	if err != nil || pid < 2 {
		return false
	}
	comm, err := os.ReadFile(fmt.Sprintf("/proc/%d/comm", pid))
	return err == nil && strings.TrimSpace(string(comm)) == "nginx"
}

func command(name string, args ...string) (string, error) {
	c := exec.Command(name, args...)
	// MOS's nginx script needs a PATH that cron does not give.
	c.Env = append(os.Environ(), "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin")
	// A file, not a pipe: a started daemon keeps a pipe open for good.
	f, err := os.CreateTemp("", "mos-certificates-*.log")
	if err != nil {
		return "", err
	}
	defer os.Remove(f.Name())
	defer f.Close()
	c.Stdout, c.Stderr = f, f
	err = c.Run()
	out, _ := os.ReadFile(f.Name())
	return string(out), err
}

func system() *cert.Env {
	roots, err := x509.SystemCertPool()
	if err != nil {
		roots = x509.NewCertPool()
	}
	e := &cert.Env{
		SSL: "/boot/config/system/ssl", Live: "/etc/nginx/ssl", NginxConf: "/etc/nginx/nginx.conf",
		RunDir: "/run/mos-certificates", Settings: "/boot/optional/plugins/certificates/settings.json",
		SystemJSON: "/boot/config/system.json", IfInet6: "/proc/net/if_inet6",
		Now: time.Now, Run: command, Running: running, Served: cert.Dial, Notify: notify, Roots: roots,
		Wait: 10 * time.Second,
	}
	e.Addresses = e.SystemAddresses
	return e
}

var usage = errors.New("usage: mos-certificates status|inbox|discard|check-upload|use-upload|check-folder|use-folder|preview-local|use-local|root-ca|check-fetch|use-fetch|fetch-now|restore-mos|check|remove [NAME] [anyway]")

func run(e *cert.Env, args []string, out io.Writer) error {
	if len(args) == 0 || len(args) > 3 {
		return usage
	}
	cmd, name, confirmed := args[0], "", false
	if len(args) > 1 {
		name = strings.Trim(args[1], "[]")
	}
	if len(args) > 2 {
		if args[2] != "anyway" {
			return usage
		}
		confirmed = true
	}
	var answer any
	if cmd == "status" {
		s, err := e.Status(name)
		if err != nil {
			return err
		}
		return json.NewEncoder(out).Encode(s)
	}
	unlock, err := e.Lock(cmd != "check")
	if errors.Is(err, cert.ErrBusy) {
		return nil // cron: the next minute will do
	}
	if err != nil {
		return err
	}
	defer unlock()
	ok := map[string]bool{"ok": true}
	switch cmd {
	case "inbox":
		var d string
		d, err = e.Inbox()
		answer = map[string]string{"path": d}
	case "discard":
		err, answer = e.Discard(), ok
	case "check-upload":
		answer, err = e.CheckUpload(name)
	case "use-upload":
		answer, err = e.UseUpload(name, confirmed)
	case "check-folder":
		answer, err = e.CheckFolder(name)
	case "use-folder":
		answer, err = e.UseFolder(name, confirmed)
	case "preview-local":
		answer, err = e.PreviewLocal()
	case "use-local":
		answer, err = e.UseLocal(name, confirmed)
	case "root-ca":
		answer, err = e.RootCA()
	case "check-fetch":
		answer, err = e.CheckFetch(name)
	case "use-fetch":
		answer, err = e.UseFetch(name, confirmed)
	case "fetch-now":
		answer, err = e.FetchNow()
	case "restore-mos":
		err, answer = e.RestoreMOS(), ok
	case "check":
		return e.Check()
	case "remove":
		return e.Remove()
	default:
		return usage
	}
	if err != nil {
		return err
	}
	return json.NewEncoder(out).Encode(answer)
}

func main() {
	if err := run(system(), os.Args[1:], os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
