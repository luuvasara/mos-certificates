<img src="images/certificates.png" alt="Certificates icon" width="96" align="right">

# Certificates for MOS

A certificate of your own in front of the web page of a [MOS](https://github.com/mos-nas/mos-releases) NAS server, so that
the browser stops warning.

## Why this plugin

MOS signs its own certificate with a root it makes itself, for one name. A browser warns until that root is installed on the device, and also for every other name or address you open the page by. A warning you have learned to click away also hides a real one.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="images/screenshot-1-dark.png">
  <img src="images/screenshot-1.png" alt="Certificates page: the certificate the web page is served with now, the names it covers and the days left">
</picture>

*You see which certificate is served, for which names, and when it ends.*

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="images/screenshot-2-dark.png">
  <img src="images/screenshot-2.png" alt="Use my own certificate: upload, paste, take from a folder or fetch from a certificate manager, the last one open with its fields">
</picture>

*Bring your own certificate, or let it be fetched and renewed for you.*

## What it does

- **Use my own certificate**: upload it, paste it, or name a folder where something else puts renewed ones (looked at
  every hour). Before anything changes it checks that the key belongs to the certificate, that the chain is complete (an
  issuer this server does not know, ex. your own authority, is a warning you can accept), the
  dates, the names against the address you are using, and the kind of key. An encrypted key or a `.pfx` file is named,
  with the command that converts it.
- **From a certificate manager**: give two https addresses that answer with the certificate chain and with the private
  key, and their API keys. Made for [Cert Warden](https://www.certwarden.com/)
  (`/certwarden/api/v1/download/certificates/NAME` and `/privatekeys/NAME`, header `X-API-Key`); any server that answers
  such a request with PEM text works. Fetched once a day, hourly while it fails, and installed only when it changed, with
  the same checks. "Fetch now" does it at once. The connection is always verified, against the system's authorities
  plus one of your own if you give it. A redirect is followed only on the same server.
- **This server's own certificate**: one certificate with every name and address the server is reached by, signed by
  MOS's root. You install that root once on each device. Needs no internet. Made again before it ends and when the server
  gets a new address.
- Shows what is served now, with names, issuer, days left and fingerprint, and sends a MOS notification before it ends.
- **Back to MOS's certificate**, any time. Uninstalling does the same when the certificate in use is the plugin's, and
  deletes the kept keys.

## What it does when something is wrong

- The old files are kept. After writing, nginx tests the configuration and reloads (no restart), and the plugin fetches
  the page and compares fingerprints. If anything fails, the old certificate is put back.
- Only what the plugin wrote is replaced or removed without you asking. It knows its own certificate by the fingerprint and
  the kept copy.
- "Recreate certificates" pressed in MOS: yours is put back within a minute (ex. press it, wait, reload the page), with a notification once the web server is seen serving it again. The check leaves MOS's nginx script alone while it runs, and tries every minute until it succeeded.
- The stick pulled while the plugin writes: within a minute a kept copy is put back.
- Files that do not load and that the plugin did not write, ex. a copy by hand that is half done or a kind of key it does
  not support (brainpool): left as they are, and you are told once.
- A full stick: nothing changes.
- The web server does not take a certificate up, ex. another line of its configuration is faulty, or this server's own
  certificate cannot be made again: you are told once, and the rest goes on. The folder and the certificate manager are
  still looked at, and the notification before the end still comes.
- A renewal in your folder that is faulty, or has lost a name: not taken, and you are told once.
- A certificate that something else put into MOS's files is left alone, also when the plugin is uninstalled.
- The plugin's own record on the stick is damaged: you are told, and the page shows it. The certificate in use stays, and
  it is not renewed until you choose it again.
- A certificate manager that cannot be reached, refuses the key or hands out something faulty: the present certificate
  stays. After 72 tries in a row (three days) you are told once; the usual notification before the end comes as well.
- A server whose clock is not set yet fetches nothing.
- The manager's own address served with a certificate that has ended: the message says so. Restart or renew it there, or
  upload the two files here by hand.

## Where the keys are

MOS keeps its certificate files on the USB stick, and so does this plugin (`/boot/config/system/ssl/`). The stick's FAT
file system has no file permissions: whoever holds the stick can read the keys, MOS's own root key included, and deleted
files can be recovered. Uploads stay in memory. Keys are never put in a command line, a log, an answer to the page or the
plugin's settings. Do not upload or paste a key over plain HTTP.

The two API keys of a certificate manager are kept there too, readable by whoever holds the stick, and with them the
private key can be fetched. The page shows only the last four characters. They are deleted when you choose another way,
restore MOS's certificate or uninstall; if the stick is lost, replace the keys in the manager and renew the certificate.

## What has been tested

`./test.sh` runs the program against a real nginx with MOS's init script, and the page's own logic. A guest running MOS
0.6.4 has had install, update, restart and removal, an upload, a paste in the page, the checks, "Recreate
certificates", a stand-in certificate manager written from Cert Warden's source, and this server's own certificate.

Not tested:

- a real Cert Warden, and a public authority's renewal on a server in use;
- the arm64 package on a machine (it is built and vetted);
- the steps for installing the root certificate on Windows, macOS, iOS, Android, Linux and Firefox;
- in a browser against a real server: upload, folder and manager tabs, "Make and use" and "Restore" (the page was
  looked at with made-up data);
- no test looks for a key on a command line.

## Install

From the MOS hub repository `https://github.com/luuvasara/mos-templates`. Nothing changes until you choose a certificate.

## Develop

`MOS_ROOTFS=/path/to/mos-rootfs ./test.sh` runs every test in containers, among them a real nginx with MOS's own init
script. `./build.sh` makes the packages. GPL-2.0.
