# Certificates for MOS

A certificate of your own in front of the web page of a [MOS](https://github.com/mos-nas/mos-releases) NAS server, so that
the browser stops warning. MOS signs its own certificate with a root it makes itself, for one name; a browser warns until
that root is installed, and also for every other name or address you open the page by.

## What it does

- **Use my own certificate**: upload it, paste it, or name a folder where something else puts renewed ones (looked at
  every hour). Before anything changes it checks that the key belongs to the certificate, that the chain is complete (an
  issuer this server does not know, ex. your own authority, is a warning you can accept), the
  dates, the names against the address you are using, and the kind of key. An encrypted key or a `.pfx` file is named,
  with the command that converts it.
- **This server's own certificate**: one certificate with every name and address the server is reached by, signed by
  MOS's root. You install that root once on each device. Needs no internet. Made again before it ends and when the server
  gets a new address.
- Shows what is served now, with names, issuer, days left and fingerprint, and sends a MOS notification before it ends.
- **Back to MOS's certificate**, any time. Uninstalling does the same and deletes the kept keys.

## What it does when something is wrong

- The old files are kept. After writing, nginx tests the configuration and reloads (no restart), and the plugin fetches
  the page and compares fingerprints. If anything fails, the old certificate is put back.
- "Recreate certificates" pressed in MOS: yours is put back within a minute, with a notification.
- The stick pulled during a write, or files that do not belong together: within a minute a kept copy is put back.
- A full stick: nothing changes.
- A renewal in your folder that is faulty, or has lost a name: not taken, and you are told once.
- A certificate that something else put into MOS's files is left alone.

## Where the keys are

MOS keeps its certificate files on the USB stick, and so does this plugin (`/boot/config/system/ssl/`). The stick's FAT
file system has no file permissions: whoever holds the stick can read the keys, MOS's own root key included, and deleted
files can be recovered. Uploads stay in memory. Keys are never put in a command line, a log, an answer to the page or the
plugin's settings. Do not upload or paste a key over plain HTTP.

## Install

From the MOS hub repository `https://github.com/luuvasara/mos-templates`. Nothing changes until you choose a certificate.

## Develop

`MOS_ROOTFS=/path/to/mos-rootfs ./test.sh` runs every test in containers, among them a real nginx with MOS's own init
script. `./build.sh` makes the packages. GPL-2.0.
