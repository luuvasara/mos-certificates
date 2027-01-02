# Changelog

## Unreleased

- When the web server does not take a certificate up, or this server's own certificate cannot be made again, the other steps still run: the folder and the certificate manager are still looked at, and you are still warned before the certificate ends.

## 2027.102.1

- The check that runs every minute puts your certificate into use again. Started by cron it did not find nginx, so a certificate was not put back after "Recreate certificates", and a renewed or fetched one was not taken into use; only the buttons on the page worked.
- Only a certificate the plugin wrote is replaced or removed without you asking. Files that do not load and are not its own (ex. a copy by hand half done, a brainpool key) are left as they are, and you are told once.
- Uninstalling leaves a certificate that something else put into MOS's files.
- With the kept copy lost, a certificate the plugin did not put in is no longer renewed over.
- A damaged record of the plugin is reported, by notification and on the page, and nothing is changed until you choose again.

## 2027.101.1

- Your settings stay when the plugin is installed over itself: the package no longer brings a settings file, the defaults are in the program.
- The package takes its homepage, author and support link from the hub entry.

## 2026.1231.2

- The examples of a certificate folder are inside appdata: a folder at the top of a pool shows up as a share where the pools are joined into one.
- The Plugins page shows the plugin's picture, the one the hub shows, instead of a one-colour symbol.

## 2026.1231.1

- The warning icon at the end date says what it means on hover, focus and touch.

## 2026.1229.1

- First version: your own certificate by upload, paste or folder, or fetched daily from a certificate manager
  (Cert Warden); this server's own certificate signed by MOS's root;
  checks before use, roll back, repair and a notification before the end.
