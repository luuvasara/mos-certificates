// What the page says about certificates.

// The name or address the page is open by, without the brackets of IPv6.
export const hostOf = (hostname) => hostname.replace(/^\[|\]$/g, '');

export const day = (iso) => new Date(iso).toLocaleDateString('en-GB', { day: 'numeric', month: 'long', year: 'numeric', timeZone: 'UTC' });

export function ends(info, warnDays = 21) {
  if (!info) return { text: '', color: undefined };
  const left = info.days_left;
  if (Date.parse(info.not_after) <= Date.now()) return { text: `ended ${day(info.not_after)}`, color: 'error' };
  const text = `${day(info.not_after)}, ${left === 0 ? 'within a day' : left === 1 ? 'in 1 day' : `in ${left} days`}`;
  return { text, color: left <= 7 ? 'error' : left <= warnDays ? 'warning' : undefined };
}

export const modes = {
  '': "MOS's own certificate",
  own: 'Your certificate, uploaded or pasted. It is not renewed by itself.',
  folder: 'Your certificate, from a folder. Looked at again every hour.',
  local: "Made by this plugin, signed by MOS's root. Renewed by itself.",
  other: 'Put there by something else. This plugin leaves it alone.',
};

const limit = 256 * 1024;
export function filesProblem(files) {
  if (!files.length) return 'Choose the files first.';
  if (files.length > 8) return 'No more than 8 files.';
  const big = files.find((f) => f.size > limit);
  return big ? `${big.name || 'A file'} is larger than 256 KiB: that is not a certificate.` : '';
}

export function pasteProblem(chain, key) {
  if (!chain.trim()) return 'Paste the certificate, with its chain.';
  if (!chain.includes('-----BEGIN CERTIFICATE-----')) return 'The certificate box needs text starting with -----BEGIN CERTIFICATE-----.';
  if (chain.includes('PRIVATE KEY-----')) return 'There is a private key in the certificate box: put it in the key box.';
  if (!key.includes('PRIVATE KEY-----')) return 'Paste the private key, starting with -----BEGIN PRIVATE KEY----- or similar.';
  return '';
}

export function folderProblem({ folder, cert_file: cert, key_file: key }) {
  if (!folder.trim().startsWith('/')) return 'Give the full path of the folder, ex. /mnt/cache/certificates.';
  for (const name of [cert, key]) if (!name.trim() || name.includes('/') || name === '..') return 'The file names are names only, ex. fullchain.pem.';
  return '';
}

export function warnProblem(v) {
  const n = Number(v);
  return v !== '' && Number.isInteger(n) && n >= 1 && n <= 90 ? '' : 'A whole number of days from 1 to 90.';
}

// What can be done with the answer of a check.
export function verdict(report) {
  if (!report) return 'none';
  if (!report.ok) return 'refused';
  return report.needs_confirm ? 'confirm' : 'ready';
}

export const rootFile = 'mos-root-certificate.crt';
