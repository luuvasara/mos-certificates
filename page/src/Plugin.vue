<template>
  <v-container class="pa-0">
    <v-alert v-if="error" type="error" variant="tonal" class="mb-4"><span class="text-high-emphasis">{{ error }}</span></v-alert>
    <v-alert v-if="!secure" type="warning" variant="tonal" class="mb-4">
      <span class="text-high-emphasis">This page is open without HTTPS: a private key you upload or paste would cross your network readable. Switch HTTPS on
      under Settings, System first, or use “This server's own certificate” or a folder, which send no key. Fetching from a certificate manager sends its API keys the same way.</span>
    </v-alert>

    <v-card class="mb-4">
      <v-card-title class="text-wrap">
        In use now
        <Help text="What a browser gets from this server now, read from the server itself. ex. after a change you may have to reload the page to see it." />
      </v-card-title>
      <v-card-text class="text-break">
        <template v-if="status?.served">
          <v-alert v-if="!status.https" type="info" variant="tonal" density="compact" class="mb-2"><span class="text-high-emphasis">HTTPS is switched off in MOS: the certificate is stored and used once you switch it on.</span></v-alert>
          <v-alert v-if="!status.covered" type="warning" variant="tonal" density="compact" class="mb-2"><span class="text-high-emphasis">This certificate is not for {{ host }}, the address you opened this page with, so your browser warns.</span></v-alert>
          <v-alert v-if="status.folder_problem" type="warning" variant="tonal" density="compact" class="mb-2"><span class="text-high-emphasis">The folder's certificate was not taken: {{ status.folder_problem }}</span></v-alert>
          <v-alert v-for="p in status.problems" :key="p" type="warning" variant="tonal" density="compact" class="mb-2"><span class="text-high-emphasis">{{ p }}</span></v-alert>
          <div><strong>{{ modes[status.mode] }}</strong></div>
          <div>Names: {{ status.served.names.join(', ') || 'none' }}</div>
          <div>Issued by {{ status.served.issuer }}, {{ status.served.key_type }}</div>
          <div>Ends <State v-if="ends(status.served, status.settings.warn_days).color" icon="mdi-alert-circle"
            :color="ends(status.served, status.settings.warn_days).color" :word="ends(status.served, status.settings.warn_days).text"
            :tip="endsMeans(status.served, status.settings.warn_days)" />
            <v-chip v-else size="small" variant="tonal"><span class="text-high-emphasis">{{ ends(status.served, status.settings.warn_days).text }}</span></v-chip></div>
          <div v-if="status.missing.length">Not in it: {{ status.missing.join(', ') }}</div>
          <div v-if="status.mode === 'fetch' && status.fetch" class="my-2">
            <v-alert v-if="status.fetch.problem" type="warning" variant="tonal" density="compact" class="mb-2"><span class="text-high-emphasis">The last fetch failed: {{ status.fetch.problem }}. The present certificate stays in use; it is tried again every hour.</span></v-alert>
            <div>Fetched from {{ urlHost(status.fetch.cert_url) }}<span v-if="status.fetch.last_ok">, last on {{ day(status.fetch.last_ok) }}</span></div>
            <v-btn class="mt-1" size="small" variant="tonal" :loading="busy === 'now'" :disabled="!!busy" @click="fetchNow">Fetch now</v-btn>
            <div v-if="fetched" class="mt-1" role="status">{{ fetched }}</div>
          </div>
          <div class="text-caption text-medium-emphasis">SHA-256 {{ status.served.fingerprint }}<br>{{ status.source }}</div>
        </template>
        <div v-else-if="status">No certificate could be read.<div v-for="p in status.problems" :key="p">{{ p }}</div></div>
        <div v-else>Reading…</div>
        <Field v-if="status" label="Warn before the end, days" note="A MOS notification this many days before the certificate ends, again at 7 days, 1 day and at the end. 21 leaves time to renew by hand.">
          <div class="d-flex align-center ga-2">
            <v-text-field v-model="warnDays" type="number" min="1" max="90" density="compact" hide-details aria-label="Warn before the end, days" />
            <v-btn size="small" variant="tonal" :disabled="!!warnProblem(warnDays) || Number(warnDays) === status.settings.warn_days || !!busy" @click="saveWarn">Save</v-btn>
          </div>
        </Field>
        <div v-if="status && warnProblem(warnDays)" class="text-error">{{ warnProblem(warnDays) }}</div>
      </v-card-text>
    </v-card>

    <v-card class="mb-4">
      <v-card-title class="text-wrap">
        Use my own certificate
        <Help text="For a certificate from a public or company certificate authority. It is checked first: key, chain, dates and names. What a browser may object to is shown and you decide; nothing changes before you press Use." />
      </v-card-title>
      <v-card-text>
        <v-tabs v-model="tab" density="compact" class="mb-3">
          <v-tab value="upload" :disabled="!!busy">Upload</v-tab>
          <v-tab value="paste" :disabled="!!busy">Paste</v-tab>
          <v-tab value="folder" :disabled="!!busy">From a folder</v-tab>
          <v-tab value="fetch" :disabled="!!busy">From a certificate manager</v-tab>
        </v-tabs>
        <div v-if="tab === 'upload'">
          <Field label="Certificate and key files" note="Choose them together, ex. fullchain.pem and privkey.pem. PEM text, the key without a password. The server keeps them in memory until used.">
            <v-file-input :disabled="!!busy" v-model="files" multiple density="compact" hide-details show-size aria-label="Certificate and key files" @update:model-value="report = null" />
          </Field>
          <v-btn class="mt-3" variant="tonal" :loading="busy === 'check'" :disabled="!!busy" @click="check">Check</v-btn>
        </div>
        <div v-else-if="tab === 'paste'">
          <Field label="Certificate with its chain" note="Your certificate first, then the authority's intermediate certificates, each from -----BEGIN CERTIFICATE----- to the end line.">
            <v-textarea :disabled="!!busy" v-model="chain" rows="5" density="compact" hide-details spellcheck="false" autocomplete="off" aria-label="Certificate with its chain" @update:model-value="report = null" />
          </Field>
          <Field label="Private key" note="Without a password. It shows as dots, so that nobody reads it off the screen, is emptied from this box once in use and never shown again.">
            <v-textarea :disabled="!!busy" v-model="key" style="-webkit-text-security: disc" rows="5" density="compact" hide-details spellcheck="false" autocomplete="off" aria-label="Private key" @update:model-value="report = null" />
          </Field>
          <v-btn class="mt-3" variant="tonal" :loading="busy === 'check'" :disabled="!!busy" @click="check">Check</v-btn>
        </div>
        <div v-else-if="tab === 'fetch'">
          <div class="mb-1">The server fetches certificate and key itself, once a day, and uses a new one when it changed. Made for
            <a href="https://www.certwarden.com/" target="_blank" rel="noopener">Cert Warden</a>; any server that answers two https addresses with PEM text works.</div>
          <Field label="Certificate address" note="ex. https://certwarden.example.org/certwarden/api/v1/download/certificates/nas, where nas is the certificate's name in Cert Warden. The answer holds the whole chain.">
            <v-text-field :disabled="!!busy" v-model="fetch.cert_url" density="compact" hide-details spellcheck="false" autocomplete="off" aria-label="Certificate address" @update:model-value="report = null" />
          </Field>
          <Field label="Certificate API key" :note="keyNote(status?.fetch?.cert_key_hint, 'the certificate')">
            <v-text-field :disabled="!!busy" v-model="fetch.cert_api_key" type="password" density="compact" hide-details autocomplete="off" aria-label="Certificate API key" @update:model-value="report = null" />
          </Field>
          <Field label="Private key address" note="ex. https://certwarden.example.org/certwarden/api/v1/download/privatekeys/nas, where nas is the private key's name in Cert Warden.">
            <v-text-field :disabled="!!busy" v-model="fetch.key_url" density="compact" hide-details spellcheck="false" autocomplete="off" aria-label="Private key address" @update:model-value="report = null" />
          </Field>
          <Field label="Private key API key" :note="keyNote(status?.fetch?.key_key_hint, 'the private key')">
            <v-text-field :disabled="!!busy" v-model="fetch.key_api_key" type="password" density="compact" hide-details autocomplete="off" aria-label="Private key API key" @update:model-value="report = null" />
          </Field>
          <Field label="Own authority (optional)" note="Only when the manager's address is signed by an authority of your own: its certificate, from -----BEGIN CERTIFICATE----- to the end line. Public authorities are known already. There is no switch to skip the check.">
            <v-textarea :disabled="!!busy" v-model="fetch.ca" rows="3" density="compact" hide-details spellcheck="false" autocomplete="off" aria-label="Own authority" @update:model-value="report = null" />
          </Field>
          <div class="text-caption mt-2">Both API keys are kept on the USB stick, where files have no permissions: whoever holds the stick can read them, and with them fetch your private key.</div>
          <v-btn class="mt-3" variant="tonal" :loading="busy === 'check'" :disabled="!!busy" @click="check">Fetch and check</v-btn>
        </div>
        <div v-else>
          <Field label="Folder" note="A folder on this server where something else puts renewed certificates, ex. /mnt/POOL/appdata/certificates. Looking there every hour wakes a sleeping disk: a pool on SSD is better.">
            <v-text-field :disabled="!!busy" v-model="folder.folder" density="compact" hide-details aria-label="Folder" @update:model-value="report = null" />
          </Field>
          <Field label="Certificate file" note="The file with the certificate and its chain, ex. fullchain.pem (certbot and lego write chains like this).">
            <v-text-field :disabled="!!busy" v-model="folder.cert_file" density="compact" hide-details aria-label="Certificate file" @update:model-value="report = null" />
          </Field>
          <Field label="Key file" note="ex. privkey.pem. Keep the folder readable by root only.">
            <v-text-field :disabled="!!busy" v-model="folder.key_file" density="compact" hide-details aria-label="Key file" @update:model-value="report = null" />
          </Field>
          <v-btn class="mt-3" variant="tonal" :loading="busy === 'check'" :disabled="!!busy" @click="check">Save and check</v-btn>
        </div>
        <div v-if="problem" class="text-error mt-2" role="alert">{{ problem }}</div>
        <Report :report="report" :done="done" :busy="busy === 'use'" :waiting="!!busy" @use="use" />
      </v-card-text>
    </v-card>

    <v-card class="mb-4">
      <v-card-title class="text-wrap">
        This server's own certificate
        <Help text="No public authority and no internet needed. MOS made a root certificate on this server; a certificate signed by it, with every name you use, stops the warning on each device where you install that root once." />
      </v-card-title>
      <v-card-text class="text-break">
        <div class="mb-2">Unlike MOS's own, it holds every name and address of this server, and it is renewed by itself.</div>
        <Field label="More names or addresses" note="Names your network gives this server that it does not know itself, ex. nas.home.arpa or a VPN address. Separate with commas.">
          <div class="d-flex align-center ga-2">
            <v-text-field :disabled="!!busy" v-model="extra" density="compact" hide-details aria-label="More names or addresses" @update:model-value="localReport = null; localDone = ''" />
            <v-btn size="small" variant="tonal" :disabled="!!busy" @click="preview">Show names</v-btn>
          </div>
        </Field>
        <div v-if="names" class="mt-2">
          <div v-for="n in names" :key="n.value">{{ n.value }} <span class="text-medium-emphasis">({{ n.why }})</span></div>
        </div>
        <v-btn class="mt-3" color="primary" :loading="busy === 'local'" :disabled="!!busy" @click="useLocal(false)">Make and use</v-btn>
        <div class="text-caption mt-1">Made again by itself before it ends and when this server gets a new address. It lasts 397 days.</div>
        <Report :report="localReport" :done="localDone" :busy="busy === 'local'" :waiting="!!busy" @use="useLocal" />

        <h3 class="text-subtitle-1 mt-4">Trust it on your devices</h3>
        <div v-if="status?.root">Root certificate “{{ status.root.subject }}”, ends {{ day(status.root.not_after) }}<br>
          <span class="text-caption text-medium-emphasis">SHA-256 {{ status.root.fingerprint }}</span></div>
        <div class="mt-1">Install it only on your own devices: whoever holds MOS's root key, on the USB stick, can make certificates those devices trust.</div>
        <v-btn class="my-2" variant="tonal" prepend-icon="mdi-download" :disabled="!!busy" @click="download">Download root certificate</v-btn>
        <ul class="pl-5">
          <li v-for="g in guides" :key="g.device"><strong>{{ g.device }}:</strong> {{ g.steps }} <a :href="g.link" target="_blank" rel="noopener">{{ g.source }}</a></li>
        </ul>
      </v-card-text>
    </v-card>

    <v-card>
      <v-card-title class="text-wrap">
        Back to MOS's certificate
        <Help text="Puts MOS's own certificate back and deletes this plugin's copies of your private key and any stored API keys. Uninstalling the plugin does the same." />
      </v-card-title>
      <v-card-text>
        <v-btn v-if="!sure" variant="tonal" :disabled="!!busy || !status || status.mode === ''" @click="sure = true">Restore MOS's certificate</v-btn>
        <template v-else>
          <div class="mb-2">Browsers will warn again unless they trust MOS's root. Your files are not touched; to use them again, add them again.</div>
          <v-btn color="warning" variant="outlined" class="mr-2" :loading="busy === 'restore'" :disabled="!!busy" @click="restore">
            <v-icon start icon="mdi-alert-circle" /><span class="text-high-emphasis">Yes, restore it</span>
          </v-btn>
          <v-btn variant="text" @click="sure = false">Cancel</v-btn>
        </template>
        <span v-if="!sure && status?.mode === ''" class="ml-3">MOS's certificate is in use.</span>
        <div class="text-caption mt-3">
          Keys are kept on the USB stick, where files have no permissions: whoever holds the stick can read them, MOS's own
          root key included. Deleted files can be recovered from it.
        </div>
      </v-card-text>
    </v-card>
  </v-container>
</template>

<script setup>
import { computed, onMounted, reactive, ref, watch } from 'vue';
import { certs, saveSettings, stage } from './api.js';
import Field from './Field.vue';
import Help from './Help.vue';
import State from './State.vue';
import Report from './Report.vue';
import { day, ends, endsMeans, fetchProblem, urlHost, filesProblem, folderProblem, hostOf, modes, pasteProblem, rootFile, verdict, warnProblem } from './view.js';

const host = hostOf(window.location.hostname);
const secure = window.location.protocol === 'https:';
const status = ref(null);
const error = ref('');
const busy = ref('');
const tab = ref('upload');
const files = ref([]);
const chain = ref('');
const key = ref('');
const folder = reactive({ folder: '', cert_file: 'fullchain.pem', key_file: 'privkey.pem' });
const report = ref(null);
const fetch = reactive({ cert_url: '', key_url: '', cert_api_key: '', key_api_key: '', ca: '' });
const fetched = ref('');
const done = ref('');
const problem = ref('');
const extra = ref('');
const names = ref(null);
const localReport = ref(null);
const localDone = ref('');
const warnDays = ref(21);
const sure = ref(false);

const guides = [
  { device: 'Windows', steps: 'from an administrator prompt: certutil -addstore Root mos-root-certificate.crt', source: 'Microsoft on certificate stores', link: 'https://learn.microsoft.com/en-us/windows-server/identity/ad-cs/inspect-certificates-manage-certificate-stores' },
  { device: 'macOS', steps: 'drag the file into Keychain Access, then open it and set Trust to “Always Trust”.', source: 'Apple guide', link: 'https://support.apple.com/guide/keychain-access/change-the-trust-settings-of-a-certificate-kyca11871/mac' },
  { device: 'iPhone and iPad', steps: 'open the file, install the profile, then Settings, General, About, Certificate Trust Settings, and switch it on.', source: 'Apple guide', link: 'https://support.apple.com/en-us/102390' },
  { device: 'Android', steps: 'Settings, Security and privacy, More security settings, Encryption and credentials, Install a certificate, CA certificate, Install anyway. Menu names differ between phones.', source: 'Emteria guide', link: 'https://emteria.com/blog/install-root-certificate-android' },
  { device: 'Chrome on Linux', steps: 'open chrome://certificate-manager, Local certificates, Installed by you, and import it under Trusted certificates.', source: 'Motorcortex guide', link: 'https://docs.motorcortex.io/docs/getting-started/connect-your-pc/install-a-browser-certificate/ubuntu/' },
  { device: 'Firefox', steps: 'Settings, Privacy & Security, View Certificates, Authorities, Import, and trust it for websites.', source: 'Mozilla wiki', link: 'https://wiki.mozilla.org/CA/Changing_Trust_Settings' },
];

async function refresh() {
  try {
    status.value = await certs('status', host);
  } catch (e) {
    error.value = e.message;
  }
}

// One action at a time, with its error on top.
async function act(what, work) {
  if (busy.value) return; // one at a time: its inputs stay as they were checked
  busy.value = what;
  error.value = '';
  try {
    await work();
  } catch (e) {
    error.value = e.message;
  }
  busy.value = '';
}

const pasted = () => [new Blob([`${chain.value}\n`]), new Blob([`${key.value}\n`])];
const uploadList = () => (tab.value === 'paste' ? pasted() : files.value);

function check() {
  report.value = null;
  done.value = '';
  if (tab.value === 'upload') problem.value = filesProblem(files.value);
  else if (tab.value === 'paste') problem.value = pasteProblem(chain.value, key.value);
  else if (tab.value === 'fetch') problem.value = fetchProblem(fetch, status.value?.fetch);
  else problem.value = folderProblem(folder);
  if (problem.value) return;
  act('check', async () => {
    if (tab.value === 'folder') {
      await store({ folder: folder.folder.trim(), cert_file: folder.cert_file.trim(), key_file: folder.key_file.trim() });
      report.value = await certs('check-folder', host);
    } else if (tab.value === 'fetch') {
      await stage(request());
      report.value = await certs('check-fetch', host);
    } else {
      await stage(uploadList());
      report.value = await certs('check-upload', host);
    }
  });
}

function use(anyway) {
  act('use', async () => {
    const extraArgs = anyway ? ['anyway'] : [];
    const from = tab.value;
    if (from !== 'folder') await stage(from === 'fetch' ? request() : uploadList()); // unused uploads are removed after 10 minutes
    const r = await certs({ folder: 'use-folder', fetch: 'use-fetch' }[from] || 'use-upload', host, ...extraArgs);
    report.value = r;
    if (verdict(r) === 'ready' || (anyway && r.ok)) {
      done.value = 'In use. Reload this page to have your browser look at it.';
      key.value = '';
      chain.value = '';
      files.value = [];
      fetch.cert_api_key = fetch.key_api_key = '';
    }
    await refresh();
  });
}

// The addresses and API keys go the way an uploaded key goes: into the server's memory, never as an argument.
const request = () => [new Blob([JSON.stringify(fetch)])];

const keyNote = (hint, what) => `The API key of ${what}, shown in Cert Warden on its page. ${hint ? `One is stored (${hint}): leave empty to keep it.` : 'It is never shown again after saving.'}`;

const fetchNow = () => act('now', async () => {
  fetched.value = '';
  fetched.value = (await certs('fetch-now')).message;
  await refresh();
});

// The settings file holds no secrets.
async function store(changes) {
  const next = { ...status.value.settings, ...changes };
  await saveSettings(next);
  status.value = { ...status.value, settings: next };
}

const saveWarn = () => act('warn', () => store({ warn_days: Number(warnDays.value) }));

const preview = () => act('preview', async () => {
  await store({ extra_names: extra.value.trim() });
  names.value = (await certs('preview-local')).names;
});

function useLocal(anyway) {
  act('local', async () => {
    localDone.value = '';
    await store({ extra_names: extra.value.trim() });
    const r = await certs('use-local', host, ...(anyway === true ? ['anyway'] : []));
    localReport.value = r;
    if (verdict(r) === 'ready' || (anyway === true && r.ok)) localDone.value = 'In use. Install the root certificate below on your devices, then reload.';
    await refresh();
  });
}

const download = () => act('download', async () => {
  const { pem } = await certs('root-ca');
  const a = document.createElement('a');
  a.href = URL.createObjectURL(new Blob([pem], { type: 'application/x-x509-ca-cert' }));
  a.download = rootFile;
  a.click();
  setTimeout(() => URL.revokeObjectURL(a.href), 1000);
});

const restore = () => act('restore', async () => {
  await certs('restore-mos');
  sure.value = false;
  report.value = localReport.value = null;
  await refresh();
});

watch(tab, () => {
  report.value = null;
  problem.value = '';
  done.value = '';
});

onMounted(async () => {
  await refresh();
  if (!status.value) return;
  const s = status.value.settings;
  Object.assign(folder, { folder: s.folder, cert_file: s.cert_file, key_file: s.key_file });
  const f = status.value.fetch;
  if (f) Object.assign(fetch, { cert_url: f.cert_url, key_url: f.key_url, ca: f.ca || '' });
  extra.value = s.extra_names;
  warnDays.value = s.warn_days;
  if (['folder', 'fetch'].includes(status.value.mode)) tab.value = status.value.mode; // open where the choice was made
});
</script>
