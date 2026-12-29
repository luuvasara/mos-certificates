<template>
  <v-container class="pa-0">
    <v-alert v-if="error" type="error" variant="tonal" class="mb-4">{{ error }}</v-alert>
    <v-alert v-if="!secure" type="warning" variant="tonal" class="mb-4">
      This page is open without HTTPS: a private key you upload or paste would cross your network readable. Switch HTTPS on
      under Settings, System first, or use “This server's own certificate” or a folder, which send no key.
    </v-alert>

    <v-card class="mb-4">
      <v-card-title class="text-wrap">
        In use now
        <Help text="What a browser gets from this server now, read from the server itself. ex. after a change you may have to reload the page to see it." />
      </v-card-title>
      <v-card-text class="text-break">
        <template v-if="status?.served">
          <v-alert v-if="!status.https" type="info" variant="tonal" density="compact" class="mb-2">HTTPS is switched off in MOS: the certificate is stored and used once you switch it on.</v-alert>
          <v-alert v-if="!status.covered" type="warning" variant="tonal" density="compact" class="mb-2">It is not for {{ host }}, the name this page is open by, so your browser warns.</v-alert>
          <v-alert v-if="status.folder_problem" type="warning" variant="tonal" density="compact" class="mb-2">The folder's certificate was not taken: {{ status.folder_problem }}</v-alert>
          <v-alert v-for="p in status.problems" :key="p" type="warning" variant="tonal" density="compact" class="mb-2">{{ p }}</v-alert>
          <div><strong>{{ modes[status.mode] }}</strong></div>
          <div>Names: {{ status.served.names.join(', ') || 'none' }}</div>
          <div>Issued by {{ status.served.issuer }}, {{ status.served.key_type }}</div>
          <div>Ends <v-chip size="small" variant="tonal" :color="ends(status.served, status.settings.warn_days).color">{{ ends(status.served, status.settings.warn_days).text }}</v-chip></div>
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
        <Help text="For a certificate from a public or company certificate authority. It is checked first: key, chain, dates and names. Nothing changes before you press Use." />
      </v-card-title>
      <v-card-text>
        <v-tabs v-model="tab" density="compact" class="mb-3">
          <v-tab value="upload">Upload</v-tab>
          <v-tab value="paste">Paste</v-tab>
          <v-tab value="folder">From a folder</v-tab>
        </v-tabs>
        <div v-if="tab === 'upload'">
          <Field label="Certificate and key files" note="Choose them together, ex. fullchain.pem and privkey.pem. PEM text, the key without a password. The server keeps them in memory until used.">
            <v-file-input v-model="files" multiple density="compact" hide-details show-size aria-label="Certificate and key files" @update:model-value="report = null" />
          </Field>
          <v-btn class="mt-3" variant="tonal" :loading="busy === 'check'" :disabled="!!busy" @click="check">Check</v-btn>
        </div>
        <div v-else-if="tab === 'paste'">
          <Field label="Certificate with its chain" note="Your certificate first, then the authority's intermediate certificates, each from -----BEGIN CERTIFICATE----- to the end line.">
            <v-textarea v-model="chain" rows="5" density="compact" hide-details spellcheck="false" autocomplete="off" aria-label="Certificate with its chain" @update:model-value="report = null" />
          </Field>
          <Field label="Private key" note="Without a password. It is emptied from this box once in use, and never shown again.">
            <v-textarea v-model="key" rows="5" density="compact" hide-details spellcheck="false" autocomplete="off" aria-label="Private key" @update:model-value="report = null" />
          </Field>
          <v-btn class="mt-3" variant="tonal" :loading="busy === 'check'" :disabled="!!busy" @click="check">Check</v-btn>
        </div>
        <div v-else>
          <Field label="Folder" note="A folder on this server where something else puts renewed certificates, ex. /mnt/cache/certificates. Looking there every hour wakes a sleeping disk: a pool on SSD is better.">
            <v-text-field v-model="folder.folder" density="compact" hide-details aria-label="Folder" @update:model-value="report = null" />
          </Field>
          <Field label="Certificate file" note="The file with the certificate and its chain, ex. fullchain.pem (certbot and lego write chains like this).">
            <v-text-field v-model="folder.cert_file" density="compact" hide-details aria-label="Certificate file" @update:model-value="report = null" />
          </Field>
          <Field label="Key file" note="ex. privkey.pem. Keep the folder readable by root only.">
            <v-text-field v-model="folder.key_file" density="compact" hide-details aria-label="Key file" @update:model-value="report = null" />
          </Field>
          <v-btn class="mt-3" variant="tonal" :loading="busy === 'check'" :disabled="!!busy" @click="check">Save and check</v-btn>
        </div>
        <div v-if="problem" class="text-error mt-2" role="alert">{{ problem }}</div>
        <Report :report="report" :done="done" :busy="busy === 'use'" @use="use" />
      </v-card-text>
    </v-card>

    <v-card>
      <v-card-title class="text-wrap">
        Back to MOS's certificate
        <Help text="Puts MOS's own certificate back and deletes this plugin's copies of your private key. Uninstalling the plugin does the same." />
      </v-card-title>
      <v-card-text>
        <v-btn v-if="!sure" variant="tonal" :disabled="!!busy || !status || status.mode === ''" @click="sure = true">Restore MOS's certificate</v-btn>
        <template v-else>
          <div class="mb-2">Browsers will warn again unless they trust MOS's root. Your files are not touched; to use them again, add them again.</div>
          <v-btn color="warning" class="mr-2" :loading="busy === 'restore'" @click="restore">Yes, restore it</v-btn>
          <v-btn variant="text" @click="sure = false">Cancel</v-btn>
        </template>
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
import Report from './Report.vue';
import { ends, filesProblem, folderProblem, hostOf, modes, pasteProblem, verdict, warnProblem } from './view.js';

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
const done = ref('');
const problem = ref('');
const warnDays = ref(21);
const sure = ref(false);

async function refresh() {
  try {
    status.value = await certs('status', host);
  } catch (e) {
    error.value = e.message;
  }
}

// One action at a time, with its error on top.
async function act(what, work) {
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
  else problem.value = folderProblem(folder);
  if (problem.value) return;
  act('check', async () => {
    if (tab.value === 'folder') {
      await store({ folder: folder.folder.trim(), cert_file: folder.cert_file.trim(), key_file: folder.key_file.trim() });
      report.value = await certs('check-folder', host);
    } else {
      await stage(uploadList());
      report.value = await certs('check-upload', host);
    }
  });
}

function use(anyway) {
  act('use', async () => {
    const extraArgs = anyway ? ['anyway'] : [];
    if (tab.value !== 'folder') await stage(uploadList()); // unused uploads are removed after 10 minutes
    const r = await certs(tab.value === 'folder' ? 'use-folder' : 'use-upload', host, ...extraArgs);
    report.value = r;
    if (verdict(r) === 'ready' || (anyway && r.ok)) {
      done.value = 'In use. Reload this page to have your browser look at it.';
      key.value = '';
      chain.value = '';
      files.value = [];
    }
    await refresh();
  });
}

// The settings file holds no secrets.
async function store(changes) {
  const next = { ...status.value.settings, ...changes };
  await saveSettings(next);
  status.value = { ...status.value, settings: next };
}

const saveWarn = () => act('warn', () => store({ warn_days: Number(warnDays.value) }));

const restore = () => act('restore', async () => {
  await certs('restore-mos');
  sure.value = false;
  report.value = null;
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
  warnDays.value = s.warn_days;
});
</script>
