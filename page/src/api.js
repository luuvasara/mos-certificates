// The calls the page makes. All of them are MOS's own API with the signed-in admin's token.
const auth = () => ({ Authorization: `Bearer ${localStorage.getItem('authToken')}` });

async function answer(res) {
  const data = await res.json();
  if (!res.ok) throw new Error(data.error || res.statusText);
  return data;
}

async function call(path, body) {
  return answer(await fetch(`/api/v1${path}`, {
    method: body === undefined ? 'GET' : 'POST',
    headers: { ...auth(), 'Content-Type': 'application/json' },
    body: body === undefined ? undefined : JSON.stringify(body),
  }));
}

// Runs a command of mos-certificates and returns its JSON answer. Never give it a key:
// arguments are visible on the server.
export async function certs(...args) {
  const got = await call('/mos/plugins/query', { command: 'mos-certificates', args, timeout: 60, parse_json: true });
  if (got.timed_out) throw new Error('No answer within 60 seconds.');
  const out = got.output;
  if (out && typeof out === 'object') {
    if (out.error) throw new Error(out.error);
    return out;
  }
  throw new Error(String(out || 'The program gave no answer.').slice(0, 500));
}

// Puts the files into the server's memory with MOS's upload call, after emptying the folder.
export async function stage(files) {
  const { path } = await certs('inbox');
  for (const [i, file] of files.entries()) {
    const form = new FormData();
    form.append('path', path);
    form.append('file', file, `upload-${i + 1}`);
    await answer(await fetch('/api/v1/mos/upload', { method: 'POST', headers: auth(), body: form }));
  }
}

export const saveSettings = (settings) => call('/mos/plugins/settings/certificates', settings);
