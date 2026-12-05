// At-rest protection for this browser's device secret.
//
// The secret is encrypted with an AES-GCM key that WebCrypto creates as non-extractable and that
// lives in IndexedDB. Local storage then holds only ciphertext, so a copied profile, a backup or
// anything that reads the browser's storage files gets nothing usable without this browser's key.
// A script running on this page could still ask WebCrypto to decrypt; the page's strict
// Content-Security-Policy is what keeps foreign scripts off it.

const DB = 'nectere-keys';
const STORE = 'wrapping';
const KEY_ID = 'device-secret-v1';

function db() {
  return new Promise((resolve, reject) => {
    const req = indexedDB.open(DB, 1);
    req.onupgradeneeded = () => req.result.createObjectStore(STORE);
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error);
  });
}

function tx(mode, fn) {
  return db().then((d) => new Promise((resolve, reject) => {
    const t = d.transaction(STORE, mode);
    const req = fn(t.objectStore(STORE));
    t.oncomplete = () => resolve(req && req.result);
    t.onerror = () => reject(t.error);
  }));
}

async function wrappingKey() {
  let key = await tx('readonly', (s) => s.get(KEY_ID));
  if (!key) {
    key = await crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
    await tx('readwrite', (s) => s.put(key, KEY_ID));
  }
  return key;
}

const b64 = (bytes) => btoa(String.fromCharCode(...bytes));
const unb64 = (text) => Uint8Array.from(atob(text), (c) => c.charCodeAt(0));

/** Encrypts `plain` (a string); returns "v1:<iv>:<ciphertext>" for local storage. */
export async function seal(plain) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, await wrappingKey(), new TextEncoder().encode(plain));
  return `v1:${b64(iv)}:${b64(new Uint8Array(ct))}`;
}

/** Decrypts what `seal` returned. Throws if this browser's key cannot open it. */
export async function open(sealed) {
  const [v, iv, ct] = sealed.split(':');
  if (v !== 'v1') throw new Error('unknown sealed format');
  const pt = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: unb64(iv) }, await wrappingKey(), unb64(ct));
  return new TextDecoder().decode(pt);
}

/** Forgets the wrapping key (and with it every sealed secret). */
export async function forget() {
  await tx('readwrite', (s) => s.delete(KEY_ID));
}
