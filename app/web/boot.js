// Loads the device crypto (the vendored MIT e2e module compiled to WebAssembly) and the key store,
// then starts the Flutter app. Kept in a file so the page's Content-Security-Policy can forbid
// inline scripts.
import init, * as nc from './crypto/nectere_crypto_wasm.js';
import * as keystore from './keystore.js';
import * as passkey from './passkey.js';
import * as computers from './computers.js';

await init();
window.nectereCrypto = nc;
window.nectereKeystore = keystore;
window.nectereWebAuthn = passkey;
window.nectereComputers = computers;
const s = document.createElement('script');
s.src = 'flutter_bootstrap.js';
s.async = true;
document.body.appendChild(s);
