// Adding a passkey from the web app: turns the server's options into `navigator.credentials.create`
// and the answer back into JSON the server reads (base64url fields).
const b64u = (buf) => btoa(String.fromCharCode(...new Uint8Array(buf))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
const bytes = (text) => Uint8Array.from(atob(text.replace(/-/g, '+').replace(/_/g, '/')), (c) => c.charCodeAt(0));

/** Whether this browser can make passkeys. */
export function supported() {
  return !!window.PublicKeyCredential;
}

/** `optionsJson` is the server's `publicKey` options; returns the credential as JSON text. */
export async function create(optionsJson) {
  const o = JSON.parse(optionsJson);
  o.challenge = bytes(o.challenge);
  o.user.id = bytes(o.user.id);
  o.excludeCredentials = (o.excludeCredentials || []).map((c) => ({ ...c, id: bytes(c.id) }));
  const cred = await navigator.credentials.create({ publicKey: o });
  return JSON.stringify({
    id: cred.id,
    type: cred.type,
    response: {
      clientDataJSON: b64u(cred.response.clientDataJSON),
      attestationObject: b64u(cred.response.attestationObject),
    },
  });
}
