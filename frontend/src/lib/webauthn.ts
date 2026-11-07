/** Thin wrappers around the browser WebAuthn API. The server sends and expects base64url strings; the browser needs ArrayBuffers. */
const toBuf = (s: string): ArrayBuffer => {
  const b64 = s.replace(/-/g, "+").replace(/_/g, "/").padEnd(Math.ceil(s.length / 4) * 4, "=");
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out.buffer;
};
const toB64 = (b: ArrayBuffer | null): string | undefined => {
  if (!b) return undefined;
  let s = "";
  for (const x of new Uint8Array(b)) s += String.fromCharCode(x);
  return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
};

export const passkeysSupported = () => typeof window !== "undefined" && !!window.PublicKeyCredential && !!navigator.credentials;

type Desc = { id: string; type: "public-key"; transports?: AuthenticatorTransport[] };
const descriptors = (list?: Desc[]) => list?.map((d) => ({ ...d, id: toBuf(d.id) }));

/** What the server sends to start a registration: the standard options with the binary fields as base64url text. */
export type CreateOptions = { challenge: string; user: { id: string; name: string; displayName: string }; rp: PublicKeyCredentialRpEntity; pubKeyCredParams: PublicKeyCredentialParameters[]; excludeCredentials?: Desc[] } & Record<string, unknown>;
/** And to start a sign-in. */
export type GetOptions = { challenge: string; allowCredentials?: Desc[] } & Record<string, unknown>;

export async function createPasskey(o: CreateOptions): Promise<unknown> {
  const cred = (await navigator.credentials.create({
    publicKey: { ...o, challenge: toBuf(o.challenge), user: { ...o.user, id: toBuf(o.user.id) }, excludeCredentials: descriptors(o.excludeCredentials) } as PublicKeyCredentialCreationOptions,
  })) as PublicKeyCredential | null;
  if (!cred) throw new Error("No passkey was created.");
  const r = cred.response as AuthenticatorAttestationResponse;
  return {
    id: cred.id, rawId: toB64(cred.rawId), type: cred.type, clientExtensionResults: cred.getClientExtensionResults(),
    response: { clientDataJSON: toB64(r.clientDataJSON), attestationObject: toB64(r.attestationObject), transports: r.getTransports?.() ?? [] },
  };
}

export async function getPasskey(o: GetOptions): Promise<unknown> {
  const cred = (await navigator.credentials.get({ publicKey: { ...o, challenge: toBuf(o.challenge), allowCredentials: descriptors(o.allowCredentials) } as PublicKeyCredentialRequestOptions })) as PublicKeyCredential | null;
  if (!cred) throw new Error("No passkey was chosen.");
  const r = cred.response as AuthenticatorAssertionResponse;
  return {
    id: cred.id, rawId: toB64(cred.rawId), type: cred.type, clientExtensionResults: cred.getClientExtensionResults(),
    response: { clientDataJSON: toB64(r.clientDataJSON), authenticatorData: toB64(r.authenticatorData), signature: toB64(r.signature), userHandle: toB64(r.userHandle) },
  };
}

/** Tell the browser (where supported) that a credential it holds is unknown to the server, so it can remove it from its list. */
export function forgetPasskey(credentialId: string, rpId: string) {
  const pk = window.PublicKeyCredential as unknown as { signalUnknownCredential?: (o: { rpId: string; credentialId: string }) => Promise<void> };
  pk?.signalUnknownCredential?.({ rpId, credentialId }).catch(() => {});
}

/** Turn the browser's terse errors into something a person can act on. */
export function passkeyMessage(e: unknown): string {
  const n = (e as DOMException)?.name;
  if (n === "NotAllowedError") return "The passkey request was cancelled or timed out.";
  if (n === "InvalidStateError") return "This device already has a passkey for your account.";
  if (n === "SecurityError") return "Passkeys need the address http://localhost:8000 or an approved https address.";
  return (e as Error)?.message || "Passkey failed.";
}
