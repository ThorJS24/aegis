import { ascii, be, eth, F, filler, frameBytes, ipb, ipv4, layerBytes, macb, type Field, type Hosts, type Layer, type Osi } from "./wire";

/**
 * Byte builders for the security protocols: signed DNS records, Wi-Fi frames and EAPOL, RADIUS, SSH, WireGuard, IKE and ESP.
 * The structure of every message follows its RFC or specification, so lengths, type codes and field order are real. Keys,
 * signatures, nonces and ciphertext are deterministic filler: they are random on the wire, so they look exactly like this.
 */
const hx = (n: number, len = 4) => `0x${n.toString(16).padStart(len, "0")}`;
type Row = [string, number[], string, string?];
export const lay = (name: string, osi: Osi, rows: Row[]): Layer => ({ name, osi, fields: rows.map(([n, b, v, note]) => F(n, b, v, note)) });
const labels = (name: string) => name.split(".").flatMap((l) => [l.length, ...ascii(l)]).concat(0);
const str32 = (s: number[]) => [...be(s.length, 4), ...s];

// ---- DNS with typed records (DNSSEC) -------------------------------------------------------------------------------
export interface RR { type: number; ttl: number; rdata: Field[] }
const QT: Record<number, string> = { 1: "A", 43: "DS", 46: "RRSIG", 48: "DNSKEY" };
export const rrA = (ip: string, ttl = 300): RR => ({ type: 1, ttl, rdata: [F("Address", ipb(ip), ip)] });
export const rrDNSKEY = (ttl: number, ksk: boolean, seed: number): RR => ({ type: 48, ttl, rdata: [
  F("Flags", be(ksk ? 257 : 256, 2), ksk ? "257 (key-signing key)" : "256 (zone-signing key)", "257 marks the key that the parent zone vouches for; 256 marks the key that signs everyday records."),
  F("Protocol, algorithm", [3, 13], "3, ECDSAP256SHA256 (13)"), F("Public key", filler(seed, 64), "64 bytes (P-256)", "Anyone can fetch this. Only the zone owner holds the private half."),
] });
export const rrRRSIG = (covered: number, signer: string, ttl: number, seed: number): RR => ({ type: 46, ttl, rdata: [
  F("Type covered", be(covered, 2), QT[covered] ?? String(covered), "The set of records this signature vouches for."),
  F("Algorithm, labels", [13, 2], "ECDSAP256SHA256, 2 labels"), F("Original TTL", be(ttl, 4), `${ttl} s`),
  F("Expiration, inception", [...be(1795000000, 4), ...be(1792400000, 4)], "valid for 30 days", "Signatures expire, so a captured old answer cannot be replayed forever."),
  F("Key tag", be(31589, 2), "31589", "Which of the zone's keys made this signature."), F("Signer", labels(signer), signer),
  F("Signature", filler(seed, 64), "64 bytes (ECDSA)", "A resolver recomputes this from the records and the public key. One altered bit and it fails."),
] });
export const rrDS = (ttl: number, seed: number): RR => ({ type: 43, ttl, rdata: [
  F("Key tag, algorithm, digest type", [...be(31589, 2), 13, 2], "31589, ECDSAP256SHA256, SHA-256"), F("Digest", filler(seed, 32), "32 bytes", "A fingerprint of example.com's key, published and signed by .com: the link in the chain of trust."),
] });

export function dnsx(o: { id: number; response: boolean; name: string; qtype: number; answers?: RR[]; dnssecOk?: boolean; ad?: boolean; rcode?: number }): Layer {
  const an = o.answers ?? [], flags = (o.response ? 0x8180 : 0x0100) | (o.ad ? 0x20 : 0) | (o.rcode ?? 0);
  const rows: Field[] = [
    F("Transaction ID", be(o.id, 2), hx(o.id)),
    F("Flags", be(flags, 2), o.response ? `response${o.ad ? ", authenticated data (AD)" : ""}${o.rcode === 2 ? ", SERVFAIL" : ""}` : "standard query, recursion desired", o.ad ? "The resolver checked the signatures and says so with the AD bit." : o.rcode === 2 ? "SERVFAIL: the resolver refuses to hand over an answer it could not verify." : undefined),
    F("Counts", [0, 1, ...be(an.length, 2), 0, 0, 0, o.dnssecOk ? 1 : 0], `1 question, ${an.length} answers${o.dnssecOk ? ", 1 extra" : ""}`),
    F("Question name", labels(o.name), o.name), F("Question type, class", [...be(o.qtype, 2), 0, 1], `${QT[o.qtype] ?? o.qtype}, IN`),
  ];
  for (const r of an) {
    const len = r.rdata.reduce((s, f) => s + f.bytes.length, 0);
    rows.push(F("Record name", [0xc0, 0x0c], `${o.name} (pointer)`), F("Type, class, TTL", [...be(r.type, 2), 0, 1, ...be(r.ttl, 4)], `${QT[r.type] ?? r.type}, IN, ${r.ttl} s`), F("Data length", be(len, 2), String(len)), ...r.rdata);
  }
  if (o.dnssecOk) rows.push(F("EDNS0 option (OPT)", [0, 0, 41, 0x10, 0, 0, 0, 0x80, 0, 0, 0], "UDP 4096 bytes, DNSSEC OK", "The DO bit asks the server to include signatures. Without it a server leaves them out and nothing can be verified."));
  return { name: "DNS", osi: 7, fields: rows };
}

// ---- Wi-Fi: 802.11 frames and EAPOL --------------------------------------------------------------------------------
const SUBTYPE = { beacon: [0, 8], auth: [0, 11], assocreq: [0, 0], assocresp: [0, 1], data: [2, 0] } as const;
export type WlanKind = keyof typeof SUBTYPE;
export function dot11(o: { kind: WlanKind; a1: string; a2: string; a3: string; seq: number; toDS?: boolean; fromDS?: boolean; protectedFrame?: boolean }): Layer {
  const [ty, st] = SUBTYPE[o.kind], fc0 = (ty << 2) | (st << 4), fc1 = (o.toDS ? 1 : 0) | (o.fromDS ? 2 : 0) | (o.protectedFrame ? 0x40 : 0);
  const names: Record<WlanKind, string> = { beacon: "Beacon", auth: "Authentication", assocreq: "Association request", assocresp: "Association response", data: "Data" };
  return lay("IEEE 802.11", 2, [
    ["Frame control", [fc0, fc1], `${names[o.kind]}${o.protectedFrame ? ", protected" : ""}`, o.protectedFrame ? "The Protected bit says the body is encrypted." : "Type and subtype say what kind of frame this is. Management frames set up the link; data frames carry traffic."],
    ["Duration", [0, 0], "0"], ["Receiver", macb(o.a1), o.a1, o.a1 === "ff:ff:ff:ff:ff:ff" ? "Broadcast: every device in range." : undefined], ["Transmitter", macb(o.a2), o.a2],
    ["BSSID or other address", macb(o.a3), o.a3, "The access point's address for this network."], ["Sequence control", be(o.seq << 4, 2), `seq ${o.seq}`],
  ]);
}
const RSN = (akm: number) => [1, 0, 0, 0x0f, 0xac, 4, 1, 0, 0, 0x0f, 0xac, 4, 1, 0, 0, 0x0f, 0xac, akm, 0xc0, 0];
const ie = (id: number, body: number[]) => [id, body.length, ...body];
export function beaconBody(ssid: string): Layer {
  const rsn = ie(48, RSN(8));
  return lay("802.11 Beacon", 2, [
    ["Timestamp", filler(61, 8).map((b, i) => (i > 3 ? 0 : b)), "access point clock", "Lets devices keep in step with the access point."], ["Beacon interval", [0x64, 0], "100 time units (about 102 ms)"],
    ["Capabilities", [0x11, 0x11], "ESS, privacy"], ["SSID", ie(0, ascii(ssid)), ssid, "The network name, sent in the open so devices can find it."],
    ["Supported rates", ie(1, [0x8c, 0x12, 0x98, 0x24, 0xb0, 0x48, 0x60, 0x6c]), "6 to 54 Mbit/s"], ["Channel", ie(3, [6]), "6"],
    ["RSN: security", rsn, "WPA3-Personal (SAE), CCMP, protected management frames required", "AKM suite 8 is SAE. The two high bits of the capabilities (0xc0) make protected management frames mandatory, which stops forged deauthentication."],
  ]);
}
export function saeAuth(seq: 1 | 2, seed: number): Layer {
  const body: Row[] = [["Algorithm", be(3, 2), "SAE (3)", "Simultaneous Authentication of Equals: both sides prove they know the password without sending it."], ["Sequence, status", [0, seq, 0, 0], `message ${seq} of 2, success`]];
  if (seq === 1) body.push(["Group", be(19, 2), "NIST P-256 (19)"], ["Scalar", filler(seed, 32), "32 bytes", "A number derived from the password and a random secret."], ["Element", filler(seed + 1, 64), "64 bytes (curve point)", "Neither value reveals the password, even to someone who records them."]);
  else body.push(["Send-confirm counter", [0, 1], "1"], ["Confirm", filler(seed, 32), "32 bytes", "A hash proving this side reached the same shared secret."]);
  return lay("802.11 SAE", 2, body);
}
export const assocReq = (ssid: string): Layer => lay("802.11 Association", 2, [["Capabilities, listen interval", [0x11, 0x11, 0x0a, 0], "ESS, privacy"], ["SSID", ie(0, ascii(ssid)), ssid], ["Supported rates", ie(1, [0x8c, 0x12, 0x98, 0x24, 0xb0, 0x48, 0x60, 0x6c]), "6 to 54 Mbit/s"], ["RSN: security", ie(48, RSN(8)), "SAE, CCMP, management frame protection required", "The client repeats the security choice; the access point checks it matches what it advertised, so it cannot be quietly downgraded."]]);
export const assocResp = (): Layer => lay("802.11 Association", 2, [["Capabilities, status, ID", [0x11, 0x11, 0, 0, 0x01, 0xc0], "success, association ID 1"], ["Supported rates", ie(1, [0x8c, 0x12, 0x98, 0x24, 0xb0, 0x48, 0x60, 0x6c]), "6 to 54 Mbit/s"]]);

export const LLC_EAPOL = [0xaa, 0xaa, 0x03, 0, 0, 0, 0x88, 0x8e];
export function eapolKey(msg: 1 | 2 | 3 | 4, seed: number): Layer {
  const info = [0x008a, 0x010a, 0x13ca, 0x030a][msg - 1], data = msg === 3 ? 56 : msg === 2 ? 22 : 0;
  const bodyLen = 95 + data;
  return lay("EAPOL-Key", 2, [
    ["LLC and SNAP", LLC_EAPOL, "EtherType 0x888e (EAPOL)", "Wi-Fi data frames reuse Ethernet's type field through this small header."],
    ["EAPOL header", [2, 3, ...be(bodyLen, 2)], `version 2, key, ${bodyLen} bytes`],
    ["Key descriptor, key info", [2, ...be(info, 2)], `message ${msg} of 4, ${hx(info)}`, ["The access point offers its nonce (ANonce).", "The client answers with its own nonce (SNonce) and proves it holds the key with a MIC.", "The access point confirms and delivers the group key, encrypted.", "The client acknowledges. Keys are installed on both sides."][msg - 1]],
    ["Key length, replay counter", [0, 16, ...be(msg === 4 ? 2 : msg < 3 ? 1 : 2, 8)], "16, counter"], ["Nonce", msg % 2 ? filler(seed, 32) : msg === 2 ? filler(seed + 1, 32) : new Array(32).fill(0), msg === 4 ? "zero" : msg % 2 ? "ANonce (access point)" : "SNonce (client)", "Both nonces plus the shared secret make keys that are new for every connection."],
    ["IV, RSC, key ID", new Array(32).fill(0), "unused"], ["MIC", msg === 1 ? new Array(16).fill(0) : filler(seed + 2, 16), msg === 1 ? "empty (no key yet)" : "16 bytes", msg === 1 ? undefined : "Proves the sender holds the pairwise key: the first moment either side can prove it."],
    ["Key data", [...be(data, 2), ...(data ? filler(seed + 3, data) : [])], data ? `${data} bytes` : "none", msg === 3 ? "The group key, encrypted. It protects broadcast traffic." : undefined],
  ]);
}
export function eapOverEapol(code: 1 | 2 | 3, id: number, type: number, data: number[], what: string): Layer {
  const eap = eapBytes(code, id, type, data);
  return lay("EAPOL / EAP", 2, [
    ["LLC and SNAP", LLC_EAPOL, "EtherType 0x888e (EAPOL)"], ["EAPOL header", [2, 0, ...be(eap.length, 2)], `version 2, EAP packet, ${eap.length} bytes`],
    ["EAP", eap, what, "EAP is the envelope: it carries whatever login method the server wants, so the access point does not have to understand it."],
  ]);
}
export const eapolStart = (): Layer => lay("EAPOL", 2, [["LLC and SNAP", LLC_EAPOL, "EtherType 0x888e (EAPOL)"], ["EAPOL header", [2, 1, 0, 0], "version 2, Start, 0 bytes", "The client announces it wants to log in."]]);
export const eapBytes = (code: number, id: number, type: number, data: number[]) => { const len = code === 3 ? 4 : 5 + data.length; return code === 3 ? [3, id, ...be(len, 2)] : [code, id, ...be(len, 2), type, ...data]; };
export function ccmpData(seed: number, n: number): Layer {
  return lay("802.11 protected data", 2, [["CCMP header", [1, 0, 0, 0x20, 0, 0, 0, 0], "packet number 1, key ID 0", "A packet number that must rise: it stops replayed frames."], ["Encrypted payload", filler(seed, n), `${n} bytes`, "Everything above this, including the IP headers, is hidden from anyone in the room."], ["MIC", filler(seed + 1, 8), "8 bytes", "Authentication tag: a changed bit is rejected."]]);
}
export function wlanFrame(o: { kind: WlanKind; a1: string; a2: string; a3: string; seq: number; body: Layer[]; toDS?: boolean; fromDS?: boolean; protectedFrame?: boolean }): Layer[] {
  return [dot11(o), ...o.body];
}

// ---- RADIUS --------------------------------------------------------------------------------------------------------
export interface RadiusAttr { type: number; name: string; value: number[]; shown: string; note?: string }
export function radius(o: { code: number; id: number; seed: number; attrs: RadiusAttr[] }): Layer {
  const CODES: Record<number, string> = { 1: "Access-Request", 2: "Access-Accept", 3: "Access-Reject", 11: "Access-Challenge" };
  const attrs = o.attrs.map((a) => ({ ...a, bytes: [a.type, a.value.length + 2, ...a.value] }));
  const len = 20 + attrs.reduce((s, a) => s + a.bytes.length, 0);
  return lay("RADIUS", 7, [
    ["Code", [o.code], `${CODES[o.code] ?? o.code} (${o.code})`, o.code === 1 ? "The access point asks the server to decide." : o.code === 11 ? "The server wants more from the client before it decides." : o.code === 2 ? "The answer: let this device on." : undefined],
    ["Identifier", [o.id], String(o.id), "Pairs a reply with its request."], ["Length", be(len, 2), `${len} bytes`],
    ["Authenticator", filler(o.seed, 16), "16 random bytes", "In a request, a random challenge. In a reply, a hash over the request and the shared secret: how the access point knows the answer is genuine."],
    ...attrs.map((a): Row => [`Attribute: ${a.name}`, a.bytes, a.shown, a.note]),
  ]);
}
export const attrStr = (type: number, name: string, s: string, note?: string): RadiusAttr => ({ type, name, value: ascii(s), shown: s, note });

// ---- SSH -----------------------------------------------------------------------------------------------------------
function sshWrap(payload: Row[], payloadBytes: number[]): Layer {
  const used = 5 + payloadBytes.length;
  let pad = 8 - (used % 8); if (pad < 4) pad += 8;
  const total = 1 + payloadBytes.length + pad;
  return lay("SSH", 7, [["Packet length", be(total, 4), `${total} bytes`, "Before encryption starts, every SSH message has this plain framing."], ["Padding length", [pad], String(pad)], ...payload, ["Random padding", filler(77 + pad, pad), `${pad} bytes`, "Fills the packet to a block boundary and hides how long the real message is."]]);
}
const nameList = (name: string, list: string, note?: string): Row => [name, str32(ascii(list)), list.length > 54 ? `${list.slice(0, 52)}…` : list, note];
export function sshKexInit(server: boolean): Layer {
  const cookie = filler(server ? 91 : 90, 16);
  const rows: Row[] = [["Message type", [20], "KEXINIT (20)"], ["Cookie", cookie, "16 random bytes", "Mixed into the key so neither side can steer it."],
    nameList("Key exchange", "curve25519-sha256,ecdh-sha2-nistp256", "Both sides pick the first entry in the client's list that the server also supports."), nameList("Host key types", "ssh-ed25519,rsa-sha2-512"),
    nameList("Encryption, client to server", "chacha20-poly1305@openssh.com,aes256-gcm@openssh.com", "All authenticated ciphers: old CBC and RC4 are gone from the list."), nameList("Encryption, server to client", "chacha20-poly1305@openssh.com,aes256-gcm@openssh.com"),
    nameList("MAC, client to server", "implicit"), nameList("MAC, server to client", "implicit"), nameList("Compression, client to server", "none"), nameList("Compression, server to client", "none"),
    ["Languages", [0, 0, 0, 0, 0, 0, 0, 0], "none"], ["First packet follows, reserved", [0, 0, 0, 0, 0], "no"]];
  return sshWrap(rows, rows.flatMap((r) => r[1]));
}
export function sshEcdhInit(): Layer { const q = filler(92, 32), rows: Row[] = [["Message type", [30], "ECDH key exchange init (30)"], ["Client public key", str32(q), "x25519, 32 bytes", "The client's half of the exchange, new for this connection."]]; return sshWrap(rows, rows.flatMap((r) => r[1])); }
export function sshEcdhReply(): Layer {
  const host = [...str32(ascii("ssh-ed25519")), ...str32(filler(93, 32))], sig = [...str32(ascii("ssh-ed25519")), ...str32(filler(94, 64))];
  const rows: Row[] = [["Message type", [31], "ECDH key exchange reply (31)"], ["Server host key", str32(host), "ssh-ed25519, 32 bytes", "The server's long-term identity. The first time, the client must trust it; afterwards it is remembered in known_hosts."], ["Server public key", str32(filler(95, 32)), "x25519, 32 bytes"], ["Signature", str32(sig), "ed25519 over the exchange hash", "Proves the server holds the private key for that host key, and ties it to this exact exchange."]];
  return sshWrap(rows, rows.flatMap((r) => r[1]));
}
export const sshNewKeys = (): Layer => sshWrap([["Message type", [21], "NEWKEYS (21)", "Everything after this message is encrypted."]], [21]);
export const sshBannerLayer = (text: string): Layer => lay("SSH", 7, [["Protocol banner", ascii(`${text}\r\n`), text, "The one thing sent in plain text before negotiation: which version of the protocol and which software."]]);
export const sshSealed = (seed: number, n: number, what: string, note: string): Layer => lay("SSH", 7, [["Encrypted packet", filler(seed, n), what, note]]);

// ---- WireGuard -----------------------------------------------------------------------------------------------------
export const wgInitiation = (): Layer => lay("WireGuard", 7, [["Message type, reserved", [1, 0, 0, 0], "handshake initiation (1)"], ["Sender index", be(0x4f1c0a77, 4), "0x4f1c0a77", "A label the client will want on replies, so the server does not need to track addresses."], ["Ephemeral public key", filler(101, 32), "32 bytes (Curve25519)", "New for this handshake."], ["Encrypted static key", filler(102, 48), "48 bytes", "The client's long-term public key, already encrypted: an eavesdropper cannot even see who is connecting."], ["Encrypted timestamp", filler(103, 28), "28 bytes", "A rising timestamp: it makes a replayed initiation useless."], ["MAC 1", filler(104, 16), "16 bytes", "Computed from the server's public key. A packet without a valid MAC 1 is dropped silently, so the port looks closed to scanners."], ["MAC 2", new Array(16).fill(0), "zero (not under load)"]]);
export const wgResponse = (): Layer => lay("WireGuard", 7, [["Message type, reserved", [2, 0, 0, 0], "handshake response (2)"], ["Sender index", be(0x9a3320c5, 4), "0x9a3320c5"], ["Receiver index", be(0x4f1c0a77, 4), "0x4f1c0a77", "Echoes the client's label."], ["Ephemeral public key", filler(105, 32), "32 bytes"], ["Encrypted nothing", filler(106, 16), "16 bytes", "An empty message with an authentication tag: the server proves it derived the same keys."], ["MAC 1", filler(107, 16), "16 bytes"], ["MAC 2", new Array(16).fill(0), "zero"]]);
export const wgData = (counter: number, n: number, seed: number, receiver = 0x9a3320c5): Layer => lay("WireGuard", 7, [["Message type, reserved", [4, 0, 0, 0], "transport data (4)"], ["Receiver index", be(receiver, 4), `0x${receiver.toString(16)}`], ["Counter", [...be(0, 4), ...be(counter, 4)], String(counter), "Rises by one per packet. The receiver rejects any it has seen, which blocks replays."], ["Encrypted packet", filler(seed, n + 16), n ? `${n} bytes + 16 tag` : "keepalive: 0 bytes + 16 tag", n ? "A complete inner IP packet, padded to 16 bytes and encrypted. Nothing about it is visible." : "An empty packet that keeps the path open through NAT."]]);

// ---- IPsec: IKEv2 and ESP -------------------------------------------------------------------------------------------
const tf = (more: boolean, type: number, id: number, attr?: number[]) => [more ? 3 : 0, 0, ...be(8 + (attr?.length ?? 0), 2), type, 0, ...be(id, 2), ...(attr ?? [])];
const saPayload = (next: number) => {
  const transforms = [...tf(true, 1, 20, [0x80, 0x0e, 0x01, 0x00]), ...tf(true, 2, 5), ...tf(false, 4, 31)], prop = [0, 0, ...be(8 + transforms.length, 2), 1, 1, 0, 3, ...transforms];
  return [next, 0, ...be(4 + prop.length, 2), ...prop];
};
export function ikeSaInit(response: boolean): Layer {
  const sa = saPayload(34), ke = [40, 0, ...be(40, 2), ...be(31, 2), 0, 0, ...filler(response ? 112 : 111, 32)], nonce = [0, 0, ...be(36, 2), ...filler(response ? 114 : 113, 32)];
  const len = 28 + sa.length + ke.length + nonce.length;
  return lay("IKEv2", 7, [
    ["Initiator SPI", filler(120, 8), "random", "An 8-byte label for this security association, chosen by the initiator."], ["Responder SPI", response ? filler(121, 8) : new Array(8).fill(0), response ? "random" : "zero (not chosen yet)"],
    ["Next payload, version", [33, 0x20], "SA, IKEv2"], ["Exchange type, flags", [34, response ? 0x20 : 0x08], `IKE_SA_INIT (34), ${response ? "response" : "initiator"}`, "The first exchange: agree on algorithms and make a shared key, before anyone has proved who they are."], ["Message ID, length", [...be(0, 4), ...be(len, 4)], `0, ${len} bytes`],
    ["SA payload: proposal", sa, "AES-GCM-256, HMAC-SHA2-256 PRF, Curve25519", response ? "The responder picks one proposal from those offered." : "A list of what the initiator can do. Here, one strong proposal."], ["KE payload", ke, "Curve25519 public key", "The Diffie-Hellman half, sent in the clear: that is safe, the secret never travels."], ["Nonce payload", nonce, "32 random bytes", "Mixed into the key so replaying an old exchange fails."],
  ]);
}
export function ikeAuth(response: boolean, n: number): Layer {
  const len = 28 + 4 + 8 + n + 16;
  return lay("IKEv2", 7, [
    ["Initiator SPI", filler(120, 8), "same as before"], ["Responder SPI", filler(121, 8), "same as before"], ["Next payload, version", [46, 0x20], "SK (encrypted), IKEv2"],
    ["Exchange type, flags", [35, response ? 0x20 : 0x08], `IKE_AUTH (35), ${response ? "response" : "initiator"}`, "The second exchange. It is encrypted with the key from the first, so identities are hidden from observers."], ["Message ID, length", [...be(1, 4), ...be(len, 4)], `1, ${len} bytes`],
    ["Encrypted payload", [0, 0, ...be(4 + 8 + n + 16, 2)], "SK payload header"], ["IV", filler(122, 8), "8 bytes"], ["Ciphertext", filler(response ? 124 : 123, n), `${n} bytes`, "Inside: identities, certificates or a pre-shared-key proof, and the child security association for the actual traffic."], ["Integrity tag", filler(125, 16), "16 bytes"],
  ]);
}
export function esp(spi: number, seq: number, n: number, seed: number): Layer {
  return lay("ESP", 3, [["SPI", be(spi, 4), hx(spi, 8), "Tells the receiver which security association (which keys) to use. It is the only readable label on the packet."], ["Sequence number", be(seq, 4), String(seq), "Rises by one per packet. The receiver keeps a window and drops any it has already seen: replay protection."], ["IV", filler(seed, 8), "8 bytes"], ["Encrypted: inner packet, padding, next header", filler(seed + 1, n), `${n} bytes`, "In tunnel mode the whole original IP packet is in here, including its addresses, so an observer sees only the two gateways talking."], ["Integrity tag", filler(seed + 2, 16), "16 bytes (AES-GCM)"]]);
}
export function ipRawFrame(h: Hosts, id: number, o: { proto: number; body: Layer[]; ttl?: number }): Layer[] {
  const len = frameBytes(o.body).length;
  return [eth(h.dmac, h.smac, 0x0800), ipv4({ src: h.sip, dst: h.dip, proto: o.proto, id, payloadLen: len, ttl: o.ttl }), ...o.body];
}
export { layerBytes };
