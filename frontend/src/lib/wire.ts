/**
 * Real packet bytes for the protocol lessons. Nothing here is captured traffic, but every header is laid out the way
 * the RFCs say and every checksum is computed, so what the inspector shows is what a packet analyser would show for
 * the same exchange. Addresses come from the documentation ranges (RFC 5737, RFC 3849) and MACs are locally administered.
 */
export type Osi = 2 | 3 | 4 | 7;
export interface Field { name: string; bytes: number[]; value: string; note?: string }
export interface Layer { name: string; osi: Osi; fields: Field[] }

export const layerBytes = (l: Layer) => l.fields.flatMap((f) => f.bytes);
export const frameBytes = (ls: Layer[]) => ls.flatMap(layerBytes);

export const F = (name: string, bytes: number[], value: string, note?: string): Field => ({ name, bytes, value, note });
export const be = (n: number, len: number) => Array.from({ length: len }, (_, i) => Math.floor(n / 2 ** (8 * (len - 1 - i))) & 255);
export const ipb = (s: string) => s.split(".").map(Number);
export const macb = (s: string) => s.split(":").map((x) => Number.parseInt(x, 16));
export const ascii = (s: string) => Array.from(new TextEncoder().encode(s));
const hex = (n: number, len = 4) => `0x${n.toString(16).padStart(len, "0")}`;

/** Deterministic filler for things that are random on the wire (nonces, keys, ciphertext), so a lesson looks the same every time it is replayed. */
export function filler(seed: number, n: number): number[] {
  let a = seed >>> 0;
  return Array.from({ length: n }, () => { a = (a + 0x6d2b79f5) >>> 0; let t = a; t = Math.imul(t ^ (t >>> 15), t | 1); t ^= t + Math.imul(t ^ (t >>> 7), t | 61); return ((t ^ (t >>> 14)) >>> 0) & 255; });
}

export function checksum(b: number[]): number {
  let s = 0;
  for (let i = 0; i < b.length; i += 2) s += (b[i] << 8) | (b[i + 1] ?? 0);
  while (s >> 16) s = (s & 0xffff) + (s >> 16);
  return ~s & 0xffff;
}

export const BROADCAST = "ff:ff:ff:ff:ff:ff";

export function eth(dst: string, src: string, type: number): Layer {
  const t = type === 0x0800 ? "IPv4 (0x0800)" : type === 0x0806 ? "ARP (0x0806)" : hex(type);
  return { name: "Ethernet II", osi: 2, fields: [
    F("Destination", macb(dst), dst, dst === BROADCAST ? "Broadcast: every device on this network segment reads it." : "The next device's hardware address, not the final destination's."),
    F("Source", macb(src), src, "The sender's hardware address. It changes at every router; the IP addresses do not."),
    F("Type", be(type, 2), t, "Tells the receiver which protocol the payload holds."),
  ] };
}

export function ipv4(o: { src: string; dst: string; proto: number; ttl?: number; id: number; payloadLen: number; df?: boolean }): Layer {
  const ttl = o.ttl ?? 64, total = 20 + o.payloadLen;
  const head = [0x45, 0, ...be(total, 2), ...be(o.id, 2), ...(o.df === false ? [0, 0] : [0x40, 0]), ttl, o.proto, 0, 0, ...ipb(o.src), ...ipb(o.dst)];
  const sum = checksum(head);
  const pn = o.proto === 6 ? "TCP" : o.proto === 17 ? "UDP" : o.proto === 1 ? "ICMP" : o.proto === 50 ? "ESP" : String(o.proto);
  return { name: "IPv4", osi: 3, fields: [
    F("Version, header length", [0x45], "4, 20 bytes", "IPv4, and a header of five 4-byte words."),
    F("Type of service", [0], "0", "Priority marking. Almost always zero on the open internet."),
    F("Total length", be(total, 2), `${total} bytes`, "Header plus everything inside it."),
    F("Identification", be(o.id, 2), hex(o.id), "Lets a receiver reassemble fragments of one datagram."),
    F("Flags, fragment offset", o.df === false ? [0, 0] : [0x40, 0], o.df === false ? "may fragment" : "Don't Fragment", "Don't Fragment makes a router drop the packet, not split it, when it is too big."),
    F("Time to live", [ttl], String(ttl), "Every router subtracts one. At zero the packet is discarded, which stops loops and powers traceroute."),
    F("Protocol", [o.proto], `${pn} (${o.proto})`, "What the payload is."),
    F("Header checksum", be(sum, 2), hex(sum), "Recomputed by every router, because the TTL changed."),
    F("Source", ipb(o.src), o.src, "Who sent it."),
    F("Destination", ipb(o.dst), o.dst, "Where it is going. Routers read only this."),
  ] };
}

const FLAG_BITS: Record<string, [number, string]> = { F: [1, "FIN"], S: [2, "SYN"], R: [4, "RST"], P: [8, "PSH"], A: [16, "ACK"] };
const flagNames = (f: string) => [...f].map((c) => FLAG_BITS[c][1]).join(", ");

export const OPT_SYN = [2, 4, 0x05, 0xb4, 4, 2, 1, 3, 3, 7, 1, 1];
export const optSack = (l: number, r: number) => [1, 1, 5, 10, ...be(l, 4), ...be(r, 4)];

export function tcp(o: { sip: string; dip: string; sport: number; dport: number; seq: number; ack: number; flags: string; win?: number; opts?: number[]; payload?: number[]; relSeq?: number; relAck?: number; optNote?: string }): Layer {
  const opts = o.opts ?? [], payload = o.payload ?? [], win = o.win ?? 64240;
  const fl = [...o.flags].reduce((n, c) => n | FLAG_BITS[c][0], 0), off = (20 + opts.length) / 4;
  const head = (cs: number) => [...be(o.sport, 2), ...be(o.dport, 2), ...be(o.seq >>> 0, 4), ...be(o.ack >>> 0, 4), (off << 4) | 0, fl, ...be(win, 2), ...be(cs, 2), 0, 0, ...opts];
  const seg = [...head(0), ...payload];
  const cs = checksum([...ipb(o.sip), ...ipb(o.dip), 0, 6, ...be(seg.length, 2), ...seg]);
  const rel = (n: number | undefined, abs: number) => (n === undefined ? `${abs >>> 0}` : `${n} (raw ${abs >>> 0})`);
  return { name: "TCP", osi: 4, fields: [
    F("Source port", be(o.sport, 2), String(o.sport), o.sport > 1023 ? "An ephemeral port the operating system picked for this one connection." : "A well-known service port."),
    F("Destination port", be(o.dport, 2), String(o.dport), "Which service on the destination should get this."),
    F("Sequence number", be(o.seq >>> 0, 4), rel(o.relSeq, o.seq), "The position, in the byte stream, of the first byte this segment carries."),
    F("Acknowledgment number", be(o.ack >>> 0, 4), o.flags.includes("A") ? rel(o.relAck, o.ack) : "0 (unused)", "The next byte the sender expects. Everything before it has arrived."),
    F("Header length, flags", [(off << 4) | 0, fl], `${off * 4} bytes, ${flagNames(o.flags)}`, "The flag bits say what this segment is for."),
    F("Window", be(win, 2), String(win), "How many more bytes the sender of this segment can accept right now."),
    F("Checksum", be(cs, 2), hex(cs), "Covers the segment and the addresses, so corruption is caught end to end."),
    F("Urgent pointer", [0, 0], "0", "Unused in practice."),
    ...(opts.length ? [F("Options", opts, o.optNote ?? "MSS 1460, SACK permitted, window scale 7", "Capabilities agreed during the handshake.")] : []),
  ] };
}

export function udp(o: { sip: string; dip: string; sport: number; dport: number; payload: number[] }): Layer {
  const len = 8 + o.payload.length;
  const base = [...be(o.sport, 2), ...be(o.dport, 2), ...be(len, 2)];
  const cs = checksum([...ipb(o.sip), ...ipb(o.dip), 0, 17, ...be(len, 2), ...base, 0, 0, ...o.payload]) || 0xffff;
  return { name: "UDP", osi: 4, fields: [
    F("Source port", be(o.sport, 2), String(o.sport)), F("Destination port", be(o.dport, 2), String(o.dport)),
    F("Length", be(len, 2), `${len} bytes`, "Header plus data. UDP has no sequence numbers, no acknowledgments and no connection."),
    F("Checksum", be(cs, 2), hex(cs)),
  ] };
}

export function icmp(o: { type: number; code: number; id?: number; seq?: number; data: number[] }): Layer {
  const name = ({ 0: "Echo reply", 8: "Echo request", 11: "Time exceeded", 3: "Destination unreachable" } as Record<number, string>)[o.type] ?? String(o.type);
  const rest = o.type === 11 || o.type === 3 ? [0, 0, 0, 0] : [...be(o.id ?? 0, 2), ...be(o.seq ?? 0, 2)];
  const cs = checksum([o.type, o.code, 0, 0, ...rest, ...o.data]);
  return { name: "ICMP", osi: 3, fields: [
    F("Type", [o.type], `${name} (${o.type})`, o.type === 11 ? "A router discarded the packet because its TTL reached zero." : undefined),
    F("Code", [o.code], String(o.code)), F("Checksum", be(cs, 2), hex(cs)),
    F(o.type === 11 || o.type === 3 ? "Unused" : "Identifier, sequence", rest, o.type === 11 ? "0" : `${o.id ?? 0}, ${o.seq ?? 0}`, "Matches replies to the request that caused them."),
    F(o.type === 11 ? "Original packet (quoted)" : "Data", o.data, o.type === 11 ? "IP header + first 8 bytes of the probe" : `${o.data.length} bytes`, o.type === 11 ? "Lets the sender work out which probe died." : undefined),
  ] };
}

export function arp(o: { op: 1 | 2; smac: string; sip: string; tmac: string; tip: string }): Layer {
  return { name: "ARP", osi: 2, fields: [
    F("Hardware type", [0, 1], "Ethernet (1)"), F("Protocol type", [8, 0], "IPv4 (0x0800)"), F("Sizes", [6, 4], "6-byte MAC, 4-byte IP"),
    F("Operation", [0, o.op], o.op === 1 ? "request (1)" : "reply (2)", o.op === 1 ? "A question to everyone: who owns this IP address?" : "The answer, sent only to whoever asked."),
    F("Sender MAC", macb(o.smac), o.smac), F("Sender IP", ipb(o.sip), o.sip, "ARP has no authentication. Any device can claim any address, which is what ARP spoofing exploits."),
    F("Target MAC", macb(o.tmac), o.op === 1 ? `${o.tmac} (unknown)` : o.tmac), F("Target IP", ipb(o.tip), o.tip),
  ] };
}

export const textLayer = (name: string, parts: [string, string, string?][]): Layer => ({ name, osi: 7, fields: parts.map(([n, text, note]) => F(n, ascii(text), text.replace(/\r\n/g, "↵").slice(0, 70), note)) });

export function dns(o: { id: number; response: boolean; name: string; answers?: { ip: string; ttl: number }[]; rd?: boolean }): Layer {
  const labels = o.name.split(".").flatMap((l) => [l.length, ...ascii(l)]).concat(0);
  const an = o.answers ?? [];
  const flags = o.response ? 0x8180 : 0x0100;
  const f: Field[] = [
    F("Transaction ID", be(o.id, 2), hex(o.id), "Random. A reply is accepted only if it carries the ID of the question, which is all that stops a forged answer."),
    F("Flags", be(flags, 2), o.response ? "response, recursion available" : "standard query, recursion desired", o.response ? "QR=1, RD=1, RA=1, no error." : "RD=1: please look it up for me."),
    F("Counts", [0, 1, 0, an.length, 0, 0, 0, 0], `${1} question, ${an.length} answers`),
    F("Question name", labels, o.name, "Names travel as length-prefixed labels, not dots."),
    F("Question type, class", [0, 1, 0, 1], "A, IN", "Asks for an IPv4 address."),
  ];
  for (const a of an) f.push(
    F("Answer name", [0xc0, 0x0c], `${o.name} (pointer)`, "A compression pointer back to the name in the question."),
    F("Answer type, class", [0, 1, 0, 1], "A, IN"), F("Time to live", be(a.ttl, 4), `${a.ttl} s`, "How long anyone may cache this answer."),
    F("Data length", [0, 4], "4"), F("Address", ipb(a.ip), a.ip, "The answer."));
  return { name: "DNS", osi: 7, fields: f };
}

// ---- TLS 1.3 ---------------------------------------------------------------------------------------------------
const ext = (type: number, body: number[]) => [...be(type, 2), ...be(body.length, 2), ...body];

export function clientHello(host: string, seed = 7): Layer {
  const rnd = filler(seed, 32), sid = filler(seed + 1, 32), key = filler(seed + 2, 32);
  const sni = ext(0, [...be(host.length + 3, 2), 0, ...be(host.length, 2), ...ascii(host)]);
  const groups = ext(10, [0, 4, 0, 0x1d, 0, 0x17]);
  const sigs = ext(13, [0, 6, 8, 4, 4, 3, 4, 1]);
  const vers = ext(43, [2, 3, 4]);
  const alpn = ext(16, [0, 12, 2, ...ascii("h2"), 8, ...ascii("http/1.1")]);
  const share = ext(51, [0, 36, 0, 0x1d, 0, 32, ...key]);
  const exts = [...sni, ...groups, ...sigs, ...vers, ...alpn, ...share];
  const body = [3, 3, ...rnd, 32, ...sid, 0, 6, 0x13, 1, 0x13, 2, 0x13, 3, 1, 0, ...be(exts.length, 2), ...exts];
  const hs = [1, ...be(body.length, 3), ...body];
  return { name: "TLS 1.3", osi: 7, fields: [
    F("Record header", [0x16, 3, 1, ...be(hs.length, 2)], `handshake, TLS 1.0 label, ${hs.length} bytes`, "The record version is a legacy label that keeps old middleboxes from dropping the connection."),
    F("Handshake type, length", [1, ...be(body.length, 3)], `ClientHello, ${body.length} bytes`),
    F("Client version", [3, 3], "TLS 1.2 (legacy value)", "The real version list is in the supported_versions extension."),
    F("Client random", rnd, "32 random bytes", "Mixed into the keys so no two sessions share them."),
    F("Session ID", [32, ...sid], "32 bytes (compatibility)"),
    F("Cipher suites", [0, 6, 0x13, 1, 0x13, 2, 0x13, 3], "AES-128-GCM, AES-256-GCM, ChaCha20", "The only three TLS 1.3 offers: all of them authenticated encryption."),
    F("Compression", [1, 0], "none", "Removed in TLS 1.3 after the CRIME attack."),
    F("Extensions length", be(exts.length, 2), `${exts.length} bytes`),
    F("Extension: server_name", sni, host, "Sent in clear. Anyone on the path can see which site you are visiting, even though the rest is encrypted."),
    F("Extension: supported_groups", groups, "x25519, secp256r1", "Key exchange curves the client can do."),
    F("Extension: signature_algorithms", sigs, "rsa_pss, ecdsa, rsa", "How the server may prove who it is."),
    F("Extension: supported_versions", vers, "TLS 1.3", "This is how the real version is negotiated."),
    F("Extension: ALPN", alpn, "h2, http/1.1", "Which application protocol to speak once secure."),
    F("Extension: key_share", share, "x25519 public key", "The client's half of the key exchange, sent up front so the handshake takes one round trip."),
  ] };
}

export function serverHello(sessionSeed = 7, seed = 21): Layer {
  const rnd = filler(seed, 32), sid = filler(sessionSeed + 1, 32), key = filler(seed + 2, 32);
  const vers = ext(43, [3, 4]), share = ext(51, [0, 0x1d, 0, 32, ...key]);
  const exts = [...vers, ...share];
  const body = [3, 3, ...rnd, 32, ...sid, 0x13, 1, 0, ...be(exts.length, 2), ...exts];
  const hs = [2, ...be(body.length, 3), ...body];
  return { name: "TLS 1.3", osi: 7, fields: [
    F("Record header", [0x16, 3, 3, ...be(hs.length, 2)], `handshake, ${hs.length} bytes`),
    F("Handshake type, length", [2, ...be(body.length, 3)], `ServerHello, ${body.length} bytes`),
    F("Server version", [3, 3], "TLS 1.2 (legacy value)"), F("Server random", rnd, "32 random bytes"),
    F("Session ID (echoed)", [32, ...sid], "32 bytes"), F("Chosen cipher suite", [0x13, 1], "TLS_AES_128_GCM_SHA256", "The server's pick from the client's list."),
    F("Compression", [0], "none"), F("Extensions length", be(exts.length, 2), `${exts.length} bytes`),
    F("Extension: supported_versions", vers, "TLS 1.3"),
    F("Extension: key_share", share, "x25519 public key", "With both halves, each side computes the same secret. From here on everything is encrypted."),
  ] };
}

export const ccs = (): Layer => ({ name: "TLS 1.3", osi: 7, fields: [F("Change cipher spec", [0x14, 3, 3, 0, 1, 1], "compatibility record", "A leftover from TLS 1.2, sent so middleboxes think this is a familiar handshake. It does nothing.")] });

export function sealed(seed: number, n: number, what: string, note: string): Layer {
  return { name: "TLS 1.3", osi: 7, fields: [
    F("Record header", [0x17, 3, 3, ...be(n, 2)], `application data, ${n} bytes`, "Every encrypted record is labelled application data, so an observer cannot tell a handshake record from a page."),
    F("Encrypted payload", filler(seed, n), what, note),
  ] };
}

// ---- assembling a frame ----------------------------------------------------------------------------------------
export interface Hosts { smac: string; dmac: string; sip: string; dip: string }

export function tcpFrame(h: Hosts, id: number, o: { sport: number; dport: number; seq: number; ack: number; flags: string; win?: number; opts?: number[]; relSeq?: number; relAck?: number; app?: Layer[]; ttl?: number; optNote?: string }): Layer[] {
  const payload = o.app ? frameBytes(o.app) : [];
  const t = tcp({ sip: h.sip, dip: h.dip, ...o, payload });
  const tlen = layerBytes(t).length + payload.length;
  return [eth(h.dmac, h.smac, 0x0800), ipv4({ src: h.sip, dst: h.dip, proto: 6, id, payloadLen: tlen, ttl: o.ttl }), t, ...(o.app ?? [])];
}

export function udpFrame(h: Hosts, id: number, o: { sport: number; dport: number; app: Layer; ttl?: number }): Layer[] {
  const payload = frameBytes([o.app]);
  return [eth(h.dmac, h.smac, 0x0800), ipv4({ src: h.sip, dst: h.dip, proto: 17, id, payloadLen: 8 + payload.length, ttl: o.ttl }), udp({ sip: h.sip, dip: h.dip, sport: o.sport, dport: o.dport, payload }), o.app];
}

export function icmpFrame(h: Hosts, id: number, o: { type: number; code: number; idn?: number; seq?: number; data: number[]; ttl?: number }): Layer[] {
  const ic = icmp({ type: o.type, code: o.code, id: o.idn, seq: o.seq, data: o.data });
  return [eth(h.dmac, h.smac, 0x0800), ipv4({ src: h.sip, dst: h.dip, proto: 1, id, payloadLen: layerBytes(ic).length, ttl: o.ttl }), ic];
}

export const arpFrame = (dst: string, src: string, a: Parameters<typeof arp>[0]): Layer[] => [eth(dst, src, 0x0806), arp(a)];
