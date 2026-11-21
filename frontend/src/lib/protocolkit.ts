import { frameBytes, type Hosts, type Layer, tcpFrame } from "./wire";

/** How a packet is drawn: out = sent by the one who started it, in = the answer, ctl = housekeeping, bad = lost, forged or hostile. */
export type PTone = "out" | "in" | "ctl" | "bad";
export interface PNode { id: string; label: string; sub?: string; kind: string; x: number; y: number }
export interface Pkt {
  from: string; to: string | string[]; tone: PTone; label: string; say: string; proto: string; info: string; t: number;
  layers: Layer[]; src: string; dst: string;
  /** Where the packet dies: a fraction of the route (a lost segment) or the id of the node that discards it (an expired TTL). */
  drop?: number | string; capture?: string;
  /** What changes in the world once this packet has landed: device states, small tables, how far key agreement has got. */
  after?: World;
}
export type DTone = "ok" | "bad" | "warn";
export interface Chip { text: string; tone?: DTone }
export interface TableData { title: string; rows: [string, string, DTone?][] }
/** How far a secure channel has got: 0 nothing agreed, 1 keys agreed, 2 traffic encrypted. */
export type KeyStage = 0 | 1 | 2;
/** A change to what the stage shows. A device or table set to null is cleared. */
export interface World { states?: Record<string, Chip | null>; tables?: Record<string, TableData | null>; keys?: KeyStage }
export interface PStep { title: string; desc: string; detail: string; facts: [string, string][]; security?: string; pkts: Pkt[] }
export interface Protocol {
  id: string; name: string; title: string; osi: 2 | 3 | 4 | 7; group: "core" | "application" | "security" | "attacks"; blurb: string; facts: [string, string][];
  nodes: PNode[]; edges: [string, string][]; steps: PStep[]; outro: { title: string; text: string; facts: [string, string][] };
  /** Where an analyser would be listening to see exactly these frames. */
  capture: string;
  /** Left-to-right order of the lines in the sequence view, when the order of the devices on the map would put a long arrow across the others. */
  lanes?: string[];
  /** What the stage shows before the first packet: starting states and tables. */
  initial?: World;
  /** Names for the three stages of the key meter, when the defaults ("no keys", "keys agreed", "encrypted") do not fit. */
  keyLabels?: [string, string, string];
  /** Groups of devices that belong together (a home network, a campus, a branch site): drawn as a labelled region on the stage and a bracket over the sequence lines. */
  zones?: { label: string; nodes: string[]; tone?: "ok" | "bad" }[];
  /** The simulator scenario that plays this attack through the real detection engine, when there is one. */
  scenario?: string;
}

export const LAP = { ip: "192.168.1.10", mac: "02:00:5e:10:00:0a" }, GW = { ip: "192.168.1.1", mac: "02:00:5e:10:00:01" };
export const PRN = { ip: "192.168.1.40", mac: "02:00:5e:10:00:28" }, ROGUE = { ip: "192.168.1.66", mac: "02:00:5e:66:66:66" };
export const SRV = "203.0.113.10";
export const out = (dip: string): Hosts => ({ smac: LAP.mac, dmac: GW.mac, sip: LAP.ip, dip });
export const back = (sip: string): Hosts => ({ smac: GW.mac, dmac: LAP.mac, sip, dip: LAP.ip });
export const ids = (n = 4000) => () => n++;
export const flagWords = (f: string) => [...f].map((c) => ({ F: "FIN", S: "SYN", R: "RST", P: "PSH", A: "ACK" })[c]).join(", ");

/** One TCP connection: tracks both sequence numbers so every segment carries the right ones, and prints the line an analyser would. */
export class Conn {
  cSeq: number; sSeq: number;
  constructor(readonly cport: number, readonly sport: number, readonly c0: number, readonly s0: number, readonly cip = LAP.ip, readonly sip = SRV, readonly nid = ids(), readonly hosts?: { c2s: Hosts; s2c: Hosts }) { this.cSeq = c0; this.sSeq = s0; }
  send(from: "c" | "s", flags: string, app?: Layer[], o: { seq?: number; ack?: number; opts?: number[]; win?: number; optNote?: string; sack?: [number, number] } = {}) {
    const c = from === "c", mine = c ? this.cSeq : this.sSeq, theirs = c ? this.sSeq : this.cSeq;
    const seq = o.seq ?? mine, ack = flags.includes("A") ? (o.ack ?? theirs) : 0, len = app ? frameBytes(app).length : 0;
    const bs = c ? this.c0 : this.s0, bo = c ? this.s0 : this.c0, win = o.win ?? 64240;
    const layers = tcpFrame(this.hosts ? (c ? this.hosts.c2s : this.hosts.s2c) : c ? out(this.sip) : back(this.sip), this.nid(), { sport: c ? this.cport : this.sport, dport: c ? this.sport : this.cport, seq, ack, flags, win, opts: o.opts, app, relSeq: (seq - bs) >>> 0, relAck: flags.includes("A") ? (ack - bo) >>> 0 : undefined, optNote: o.optNote });
    if (o.seq === undefined) { if (c) this.cSeq += len + (/[SF]/.test(flags) ? 1 : 0); else this.sSeq += len + (/[SF]/.test(flags) ? 1 : 0); }
    const rel = (seq - bs) >>> 0, rack = (ack - bo) >>> 0;
    const ports = c ? `${this.cport} → ${this.sport}` : `${this.sport} → ${this.cport}`;
    const sack = o.sack ? ` SLE=${(o.sack[0] - bo) >>> 0} SRE=${(o.sack[1] - bo) >>> 0}` : "";
    return { layers, len, info: `${ports} [${flagWords(flags)}] Seq=${rel}${flags.includes("A") ? ` Ack=${rack}` : ""} Win=${win} Len=${len}${sack}` };
  }
}

export type Built = { layers: Layer[]; info: string };
export const mk = (from: string, to: string | string[], tone: PTone, label: string, say: string, t: number, b: Built, hosts: { s: string; d: string }, proto: string, extra: Partial<Pkt> = {}): Pkt =>
  ({ from, to, tone, label, say, t, layers: b.layers, info: b.info, proto, src: hosts.s, dst: hosts.d, ...extra });
export const frameLen = (p: Pkt) => frameBytes(p.layers).length;

export const lorem = (n: number) => { const s = "Example Domain. This domain is for use in illustrative examples in documents. "; return s.repeat(Math.ceil(n / s.length)).slice(0, n); };
export const htmlBody = (n: number) => `<!doctype html><html><head><title>Example Domain</title></head><body><h1>Example Domain</h1><p>${lorem(Math.max(0, n - 100))}</p></body></html>`.slice(0, n);

