import { describe, expect, it } from "vitest";
import { frameLen, PROTOCOLS } from "../lib/protocols";
import { checksum, frameBytes, ipb, layerBytes } from "../lib/wire";

const all = PROTOCOLS.flatMap((p) => p.steps.flatMap((s) => s.pkts.map((pk) => ({ p, pk }))));

describe("protocol lessons build real packets", () => {
  it("has the lessons, each with steps and packets", () => {
    expect(PROTOCOLS.map((p) => p.id)).toEqual(expect.arrayContaining(["arp", "dns", "tcp", "tls", "http", "icmp", "https", "ssh", "wireguard"]));
    expect(new Set(PROTOCOLS.map((p) => p.id)).size).toBe(PROTOCOLS.length);
    for (const p of PROTOCOLS) { expect(p.steps.length).toBeGreaterThan(2); for (const s of p.steps) expect(s.pkts.length).toBeGreaterThan(0); }
  });
  it("every route endpoint is a node and every drop target exists", () => {
    for (const { p, pk } of all) {
      const ids = new Set(p.nodes.map((n) => n.id));
      expect(ids.has(pk.from), `${p.id} from ${pk.from}`).toBe(true);
      for (const t of Array.isArray(pk.to) ? pk.to : [pk.to]) expect(ids.has(t), `${p.id} to ${t}`).toBe(true);
      if (typeof pk.drop === "string") expect(ids.has(pk.drop)).toBe(true);
    }
  });
  it("field bytes add up to the frame, and the IPv4 header checksum verifies", () => {
    for (const { pk } of all) {
      const bytes = frameBytes(pk.layers);
      expect(bytes.length).toBe(frameLen(pk));
      const ip = pk.layers.find((l) => l.name === "IPv4");
      if (!ip) continue;
      const head = layerBytes(ip);
      expect(head.length).toBe(20);
      expect(checksum(head)).toBe(0);
      const total = (head[2] << 8) | head[3];
      expect(total).toBe(bytes.length - 14);
    }
  });
  it("TCP and UDP checksums verify against the pseudo-header", () => {
    for (const { pk } of all) {
      const ip = pk.layers.find((l) => l.name === "IPv4"), l4 = pk.layers.find((l) => l.name === "TCP" || l.name === "UDP");
      if (!ip || !l4) continue;
      const head = layerBytes(ip), proto = head[9];
      const seg = frameBytes(pk.layers.slice(pk.layers.indexOf(l4)));
      const pseudo = [...ipb(pk.layers.length ? `${head[12]}.${head[13]}.${head[14]}.${head[15]}` : ""), ...ipb(`${head[16]}.${head[17]}.${head[18]}.${head[19]}`), 0, proto, seg.length >> 8, seg.length & 255];
      expect(checksum([...pseudo, ...seg])).toBe(0);
    }
  });
  it("a TCP retransmission repeats the lost segment's sequence number", () => {
    const tcp = PROTOCOLS.find((p) => p.id === "tcp")!;
    const seqs = tcp.steps.flatMap((s) => s.pkts).filter((p) => p.dst === "192.168.1.10" && /Len=1460/.test(p.info)).map((p) => /Seq=(\d+)/.exec(p.info)?.[1]);
    expect(seqs).toEqual(["1", "1461", "1"]);
  });
});
