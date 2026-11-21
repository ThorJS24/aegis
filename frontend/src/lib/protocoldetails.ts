import type { Chip, DTone, KeyStage, Pkt, Protocol, TableData, World } from "./protocolkit";

/**
 * The extra detail the stage can show on top of the packets: device states, small tables, and how far key agreement has got.
 * Each entry says what changes once packet number N of a lesson has landed (counted in the order the lesson plays them).
 * TTL values and link labels are not stored here: they are read straight from each packet's own headers.
 */
const st = (text: string, tone?: DTone): Chip => ({ text, tone });
const tb = (title: string, rows: [string, string, DTone?][]): TableData => ({ title, rows });

interface Notes { initial?: World; keyLabels?: [string, string, string]; by: Record<number, World> }

const NOTES: Record<string, Notes> = {
  arp: {
    initial: { tables: { laptop: tb("ARP cache", [["(empty)", "nothing learned yet"]]) } },
    by: {
      0: { states: { router: st("owns .1: will answer"), printer: st("not me: ignores"), rogue: st("not me: ignores") } },
      1: { tables: { laptop: tb("ARP cache", [["192.168.1.1", "02:00:5e:10:00:01", "ok"]]) }, states: { router: st("answered", "ok") } },
      3: { tables: { laptop: tb("ARP cache", [["192.168.1.1", "02:00:5e:66:66:66", "bad"], ["", "overwritten: was …:01", "bad"]]) }, states: { rogue: st("lying about .1", "bad") } },
    },
  },
  icmp: {
    initial: { tables: { laptop: tb("Route so far", [["(none)", "no probe answered yet"]]) } },
    by: {
      1: { tables: { laptop: tb("Route so far", [["hop 1", "192.168.1.1"]]) } },
      3: { tables: { laptop: tb("Route so far", [["hop 1", "192.168.1.1"], ["hop 2", "198.51.100.1"]]) } },
      5: { tables: { laptop: tb("Route so far", [["hop 1", "192.168.1.1"], ["hop 2", "198.51.100.1"], ["hop 3", "198.51.100.254"]]) } },
      7: { tables: { laptop: tb("Route", [["hop 1", "192.168.1.1"], ["hop 2", "198.51.100.1"], ["hop 3", "198.51.100.254"], ["hop 4", "203.0.113.10 (destination)", "ok"]]) } },
    },
  },
  tcp: {
    initial: { states: { laptop: st("CLOSED"), web: st("LISTEN") } },
    by: {
      0: { states: { laptop: st("SYN-SENT"), web: st("SYN-RECEIVED") }, tables: { router: tb("NAT table", [["inside", "192.168.1.10:51514"], ["outside", "203.0.113.1:40211"]]) } },
      1: { states: { laptop: st("ESTABLISHED", "ok") } },
      2: { states: { web: st("ESTABLISHED", "ok") } },
      6: { tables: { laptop: tb("Receive buffer", [["next byte needed", "1"], ["held out of order", "1461–2920", "bad"]]) } },
      8: { tables: { laptop: tb("Receive buffer", [["next byte needed", "2921", "ok"], ["held out of order", "none", "ok"]]) } },
      10: { states: { laptop: st("FIN-WAIT-1"), web: st("CLOSE-WAIT") } },
      11: { states: { laptop: st("FIN-WAIT-2") } },
      12: { states: { laptop: st("TIME-WAIT"), web: st("LAST-ACK") } },
      13: { states: { web: st("CLOSED") } },
    },
  },
  dns: {
    initial: { tables: { resolver: tb("Resolver cache", [["(empty)", "knows nothing yet"]]) } },
    by: {
      1: { states: { resolver: st("asking upstream") } },
      2: { states: { resolver: st("answer cached", "ok") }, tables: { resolver: tb("Resolver cache", [["example.com A", "203.0.113.10 · TTL 300", "ok"]]) } },
      3: { tables: { laptop: tb("Local cache", [["example.com", "203.0.113.10 · TTL 300"]]) } },
      5: { states: { resolver: st("served from cache", "ok") }, tables: { resolver: tb("Resolver cache", [["example.com A", "203.0.113.10 · TTL 281", "ok"]]), laptop: tb("Local cache", [["example.com", "203.0.113.10 · TTL 281"]]) } },
    },
  },
  http: {
    by: {
      2: { tables: { laptop: tb("Browser storage", [["cookie", "session=9f2c41ab7e"], ["cache /index.html", "ETag 33a64df5 · 600 s"]]) } },
      5: { tables: { laptop: tb("Browser storage", [["cookie", "session=9f2c41ab7e"], ["cache /index.html", "ETag 33a64df5 · 600 s"], ["cache /logo.svg", "reused: 304", "ok"]]) } },
    },
  },
  tls: {
    initial: { states: { laptop: st("TCP open"), web: st("TCP open") } },
    by: {
      0: { states: { web: st("got ClientHello") } },
      1: { states: { laptop: st("verifying certificate") }, keys: 1 },
      3: { states: { laptop: st("secure channel", "ok"), web: st("secure channel", "ok") }, keys: 2 },
    },
  },
  https: {
    initial: { states: { laptop: st("no connection") } },
    by: {
      1: { tables: { laptop: tb("Address cache", [["example.com", "203.0.113.10 · TTL 300"]]) } },
      4: { states: { laptop: st("TCP open"), web: st("TCP open") } },
      6: { states: { laptop: st("verifying certificate") }, keys: 1 },
      7: { states: { laptop: st("secure channel", "ok"), web: st("secure channel", "ok") }, keys: 2 },
      11: { states: { laptop: st("closing"), web: st("closing") } },
      14: { states: { laptop: st("closed"), web: st("closed") } },
    },
  },
  doh: {
    initial: { states: { spy: st("listening", "warn") } },
    by: {
      0: { states: { spy: st("read the name", "bad") }, tables: { spy: tb("Eavesdropper's log", [["lookup", "example.com", "bad"]]) } },
      3: { states: { laptop: st("TCP open"), resolver: st("TCP open") } },
      5: { states: { laptop: st("verifying resolver") }, keys: 1 },
      6: { states: { laptop: st("secure channel", "ok"), resolver: st("secure channel", "ok"), spy: st("sees nothing useful", "ok") }, keys: 2, tables: { spy: tb("Eavesdropper's log", [["lookup", "hidden", "ok"], ["sees", "TLS records only"]]) } },
    },
  },
  dnssec: {
    initial: { states: { resolver: st("validating") } },
    by: {
      2: { tables: { resolver: tb("Chain of trust", [["A + RRSIG", "signature received"]]) } },
      4: { tables: { resolver: tb("Chain of trust", [["A + RRSIG", "signature received"], ["DNSKEY", "key tag 31589 fetched"]]) } },
      6: { states: { resolver: st("secure", "ok") }, tables: { resolver: tb("Chain of trust", [["A + RRSIG", "signature checked", "ok"], ["DNSKEY", "matches DS", "ok"], ["DS (from .com)", "signed by .com", "ok"], ["root key", "trust anchor", "ok"]]) } },
      7: { states: { laptop: st("AD: authenticated", "ok") } },
      9: { states: { resolver: st("BOGUS: refused", "bad"), laptop: st("SERVFAIL", "bad") }, tables: { resolver: tb("Verdict", [["forged answer", "no valid signature", "bad"], ["result", "refused, not passed on", "ok"]]) } },
    },
  },
  wpa3: {
    initial: { states: { laptop: st("scanning"), ap: st("beaconing") } },
    by: {
      0: { states: { laptop: st("network found") } },
      2: { states: { laptop: st("SAE: committed"), ap: st("SAE: committed") } },
      4: { states: { laptop: st("SAE: same secret", "ok"), ap: st("SAE: same secret", "ok") }, keys: 1, tables: { laptop: tb("Keys", [["PMK", "derived (SAE)", "ok"], ["PTK", "not yet"]]) } },
      6: { states: { laptop: st("associated"), ap: st("associated") } },
      10: { states: { laptop: st("encrypted", "ok"), ap: st("encrypted", "ok") }, keys: 2, tables: { laptop: tb("Keys", [["PMK", "derived (SAE)", "ok"], ["PTK", "installed", "ok"], ["GTK", "installed", "ok"]]) } },
    },
  },
  radius: {
    initial: { states: { laptop: st("unauthenticated", "warn"), ap: st("port blocked", "bad"), radius: st("waiting") } },
    keyLabels: ["no key", "PMK delivered", "4-way handshake next"],
    by: {
      2: { states: { laptop: st("identity sent") } },
      3: { states: { radius: st("checking identity") } },
      7: { states: { laptop: st("tunnel up") } },
      8: { states: { ap: st("port authorized", "ok"), radius: st("accepted", "ok") }, keys: 1, tables: { ap: tb("Session", [["PMK", "from server", "ok"], ["user", "alice@campus.edu"]]) } },
      9: { states: { laptop: st("authenticated", "ok") } },
    },
  },
  ssh: {
    initial: { states: { laptop: st("closed"), web: st("closed") } },
    by: {
      2: { states: { laptop: st("TCP open"), web: st("TCP open") } },
      4: { states: { laptop: st("version agreed"), web: st("version agreed") } },
      6: { states: { laptop: st("algorithms agreed"), web: st("algorithms agreed") } },
      8: { states: { laptop: st("verify host key", "warn") }, keys: 1, tables: { laptop: tb("known_hosts", [["203.0.113.10", "ed25519 …9f3a: first time", "warn"]]) } },
      10: { states: { laptop: st("encrypted", "ok"), web: st("encrypted", "ok") }, keys: 2, tables: { laptop: tb("known_hosts", [["203.0.113.10", "ed25519 …9f3a: saved", "ok"]]) } },
      12: { states: { laptop: st("logged in as alice", "ok"), web: st("session open", "ok") } },
    },
  },
  wireguard: {
    initial: { states: { laptop: st("no session"), vpn: st("listening, silent") } },
    keyLabels: ["no session", "handshake done", "data encrypted"],
    by: {
      0: { tables: { vpn: tb("Peers", [["peer", "laptop …q3M="], ["handshake", "received"]]) } },
      1: { states: { laptop: st("session keys", "ok"), vpn: st("session keys", "ok") }, keys: 1, tables: { vpn: tb("Peers", [["peer", "laptop …q3M="], ["last handshake", "just now", "ok"], ["rx counter", "-"]]) } },
      2: { keys: 2, tables: { vpn: tb("Peers", [["peer", "laptop …q3M="], ["last handshake", "just now", "ok"], ["rx counter", "0"]]) } },
      3: { tables: { vpn: tb("Peers", [["peer", "laptop …q3M="], ["rx counter", "0"], ["tx counter", "0"]]) } },
      4: { tables: { vpn: tb("Peers", [["peer", "laptop …q3M="], ["rx counter", "1"], ["tx counter", "0"]]) } },
      5: { states: { vpn: st("ignored the stranger", "ok") }, tables: { vpn: tb("Peers", [["peer", "laptop …q3M="], ["rx counter", "1"], ["dropped", "1: no valid MAC", "bad"]]) } },
    },
  },
  ipsec: {
    initial: { states: { gw1: st("IKE SA: none"), gw2: st("IKE SA: none") } },
    keyLabels: ["no SA", "IKE SA keyed", "ESP keys: traffic encrypted"],
    by: {
      1: { states: { gw1: st("IKE SA: keyed"), gw2: st("IKE SA: keyed") }, keys: 1 },
      3: { states: { gw1: st("tunnel up", "ok"), gw2: st("tunnel up", "ok") }, keys: 2, tables: { gw2: tb("SA database", [["SPI in", "0x1d77e0a5"], ["highest seq", "0"], ["replay window", "64 packets"]]) } },
      4: { tables: { gw2: tb("SA database", [["SPI in", "0x1d77e0a5"], ["highest seq", "1", "ok"], ["replay window", "64 packets"]]) } },
      6: { states: { gw2: st("replay dropped", "bad") }, tables: { gw2: tb("SA database", [["SPI in", "0x1d77e0a5"], ["highest seq", "1"], ["seq 1 again", "REJECTED: replay", "bad"]]) } },
    },
  },
};

/** Which devices belong together, for the labelled regions on the stage and the brackets over the sequence lines. */
const home = { label: "Home network", nodes: ["laptop", "router"] }, net = (nodes: string[], label = "Internet") => ({ label, nodes });
const ZONES: Record<string, NonNullable<Protocol["zones"]>> = {
  arp: [{ label: "Local network", nodes: ["laptop", "switch", "router", "printer", "rogue"] }],
  icmp: [{ label: "Home network", nodes: ["laptop", "hop1"] }, net(["hop2", "hop3", "web"], "ISP and beyond")],
  tcp: [home, net(["internet", "web"])], http: [home, net(["internet", "web"])], tls: [home, net(["internet", "web"])], ssh: [home, net(["internet", "web"])],
  dns: [home, net(["resolver", "auth"])], https: [home, net(["resolver", "web"])],
  doh: [{ label: "Café Wi-Fi", nodes: ["laptop", "router", "spy"] }, net(["resolver"])],
  dnssec: [net(["tld", "auth"], "DNS servers")],
  wpa3: [{ label: "Campus network", nodes: ["ap", "router"] }], radius: [{ label: "Campus network", nodes: ["ap", "radius"] }],
  wireguard: [home, net(["internet"]), { label: "Office", nodes: ["vpn", "office"] }],
  ipsec: [{ label: "Branch site", nodes: ["pc", "gw1"] }, net(["internet"]), { label: "HQ site", nodes: ["gw2", "hq"] }],
  "atk-brute-force": [{ label: "Victim's network", nodes: ["fw", "web", "aegis"] }],
  "atk-port-scan": [{ label: "Victim's network", nodes: ["fw", "web", "aegis"] }],
  "atk-sqli": [{ label: "Victim's network", nodes: ["waf", "web", "db", "aegis"] }],
  "atk-syn-flood": [{ label: "Victim's network", nodes: ["fw", "web", "aegis"] }],
  "atk-card-testing": [{ label: "Victim's network", nodes: ["web", "pay", "aegis"] }],
  "atk-bucket": [{ label: "Cloud account", nodes: ["bucket"] }],
};

/** Attaches the notes above to the packets they describe. A note past the end of a lesson is a mistake in this file, so it fails loudly. */
export function annotate(protos: Protocol[]): Protocol[] {
  for (const p of protos) {
    p.zones = ZONES[p.id];
    const n = NOTES[p.id];
    if (!n) continue;
    const flat = p.steps.flatMap((s) => s.pkts);
    for (const [i, w] of Object.entries(n.by)) {
      const pkt = flat[Number(i)];
      if (!pkt) throw new Error(`${p.id}: no packet number ${i} to attach details to`);
      pkt.after = w;
    }
    p.initial = n.initial; p.keyLabels = n.keyLabels;
  }
  return protos;
}

export interface WorldNow { states: Record<string, Chip>; tables: Record<string, TableData>; keys: KeyStage }

/** What the stage should show at packet `pos`: the starting state plus every change from packets that have already landed (and this one, once it lands). */
export function worldAt(initial: World | undefined, packets: Pkt[], pos: number, landed: boolean): WorldNow {
  const out: WorldNow = { states: {}, tables: {}, keys: 0 };
  const apply = (w?: World) => {
    if (!w) return;
    for (const [k, v] of Object.entries(w.states ?? {})) { if (v) out.states[k] = v; else delete out.states[k]; }
    for (const [k, v] of Object.entries(w.tables ?? {})) { if (v) out.tables[k] = v; else delete out.tables[k]; }
    if (w.keys !== undefined) out.keys = w.keys;
  };
  apply(initial);
  const upTo = landed ? pos : pos - 1;
  for (let i = 0; i <= upTo && i < packets.length; i++) apply(packets[i].after);
  return out;
}
