import { arpFrame, ascii, BROADCAST, ccs, clientHello, dns, filler, frameBytes, icmpFrame, type Layer, optSack, OPT_SYN, sealed, serverHello, textLayer, udpFrame, } from "./wire";
import { annotate } from "./protocoldetails";
import { SECURITY } from "./protocols2";
import { ATTACKS } from "./protocols3";
import { back, Conn, frameLen, GW, htmlBody, ids, lorem, LAP, mk, out, PRN, ROGUE, SRV, type Built, type Pkt, type PStep, type Protocol, type PTone } from "./protocolkit";
export type { Pkt, PNode, PStep, Protocol, PTone } from "./protocolkit";
export { frameLen };

// ---- ARP -------------------------------------------------------------------------------------------------------
function arpLesson(): Protocol {
  const nid = ids(100);
  const req = arpFrame(BROADCAST, LAP.mac, { op: 1, smac: LAP.mac, sip: LAP.ip, tmac: "00:00:00:00:00:00", tip: GW.ip });
  const rep = arpFrame(LAP.mac, GW.mac, { op: 2, smac: GW.mac, sip: GW.ip, tmac: LAP.mac, tip: LAP.ip });
  const forged = arpFrame(LAP.mac, ROGUE.mac, { op: 2, smac: ROGUE.mac, sip: GW.ip, tmac: LAP.mac, tip: LAP.ip });
  const ping = icmpFrame({ smac: LAP.mac, dmac: GW.mac, sip: LAP.ip, dip: SRV }, nid(), { type: 8, code: 0, idn: 1, seq: 1, data: filler(5, 32) });
  const stolen = icmpFrame({ smac: LAP.mac, dmac: ROGUE.mac, sip: LAP.ip, dip: SRV }, nid(), { type: 8, code: 0, idn: 1, seq: 2, data: filler(6, 32) });
  const A = (s: string, d: string) => ({ s, d });
  return {
    group: "core", id: "arp", name: "ARP", title: "Finding the next device", osi: 2, capture: "the laptop's network card", lanes: ["laptop", "rogue", "router", "printer"],
    blurb: "IP addresses say where a packet is going. Ethernet needs a hardware address for the very next hop. ARP is the question that turns one into the other: who has this IP address?",
    facts: [["Layer", "Link (layer 2)"], ["Scope", "One network segment only"], ["Authentication", "None"], ["Cache", "A few minutes"], ["Defined in", "RFC 826"]],
    nodes: [{ id: "laptop", label: "Laptop", sub: LAP.ip, kind: "endpoint", x: 120, y: 120 }, { id: "switch", label: "Switch", sub: "forwards frames", kind: "switch", x: 350, y: 230 }, { id: "router", label: "Home router", sub: GW.ip, kind: "router", x: 600, y: 120 }, { id: "printer", label: "Printer", sub: PRN.ip, kind: "printer", x: 600, y: 330 }, { id: "rogue", label: "Unknown device", sub: ROGUE.ip, kind: "iot", x: 120, y: 340 }],
    edges: [["laptop", "switch"], ["switch", "router"], ["switch", "printer"], ["switch", "rogue"]],
    steps: [
      { title: "Who has 192.168.1.1?", desc: "A question shouted to everyone", detail: "The laptop wants to send something to the internet, so it must hand the frame to the router. It knows the router's IP address but not its hardware address, so it asks the whole segment. The destination MAC ff:ff:ff:ff:ff:ff means every device receives it.", facts: [["Destination MAC", "ff:ff:ff:ff:ff:ff (broadcast)"], ["Asking for", GW.ip], ["Reaches", "Every device on the segment"]], security: "Anything on the segment hears every question, so any device learns who is asking for whom. This is also how a scanner maps a local network in a second.",
        pkts: [mk("laptop", ["router", "printer", "rogue"], "out", "WHO HAS", "The laptop broadcasts: who has 192.168.1.1? Tell 192.168.1.10.", 0, { layers: req, info: `Who has ${GW.ip}? Tell ${LAP.ip}` }, A(LAP.mac, "Broadcast"), "ARP")] },
      { title: "The router answers", desc: "A reply to one device only", detail: "Only the device that owns 192.168.1.1 replies, and it sends the answer straight back to the laptop's MAC, not to everyone. The laptop stores the pairing in its ARP cache so it does not need to ask again for a few minutes.", facts: [["Answer", `${GW.ip} is at ${GW.mac}`], ["Sent to", "The laptop only"], ["Remembered for", "A few minutes"]],
        pkts: [mk("router", "laptop", "in", "I HAVE", "The router replies: 192.168.1.1 is at 02:00:5e:10:00:01.", 0.0007, { layers: rep, info: `${GW.ip} is at ${GW.mac}` }, A(GW.mac, LAP.mac), "ARP")] },
      { title: "Now the frame can go", desc: "IP address inside, router's MAC outside", detail: "The laptop sends an ICMP echo request to 203.0.113.10. The IP header holds the final destination; the Ethernet header holds the next hop. Look at the two headers: the destination IP is the web server, the destination MAC is the router.", facts: [["IP destination", SRV], ["MAC destination", `${GW.mac} (the router)`], ["Why they differ", "IP is end to end, MAC is one hop"]],
        pkts: [mk("laptop", "router", "out", "ECHO", "Ping to 203.0.113.10, addressed at layer 2 to the router.", 0.0012, { layers: ping, info: `Echo (ping) request id=0x0001, seq=1/256, ttl=64` }, A(LAP.ip, SRV), "ICMP")] },
      { title: "A forged answer", desc: "Nobody checks who replies", detail: "A rogue device sends an ARP reply nobody asked for, claiming 192.168.1.1 is at its own MAC. ARP has no authentication, so the laptop simply overwrites its cache entry. This is ARP spoofing, the classic first step of a man-in-the-middle attack on a local network.", facts: [["Claim", `${GW.ip} is at ${ROGUE.mac}`], ["Asked for?", "No, unsolicited reply"], ["Verified?", "No: ARP has no authentication"]], security: "Defences live on the switch, not the laptop: dynamic ARP inspection checks replies against DHCP records, port security limits MACs per port, and a SIEM can alert when one IP suddenly maps to a new MAC.",
        pkts: [mk("rogue", "laptop", "bad", "FORGED", "The rogue device claims to be 192.168.1.1.", 4.2, { layers: forged, info: `${GW.ip} is at ${ROGUE.mac} (gratuitous reply)` }, A(ROGUE.mac, LAP.mac), "ARP")] },
      { title: "Traffic goes the wrong way", desc: "The laptop trusts the new entry", detail: "The next ping carries the same IP header as before, but the Ethernet destination is now the rogue device's MAC. The attacker can read, change or drop everything, then forward it on so nothing seems wrong. Compare this frame with step 3: only the first six bytes differ.", facts: [["IP destination", `${SRV} (unchanged)`], ["MAC destination", `${ROGUE.mac} (the attacker)`], ["Victim sees", "Nothing unusual"]],
        pkts: [mk("laptop", "rogue", "bad", "ECHO", "The laptop's traffic now goes to the attacker instead of the router.", 5.1, { layers: stolen, info: "Echo (ping) request id=0x0001, seq=2/512, ttl=64  (to the wrong MAC)" }, A(LAP.ip, SRV), "ICMP")] },
    ],
    outro: { title: "Neighbours found, and trusted too easily", text: "ARP resolved the router's hardware address with one broadcast and one reply, then a forged reply showed the weakness: layer 2 trusts whoever answers. Replay it and compare the Ethernet destination before and after.", facts: [["Frames", "5"], ["Weakness", "No authentication"], ["Fix", "Switch-level ARP inspection"]] },
  };
}

// ---- DNS -------------------------------------------------------------------------------------------------------
function dnsLesson(): Protocol {
  const nid = ids(2000), RES = { ip: "198.51.100.53", mac: "02:00:5e:20:00:35" }, AUTH = { ip: "192.0.2.53", mac: "02:00:5e:30:00:35" };
  const name = "example.com", id1 = 0x7a2b, id2 = 0x4e91;
  const q1 = udpFrame(out(RES.ip), nid(), { sport: 53211, dport: 53, app: dns({ id: id1, response: false, name }) });
  const q2 = udpFrame({ smac: RES.mac, dmac: AUTH.mac, sip: RES.ip, dip: AUTH.ip }, nid(), { sport: 41822, dport: 53, app: dns({ id: id2, response: false, name }) });
  const a2 = udpFrame({ smac: AUTH.mac, dmac: RES.mac, sip: AUTH.ip, dip: RES.ip }, nid(), { sport: 53, dport: 41822, app: dns({ id: id2, response: true, name, answers: [{ ip: SRV, ttl: 300 }] }) });
  const a1 = udpFrame(back(RES.ip), nid(), { sport: 53, dport: 53211, app: dns({ id: id1, response: true, name, answers: [{ ip: SRV, ttl: 300 }] }) });
  const q3 = udpFrame(out(RES.ip), nid(), { sport: 53212, dport: 53, app: dns({ id: 0x1c05, response: false, name }) });
  const a3 = udpFrame(back(RES.ip), nid(), { sport: 53, dport: 53212, app: dns({ id: 0x1c05, response: true, name, answers: [{ ip: SRV, ttl: 281 }] }) });
  const hp = (s: string, d: string) => ({ s, d });
  return {
    group: "application", id: "dns", name: "DNS", title: "Names to addresses", osi: 7, capture: "the laptop (steps 1, 3, 4) and the resolver (step 2)",
    blurb: "People remember names; routers only understand addresses. DNS is the distributed phone book that turns example.com into 203.0.113.10, and it runs on tiny UDP packets.",
    facts: [["Layer", "Application (layer 7)"], ["Transport", "UDP port 53"], ["Typical size", "Under 512 bytes"], ["Cache", "For the record's TTL"], ["Defined in", "RFC 1035"]],
    nodes: [{ id: "laptop", label: "Laptop", sub: LAP.ip, kind: "endpoint", x: 110, y: 190 }, { id: "router", label: "Home router", sub: GW.ip, kind: "router", x: 300, y: 190 }, { id: "resolver", label: "Resolver", sub: RES.ip, kind: "dns", x: 490, y: 190 }, { id: "auth", label: "Name server", sub: `${AUTH.ip} (example.com)`, kind: "dns", x: 680, y: 190 }],
    edges: [["laptop", "router"], ["router", "resolver"], ["resolver", "auth"]],
    steps: [
      { title: "Ask the resolver", desc: "One question, one UDP packet", detail: "The browser needs an address before it can connect. The laptop sends a single UDP datagram to its configured resolver: what is the A record for example.com? There is no handshake. The random transaction ID is the only thing tying the answer to this question.", facts: [["Transport", "UDP, port 53"], ["Question", "example.com, type A"], ["Transaction ID", "0x7a2b"]], security: "This question is plaintext. Everyone on the path can read which names you look up, which is why DNS over HTTPS and DNS over TLS exist.",
        pkts: [mk("laptop", "resolver", "out", "QUERY", "The laptop asks: what is the address of example.com?", 0, { layers: q1, info: `Standard query 0x${id1.toString(16)} A ${name}` }, hp(LAP.ip, RES.ip), "DNS")] },
      { title: "The resolver asks the authority", desc: "The resolver does the legwork", detail: "The resolver does not know the answer, so it asks the name server responsible for example.com. A real resolver would first walk from a root server to .com to this server; this lesson starts at the last hop. Note the new transaction ID and a fresh random source port.", facts: [["Asks", `${AUTH.ip}, port 53`], ["New transaction ID", "0x4e91"], ["Source port", "41822 (random)"]], security: "A forged answer is accepted if it arrives first with the right ID and port. A random ID (16 bits) and random port (about 16 bits) make that a 1-in-4-billion guess per attempt. Cache poisoning attacks, like Kaminsky's in 2008, work when either is predictable.",
        pkts: [mk("resolver", "auth", "out", "QUERY", "The resolver asks example.com's own name server.", 0.002, { layers: q2, info: `Standard query 0x${id2.toString(16)} A ${name}` }, hp(RES.ip, AUTH.ip), "DNS", { capture: "resolver" }), mk("auth", "resolver", "in", "ANSWER", "The authority answers: 203.0.113.10, valid for 300 seconds.", 0.031, { layers: a2, info: `Standard query response 0x${id2.toString(16)} A ${name} A ${SRV}` }, hp(AUTH.ip, RES.ip), "DNS", { capture: "resolver" })] },
      { title: "The answer comes back", desc: "With a time to live", detail: "The resolver copies the answer into a reply to the laptop's original question, with the laptop's transaction ID. The TTL of 300 means any cache, the resolver's or the laptop's, may reuse this answer for five minutes without asking again.", facts: [["Address", SRV], ["TTL", "300 seconds"], ["Matches", "Transaction ID 0x7a2b"]],
        pkts: [mk("resolver", "laptop", "in", "ANSWER", "The resolver relays the answer to the laptop.", 0.034, { layers: a1, info: `Standard query response 0x${id1.toString(16)} A ${name} A ${SRV}` }, hp(RES.ip, LAP.ip), "DNS")] },
      { title: "The second lookup is instant", desc: "Served from cache", detail: "Twenty seconds later something else on the laptop asks for the same name. The resolver already has the answer, so it replies at once without contacting anyone, and the TTL has counted down to 281. Two packets instead of four.", facts: [["Time", "About 2 ms, not 34 ms"], ["Packets", "2, not 4"], ["TTL now", "281 (counting down)"]], security: "Cached records also keep working after a domain is taken down or repointed, until the TTL expires. That is why attackers set tiny TTLs on fast-moving malware domains, and why defenders block by name at the resolver.",
        pkts: [mk("laptop", "resolver", "out", "QUERY", "Same question again, 20 seconds later.", 20.01, { layers: q3, info: `Standard query 0x1c05 A ${name}` }, hp(LAP.ip, RES.ip), "DNS"), mk("resolver", "laptop", "in", "CACHED", "Answered from the resolver's cache, no upstream traffic.", 20.012, { layers: a3, info: `Standard query response 0x1c05 A ${name} A ${SRV}` }, hp(RES.ip, LAP.ip), "DNS")] },
    ],
    outro: { title: "Name resolved", text: "One question and one answer gave the browser an address, and the cache turned the second lookup into two quick packets. No connection, no encryption, no proof of who answered: the next lessons add what DNS lacks.", facts: [["Packets", "6"], ["Upstream queries", "1 (second was cached)"], ["Trust model", "First plausible answer wins"]] },
  };
}

// ---- TCP -------------------------------------------------------------------------------------------------------
function tcpLesson(): Protocol {
  const k = new Conn(51514, 80, 1058122270, 2403518811);
  const reqText = "GET / HTTP/1.1\r\nHost: example.com\r\nUser-Agent: curl/8.5.0\r\nAccept: */*\r\n\r\n";
  const req = textLayer("HTTP", [["Request", reqText, "curl asks for the home page."]]);
  const MSS = 1460, head = "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 2820\r\n\r\n";
  const seg = (i: number) => textLayer("HTTP response (part)", [["Bytes", (i === 0 ? head : "") + lorem(MSS - (i === 0 ? head.length : 0)), "Part of the server's reply."]]);
  const syn = k.send("c", "S", undefined, { opts: OPT_SYN });
  const synack = k.send("s", "SA", undefined, { opts: OPT_SYN });
  const ack0 = k.send("c", "A");
  const data = k.send("c", "PA", [req]), reqLen = ascii(reqText).length;
  const ackReq = k.send("s", "A");
  const s1 = k.send("s", "A", [seg(0)]);                      // lost
  const s2 = k.send("s", "PA", [seg(1)]);                     // arrives
  const seg2start = k.s0 + 1 + MSS;
  const dup = k.send("c", "A", undefined, { ack: k.s0 + 1, opts: optSack(seg2start, seg2start + MSS), sack: [seg2start, seg2start + MSS] });
  const re = k.send("s", "A", [seg(0)], { seq: k.s0 + 1 });
  const ackAll = k.send("c", "A");
  const fin1 = k.send("c", "FA"), ackF1 = k.send("s", "A"), fin2 = k.send("s", "FA"), ackF2 = k.send("c", "A");
  const hp = (c: boolean) => (c ? { s: LAP.ip, d: SRV } : { s: SRV, d: LAP.ip });
  const tp = (from: string, to: string, tone: PTone, label: string, say: string, t: number, b: Built, c: boolean, extra: Partial<Pkt> = {}) => mk(from, to, tone, label, say, t, b, hp(c), "TCP", extra);
  const upBytes = reqLen, downBytes = MSS * 2;
  return {
    group: "core", id: "tcp", name: "TCP", title: "Reliable delivery", osi: 4, capture: "the laptop's network card",
    blurb: "The internet drops packets. TCP numbers every byte, acknowledges what arrives, resends what goes missing and paces the sender, so applications get a clean, ordered stream.",
    facts: [["Layer", "Transport (layer 4)"], ["Connection", "Three-way handshake"], ["Reliability", "Sequence numbers and ACKs"], ["Header", "20 to 60 bytes"], ["Defined in", "RFC 9293"]],
    nodes: [{ id: "laptop", label: "Laptop", sub: LAP.ip, kind: "endpoint", x: 110, y: 190 }, { id: "router", label: "Home router", sub: GW.ip, kind: "router", x: 300, y: 190 }, { id: "internet", label: "Internet", sub: "many hops", kind: "internet", x: 490, y: 190 }, { id: "web", label: "Web server", sub: SRV, kind: "web", x: 680, y: 190 }],
    edges: [["laptop", "router"], ["router", "internet"], ["internet", "web"]],
    steps: [
      { title: "Open the connection", desc: "SYN, SYN-ACK, ACK", detail: "curl already knows the server's address. Before any data moves both sides pick a starting sequence number and confirm it. Sequence numbers in the list are relative (Wireshark's default); the raw bytes hold the real, random starting values.", facts: [["Server", `${SRV}, port 80`], ["Client port", "51514 (ephemeral)"], ["Flags", "SYN, SYN-ACK, ACK"]], security: "The server reserves memory the moment a SYN arrives. A flood of SYNs from forged addresses fills that table and no real client can connect: the SYN flood. SYN cookies defeat it by encoding state in the sequence number instead of storing it.",
        pkts: [tp("laptop", "web", "out", "SYN", "The laptop proposes a connection and its starting number.", 0, syn, true), tp("web", "laptop", "in", "SYN-ACK", "The server agrees and proposes its own starting number.", 0.017, synack, false), tp("laptop", "web", "ctl", "ACK", "The laptop confirms. The connection is open.", 0.034, ack0, true)] },
      { title: "Send data", desc: "Every byte is numbered", detail: `curl sends its ${reqLen}-byte request: bytes 1 to ${reqLen}. The server's ACK number, ${reqLen + 1}, is the next byte it expects, which means everything before it has arrived.`, facts: [["Sent", `${reqLen} bytes (seq 1 to ${reqLen})`], ["ACK", `${reqLen + 1} = next byte expected`], ["Flags", "PSH, ACK"]],
        pkts: [tp("laptop", "web", "out", "DATA", `The request: bytes 1 to ${reqLen}.`, 0.034, data, true), tp("web", "laptop", "ctl", "ACK", `The server acknowledges: next byte expected is ${reqLen + 1}.`, 0.051, ackReq, false)] },
      { title: "Two segments back", desc: "One of them is lost", detail: `The server answers with ${(MSS * 2).toLocaleString("en-US")} bytes in two full segments of ${MSS.toLocaleString("en-US")} bytes, the most that fits in one packet here (the MSS, agreed in the handshake), sent back to back. The first is dropped somewhere on the internet; the second gets through.`, facts: [["Segment 1", `bytes 1 to ${MSS} (lost)`], ["Segment 2", `bytes ${MSS + 1} to ${MSS * 2}`], ["Segment size", `${MSS.toLocaleString("en-US")} bytes (MSS)`]],
        pkts: [tp("web", "laptop", "bad", "SEG 1", "Segment 1 leaves the server and is dropped on the way.", 0.052, s1, false, { drop: 0.6 }), tp("web", "laptop", "in", "SEG 2", "Segment 2 arrives.", 0.052, s2, false)] },
      { title: "A gap is noticed", desc: "Duplicate ACK with SACK", detail: `Bytes ${MSS + 1} to ${MSS * 2} arrive but 1 to ${MSS} never did. An ACK can only count bytes received in order, so the laptop repeats ACK 1 at once and adds a SACK block saying it already holds ${MSS + 1} to ${MSS * 2}.`, facts: [["ACK", "1 (still waiting for byte 1)"], ["SACK", `holds bytes ${MSS + 1} to ${MSS * 2}`], ["Sent", "At once, not delayed"]],
        pkts: [tp("laptop", "web", "ctl", "DUP ACK", "Still waiting for byte 1, but I already have the second segment.", 0.069, dup, true)] },
      { title: "Resend the gap", desc: "Only the missing bytes", detail: "The SACK tells the server exactly what is missing, so it resends just segment 1 and the laptop acknowledges everything. With no ACKs at all, timers would step in: a probe after about two round trips, then a retransmission timeout of at least 200 ms on Linux.", facts: [["Resent", `bytes 1 to ${MSS} only`], ["Next ACK", `${MSS * 2 + 1} (everything)`], ["curl saw", "Every byte, in order"]], security: "TCP trusts anyone who guesses the addresses, ports and an in-window sequence number. An attacker on the path can inject a RST and kill the connection. This is why long-lived connections should sit inside TLS.",
        pkts: [tp("web", "laptop", "in", "RESEND", "The server resends just the missing segment.", 0.095, re, false), tp("laptop", "web", "ctl", "ACK", `Everything up to byte ${MSS * 2} has arrived.`, 0.112, ackAll, true)] },
      { title: "Close the connection", desc: "Each side says goodbye", detail: "Each direction closes on its own: the laptop sends FIN and the server acknowledges it, then the server sends its own FIN and the laptop acknowledges that. The laptop keeps the connection's details for a while (TIME-WAIT) so a late stray packet cannot be mistaken for a new connection.", facts: [["Order", "FIN, ACK, FIN, ACK"], ["Closed by", "A FIN from each side"], ["Then", "Laptop waits (TIME-WAIT)"]],
        pkts: [tp("laptop", "web", "ctl", "FIN", "The laptop is finished sending.", 0.113, fin1, true), tp("web", "laptop", "ctl", "ACK", "The server acknowledges the FIN.", 0.13, ackF1, false), tp("web", "laptop", "ctl", "FIN", "The server is finished too.", 0.131, fin2, false), tp("laptop", "web", "ctl", "ACK", "Both directions are closed.", 0.148, ackF2, true)] },
    ],
    outro: { title: "Connection closed", text: "TCP opened a connection, numbered and acknowledged every byte, spotted a gap and resent just the missing segment, then closed both directions. curl received every byte in order and never saw the loss.", facts: [["Segments", "14 (1 lost, 1 resent)"], ["Bytes delivered", `${upBytes} up, ${downBytes.toLocaleString("en-US")} down`], ["Loss found by", "Duplicate ACK and SACK"]] },
  };
}

// ---- TLS -------------------------------------------------------------------------------------------------------
function tlsLesson(): Protocol {
  const k = new Conn(51802, 443, 3319047521, 1740228864);
  k.cSeq += 1; k.sSeq += 1; // the three-way handshake already happened
  const host = "example.com";
  const ch = k.send("c", "PA", [clientHello(host)]);
  const sh = k.send("s", "PA", [serverHello(), ccs(), sealed(31, 1180, "EncryptedExtensions, Certificate, CertificateVerify, Finished", "Already encrypted. The certificate is in here, which in TLS 1.3 hides which certificate a site uses from passive observers.")]);
  const ackSh = k.send("c", "A");
  const fin = k.send("c", "PA", [ccs(), sealed(32, 53, "Finished", "A hash of the whole handshake, so each side knows the other saw the same one. If anything was altered on the way, this fails.")]);
  const reqT = k.send("c", "PA", [sealed(33, 98, "GET / HTTP/1.1 …", "The same request you saw in the HTTP lesson, now unreadable on the wire. Only its length leaks.")]);
  const resT = k.send("s", "PA", [sealed(34, 620, "HTTP/1.1 200 OK …", "The response, encrypted and authenticated with the keys both sides derived.")]);
  const ackR = k.send("c", "A");
  const hp = (c: boolean) => (c ? { s: LAP.ip, d: SRV } : { s: SRV, d: LAP.ip });
  const tp = (from: string, to: string, tone: PTone, label: string, say: string, t: number, b: Built, c: boolean, proto = "TLSv1.3") => mk(from, to, tone, label, say, t, b, hp(c), proto);
  const len = (b: Built) => b.info.match(/Len=(\d+)/)?.[1] ?? "0";
  return {
    group: "security", id: "tls", name: "TLS/SSL", title: "Secure by agreement", osi: 7, capture: "the laptop's network card (after the TCP handshake)",
    blurb: "TLS lets two strangers agree on a secret in public, check who the server really is, and encrypt everything after. TLS 1.3 does it in one round trip.",
    facts: [["Layer", "Application, above TCP"], ["Round trips", "1 (TLS 1.3)"], ["Key exchange", "x25519, ephemeral"], ["Encryption", "AES-GCM or ChaCha20"], ["Defined in", "RFC 8446"]],
    nodes: [{ id: "laptop", label: "Browser", sub: LAP.ip, kind: "endpoint", x: 110, y: 190 }, { id: "router", label: "Home router", sub: GW.ip, kind: "router", x: 300, y: 190 }, { id: "internet", label: "Internet", sub: "anyone can watch", kind: "internet", x: 490, y: 190 }, { id: "web", label: "example.com", sub: SRV, kind: "web", x: 680, y: 190 }],
    edges: [["laptop", "router"], ["router", "internet"], ["internet", "web"]],
    steps: [
      { title: "Client Hello", desc: "Here is what I can do", detail: "On the open TCP connection the browser sends everything the server needs to pick parameters: the TLS versions and cipher suites it supports, which site it wants (the server name), and its half of a key exchange. Sending the key share up front is what saves a round trip.", facts: [["Cipher suites", "3, all authenticated encryption"], ["Key share", "x25519 public key, 32 bytes"], ["Server name", host]], security: "Everything here is in the clear. The server name tells any observer which site you are visiting even though the content is hidden. Encrypted Client Hello is the fix, but few sites use it yet.",
        pkts: [tp("laptop", "web", "out", "CLIENT HELLO", "The browser lists what it supports and sends its key share.", 0, ch, true)] },
      { title: "Server Hello and certificate", desc: "Keys exist from here on", detail: "The server picks a cipher suite and sends its own key share. Both sides now combine the two halves into the same secret and derive keys from it. Everything after the ServerHello, including the server's certificate, is already encrypted: the rest of this record is ciphertext you cannot read, only measure.", facts: [["Chosen", "TLS_AES_128_GCM_SHA256"], ["Hidden inside", "Certificate and signature"], ["Why 1 round trip", "Key share was sent early"]], security: "Inside the encrypted part the server proves its identity with a certificate signed by an authority the browser trusts, then signs the handshake with its private key. An attacker in the middle cannot do that for example.com, which is the whole point.",
        pkts: [tp("web", "laptop", "in", "SERVER HELLO", "The server picks the suite and sends its key share; the certificate follows, already encrypted.", 0.036, sh, false), tp("laptop", "web", "ctl", "ACK", "TCP acknowledges the server's bytes.", 0.037, ackSh, true, "TCP")] },
      { title: "Client Finished", desc: "Prove nothing was altered", detail: "The browser checks the certificate and the signature, then sends a Finished message: a hash over the whole handshake. The server sends its own. If an attacker had changed any byte of either Hello, the hashes would differ and the connection would die here.", facts: [["Finished", "53 bytes, encrypted"], ["Checks", "Every handshake byte matched"], ["Time so far", "One round trip"]],
        pkts: [tp("laptop", "web", "out", "FINISHED", "The browser confirms the handshake and starts sending encrypted data.", 0.074, fin, true)] },
      { title: "Encrypted request", desc: "The same request, unreadable", detail: `Now the browser sends the request from the HTTP lesson. On the wire it is just 'application data' records: an observer sees a TLS record of ${len(reqT)} bytes and nothing else. Every record is also authenticated, so changing one bit is detected.`, facts: [["Record type", "Application data (always)"], ["Readable by observer", "Only the size and timing"], ["Integrity", "Authentication tag per record"]], security: "Encryption hides content, not metadata. Packet sizes and timing can still reveal which page you loaded or whether a video is playing: traffic analysis. Padding helps, but is rarely used.",
        pkts: [tp("laptop", "web", "out", "APP DATA", "The request, encrypted.", 0.075, reqT, true)] },
      { title: "Encrypted response", desc: "Only the endpoints can read it", detail: "The reply comes back the same way. The network sees the server speaking and the laptop acknowledging. Neither your ISP nor anyone on the Wi-Fi can read it or alter it undetected.", facts: [["Cipher", "AES-128-GCM"], ["Keys", "Unique to this connection"], ["Forward secrecy", "Yes: keys are thrown away after"]],
        pkts: [tp("web", "laptop", "in", "APP DATA", "The page, encrypted.", 0.11, resT, false), tp("laptop", "web", "ctl", "ACK", "TCP acknowledges.", 0.111, ackR, true, "TCP")] },
    ],
    outro: { title: "A private channel", text: "Two ends that had never met agreed a secret in public, verified the server's identity and encrypted everything after the second packet, in one round trip. An observer saw sizes, timing and the server name, never the content.", facts: [["Round trips", "1"], ["Visible to observer", "Server name, sizes, timing"], ["Hidden", "Certificate, request, response"]] },
  };
}

// ---- HTTP ------------------------------------------------------------------------------------------------------
function httpLesson(): Protocol {
  const k = new Conn(51622, 80, 774201150, 3920114477);
  k.cSeq += 1; k.sSeq += 1;
  const r1 = "GET /index.html HTTP/1.1\r\nHost: example.com\r\nUser-Agent: Mozilla/5.0\r\nAccept: text/html\r\n\r\n";
  const body = htmlBody(820);
  const resp1 = `HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=UTF-8\r\nContent-Length: ${body.length}\r\nETag: "33a64df5"\r\nSet-Cookie: session=9f2c41ab7e; Path=/\r\nCache-Control: max-age=600\r\n\r\n`;
  const r2 = "GET /logo.svg HTTP/1.1\r\nHost: example.com\r\nCookie: session=9f2c41ab7e\r\nIf-None-Match: \"5b02c9d1\"\r\nAccept: image/svg+xml\r\n\r\n";
  const resp2 = "HTTP/1.1 304 Not Modified\r\nETag: \"5b02c9d1\"\r\nCache-Control: max-age=600\r\n\r\n";
  const q1 = k.send("c", "PA", [textLayer("HTTP request", [["Request line", r1.split("\r\n")[0] + "\r\n", "Method, path, version."], ["Headers", r1.split("\r\n").slice(1).join("\r\n"), "Metadata about the request. Host is mandatory in HTTP/1.1."]])]);
  const a1 = k.send("s", "A");
  const p1 = k.send("s", "PA", [textLayer("HTTP response", [["Status line", resp1.split("\r\n")[0] + "\r\n", "200 means success."], ["Headers", resp1.split("\r\n").slice(1).join("\r\n"), "Set-Cookie asks the browser to send that value back with every later request. Cache-Control says it may be reused for 10 minutes."], ["Body", body, "The page itself."]])]);
  const a2 = k.send("c", "A");
  const q2 = k.send("c", "PA", [textLayer("HTTP request", [["Request line", r2.split("\r\n")[0] + "\r\n", "Same connection, a different path."], ["Headers", r2.split("\r\n").slice(1).join("\r\n"), "The browser sends the cookie back, and an ETag so the server can say whether its copy is still current."]])]);
  const p2 = k.send("s", "PA", [textLayer("HTTP response", [["Status line", resp2.split("\r\n")[0] + "\r\n", "304: nothing changed, use your copy."], ["Headers", resp2.split("\r\n").slice(1).join("\r\n")]])]);
  const hp = (c: boolean) => (c ? { s: LAP.ip, d: SRV } : { s: SRV, d: LAP.ip });
  const tp = (from: string, to: string, tone: PTone, label: string, say: string, t: number, b: Built, c: boolean, proto = "HTTP") => mk(from, to, tone, label, say, t, b, hp(c), proto);
  const info = (b: Built, text: string) => ({ ...b, info: text });
  return {
    group: "application", id: "http", name: "HTTP", title: "Asking for a page", osi: 7, capture: "the laptop's network card (connection already open)",
    blurb: "HTTP is a conversation in plain text: a request line, some headers, an optional body, and a reply that starts with a three-digit status. Everything the web does is built on it.",
    facts: [["Layer", "Application (layer 7)"], ["Transport", "TCP, port 80"], ["Format", "Plain text, line by line"], ["State", "None, except cookies"], ["Defined in", "RFC 9110, 9112"]],
    nodes: [{ id: "laptop", label: "Browser", sub: LAP.ip, kind: "endpoint", x: 110, y: 190 }, { id: "router", label: "Home router", sub: GW.ip, kind: "router", x: 300, y: 190 }, { id: "internet", label: "Internet", sub: "anyone can watch", kind: "internet", x: 490, y: 190 }, { id: "web", label: "Web server", sub: SRV, kind: "web", x: 680, y: 190 }],
    edges: [["laptop", "router"], ["router", "internet"], ["internet", "web"]],
    steps: [
      { title: "The request", desc: "Method, path, headers", detail: "Over the open TCP connection the browser sends one text message. The first line says what it wants (GET /index.html); the headers say who is asking and what it can handle. A blank line ends the headers. Select the packet and read the bytes: it is ordinary ASCII.", facts: [["Method", "GET"], ["Path", "/index.html"], ["Host header", "example.com (required)"]], security: "Anyone between you and the server can read this, and a header like User-Agent tells every network you cross exactly which browser and version you run.",
        pkts: [tp("laptop", "web", "out", "GET", "The browser asks for /index.html.", 0, info(q1, "GET /index.html HTTP/1.1"), true), tp("web", "laptop", "ctl", "ACK", "TCP acknowledges the request.", 0.019, a1, false, "TCP")] },
      { title: "The response", desc: "A status, headers and a body", detail: "The reply begins with a status line. The headers describe the body and give the browser instructions: remember this cookie, reuse this page for ten minutes. The body is the HTML, directly after the blank line.", facts: [["Status", "200 OK"], ["Body", `${body.length} bytes of HTML`], ["Instructions", "Set-Cookie, Cache-Control"]], security: "The Set-Cookie header is the browser's session key. Without the Secure and HttpOnly flags, which are missing here, anything that can read the connection or run script on the page can steal it.",
        pkts: [tp("web", "laptop", "in", "200 OK", "The server returns the page and a session cookie.", 0.04, info(p1, "HTTP/1.1 200 OK  (text/html)"), false), tp("laptop", "web", "ctl", "ACK", "TCP acknowledges.", 0.041, a2, true, "TCP")] },
      { title: "Reusing the connection", desc: "Cookie out, cache check", detail: "The page needs a logo. The browser reuses the same TCP connection, sends the cookie it was given, and offers the ETag of its cached copy. The server compares and answers 304: no body, just 'what you have is current'. That is why a repeat visit is fast.", facts: [["Cookie", "Sent back automatically"], ["Answer", "304 Not Modified"], ["Saved", "The whole body"]], security: "The cookie crosses the network in plain text on every request. On shared Wi-Fi anyone running a packet capture could replay it and be you. This single fact is why sites moved to HTTPS, and why HTTP Strict Transport Security exists.",
        pkts: [tp("laptop", "web", "out", "GET", "The browser asks for the logo, cookie included.", 0.5, info(q2, "GET /logo.svg HTTP/1.1  (Cookie: session=…)"), true), tp("web", "laptop", "in", "304", "Unchanged: use your cached copy.", 0.52, info(p2, "HTTP/1.1 304 Not Modified"), false)] },
    ],
    outro: { title: "Request, response, reuse", text: "Two requests on one connection: a full page with a cookie, then a cheap cache check that cost a few hundred bytes. Everything was readable by anyone on the path, which is exactly what the TLS lesson fixes.", facts: [["Requests", "2"], ["Connections", "1"], ["Readable on the wire", "Everything, cookie included"]] },
  };
}

// ---- ICMP / traceroute -----------------------------------------------------------------------------------------
function icmpLesson(): Protocol {
  const nid = ids(7000);
  const hops = [{ id: "hop1", ip: GW.ip, label: "Home router", x: 270 }, { id: "hop2", ip: "198.51.100.1", label: "ISP edge", x: 450 }, { id: "hop3", ip: "198.51.100.254", label: "Carrier core", x: 630 }];
  const probe = (ttl: number) => icmpFrame(out(SRV), nid(), { type: 8, code: 0, idn: 0x2a, seq: ttl, data: filler(40 + ttl, 32), ttl });
  const quote = (p: Layer[]) => [...frameBytes([p[1]]), ...frameBytes([p[2]]).slice(0, 8)];
  const expired = (h: { ip: string }, p: Layer[]) => icmpFrame({ smac: GW.mac, dmac: LAP.mac, sip: h.ip, dip: LAP.ip }, nid(), { type: 11, code: 0, data: quote(p), ttl: 64 });
  const reply = (seq: number) => icmpFrame(back(SRV), nid(), { type: 0, code: 0, idn: 0x2a, seq, data: filler(40 + seq, 32), ttl: 56 });
  const hp = (s: string, d: string) => ({ s, d });
  const steps: PStep[] = hops.map((h, i) => {
    const ttl = i + 1, p = probe(ttl), at = h.id;
    return {
      title: `Hop ${ttl}: ${h.label}`, desc: `Probe with TTL ${ttl}`, detail: `The laptop sends a ping to ${SRV} but sets the IP time-to-live to ${ttl}. Each router subtracts one; the router that brings it to zero throws the packet away and reports back with an ICMP time-exceeded message, quoting the start of the probe. That reply's source address is the router's own, so it has just introduced itself.`,
      facts: [["TTL", String(ttl)], ["Dies at", `${h.label} (${h.ip})`], ["Reply", "ICMP type 11, time exceeded"]],
      security: i === 0 ? "Traceroute is how an attacker, or a support engineer, maps the path to a target. Many networks rate-limit or drop ICMP for exactly this reason, so missing hops do not mean a broken path." : i === 2 ? "ICMP carries arbitrary data, and some malware tunnels commands inside echo packets. A SIEM can flag pings whose payload is unusually large or never repeats." : undefined,
      pkts: [mk("laptop", "web", "out", `TTL ${ttl}`, `A ping with TTL ${ttl} sets off towards the server.`, 0.001 * ttl, { layers: p, info: `Echo (ping) request id=0x002a, seq=${ttl}/${ttl * 256}, ttl=${ttl}` }, hp(LAP.ip, SRV), "ICMP", { drop: at }),
        mk(h.id, "laptop", "ctl", "EXPIRED", `${h.label} discards it and tells the laptop who it is.`, 0.001 * ttl + 0.004 * ttl, { layers: expired(h, p), info: `Time-to-live exceeded (Time to live exceeded in transit)` }, hp(h.ip, LAP.ip), "ICMP")],
    };
  });
  steps.push({ title: "Hop 4: the server", desc: "TTL 4 is enough", detail: "With a TTL of 4 the packet survives all three routers and reaches the server, which answers with a normal echo reply. The route is now known: three routers, then the destination. Each reply's source address told us one hop.", facts: [["TTL", "4"], ["Reply", "ICMP type 0, echo reply"], ["Path", "3 routers, then the server"]],
    pkts: [mk("laptop", "web", "out", "TTL 4", "A ping with TTL 4 reaches the server.", 0.02, { layers: probe(4), info: "Echo (ping) request id=0x002a, seq=4/1024, ttl=4" }, hp(LAP.ip, SRV), "ICMP"), mk("web", "laptop", "in", "ECHO", "The server answers; its TTL started at 64 and has dropped to 56.", 0.045, { layers: reply(4), info: "Echo (ping) reply id=0x002a, seq=4/1024, ttl=56" }, hp(SRV, LAP.ip), "ICMP")] });
  return {
    group: "core", id: "icmp", name: "ICMP", title: "Tracing the route", osi: 3, capture: "the laptop's network card",
    blurb: "IP gives no promise and no feedback. ICMP is how the network complains: unreachable, too big, time exceeded. Traceroute turns the last of those into a map of the path.",
    facts: [["Layer", "Network (layer 3)"], ["Carried in", "IP directly, no ports"], ["Used by", "ping, traceroute, path MTU"], ["Defined in", "RFC 792"]],
    nodes: [{ id: "laptop", label: "Laptop", sub: LAP.ip, kind: "endpoint", x: 90, y: 190 }, ...hops.map((h) => ({ id: h.id, label: h.label, sub: h.ip, kind: "router", x: h.x, y: 190 })), { id: "web", label: "Server", sub: SRV, kind: "web", x: 810, y: 190 }],
    edges: [["laptop", "hop1"], ["hop1", "hop2"], ["hop2", "hop3"], ["hop3", "web"]],
    steps,
    outro: { title: "Path discovered", text: "Four probes with TTL 1 to 4 made three routers reveal themselves, then the server answered. The network never offered this map; it fell out of a safety mechanism that stops packets looping forever.", facts: [["Probes", "4"], ["Hops found", "3 routers"], ["Needs", "Routers that answer ICMP"]] },
  };
}

export const PROTOCOLS: Protocol[] = annotate([arpLesson(), icmpLesson(), tcpLesson(), dnsLesson(), httpLesson(), tlsLesson(), ...SECURITY, ...ATTACKS]);
