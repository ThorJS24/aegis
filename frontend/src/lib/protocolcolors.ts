/**
 * One colour per protocol, so a packet table reads at a glance: DNS is always teal, TCP blue, HTTP green, and so on. The colours are CSS variables
 * (defined for light and dark in index.css), so they follow the theme. A protocol not listed here gets a stable colour from its name.
 */
const SLOTS = ["blue", "teal", "green", "amber", "violet", "rose", "cyan", "slate"] as const;
type Slot = (typeof SLOTS)[number];

const KNOWN: Record<string, Slot> = {
  TCP: "blue", UDP: "violet", DNS: "teal", HTTP: "green", "TLSv1.3": "amber", TLS: "amber", ICMP: "rose", ARP: "cyan", SSH: "slate",
  "802.11": "cyan", EAPOL: "violet", EAP: "violet", RADIUS: "amber", WireGuard: "rose", ESP: "violet", ISAKMP: "blue", Syslog: "slate", NetFlow: "slate", MySQL: "green",
};

export function protoSlot(proto: string): Slot {
  const known = KNOWN[proto];
  if (known) return known;
  let h = 0;
  for (const ch of proto) h = (h * 31 + ch.charCodeAt(0)) >>> 0;
  return SLOTS[h % SLOTS.length];
}
export const protoColor = (proto: string) => `var(--pc-${protoSlot(proto)})`;

/** The protocols a lesson uses, in the order they first appear. */
export const protocolsIn = (packets: { proto: string }[]) => [...new Set(packets.map((p) => p.proto))];
