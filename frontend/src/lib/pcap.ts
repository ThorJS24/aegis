import type { Pkt } from "./protocolkit";
import { frameBytes } from "./wire";

/**
 * A lesson's packets as a capture file that Wireshark, tcpdump and tshark open. The bytes are the very ones the inspector shows, checksums included, so
 * Wireshark decodes them as real traffic. One file holds one link type, so a lesson that mixes Wi-Fi frames with Ethernet frames exports the larger set
 * and says how many it left out.
 */
const LINK_ETHERNET = 1, LINK_80211 = 105;
const isWifi = (p: Pkt) => p.layers[0]?.name === "IEEE 802.11";

export interface PcapResult { bytes: Uint8Array; count: number; skipped: number; linktype: number }

export function buildPcap(packets: Pkt[], startSeconds = Math.floor(Date.now() / 1000)): PcapResult {
  const wifi = packets.filter(isWifi), wired = packets.filter((p) => !isWifi(p));
  const useWifi = wifi.length > wired.length, chosen = useWifi ? wifi : wired;
  const frames = chosen.map((p) => ({ p, data: frameBytes(p.layers) }));
  const size = 24 + frames.reduce((s, f) => s + 16 + f.data.length, 0);
  const out = new Uint8Array(size), v = new DataView(out.buffer);
  v.setUint32(0, 0xa1b2c3d4, true); v.setUint16(4, 2, true); v.setUint16(6, 4, true); v.setInt32(8, 0, true); v.setUint32(12, 0, true); v.setUint32(16, 65535, true);
  v.setUint32(20, useWifi ? LINK_80211 : LINK_ETHERNET, true);
  let o = 24;
  for (const { p, data } of frames) {
    const t = startSeconds + p.t, sec = Math.floor(t), usec = Math.round((t - sec) * 1e6);
    v.setUint32(o, sec, true); v.setUint32(o + 4, usec, true); v.setUint32(o + 8, data.length, true); v.setUint32(o + 12, data.length, true);
    out.set(data, o + 16); o += 16 + data.length;
  }
  return { bytes: out, count: chosen.length, skipped: packets.length - chosen.length, linktype: useWifi ? LINK_80211 : LINK_ETHERNET };
}

/** Hands the file to the browser as a download. */
export function downloadPcap(name: string, r: PcapResult) {
  const url = URL.createObjectURL(new Blob([r.bytes as BlobPart], { type: "application/vnd.tcpdump.pcap" }));
  const a = document.createElement("a");
  a.href = url; a.download = `${name}.pcap`; a.click();
  URL.revokeObjectURL(url);
}
