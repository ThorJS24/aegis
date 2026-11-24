import { ask } from "./AskConfirm";
import * as Menu from "@radix-ui/react-dropdown-menu";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import {Globe, Building2, Users, KeyRound, BookMarked, Bug, FolderOpen, CircleHelp, Compass, Layers, Inbox as InboxIcon, Mail, Crosshair, ChevronDown, Command, Cpu, FileArchive, FileDown, Fingerprint, Gavel, Network, LayoutDashboard, LogOut, Menu as MenuIcon, Moon, Radar, ScrollText, Settings, ShieldAlert, Siren, Sun, X, Palette, Scaling, Presentation,
  Waypoints,
} from "lucide-react";
import { AnimatePresence, motion } from "motion/react";
import { Suspense, useCallback, useEffect, useRef, useState } from "react";
import { NavLink, Outlet, useLocation, useNavigate } from "react-router";
import { NotificationBell, NotificationPanel } from "./NotificationCentre";
import { Avatar } from "./Avatar";
import { PushApproval } from "./PushApproval";
import { ErrorBoundary, NavGuard, OfflineBar, SessionBanner } from "./Safety";
import { QueryErrorBar } from "./states";
import { NetworkActivity } from "./NetworkActivity";
import { PageSkeleton } from "./ui";
import { useLiveFeed } from "../lib/live";
import { addNote, useNotes } from "../lib/notifications";
import { documentTitle, pageTitle } from "../lib/titles";
import { setNavigator } from "../lib/nav";
import { setFormatPrefs } from "../lib/format";
import { get, post, setCsrf } from "../lib/api";
import { useDemo, useInbox, useStats } from "../lib/queries";
import { useLive, usePresentation, useTheme } from "../lib/state";
import type { Me, Org } from "../lib/types";
import { Wordmark } from "./Brand";
import { CommandPalette } from "./CommandPalette";
import { HelpCenter } from "./HelpCenter";
import { TourHost } from "./Tour";
import { PresenterBar } from "./PresenterBar";
import { GO } from "../lib/prefs";
import { Button, cx, Kbd, useToast } from "./ui";

/** The sidebar is organised by the job someone is doing, not by what the code is called. `navFor` reorders it for each role. */
export const NAV = [
  { group: "Today", hint: "what needs attention", items: [
    { to: "/", label: "Overview", icon: LayoutDashboard, keywords: "dashboard home posture maturity" },
    { to: "/inbox", label: "Inbox", icon: InboxIcon, keywords: "deadlines overdue attention reminders todo" },
  ] },
  { group: "Watch and respond", hint: "alerts, incidents, exposure", items: [
    { to: "/siem", label: "SIEM", icon: Radar, keywords: "alerts events detection mitre models link checker simulator" },
    { to: "/incidents", label: "Incidents", icon: Siren, keywords: "breach cert-in timer" },
    { to: "/cases", label: "Cases", icon: FolderOpen, keywords: "case workspace malware incident lab objectives files clamav virustotal report export" },
    { to: "/detections", label: "Detection rules", icon: Crosshair, keywords: "mitre attack sigma custom rules coverage tactics techniques" },
    { to: "/malware", label: "Malware case", icon: Bug, keywords: "wannacry ransomware virustotal malware analysis static clamav removal eternalblue smb commands terminal" },
    { to: "/email", label: "Email security", icon: Mail, keywords: "spf dkim dmarc spoofing phishing domain dns mta-sts" },
    { to: "/network", label: "Network map", icon: Network, keywords: "topology segmentation firewall dmz zones flat network ids" },
    { to: "/crypto", label: "Cryptography lab", icon: KeyRound, keywords: "encryption decryption digital certificate signature ca x509 aes rsa ecdsa hash hmac pki revoke crl csr" },
    { to: "/surface", label: "Attack surface", icon: Globe, keywords: "subdomain subdomains recon reconnaissance external exposure certificate transparency dns directory paths scan gobuster exposed .git .env takeover" },
    { to: "/vulns", label: "Vulnerabilities", icon: Bug, keywords: "cve nvd software patch cvss" },
    { to: "/assets", label: "Assets and sources", icon: Cpu, keywords: "inventory vendors third party devices iot telemetry collectors" },
  ] },
  { group: "Assess and govern", hint: "risk, privacy, law", items: [
    { to: "/framework/risks", label: "Framework", icon: ShieldAlert, keywords: "risks controls frameworks iso nist cis compliance policies roadmap tasks procedures metrics assessment heatmap treatment appetite exceptions awareness phishing training continuity backup recovery rto rpo checklists cloud pci audit executive summary evidence" },
    { to: "/organisation", label: "Organisation and design", icon: Building2, keywords: "profile assets users systems technical design network diagram cloud iot firewall ids privacy principles responsibilities" },
    { to: "/people", label: "People", icon: Users, keywords: "directory team staff contacts who responsibilities on call dpo incident handler availability out of office" },
    { to: "/registers", label: "Registers", icon: BookMarked, keywords: "consent breach audit findings plan threat model stride fair quantification rupees asset risk links" },
    { to: "/privacy", label: "Privacy", icon: Fingerprint, keywords: "ropa processing records data principal requests dsr consent dpdp rights" },
    { to: "/legal", label: "Legal advisor", icon: Gavel, keywords: "law advice dpdp cert-in notify breach penalty draft" },
  ] },
  { group: "Prove", hint: "evidence and honest limits", items: [
    { to: "/briefings", label: "Public briefings", icon: Presentation, keywords: "public page registrar officials board auditor customer share link present compare snapshot trust centre transparency redact" },
    { to: "/audit", label: "Audit and forensics", icon: ScrollText, keywords: "hash chain evidence log" },
    { to: "/scope", label: "Scope and limits", icon: Scaling, keywords: "limits capacity scale not built for what this is measured benchmark" },
  ] },
  { group: "Learn", hint: "how it works", items: [
    { to: "/learn", label: "Walkthrough", icon: Compass, keywords: "tour guide demo lesson attack cause learn teach tutorial walkthrough" },
    { to: "/protocols", label: "How the internet works", icon: Waypoints, keywords: "protocol packet dns tcp tls http arp icmp traceroute handshake wireshark bytes osi layers internet network learn" },
    { to: "/architecture", label: "Tech stack", icon: Layers, keywords: "architecture database schema er diagram api endpoints stack shield crypto how it works" },
    { to: "/design", label: "Design system", icon: Palette, keywords: "components layout primitives truncate stack row grid empty error states documentation style" },
  ] },
  { group: "Account", hint: "you and the install", items: [
    { to: "/settings", label: "Settings", icon: Settings, keywords: "account password mfa backup codes users notifications demo backup" },
  ] },
];

const ORDER: Record<string, string[]> = {
  admin: ["Today", "Assess and govern", "Watch and respond", "Prove", "Learn", "Account"],
  analyst: ["Today", "Watch and respond", "Assess and govern", "Prove", "Learn", "Account"],
  viewer: ["Today", "Assess and govern", "Prove", "Watch and respond", "Learn", "Account"],
};
/** Same pages for everyone, in the order that matches the role: analysts start with what to watch, administrators with governance, viewers with posture and proof. */
export const navFor = (role: string) => [...NAV].sort((x, y) => (ORDER[role] ?? ORDER.admin).indexOf(x.group) - (ORDER[role] ?? ORDER.admin).indexOf(y.group));

/** What a printed page carries: who it is from, which page it is, when it was printed. Invisible on screen. */
function PrintFrame({ org, title }: { org: string; title: string }) {
  const when = new Date().toLocaleString();
  return (
    <>
      <div className="hidden print:flex items-end justify-between gap-4 border-b-2 border-ink pb-2 mb-5">
        <div className="min-w-0"><div className="text-[11px] uppercase tracking-wide text-muted">Aegis security and privacy command centre</div><div className="text-lg font-semibold leading-tight">{title}</div></div>
        <div className="text-right text-xs text-muted shrink-0"><div className="font-medium text-ink">{org}</div><div className="num">Printed {when}</div></div>
      </div>
      <div className="hidden print:flex print-footer"><span>{org} · {title}</span><span>Confidential. Printed from a live system; check the date.</span></div>
    </>
  );
}

export function Layout({ me }: { me: Me }) {
  const qc = useQueryClient();
  const toast = useToast();
  const { theme, toggle } = useTheme();
  const present = usePresentation();
  const { connected, alerts } = useLive();
  const loc = useLocation();
  setFormatPrefs(me.prefs); // before anything below draws a time, so one choice in the profile applies everywhere
  const [palette, setPalette] = useState(false);
  const [menu, setMenu] = useState(false);
  const [help, setHelp] = useState(false);
  const [bell, setBell] = useState(false);
  const { unread: notesUnread } = useNotes();
  const announce = pageTitle(loc.pathname);
  const nav = useNavigate();
  // biome-ignore lint/correctness/useExhaustiveDependencies: runs once per browser tab session, on the first visit to the home page after signing in
  useEffect(() => {
    const target = me.prefs?.landing_page;
    let done = false;
    try { done = sessionStorage.getItem("aegis-landed") === "1"; sessionStorage.setItem("aegis-landed", "1"); } catch { done = true; }
    if (!done && target && loc.pathname === "/") nav(target, { replace: true });
  }, []);
  const firstRender = useRef(true);
  useEffect(() => { setNavigator(nav); }, [nav]);
  useLiveFeed(me.id);
  const [folded, setFolded] = useState<Record<string, boolean>>(() => { try { return JSON.parse(localStorage.getItem("aegis-nav-folded") ?? "{}"); } catch { return {}; } });
  const fold = (g: string) => setFolded((f) => { const n = { ...f, [g]: !f[g] }; try { localStorage.setItem("aegis-nav-folded", JSON.stringify(n)); } catch { /* ignore */ } return n; });
  const [seen, setSeen] = useState(0);
  const [bannerOff, setBannerOff] = useState(() => { try { return sessionStorage.getItem("aegis-banner") === "off"; } catch { return false; } });

  const { data: org } = useQuery({ queryKey: ["org"], queryFn: () => get<Org>("/api/org"), staleTime: 60_000 });
  const { data: stats } = useStats();
  const { data: demo } = useDemo();
  const canAct = me.role !== "viewer";

  const logout = useCallback(async () => {
    try { await post("/api/auth/logout"); } catch { /* ignore */ }
    setCsrf("");
    qc.clear();
    window.location.href = "/";
  }, [qc]);

  const pause = useMutation({ mutationFn: (paused: boolean) => post("/api/siem/sim", { paused }), onSuccess: () => { qc.invalidateQueries({ queryKey: ["demo"] }); qc.invalidateQueries({ queryKey: ["siem-stats"] }); } });
  const reset = useMutation({
    mutationFn: () => post<{ events: number; alerts: number; incidents: number }>("/api/demo/reset"),
    onSuccess: (r) => { qc.invalidateQueries(); toast(`Removed ${r.events} simulated events, ${r.alerts} alerts and ${r.incidents} incidents`, "ok"); },
    onError: (e) => toast((e as Error).message, "error"),
  });

  useEffect(() => {
    let armed = 0;
    const h = (e: KeyboardEvent) => {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "k") { e.preventDefault(); setPalette((p) => !p); return; }
      const t = e.target as HTMLElement;
      if (e.ctrlKey || e.metaKey || e.altKey || /^(INPUT|TEXTAREA|SELECT)$/.test(t.tagName) || t.isContentEditable || document.querySelector("[role=dialog]")) return;
      if (e.key === "?") { e.preventDefault(); setHelp(true); return; }
      if (e.key.toLowerCase() === "g") { armed = Date.now(); return; }
      if (armed && Date.now() - armed < 1200 && GO[e.key.toLowerCase()]) { e.preventDefault(); armed = 0; nav(GO[e.key.toLowerCase()][0]); }
    };
    window.addEventListener("keydown", h);
    return () => window.removeEventListener("keydown", h);
  }, [nav]);
  // biome-ignore lint/correctness/useExhaustiveDependencies: loc.pathname is a trigger: the effect re-runs when it changes and does not read the value
  useEffect(() => setMenu(false), [loc.pathname]);
  useEffect(() => { document.title = documentTitle(loc.pathname, notesUnread); }, [loc.pathname, notesUnread]);
  // biome-ignore lint/correctness/useExhaustiveDependencies: loc.pathname is a trigger: the effect re-runs when it changes and does not read the value
  useEffect(() => {  // after moving to another page, put keyboard and screen-reader focus on its content rather than leaving it on the link that was pressed
    if (firstRender.current) { firstRender.current = false; return; }
    document.getElementById("main")?.focus({ preventScroll: true });
  }, [loc.pathname]);
  useEffect(() => { const h = () => setHelp(true); window.addEventListener("aegis:help", h); return () => window.removeEventListener("aegis:help", h); }, []);
  // biome-ignore lint/correctness/useExhaustiveDependencies: deliberate: it runs for the stated trigger only; the other values are read fresh when it fires, or are stable handlers
  useEffect(() => { if (alerts[0]) addNote({ text: `${alerts[0].title}`, tone: alerts[0].severity >= 3 ? "alert" : "info", link: "/siem" }); }, [alerts[0]?.id]); // eslint-disable-line react-hooks/exhaustive-deps
  useEffect(() => { if (loc.pathname === "/siem") setSeen(alerts.length); }, [loc.pathname, alerts.length]);

  const _unread = Math.max(0, alerts.length - seen);
  const eps = stats ? (stats.series.slice(-6).reduce((a, b) => a + b, 0) / 60).toFixed(1) : "–";
  const { data: inbox } = useInbox();
  const badge: Record<string, number> = { "/siem": stats?.open_alerts ?? 0, "/incidents": stats?.open_incidents ?? 0, "/inbox": (inbox?.counts.crit ?? 0) + (inbox?.counts.high ?? 0) };
  const showBanner = !!demo && demo.sim.running && !demo.sim.paused && !bannerOff;
  // Until the demo status arrives, keep the banner's space if it was there last time (invisible), so the page does not jump down when it appears.
  const lastBanner = (() => { try { return localStorage.getItem("aegis-banner-last") === "1"; } catch { return false; } })();
  const reserveBanner = !demo && lastBanner && !bannerOff;
  useEffect(() => { if (demo) { try { localStorage.setItem("aegis-banner-last", showBanner ? "1" : "0"); } catch { /* ignore */ } } }, [demo, showBanner]);

  const sidebar = (
    <div className="flex flex-col h-full">
      <div className="px-5 h-16 flex items-center shrink-0"><Wordmark /></div>
      {org && (
        <div className="mx-3 mb-3 px-3 py-2.5 rounded-xl bg-surface2 border border-line">
          <div className="text-xs text-muted">Organisation</div>
          <div className="text-[13px] font-medium truncate mt-0.5">{org.name}</div>
        </div>
      )}
      <nav className="flex-1 overflow-y-auto px-3 pb-4 space-y-5" aria-label="Main">
        {navFor(me.role).map((g) => (
          <div key={g.group}>
            {(() => { const here = g.items.some((i) => (i.to === "/" ? loc.pathname === "/" : loc.pathname.startsWith(i.to.startsWith("/framework") ? "/framework" : i.to))); return (<>
            <button type="button" onClick={() => fold(g.group)} aria-expanded={!folded[g.group] || here} className="w-full px-3 mb-1 text-xs font-medium text-muted hover:text-ink flex items-center justify-between rounded">
              {g.group}<ChevronDown size={13} className={cx("transition-transform", folded[g.group] && !here && "-rotate-90")} />
            </button>
            {(!folded[g.group] || here) && g.items.map((i) => {
              const base = i.to.startsWith("/framework") ? "/framework" : i.to;
              return (
                <NavLink key={i.to} to={i.to} end={i.to === "/"}
                  className={({ isActive }) => cx("relative flex items-center gap-3 h-9 px-3 rounded-lg text-[13px] font-medium transition-colors",
                    (isActive || (base !== "/" && loc.pathname.startsWith(base))) ? "text-ink bg-brand/12" : "text-muted hover:text-ink hover:bg-surface2")}>
                  {(base !== "/" ? loc.pathname.startsWith(base) : loc.pathname === "/") && <motion.span layoutId="nav-pill" className="absolute left-0 top-2 bottom-2 w-[3px] rounded-r-full bg-brand" />}
                  <i.icon size={16} className={(base !== "/" ? loc.pathname.startsWith(base) : loc.pathname === "/") ? "text-brand" : ""} />
                  <span className="flex-1 truncate">{i.label}</span>
                  {badge[i.to] > 0 && <span className="text-[10px] num px-1.5 h-[18px] grid place-items-center rounded-md bg-crit/15 text-crit font-semibold">{badge[i.to]}</span>}
                </NavLink>
              );
            })}</>); })()}
          </div>
        ))}
      </nav>
      <div className="p-3 border-t border-line">
        <div className="flex items-center gap-3 px-2 py-2">
          <Avatar name={me.name} username={me.username} color={me.avatar_color} size={32} userId={me.id} photo={me.photo_v} />
          <div className="min-w-0 flex-1">
            <div className="text-[13px] font-medium truncate">{me.name || me.username}</div>
            <div className="text-[11px] text-muted capitalize">{me.role}{me.mfa_enabled ? " · MFA" : ""}</div>
          </div>
          <button type="button" onClick={logout} aria-label="Sign out" title="Sign out" className="size-8 grid place-items-center rounded-lg text-muted hover:bg-surface2 hover:text-crit"><LogOut size={15} /></button>
        </div>
      </div>
    </div>
  );

  return (
    <div className="min-h-full flex">
      <button type="button" onClick={(e) => { e.preventDefault(); const m = document.getElementById("main"); m?.focus(); window.setTimeout(() => m?.focus(), 0); }} className="sr-only focus:not-sr-only focus:fixed focus:top-2 focus:left-2 focus:z-[90] focus:px-3 focus:py-2 focus:rounded-lg focus:bg-brand focus:text-[var(--on-brand)]">Skip to main content</button>
      <aside className="hidden lg:block w-64 shrink-0 fixed inset-y-0 border-r border-line bg-surface z-30">{sidebar}</aside>
      <AnimatePresence>
        {menu && (
          <>
            <motion.div className="lg:hidden fixed inset-0 z-40 bg-black/50" initial={{ opacity: 0 }} animate={{ opacity: 1 }} exit={{ opacity: 0 }} onClick={() => setMenu(false)} />
            <motion.aside className="lg:hidden fixed inset-y-0 left-0 w-72 z-50 bg-surface border-r border-line" initial={{ x: "-100%" }} animate={{ x: 0 }} exit={{ x: "-100%" }} transition={{ duration: 0.2 }}>{sidebar}</motion.aside>
          </>
        )}
      </AnimatePresence>

      <div className="flex-1 min-w-0 lg:pl-64">
        <header className="sticky top-0 z-20 h-16 flex items-center gap-3 px-4 sm:px-6 border-b border-line bg-bg">
          <button type="button" data-tour="menu" className="lg:hidden size-9 grid place-items-center rounded-lg hover:bg-surface2" onClick={() => setMenu(true)} aria-label="Open menu"><MenuIcon size={18} /></button>
          <button type="button" onClick={() => setPalette(true)} className="flex-1 max-w-md h-9 px-3 rounded-lg border border-line bg-surface hover:bg-surface2 text-left text-[13px] text-muted flex items-center gap-2.5 transition-colors">
            <Command size={14} /> <span className="flex-1 truncate">Search or jump to…</span> <span className="hidden sm:flex gap-1"><Kbd>Ctrl</Kbd><Kbd>K</Kbd></span>
          </button>
          <div className="flex-1" />
          <div data-tour="live" className="hidden md:flex items-center gap-2 text-xs text-muted" title={connected ? "Receiving live security events" : "Reconnecting…"}>
            <span className={cx("size-2 rounded-full", connected ? "bg-low live-dot" : "bg-high")} />
            <span className="num">{connected ? `Live · ${eps} ev/s` : "Reconnecting"}</span>
          </div>
          <button type="button" onClick={() => setHelp(true)} className="size-9 grid place-items-center rounded-lg hover:bg-surface2 text-muted hover:text-ink" aria-label="Help, shortcuts and glossary" title="Help (?)"><CircleHelp size={17} /></button>
          <NotificationBell onOpen={() => setBell(true)} />
          <button type="button" onClick={present.toggle} aria-pressed={present.on} className={cx("size-9 grid place-items-center rounded-lg hover:bg-surface2 hover:text-ink", present.on ? "text-brand bg-brand/10" : "text-muted")} aria-label="Presentation mode" title="Presentation mode: larger text and stronger contrast (Alt+P)"><Presentation size={17} /></button>
          <button type="button" onClick={toggle} className="size-9 grid place-items-center rounded-lg hover:bg-surface2 text-muted hover:text-ink" aria-label="Toggle theme">{theme === "dark" ? <Sun size={17} /> : <Moon size={17} />}</button>
          <div className="hidden sm:block"><Menu.Root>
            <Menu.Trigger asChild><Button variant="primary" size="sm" icon={<FileDown size={14} />}>Report <ChevronDown size={13} /></Button></Menu.Trigger>
            <Menu.Portal>
              <Menu.Content align="end" sideOffset={6} className="z-50 min-w-60 rounded-xl border border-line bg-surface p-1.5 shadow-lg">
                <Menu.Item asChild><a href="/api/report/pdf" className="flex items-center gap-3 px-3 h-9 rounded-lg text-sm outline-none data-[highlighted]:bg-surface2"><FileDown size={15} />PDF report</a></Menu.Item>
                <Menu.Item asChild><a href="/api/report/package" className="flex items-start gap-3 px-3 py-2 rounded-lg text-sm outline-none data-[highlighted]:bg-surface2"><FileArchive size={15} className="mt-0.5" /><span>Signed package (ZIP)<span className="block text-xs text-muted">PDF + data + signature, verifiable offline</span></span></a></Menu.Item>
              </Menu.Content>
            </Menu.Portal>
          </Menu.Root></div>
        </header>
        <NavGuard go={nav} />
        <OfflineBar />
        <SessionBanner endsAt={me.session_ends} onSignInAgain={logout} />
        {(showBanner || reserveBanner) && (
          <div className={cx("flex flex-wrap items-center gap-x-4 gap-y-1 px-4 sm:px-6 py-2 border-b border-line bg-surface2 text-[13px]", reserveBanner && "invisible")} role={reserveBanner ? undefined : "status"} aria-hidden={reserveBanner || undefined}>
            <span className="font-medium">Demo mode</span>
            <span className="text-muted">Simulated traffic is running, so alerts and events you see may be simulated. Real events from this app and your devices are labelled separately.</span>
            <span className="flex items-center gap-2 ml-auto">
              {canAct && <button type="button" onClick={() => pause.mutate(true)} className="text-brand hover:underline">Pause simulator</button>}
              {me.role === "admin" && <button type="button" onClick={async () => { if (await ask("Remove all simulated events, alerts and incidents? Real data, the audit trail and your assessment are kept.", { action: "Remove demo data" })) reset.mutate(); }} className="text-brand hover:underline">Reset demo data</button>}
              <button type="button" aria-label="Dismiss" onClick={() => { setBannerOff(true); try { sessionStorage.setItem("aegis-banner", "off"); } catch { /* ignore */ } }} className="size-6 grid place-items-center rounded text-muted hover:text-ink"><X size={14} /></button>
            </span>
          </div>
        )}
        <main id="main" tabIndex={-1} aria-label={announce} className="px-4 sm:px-6 py-7 max-w-[1500px] mx-auto outline-none">
          {/* No exit animation: waiting for the old page to fade out before the new one could mount added 180 ms to every navigation. */}
          <motion.div key={loc.pathname.split("/")[1] || "home"} initial={{ opacity: 0, y: 6 }} animate={{ opacity: 1, y: 0 }} transition={{ duration: 0.16 }}>
            <PrintFrame org={org?.name ?? ""} title={announce} />
            <QueryErrorBar />
            <ErrorBoundary resetKey={loc.pathname}><Suspense fallback={<PageSkeleton />}><Outlet /></Suspense></ErrorBoundary>
          </motion.div>
        </main>
      </div>
      <NetworkActivity />
      <TourHost />
      <PresenterBar />
      <HelpCenter open={help} onClose={() => setHelp(false)} />
      <PushApproval enabled={!!me.push_enabled} />
      <NotificationPanel open={bell} onClose={() => setBell(false)} />
      <CommandPalette open={palette} onClose={() => setPalette(false)} me={me} onLogout={logout} />
    </div>
  );
}
