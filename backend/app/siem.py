"""Mini-SIEM: event pipeline, detection rules, attack-chain correlation, ML anomaly detection,
incident workflow and an attack simulator.

Alerts carry a MITRE ATT&CK tactic / technique, link to a risk in the register (so observed attacks
raise live risk) and critical alerts open an incident with CERT-In (6 h) and DPDP (72 h) clocks.
"""
import hashlib
import json
import logging
import queue
import random
import re
import threading
import time
from collections import Counter, defaultdict, deque

from .bus import bus
from . import config, db, kb, ml, notify

RING: deque = deque(maxlen=800)
ALERT_RING: deque = deque(maxlen=200)
_lock = threading.RLock()
_conn = None
_inserts = 0
SIM = {"running": False, "paused": False}
rng = random.Random()
log = logging.getLogger("aegis.siem")

HOME_COUNTRY = "IN"

RULES = {
    "bruteforce": dict(title="Brute-force login attempts", sev=3, tactic="Credential Access", tech="T1110", risk="RSK-NET-05", certin=False, pd=False,
                       action="Block the source IP, enforce MFA, review the targeted account."),
    "cred_compromise": dict(title="Account compromised after brute force", sev=4, tactic="Initial Access", tech="T1078", risk="RSK-CLD-02", certin=True, pd=False,
                            action="Disable the account, revoke sessions, reset credentials, hunt for follow-on activity."),
    "impossible_travel": dict(title="Impossible travel login", sev=3, tactic="Initial Access", tech="T1078", risk="RSK-CLD-02", certin=False, pd=False,
                              action="Confirm with the user; revoke sessions and require MFA re-enrolment."),
    "cred_harvest": dict(title="Passwords typed into a look-alike site", sev=4, tactic="Initial Access", tech="T1566.002", risk="RSK-EML-01", certin=False, pd=False,
                         action="Reset those users' passwords and end their sessions now, block the domain, pull the message from every inbox, and ask who else received it."),
    "session_hijack": dict(title="Session reused from another network (MFA relay)", sev=4, tactic="Credential Access", tech="T1539", risk="RSK-CLD-02", certin=True, pd=False,
                           action="End the session, reset the password, and move the person to a passkey: a code can be relayed, a passkey cannot."),
    "risky_oauth": dict(title="Unverified app given access to mail and files", sev=3, tactic="Credential Access", tech="T1528", risk="RSK-CLD-02", certin=False, pd=False,
                        action="Remove the app's access, review what it read, and require administrator approval for new apps."),
    "mailbox_rule": dict(title="Hidden mailbox rule forwarding to an outside address", sev=4, tactic="Collection", tech="T1114.003", risk="RSK-EML-02", certin=False, pd=False,
                         action="Delete the rule, assume the mailbox was read, and check what was forwarded."),
    "phish_login": dict(title="Phishing click followed by anomalous login", sev=3, tactic="Initial Access", tech="T1566", risk="RSK-EML-01", certin=False, pd=False,
                        action="Reset the user's credentials, remove the message from all inboxes, block the URL."),
    "exfil_chain": dict(title="Phishing > login > bulk download (exfiltration chain)", sev=4, tactic="Exfiltration", tech="T1530", risk="RSK-CLD-01", certin=True, pd=True,
                        action="Contain the account, preserve evidence, start CERT-In and DPDP breach notification."),
    "bulk_download": dict(title="Unusually large cloud download", sev=3, tactic="Exfiltration", tech="T1530", risk="RSK-CLD-01", certin=False, pd=False,
                          action="Verify with the data owner; restrict the account if unexplained."),
    "web_attack": dict(title="Web application attack pattern", sev=3, tactic="Initial Access", tech="T1190", risk="RSK-ECO-02", certin=False, pd=False,
                       action="Block the IP at the WAF, review application logs for successful injection."),
    "sqli_bypass": dict(title="Signed in through a SQL injection payload", sev=4, tactic="Initial Access", tech="T1190", risk="RSK-ECO-02", certin=True, pd=False,
                        action="End the session, treat the account as taken over, fix the query so typed text is passed as a parameter, and review what the account changed."),
    "sqli_data_read": dict(title="Database read through an injected query (data left the application)", sev=4, tactic="Collection", tech="T1213", risk="RSK-ECO-02", certin=True, pd=True,
                           action="Take the page offline or block the input now, treat every password in the tables it read as stolen, and start the CERT-In and DPDP breach notifications."),
    "sqli_data_write": dict(title="Records changed through an injected query", sev=4, tactic="Impact", tech="T1565.001", risk="RSK-ECO-02", certin=True, pd=False,
                            action="Restore the changed rows from a backup, reset every password and role the statement could reach, fix the query to take its values as parameters, and check what the elevated accounts did."),
    "ddos": dict(title="Distributed flood against web tier", sev=3, tactic="Impact", tech="T1498", risk="RSK-NET-03", certin=True, pd=False,
                 action="Enable rate limiting / upstream scrubbing; notify the ISP and CERT-In."),
    "port_scan": dict(title="Port scan / service discovery", sev=2, tactic="Discovery", tech="T1046", risk="RSK-NET-02", certin=False, pd=False,
                      action="Block the source and review exposed services."),
    "ml_dos": dict(title="DoS pattern flagged by NSL-KDD model", sev=3, tactic="Impact", tech="T1498", risk="RSK-NET-03", certin=True, pd=False,
                   action="Confirm with traffic counters, enable rate limiting or upstream scrubbing, and consider reporting to CERT-In."),
    "ml_probe": dict(title="Scanning / probing flagged by NSL-KDD model", sev=2, tactic="Discovery", tech="T1046", risk="RSK-NET-02", certin=False, pd=False,
                     action="Block the source and review which services it reached."),
    "ml_r2l": dict(title="Remote-to-local attack flagged by NSL-KDD model", sev=3, tactic="Credential Access", tech="T1110", risk="RSK-NET-05", certin=False, pd=False,
                   action="Check authentication logs for the same source and enforce MFA on exposed services."),
    "ml_exploit": dict(title="Exploitation / malicious traffic flagged by UNSW-NB15 model", sev=3, tactic="Initial Access", tech="T1190", risk="RSK-DET-04", certin=False, pd=False,
                       action="Check the targeted service for the exploited vulnerability, patch it and review logs for follow-on activity."),
    "ml_u2r": dict(title="Privilege-escalation pattern flagged by NSL-KDD model", sev=3, tactic="Privilege Escalation", tech="T1068", risk="RSK-DET-03", certin=False, pd=False,
                   action="Isolate the host and review privileged activity."),
    "iot_spoof": dict(title="Rogue / spoofed IoT device", sev=3, tactic="Initial Access", tech="T1200", risk="RSK-IOT-03", certin=False, pd=False,
                      action="Quarantine the device, revoke its secret, check the IoT VLAN."),
    "iot_firmware": dict(title="IoT firmware integrity failure", sev=3, tactic="Persistence", tech="T1200", risk="RSK-IOT-02", certin=False, pd=False,
                         action="Isolate the device and re-flash with a signed image."),
    "public_bucket": dict(title="Cloud storage made public", sev=3, tactic="Collection", tech="T1530", risk="RSK-CLD-01", certin=False, pd=False,
                          action="Revert the ACL immediately and review access logs for reads."),
    "priv_escalation": dict(title="Cloud privilege escalation", sev=3, tactic="Privilege Escalation", tech="T1098", risk="RSK-CLD-02", certin=False, pd=False,
                            action="Revert the role change and investigate the actor."),
    "card_testing": dict(title="Card-testing burst", sev=3, tactic="Impact", tech="T1657", risk="RSK-ECO-03", certin=False, pd=False,
                         action="Rate-limit the checkout, require 3-D Secure, block the card token."),
    "spoofed_mail": dict(title="Spoofed / look-alike inbound mail", sev=2, tactic="Initial Access", tech="T1566", risk="RSK-EML-02", certin=False, pd=False,
                         action="Quarantine the message; check DMARC alignment."),
    # endpoint rules, fed by the malware case lab (and by any EDR agent that sends the same event kinds)
    "mass_rename": dict(title="Mass file renames on one host (ransomware behaviour)", sev=4, tactic="Impact", tech="T1486", risk="RSK-CLD-04", certin=True, pd=False,
                        action="Isolate the host from the network now but keep it powered on, preserve memory and disk, then follow the ransomware procedure."),
    "smb_worm": dict(title="One host scanning many others on SMB (worm spread)", sev=3, tactic="Lateral Movement", tech="T1210", risk="RSK-NET-01", certin=False, pd=False,
                     action="Block TCP 445 between segments, isolate the scanning host and check the others for the MS17-010 update."),
    "persistence": dict(title="New autostart entry or service from a user-writable path", sev=3, tactic="Persistence", tech="T1547", risk="RSK-EML-03", certin=False, pd=False,
                        action="Look at what the entry runs, hash it, and remove it once a copy is kept for evidence."),
    "telnet_scan": dict(title="One device scanning many addresses on Telnet (botnet behaviour)", sev=3, tactic="Discovery", tech="T1046", risk="RSK-IOT-01", certin=False, pd=False,
                        action="Move the device to an isolated segment, change its default password and turn Telnet off."),
    # infrastructure rules: identity, DNS, industrial control, backups and containers
    "dns_tunnel": dict(title="DNS tunnelling: many long, random-looking lookups to one domain", sev=3, tactic="Exfiltration", tech="T1048", risk="RSK-NET-02", certin=False, pd=False,
                       action="Block the domain at the resolver, find the host making the lookups, and check what it could read."),
    "ad_spray": dict(title="Password spraying against Active Directory", sev=3, tactic="Credential Access", tech="T1110", risk="RSK-CLD-02", certin=False, pd=False,
                     action="Block the source, check which of the accounts it tried then signed in, and enforce MFA on the domain."),
    "kerberoast": dict(title="Kerberoasting: many service tickets requested with weak encryption", sev=4, tactic="Credential Access", tech="T1558", risk="RSK-CLD-02", certin=True, pd=False,
                       action="Treat the requesting account as compromised, rotate the service-account passwords, and move them to long random or managed passwords."),
    "ot_write": dict(title="Unauthorised write to an industrial controller", sev=4, tactic="Impact", tech="T1565", risk="RSK-IOT-05", certin=True, pd=False,
                     action="Put the process in a safe state, isolate the source host, and compare the controller's program and set-points with the last known good copy."),
    "backup_destroy": dict(title="Backups being deleted in bulk", sev=4, tactic="Impact", tech="T1490", risk="RSK-CLD-04", certin=True, pd=False,
                           action="Cut the account that is deleting, protect the remaining copies (immutability or offline), and treat it as the first stage of ransomware."),
    "container_escape": dict(title="Container started with host access (escape to the host)", sev=4, tactic="Privilege Escalation", tech="T1611", risk="RSK-NET-01", certin=False, pd=False,
                             action="Stop and remove the workload, cordon the node, rotate the secrets it could read, and enforce a policy that refuses privileged containers."),
    # behaviours that malware shows on a host or on the wire
    "c2_beacon": dict(title="Regular outbound connections to a rare address (command-and-control beaconing)", sev=3, tactic="Command and Control", tech="T1071", risk="RSK-DET-04", certin=False, pd=False,
                      action="Find the process making the connections, block the destination, and isolate the host while you check what it has already received."),
    "cred_dump": dict(title="Credentials read from memory (LSASS access)", sev=4, tactic="Credential Access", tech="T1003", risk="RSK-CLD-02", certin=True, pd=False,
                      action="Treat every account that signed in to the host as stolen: reset them, starting with administrators, and isolate the host."),
    "cryptominer": dict(title="Connection to a cryptocurrency mining pool", sev=3, tactic="Impact", tech="T1496", risk="RSK-DET-04", certin=False, pd=False,
                        action="Stop the process, find how it got in, and block the pool address. Check for other hosts with the same CPU pattern."),
    "shadow_delete": dict(title="Volume shadow copies deleted (ransomware precursor)", sev=4, tactic="Impact", tech="T1490", risk="RSK-CLD-04", certin=True, pd=False,
                          action="Isolate the host now but keep it powered on. Ransomware usually starts encrypting within minutes of this step."),
    "disk_wipe": dict(title="Boot record overwritten (wiper behaviour)", sev=4, tactic="Impact", tech="T1561", risk="RSK-CLD-04", certin=True, pd=False,
                      action="Disconnect the network segment, power the affected hosts down, and restore from offline backups. A wiper cannot be reversed."),
    "av_detection": dict(title="Antivirus flagged an uploaded file", sev=3, tactic="Execution", tech="T1204", risk="RSK-EML-03", certin=False, pd=False,
                         action="Keep the file out of the evidence store, note its hash, and check who else received it."),
}

SOURCES = ["web", "iot", "mail", "cloud", "network", "payments", "auth", "app", "endpoint"]
WEB_ATTACKS = ("http.sqli", "http.xss", "http.traversal", "http.cmdi", "http.scanner")


def _db():
    global _conn
    if _conn is None:
        _conn = db.connect()
    return _conn


# ------------------------------------------------------------------ detection
class Detector:
    def __init__(self):
        self.w = defaultdict(deque)
        self.cool: dict = {}
        self.last_login: dict = {}
        self.chain: dict = {}
        self.ports = defaultdict(deque)
        self.http = deque()
        self.mlw = defaultdict(deque)
        self.ren = defaultdict(lambda: deque(maxlen=5000))
        self.sweep = defaultdict(deque)
        self.cw = defaultdict(deque)

    def _win(self, key, ts, span, ev):
        q = self.w[key]
        q.append((ts, ev["id"]))
        while q and ts - q[0][0] > span:
            q.popleft()
        return q

    def _fire(self, rule, entity, ev, ids, summary):
        key, ts = (rule, entity), ev["ts"]
        if ts - self.cool.get(key, 0) < 90:
            return None
        self.cool[key] = ts
        m = RULES[rule]
        return dict(rule=rule, title=m["title"], severity=m["sev"], tactic=m["tactic"], technique=m["tech"], risk_id=m["risk"],
                    summary=summary, entity=str(entity), event_ids=ids[-12:], sim=ev["sim"],
                    score=min(99, 40 + m["sev"] * 12 + len(ids)), ts=ts)

    def process(self, ev) -> list:
        k, ts, d = ev["kind"], ev["ts"], ev["data"]
        ip, actor = ev["ip"] or "?", ev["actor"] or "?"
        out = []

        def add(a):
            if a:
                out.append(a)

        if k in ("auth.fail", "auth.login_failed"):
            q = self._win(("bf", ip), ts, 60, ev)
            if len(q) >= 8:
                add(self._fire("bruteforce", ip, ev, [i for _, i in q], f"{len(q)} failed logins from {ip} within 60 s (target: {actor})."))
        elif k == "auth.success":
            q = self.w.get(("bf", ip))
            recent = [i for t, i in (q or []) if ts - t <= 120]
            if len(recent) >= 5:
                add(self._fire("cred_compromise", actor, ev, recent + [ev["id"]], f"{actor} logged in from {ip} right after {len(recent)} failed attempts."))
            country = d.get("country", HOME_COUNTRY)
            prev = self.last_login.get(actor)
            if prev and ts - prev[0] < 600 and prev[1] != country:
                add(self._fire("impossible_travel", actor, ev, [ev["id"]], f"{actor} logged in from {country} only {int(ts - prev[0])} s after a login from {prev[1]}."))
            ch = self.chain.get(actor)
            if ch and ch["stage"] == 1 and ts - ch["t"] < 900 and (country != HOME_COUNTRY or d.get("new_device")):
                ch.update(stage=2, t=ts, ids=ch["ids"] + [ev["id"]])
                add(self._fire("phish_login", actor, ev, ch["ids"], f"{actor} clicked a flagged link, then logged in from a new location ({country}, {ip})."))
            self.last_login[actor] = (ts, country)
        elif k == "web.credential_post":
            dom = d.get("domain", "?")
            q = self.cw[dom]
            q.append((ts, actor, ev["id"]))
            while q and ts - q[0][0] > 900:
                q.popleft()
            who = {x for _, x, _ in q}
            if len(who) >= 3:
                add(self._fire("cred_harvest", dom, ev, [i for _, _, i in q], f"{len(who)} people typed a password into {dom}, a look-alike site registered {d.get('domain_age_days', '?')} days ago."))
        elif k == "auth.token_reuse":
            add(self._fire("session_hijack", actor, ev, [ev["id"]], f"The session of {actor} was used from {ip} ({d.get('country', '?')}) minutes after it was used from home."))
        elif k == "cloud.oauth_grant":
            if not d.get("publisher_verified", True):
                add(self._fire("risky_oauth", actor, ev, [ev["id"]], f"{actor} gave the unverified app '{d.get('app', '?')}' access to {', '.join(d.get('scopes', []))}."))
        elif k == "mail.rule_created":
            if d.get("external"):
                add(self._fire("mailbox_rule", actor, ev, [ev["id"]], f"{actor} has a new rule that forwards mail to an outside address."))
        elif k == "mail.click":
            if d.get("flagged"):
                self.chain[actor] = {"t": ts, "stage": 1, "ids": [ev["id"]]}
        elif k == "mail.inbound":
            if d.get("spf") == "fail" or d.get("lookalike"):
                add(self._fire("spoofed_mail", d.get("from_domain", "?"), ev, [ev["id"]], f"Inbound mail from {d.get('from_domain', '?')} failed SPF / looks like a spoof of a trusted domain."))
        elif k == "cloud.download":
            if d.get("mb", 0) >= 500:
                ch = self.chain.get(actor)
                if ch and ch["stage"] == 2 and ts - ch["t"] < 1800:
                    add(self._fire("exfil_chain", actor, ev, ch["ids"] + [ev["id"]], f"{actor} downloaded {d['mb']} MB after a phishing-driven login: likely data exfiltration."))
                else:
                    add(self._fire("bulk_download", actor, ev, [ev["id"]], f"{actor} downloaded {d['mb']} MB from cloud storage."))
        elif k in WEB_ATTACKS:
            q = self._win(("web", ip), ts, 60, ev)
            if len(q) >= 3:
                add(self._fire("web_attack", ip, ev, [i for _, i in q], f"{len(q)} attack signatures ({k.split('.')[1]}) from {ip} within 60 s."))
        elif k == "auth.sqli_login":
            add(self._fire("sqli_bypass", ip, ev, [ev["id"]], f"{actor} was signed in from {ip} by a username containing SQL: the password was never checked."))
        elif k == "db.injected_read":
            add(self._fire("sqli_data_read", ip, ev, [ev["id"]], f"A web request from {ip} made the database return {d.get('rows', '?')} rows from {', '.join(d.get('tables', ['a table']))}, which that page never reads."))
        elif k == "db.injected_write":
            add(self._fire("sqli_data_write", ip, ev, [ev["id"]], f"A web request from {ip} changed {d.get('changes', '?')} values in {', '.join(d.get('tables', ['a table']))} ({', '.join(d.get('columns', []))}), which that page should never change."))
        elif k == "net.scan":
            q = self.ports[ip]
            q.append((ts, d.get("port", 0), ev["id"]))
            while q and ts - q[0][0] > 30:
                q.popleft()
            if len({p for _, p, _ in q}) >= 15:
                add(self._fire("port_scan", ip, ev, [i for _, _, i in q], f"{ip} probed {len({p for _, p, _ in q})} distinct ports within 30 s."))
        elif k == "net.flow":
            m = d.get("model")
            if m and m.get("attack"):
                q = self.mlw[ip]
                q.append((ts, ev["id"], m["family"], m["p_attack"]))
                while q and ts - q[0][0] > 60:
                    q.popleft()
                if len(q) >= 3:
                    fam = Counter(f for _, _, f, _ in q).most_common(1)[0][0]
                    conf = sum(p for _, _, _, p in q) / len(q)
                    add(self._fire(f"ml_{fam}", ip, ev, [i for _, i, _, _ in q],
                                   f"Model flagged {len(q)} connections from {ip} as {fam.upper()} (mean confidence {conf:.0%}) in 60 s."))
        elif k == "file.rename":
            host = d.get("host") or actor
            q = self.ren[host]
            q.append((ts, ev["id"], d.get("file", "")))
            while q and ts - q[0][0] > 60:
                q.popleft()
            if len(q) >= 500:
                names = {n for _, _, n in q}
                if len(names) > 500:  # the Sigma rule in the portal: more than 500 distinct file names renamed on one host within a minute
                    add(self._fire("mass_rename", host, ev, [i for _, i, _ in list(q)[-12:]], f"{len(names)} files renamed on {host} within 60 s (for example to {d.get('new', 'a new extension')})."))
        elif k in ("net.smb_scan", "net.telnet_scan"):
            q = self.sweep[(k, ip)]
            q.append((ts, d.get("dst", ""), ev["id"]))
            while q and ts - q[0][0] > 30:
                q.popleft()
            n = len({x for _, x, _ in q})
            if n >= 15:
                port = "445" if k == "net.smb_scan" else "23/2323"
                add(self._fire("smb_worm" if k == "net.smb_scan" else "telnet_scan", ip, ev, [i for _, _, i in list(q)[-12:]], f"{ip} tried {n} different addresses on TCP {port} within 30 s."))
        elif k == "net.beacon":
            key = (ip, d.get("dst", "?"))
            q = self.w[("beacon",) + key]
            q.append((ts, ev["id"]))
            while q and ts - q[0][0] > 120:
                q.popleft()
            if len(q) >= 6:
                add(self._fire("c2_beacon", f"{ip}>{d.get('dst', '?')}", ev, [i for _, i in q], f"{ip} contacted {d.get('dst', '?')} {len(q)} times in two minutes at a steady interval ({d.get('interval_s', '?')} s)."))
        elif k == "host.cred_dump":
            add(self._fire("cred_dump", d.get("host") or actor, ev, [ev["id"]], f"A process opened the memory of {d.get('target_proc', 'the credential store')} on {d.get('host') or actor}: {d.get('tool', 'a credential-dumping tool')}."))
        elif k == "net.pool":
            add(self._fire("cryptominer", d.get("host") or actor, ev, [ev["id"]], f"{d.get('host') or actor} connected to the mining pool {d.get('pool', '?')} after a CPU spike to {d.get('cpu', '?')}%."))
        elif k == "host.shadow_delete":
            add(self._fire("shadow_delete", d.get("host") or actor, ev, [ev["id"]], f"{d.get('host') or actor} ran {d.get('cmd', 'a command')} to remove its restore points."))
        elif k == "host.mbr_write":
            add(self._fire("disk_wipe", d.get("host") or actor, ev, [ev["id"]], f"{d.get('host') or actor}: a process wrote to the first sectors of the system disk."))
        elif k == "net.dns":
            dom = d.get("domain", "?")
            q = self.w[("dns", dom)]
            q.append((ts, ev["id"]))
            while q and ts - q[0][0] > 30:
                q.popleft()
            if len(q) >= 25 and d.get("label_len", 0) >= 40:
                add(self._fire("dns_tunnel", dom, ev, [i for _, i in q], f"{len(q)} lookups of very long names under {dom} within 30 s (label length {d.get('label_len')}), from {ip}."))
        elif k == "auth.kerberos_fail":
            q = self.w[("krb", ip)]
            q.append((ts, ev["id"], actor))
            while q and ts - q[0][0] > 60:
                q.popleft()
            n = len({a for _, _, a in q})
            if n >= 15:
                add(self._fire("ad_spray", ip, ev, [i for _, i, _ in q], f"{ip} failed to sign in as {n} different accounts within 60 s."))
        elif k == "auth.kerberos_tgs":
            if d.get("etype") == "rc4":
                q = self.w[("tgs", actor)]
                q.append((ts, ev["id"], d.get("spn", "")))
                while q and ts - q[0][0] > 30:
                    q.popleft()
                n = len({x for _, _, x in q})
                if n >= 8:
                    add(self._fire("kerberoast", actor, ev, [i for _, i, _ in q], f"{actor} requested tickets for {n} different services using RC4 within 30 s."))
        elif k == "ot.write":
            if not d.get("authorised", False):
                add(self._fire("ot_write", d.get("target", actor), ev, [ev["id"]], f"{ip} wrote {d.get('what', 'a value')} to {d.get('target', 'a controller')}, a host that is not on the engineering allow-list."))
        elif k == "backup.delete":
            q = self.w[("bak", actor)]
            q.append((ts, ev["id"]))
            while q and ts - q[0][0] > 60:
                q.popleft()
            if len(q) >= 10:
                add(self._fire("backup_destroy", actor, ev, [i for _, i in q], f"{actor} deleted {len(q)} backup snapshots within 60 s."))
        elif k == "host.container_escape":
            add(self._fire("container_escape", d.get("workload", actor), ev, [ev["id"]], f"{d.get('workload', 'A workload')} started {d.get('what', 'with host access')} on {d.get('node', 'a node')}."))
        elif k == "host.persistence":
            add(self._fire("persistence", actor, ev, [ev["id"]], f"{actor}: {d.get('what', 'a new autostart entry')} runs {d.get('path', 'a program from a user-writable folder')}."))
        elif k == "av.detected":
            add(self._fire("av_detection", d.get("sha256", actor)[:16], ev, [ev["id"]], f"Antivirus flagged {d.get('name', 'a file')} as {d.get('signature', 'malware')} (sha256 {d.get('sha256', '?')[:16]})."))
        elif k == "http.request":
            self.http.append((ts, ip, ev["id"]))
            while self.http and ts - self.http[0][0] > 10:
                self.http.popleft()
            if len(self.http) >= 150 and len({i for _, i, _ in self.http}) >= 20:
                add(self._fire("ddos", "web", ev, [e for _, _, e in list(self.http)[-12:]], f"{len(self.http)} requests from {len({i for _, i, _ in self.http})} sources in 10 s."))
        elif k == "iot.auth_fail":
            q = self._win(("iot", ip), ts, 60, ev)
            if len(q) >= 3:
                add(self._fire("iot_spoof", ip, ev, [i for _, i in q], f"{len(q)} failed device authentications from {ip}."))
        elif k == "iot.telemetry":
            if d.get("unknown_device") or d.get("out_of_range"):
                add(self._fire("iot_spoof", actor, ev, [ev["id"]], f"Telemetry from {actor}: {'unregistered device' if d.get('unknown_device') else 'implausible reading'}."))
        elif k == "iot.firmware_mismatch":
            add(self._fire("iot_firmware", actor, ev, [ev["id"]], f"{actor} reported a firmware hash that does not match the signed release."))
        elif k == "cloud.acl_public":
            add(self._fire("public_bucket", d.get("bucket", "?"), ev, [ev["id"]], f"Bucket {d.get('bucket', '?')} ACL changed to public by {actor}."))
        elif k == "cloud.iam_change":
            if d.get("priv") == "admin":
                add(self._fire("priv_escalation", actor, ev, [ev["id"]], f"{actor} granted administrator rights to {d.get('target', '?')}."))
        elif k == "pay.decline":
            q = self._win(("card", d.get("card", "?")), ts, 120, ev)
            if len(q) >= 5:
                add(self._fire("card_testing", d.get("card", "?"), ev, [i for _, i in q], f"{len(q)} declined payments on card {d.get('card', '?')} within 2 min."))
        return out


DET = Detector()


# ------------------------------------------------------------------- pipeline
_q: "queue.Queue" = queue.Queue(maxsize=20000)
_async = False  # set when the background writer starts; tests and scripts stay synchronous
DROPPED = {"events": 0}


def ingest(source, kind, severity=0, actor=None, ip=None, msg="", data=None, sim=0):
    """Record an event. In server mode it is queued and written by one writer thread, so request handlers never block on the database."""
    ev = {"ts": time.time(), "source": source, "kind": kind, "severity": severity, "actor": actor, "ip": ip,
          "msg": msg, "data": data or {}, "sim": sim}
    if _async:
        if bus.enabled and not bus.is_leader():
            if not bus.push_event(ev):  # hand the event to the worker that runs detection
                DROPPED["events"] += 1
            return ev
        try:
            _q.put_nowait(ev)
        except queue.Full:
            DROPPED["events"] += 1  # shed load instead of stalling the application
        return ev
    with _lock:
        try:
            _store(_db(), ev)
            _db().commit()
        except Exception:
            _reset_conn()
            raise
    return ev


def _reset_conn() -> None:
    """Roll back and, if the connection is unusable, drop it so the next write opens a fresh one."""
    global _conn
    try:
        _conn.rollback()
    except Exception:
        try:
            _conn.close()
        except Exception:
            pass
        _conn = None


def _store(conn, ev) -> None:
    global _inserts
    cur = conn.execute("INSERT INTO events (ts,source,kind,severity,actor,ip,msg,data,sim) VALUES (?,?,?,?,?,?,?,?,?)",
                       (ev["ts"], ev["source"], ev["kind"], ev["severity"], ev["actor"], ev["ip"], ev["msg"], json.dumps(ev["data"]), ev["sim"]))
    ev["id"] = cur.lastrowid
    RING.append(ev)
    for spec in DET.process(ev) + _custom(conn, ev):
        _persist_alert(conn, spec)
    _inserts += 1
    if _inserts % 500 == 0:
        conn.execute("DELETE FROM events WHERE id < (SELECT MAX(id) FROM events) - 20000")


def _custom(conn, ev) -> list:
    try:
        from . import customrules

        return customrules.evaluate(conn, ev)
    except Exception:  # a broken analyst rule must not stop detection
        log.exception("custom rule failed")
        return []


_sim_check = [0.0]


def _ensure_sim():
    """After first-run setup only the worker that handled it starts the simulator; the others learn of it from Redis, so a failover keeps it going."""
    if _started or time.time() - _sim_check[0] < 5:
        return
    _sim_check[0] = time.time()
    if bus.get_flag("sim_wanted", False):
        start_background()


def _writer():
    while True:
        local = []
        try:
            local.append(_q.get(timeout=0.4 if bus.enabled else None))
        except queue.Empty:
            pass
        while len(local) < 100:
            try:
                local.append(_q.get_nowait())
            except queue.Empty:
                break
        batch = list(local)
        if bus.enabled:
            _ensure_sim()
        if bus.enabled and bus.is_leader():
            batch += bus.pop_events(100)  # events other workers handed over
        if not batch:
            continue
        try:
            with _lock:
                conn = _db()
                for ev in batch:
                    _store(conn, ev)
                conn.commit()
        except Exception:  # a bad event must not kill the pipeline
            log.exception("event batch failed")
            _reset_conn()  # PostgreSQL leaves a failed transaction aborted until rolled back; without this every later write would fail too
        finally:
            for _ in local:
                _q.task_done()


DEDUP_S = 1800  # a repeat of the same rule against the same entity within this time joins the open alert instead of opening another


def _fold_into_open_alert(conn, spec) -> bool:
    """Alert de-duplication. The detector's own 90-second cool-down lives in one process's memory; this check is in the database, so it
    also holds across workers and restarts. Returns True when the alert was folded into an existing one (no new alert, incident, notification or playbook run)."""
    dup = db.one(conn, "SELECT id, event_ids, count FROM alerts WHERE rule=? AND entity=? AND sim=? AND status IN ('new','ack','incident') AND COALESCE(last_ts, ts) > ? ORDER BY id DESC LIMIT 1",
                 (spec["rule"], spec["entity"], spec["sim"], spec["ts"] - DEDUP_S))
    if not dup:
        return False
    ids = (json.loads(dup["event_ids"]) + [i for i in spec["event_ids"] if i not in json.loads(dup["event_ids"])])[-50:]
    conn.execute("UPDATE alerts SET count=count+1, last_ts=?, event_ids=? WHERE id=?", (spec["ts"], json.dumps(ids), dup["id"]))
    conn.commit()
    for a in ALERT_RING:
        if a["id"] == dup["id"]:
            a["count"], a["last_ts"] = dup["count"] + 1, spec["ts"]
    return True


def _persist_alert(conn, spec):
    if _fold_into_open_alert(conn, spec):
        return
    cur = conn.execute(
        "INSERT INTO alerts (ts,rule,title,severity,tactic,technique,risk_id,score,event_ids,summary,entity,sim) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
        (spec["ts"], spec["rule"], spec["title"], spec["severity"], spec["tactic"], spec["technique"], spec["risk_id"],
         spec["score"], json.dumps(spec["event_ids"]), spec["summary"], spec["entity"], spec["sim"]))
    spec.update(id=cur.lastrowid, status="new", incident_id=None, count=1, last_ts=None)
    try:  # enrichment: is the source a known Tor exit node or botnet server?
        from . import services

        hit = services.intel_lookup(str(spec.get("entity", "")))
        if hit:
            spec["summary"] += f" Threat intelligence: {hit['label']}."
            spec["score"] = min(99, spec["score"] + 10)
            conn.execute("UPDATE alerts SET summary=?, score=? WHERE id=?", (spec["summary"], spec["score"], spec["id"]))
    except Exception:
        log.exception("intel enrichment failed")
    if spec["severity"] >= 4:
        spec["incident_id"] = open_incident(conn, spec)
        spec["status"] = "incident"
    conn.commit()
    ALERT_RING.append(dict(spec))
    try:
        from . import playbooks, services

        services.fire("alert.created", {"id": spec["id"], "rule": spec["rule"], "title": spec["title"], "severity": spec["severity"], "entity": spec.get("entity"), "simulated": bool(spec.get("sim"))})
        playbooks.run_for(spec)
    except Exception:
        log.exception("playbooks/webhooks failed")
    try:
        notify.maybe_alert(spec)
    except Exception:  # notification problems must never break detection
        pass


# ------------------------------------------------------------------ incidents
def _checklist(personal_data: bool) -> list:
    items = []
    for pid in (["PRO-IR"] + (["PRO-BREACH"] if personal_data else [])):
        for n, s in enumerate(kb.PROC_INDEX[pid]["steps"]):
            items.append({"id": f"{pid}-{n}", "proc": pid, "phase": s["phase"], "step": s["step"], "owner": s["owner"],
                          "sla": s["sla"], "done": False, "done_at": None})
    return items


def open_incident(conn, alert: dict) -> int:
    rule = RULES[alert["rule"]]
    pd_flag = bool(rule["pd"])
    ts = alert["ts"]
    cur = conn.execute(
        "INSERT INTO incidents (ts_open,title,severity,alert_ids,personal_data,certin_deadline,dpdp_deadline,checklist) VALUES (?,?,?,?,?,?,?,?)",
        (ts, alert["title"], alert["severity"], json.dumps([alert["id"]]), int(pd_flag),
         ts + config.CERTIN_HOURS * 3600 if rule["certin"] else None,
         ts + config.DPDP_REPORT_HOURS * 3600 if pd_flag else None, json.dumps(_checklist(pd_flag))))
    conn.execute("UPDATE alerts SET incident_id=?, status='incident' WHERE id=?", (cur.lastrowid, alert["id"]))
    conn.commit()
    from . import audit, services

    services.fire("incident.opened", {"id": cur.lastrowid, "title": alert["title"], "severity": alert["severity"], "certin_deadline": rule["certin"], "simulated": bool(alert.get("sim"))})
    audit.log("incident.opened", "high", f"incident #{cur.lastrowid} from alert {alert['id']}: {alert['title']}", conn=None)
    return cur.lastrowid


def escalate(conn, alert_id: int):
    row = db.one(conn, "SELECT * FROM alerts WHERE id=?", (alert_id,))
    if not row or row["incident_id"]:
        return row["incident_id"] if row else None
    with _lock:
        return open_incident(_db(), row)


# ------------------------------------------------------------- live accessors
def since(last_event: int, last_alert: int):
    with _lock:
        return [e for e in RING if e["id"] > last_event], [a for a in ALERT_RING if a["id"] > last_alert]


def stats(conn) -> dict:
    now = time.time()
    evs = db.rows(conn, "SELECT ts, source, severity FROM events WHERE ts > ?", (now - 900,))
    by_source = {s: 0 for s in SOURCES}
    last_seen: dict = {}
    series = [0] * 30
    sev_series = [0] * 30
    for e in evs:
        by_source[e["source"]] = by_source.get(e["source"], 0) + 1
        last_seen[e["source"]] = max(last_seen.get(e["source"], 0), e["ts"])
        age = now - e["ts"]
        if age < 300:
            b = 29 - int(age // 10)
            series[b] += 1
            if e["severity"] >= 3:
                sev_series[b] += 1
    tactics = db.rows(conn, "SELECT tactic, COUNT(*) n FROM alerts WHERE ts > ? GROUP BY tactic", (now - 86400,))
    techniques = db.rows(conn, "SELECT technique, COUNT(*) n FROM alerts WHERE ts > ? AND technique != '-' GROUP BY technique", (now - 86400,))
    open_alerts = db.one(conn, "SELECT COUNT(*) n FROM alerts WHERE status IN ('new','ack')")["n"]
    open_inc = db.one(conn, "SELECT COUNT(*) n FROM incidents WHERE status='open'")["n"]
    return {"by_source": by_source, "last_seen": last_seen, "series": series, "sev_series": sev_series,
            "tactics": tactics, "techniques": techniques, "open_alerts": open_alerts, "open_incidents": open_inc,
            "events_15m": len(evs), "sim": sim_state()}


# --------------------------------------------------------------- simulation
VISITORS = [f"49.{rng.randint(30, 200)}.{rng.randint(1, 250)}.{rng.randint(2, 250)}" for _ in range(30)]
STAFF = {n: (f"10.20.{i // 4}.{10 + i}", HOME_COUNTRY) for i, n in enumerate(
    ["a.kumar", "p.nair", "r.thomas", "s.iyer", "m.george", "d.menon", "l.joseph", "t.paul", "v.reddy", "k.shah",
     "n.varma", "j.dsouza", "f.khan", "c.rao", "b.das", "h.pillai"])}
DEVICES = ["cam-gate-01", "cam-lab-02", "temp-server-03", "door-lib-04", "hvac-blk-A", "meter-main-06"]
PATHS = ["/", "/login", "/api/courses", "/api/fees", "/portal/results", "/static/app.js", "/api/timetable", "/library/search"]
PAGES_DOMAINS = ["college.edu", "mail.college.edu", "partner-lms.com", "pay-gateway.in"]


def _ext_ip():
    return f"{rng.choice([45, 91, 103, 185, 194, 37, 5])}.{rng.randint(1, 250)}.{rng.randint(1, 250)}.{rng.randint(2, 250)}"


_tl = threading.local()  # the node an attack scenario is currently aimed at (set per scenario thread)
SUBNETS = {"internet": "198.51.100", "dmz": "10.10.20", "corp": "10.10.10", "servers": "10.10.30", "iot": "10.10.40", "guest": "10.10.50", "cloud": "203.0.113", "mgmt": "10.10.99", "ot": "10.10.60"}


def _tgt():
    return getattr(_tl, "t", None)


def make_target(node: dict) -> dict:
    """What a scenario needs to know about the node it attacks: a stable address and host name derived from the node itself."""
    h = int(hashlib.sha256(node["id"].encode()).hexdigest()[:8], 16)
    host = re.sub(r"[^a-z0-9]+", "-", node["label"].lower()).strip("-")[:28] or node["id"]
    return {"id": node["id"], "label": node["label"], "kind": node["kind"], "zone": node["zone"], "host": host,
            "ip": f"{SUBNETS.get(node['zone'], '10.10.0')}.{10 + h % 200}"}


def _sim(source, kind, sev=0, actor=None, ip=None, msg="", data=None):
    t = _tgt()
    if t:
        data = {**(data or {}), "node": t["id"], "node_label": t["label"]}
        msg = f"{msg}  [{t['label']}]"
    return ingest(source, kind, sev, actor, ip, msg, data, sim=1)


def emit_on(target: dict | None, source, kind, sev=0, actor=None, ip=None, msg="", data=None):
    """Record one simulated event as if it happened on `target` (a make_target result), from any thread."""
    prev = _tgt()
    _tl.t = target
    try:
        return _sim(source, kind, sev, actor, ip, msg, data)
    finally:
        _tl.t = prev


def baseline_once():
    r = rng.random()
    if r < 0.30:
        ip = rng.choice(VISITORS)
        _sim("web", "http.request", 0, None, ip, f"GET {rng.choice(PATHS)} 200 {rng.randint(8, 120)} ms")
    elif r < 0.44:
        ip = rng.choice(VISITORS)
        _flow_event(ip, ml.sample_flow("normal", rng))
    elif r < 0.56:
        dev = rng.choice(DEVICES)
        t = round(rng.gauss(24, 2.5), 1)
        _sim("iot", "iot.telemetry", 0, dev, "10.30.0." + str(10 + DEVICES.index(dev)), f"{dev} reading {t}", {"temperature": t})
    elif r < 0.66:
        who = rng.choice(list(STAFF))
        ip, country = STAFF[who]
        _sim("auth", "auth.success", 0, who, ip, f"login ok {who}", {"country": country})
    elif r < 0.71:
        _sim("auth", "auth.fail", 1, rng.choice(list(STAFF)), rng.choice(VISITORS), "wrong password (typo)")
    elif r < 0.81:
        dom = rng.choice(PAGES_DOMAINS)
        _sim("mail", "mail.inbound", 0, f"{rng.choice(list(STAFF))}@college.edu", None, f"mail from {dom}", {"from_domain": dom, "spf": "pass"})
    elif r < 0.89:
        who = rng.choice(list(STAFF))
        _sim("cloud", "cloud.access", 0, who, STAFF[who][0], f"{who} read doc-{rng.randint(100, 999)}", {"mb": rng.randint(1, 40)})
    elif r < 0.97:
        _sim("payments", "pay.txn", 0, None, rng.choice(VISITORS), f"fee payment INR {rng.randint(5, 90) * 100} approved", {"amount": rng.randint(5, 90) * 100})
    else:
        who = rng.choice(list(STAFF))
        _click_event(who, STAFF[who][0], ml.sample_url(False, rng))


def _flow_event(ip, f):
    """A network connection; when a model verdict exists it is attached to the event."""
    if f is None:  # models unavailable: plain flow
        return _sim("network", "net.flow", 0, None, ip, f"flow {ip} > 10.0.0.{rng.randint(2, 40)}:{rng.choice([80, 443, 53, 8080])} {rng.randint(1, 900)} KB")
    verdict = f"  {f['dataset']} model: {f['family'].upper()} {f['p_attack']:.0%}" if f["attack"] else ""
    return _sim("network", "net.flow", 2 if f["attack"] else 0, None, ip,
                f"{f['proto']}/{f['service']} {f['src_bytes']}>{f['dst_bytes']} B flag {f['flag']}{verdict}",
                {"model": {"attack": f["attack"], "family": f["family"], "p_attack": f["p_attack"], "novel": f["novel"]}, "truth": f["truth"]})


def _click_event(who, ip, u):
    if u is None:  # models unavailable
        return _sim("mail", "mail.click", 0, who, ip, f"{who} clicked a link", {"flagged": False})
    note = f"  model: {u['p_phish']:.0%} phishing" if u["flagged"] else ""
    return _sim("mail", "mail.click", 2 if u["flagged"] else 0, who, ip, f"{who} clicked {u['url'][:90]}{note}",
                {"flagged": u["flagged"], "p_phish": u["p_phish"], "truth_phishing": u["truth_phishing"], "url": u["url"]})


SERVICE_BY_KIND = {"dns": "resolver admin", "dc": "domain sign-in", "proxy": "admin console", "lb": "management UI", "backup": "backup console", "printer": "printer web page", "voip": "PBX admin",
                   "hypervisor": "management console", "container": "cluster API", "ot": "engineering port", "bastion": "ssh", "siem": "console", "server": "ssh", "database": "database console", "web": "admin portal", "vpn": "VPN gateway", "firewall": "management UI", "router": "management console",
                   "wifi": "controller", "endpoint": "rdp", "mail": "webmail", "payment": "merchant console", "cloud": "cloud console", "iot": "device web login", "ids": "console"}


def _scn_bruteforce():
    ip, t = _ext_ip(), _tgt()
    who = f"admin@{t['host']}" if t else "admin"
    svc = f" via {SERVICE_BY_KIND.get(t['kind'], 'login')}" if t else ""
    for i in range(11):
        _sim("auth", "auth.fail", 2, who, ip, f"failed login for {who}{svc} ({i + 1})")
        time.sleep(0.25)
    _sim("auth", "auth.success", 3, who, ip, f"login ok {who}", {"country": "RO", "new_device": True})


def _scn_phishing():
    who, dom = "a.kumar", "co11ege-support.com"
    _sim("mail", "mail.inbound", 1, "a.kumar@college.edu", None, f"mail from {dom} (SPF fail)", {"from_domain": dom, "spf": "fail", "lookalike": True})
    time.sleep(1.5)
    u = ml.sample_url(True, rng, confident=True)  # a real phishing record from the held-out set, scored by the model
    if u is None:
        _sim("mail", "mail.click", 2, who, STAFF[who][0], f"{who} clicked https://{dom}/verify", {"flagged": True})
    else:
        _click_event(who, STAFF[who][0], u)
    time.sleep(2.5)
    _sim("auth", "auth.success", 3, who, _ext_ip(), f"login ok {who} (new device)", {"country": "NG", "new_device": True})
    time.sleep(2.5)
    _sim("cloud", "cloud.download", 3, who, _ext_ip(), f"{who} downloaded student-records.zip 1840 MB", {"mb": 1840, "object": "student-records.zip"})


def _scn_sqli():
    ip = _ext_ip()
    for p in ["' OR 1=1--", "UNION SELECT user,pass FROM users", "<script>alert(1)</script>", "../../etc/passwd", "'; DROP TABLE fees;--"]:
        _sim("web", rng.choice(["http.sqli", "http.xss", "http.traversal"]), 3, None, ip, f"blocked payload {p}")
        time.sleep(0.4)


def _scn_ddos():
    ips = [_ext_ip() for _ in range(45)]
    for _ in range(200):
        ip = rng.choice(ips)
        _sim("web", "http.request", 1, None, ip, "GET /portal/results 503")
        time.sleep(0.03)


def _scn_portscan():
    ip, t = _ext_ip(), _tgt()
    where = f" on {t['ip']}" if t else ""
    for p in rng.sample(range(20, 9000), 24):
        _sim("network", "net.scan", 1, None, ip, f"SYN probe to port {p}{where}", {"port": p})
        time.sleep(0.08)


def _scn_iot():
    t = _tgt()
    if not t:
        ip = "10.30.0.99"
        _sim("iot", "iot.telemetry", 2, "cam-unknown-77", ip, "telemetry from unregistered device cam-unknown-77", {"unknown_device": True})
        for _ in range(4):
            _sim("iot", "iot.auth_fail", 2, "cam-lab-02", ip, "bad HMAC signature from cam-lab-02")
            time.sleep(0.3)
        _sim("iot", "iot.firmware_mismatch", 3, "door-lib-04", "10.30.0.14", "door-lib-04 firmware hash mismatch")
        return
    ip, dev = t["ip"], t["host"]
    _sim("iot", "iot.telemetry", 2, "rogue-" + dev, ip, f"telemetry from unregistered device rogue-{dev}", {"unknown_device": True})
    for _ in range(4):
        _sim("iot", "iot.auth_fail", 2, dev, ip, f"bad HMAC signature from {dev}")
        time.sleep(0.3)
    _sim("iot", "iot.firmware_mismatch", 3, dev, ip, f"{dev} firmware hash mismatch")


def _scn_cloud():
    t = _tgt()
    bucket = f"{t['host']}-data" if t else "college-student-docs"
    _sim("cloud", "cloud.acl_public", 3, "svc-backup", _ext_ip(), f"bucket {bucket} set to public-read", {"bucket": bucket})
    time.sleep(1)
    _sim("cloud", "cloud.iam_change", 3, "d.menon", "10.20.1.30", "d.menon granted Administrator to temp-contractor", {"priv": "admin", "target": "temp-contractor"})


def _scn_cards():
    card = "tok_" + "".join(rng.choice("abcdef0123456789") for _ in range(8))
    for _ in range(8):
        _sim("payments", "pay.decline", 2, None, _ext_ip(), f"payment declined {card}", {"card": card})
        time.sleep(0.2)


def _scn_ransomware():
    t = _tgt()
    host, ip = (t["host"], t["ip"]) if t else ("ws-lab-07", "10.20.1.50")
    _sim("endpoint", "host.persistence", 3, host, ip, f"{host}: new Run key runs C:\\Users\\Public\\upd.exe", {"what": "a new Run key", "path": "C:\\Users\\Public\\upd.exe"})
    time.sleep(0.8)
    for i in range(540):
        _sim("endpoint", "file.rename", 3, host, ip, f"renamed report-{i}.docx", {"host": host, "file": f"report-{i}.docx", "new": f"report-{i}.docx.locked"})
        time.sleep(0.004)


def _scn_lateral():
    t = _tgt()
    ip = t["ip"] if t else "10.10.10.44"
    base = ip.rsplit(".", 1)[0]
    for i in range(20):
        _sim("network", "net.smb_scan", 2, None, ip, f"{ip} tried TCP 445 on {base}.{100 + i}", {"dst": f"{base}.{100 + i}"})
        time.sleep(0.06)


def _scn_implant():
    t = _tgt()
    host, ip = (t["host"], t["ip"]) if t else ("ws-lab-07", "10.20.1.50")
    _sim("endpoint", "host.persistence", 3, host, ip, f"{host}: new service runs /tmp/.cache/kworker", {"what": "a new service", "path": "/tmp/.cache/kworker"})


def _scn_exfil():
    t = _tgt()
    who = f"svc@{t['host']}" if t else "svc-backup"
    what = t["label"] if t else "student records"
    _sim("cloud", "cloud.download", 3, who, _ext_ip(), f"{who} read {what}: 2400 MB leaving", {"mb": 2400, "object": f"{t['host'] if t else 'student'}-export.sql.gz"})


def _scn_dns():
    t = _tgt()
    ip = t["ip"] if t and t["kind"] == "endpoint" else "10.10.10.88"
    dom = "cdn-update-check.net"
    for i in range(32):
        label = "".join(rng.choice("abcdefghijklmnopqrstuvwxyz234567") for _ in range(52))
        _sim("network", "net.dns", 2, None, ip, f"query {label[:20]}….{dom} TXT", {"domain": dom, "label_len": len(label)})
        time.sleep(0.05)


def _scn_ad():
    ip = "10.10.10.88" if _tgt() else _ext_ip()
    users = list(STAFF)
    for u in users:
        _sim("auth", "auth.kerberos_fail", 2, u, ip, f"Kerberos pre-authentication failed for {u}")
        time.sleep(0.12)
    for i in range(10):
        _sim("auth", "auth.kerberos_tgs", 3, "m.george", ip, f"service ticket for MSSQLSvc/db{i:02d}.college.edu requested", {"etype": "rc4", "spn": f"MSSQLSvc/db{i:02d}.college.edu"})
        time.sleep(0.1)


def _scn_ot():
    t = _tgt()
    plc = t["host"] if t else "boiler-plc-01"
    ip = "10.10.10.101"
    for what in ("coil 12 := 1 (open relief valve)", "holding register 40 := 9999 (set-point)", "program download (new logic block)"):
        _sim("endpoint", "ot.write", 3, ip, ip, f"Modbus/TCP write to {plc}: {what}", {"target": plc, "what": what, "authorised": False})
        time.sleep(0.5)


def _scn_backup():
    t = _tgt()
    who = f"svc-backup@{t['host']}" if t else "svc-backup"
    for i in range(14):
        _sim("cloud", "backup.delete", 3, who, _ext_ip(), f"snapshot daily-{i:02d} deleted by {who}", {"snapshot": f"daily-{i:02d}"})
        time.sleep(0.15)


def _scn_container():
    t = _tgt()
    node = t["host"] if t else "node-1"
    _sim("endpoint", "host.container_escape", 3, "ci-runner", t["ip"] if t else "10.10.30.20", f"pod ci-runner started privileged with / mounted from the host on {node}", {"workload": "ci-runner", "what": "privileged, hostPath /", "node": node})


def _scn_ml(family, dataset="nsl"):
    def run():
        ip = _ext_ip()
        for _ in range(14):
            f = ml.sample_flow_flagged(family, rng, dataset) or ml.sample_flow(family, rng, dataset)
            if f:
                _flow_event(ip, f)
            time.sleep(0.2)
    return run


SCENARIOS = {
    "brute_force": ("Credential brute force", _scn_bruteforce),
    "phishing_chain": ("Phishing > takeover > exfiltration", _scn_phishing),
    "web_attack": ("Web injection wave", _scn_sqli),
    "ddos": ("DDoS flood", _scn_ddos),
    "port_scan": ("Port scan", _scn_portscan),
    "iot_spoof": ("Rogue IoT device", _scn_iot),
    "cloud_misconfig": ("Cloud misconfiguration", _scn_cloud),
    "card_testing": ("Card testing", _scn_cards),
    "replay_dos": ("Replay real DoS connections (NSL-KDD)", _scn_ml("dos")),
    "replay_probe": ("Replay real probe connections (NSL-KDD)", _scn_ml("probe")),
    "replay_exploit": ("Replay real exploit traffic (UNSW-NB15)", _scn_ml("exploit", "unsw")),
    "ransomware": ("Ransomware encrypting a host", _scn_ransomware),
    "lateral_movement": ("Lateral movement over SMB", _scn_lateral),
    "implant": ("Persistence implant", _scn_implant),
    "data_exfil": ("Bulk data exfiltration", _scn_exfil),
    "dns_tunnel": ("DNS tunnelling", _scn_dns),
    "ad_attack": ("Active Directory spray and Kerberoasting", _scn_ad),
    "ot_tamper": ("Industrial controller tampering", _scn_ot),
    "backup_destroy": ("Backup deletion", _scn_backup),
    "container_escape": ("Container escape to the host", _scn_container),
}

NEW_KINDS = {"dns", "dc", "proxy", "lb", "backup", "printer", "voip", "hypervisor", "container", "ot", "bastion", "siem"}
ALL_KINDS = {"firewall", "router", "server", "database", "web", "mail", "wifi", "iot", "endpoint", "cloud", "ids", "vpn", "payment"} | NEW_KINDS
# Which kinds of node each scenario makes sense against. A scenario not listed here fits every node except the internet.
APPLIES = {
    "brute_force": ALL_KINDS - {"ids"}, "phishing_chain": {"endpoint", "cloud", "mail"}, "web_attack": {"web", "server", "payment", "vpn"},
    "ddos": {"web", "server", "vpn", "mail", "firewall", "payment", "cloud"}, "port_scan": ALL_KINDS, "iot_spoof": {"iot", "wifi"},
    "cloud_misconfig": {"cloud"}, "card_testing": {"payment", "web"}, "replay_dos": {"web", "server", "vpn", "firewall", "mail"},
    "replay_probe": ALL_KINDS, "replay_exploit": {"server", "web", "database", "vpn", "firewall", "mail", "endpoint"},
    "ransomware": {"endpoint", "server", "database"}, "lateral_movement": {"endpoint", "server", "iot", "router", "wifi"},
    "implant": {"endpoint", "server", "iot", "router"}, "data_exfil": {"database", "server", "cloud"},
    "dns_tunnel": {"dns", "endpoint", "proxy"}, "ad_attack": {"dc"}, "ot_tamper": {"ot"}, "backup_destroy": {"backup"}, "container_escape": {"container", "hypervisor"},
}
# the new kinds join the existing attacks where they genuinely apply
for _name, _extra in {"brute_force": {"dc", "bastion", "hypervisor", "container", "proxy", "lb", "dns", "printer", "voip", "backup", "siem", "ot"}, "web_attack": {"lb", "proxy"},
                      "ddos": {"dns", "lb", "proxy", "voip"}, "replay_dos": {"dns", "lb", "proxy"}, "replay_exploit": {"dc", "lb", "proxy", "hypervisor", "container", "printer", "voip", "backup"},
                      "ransomware": {"hypervisor", "backup", "dc"}, "lateral_movement": {"dc", "printer", "voip", "hypervisor", "container", "bastion"},
                      "implant": {"dc", "printer", "voip", "hypervisor", "container", "bastion"}, "data_exfil": {"backup", "dc", "container"}, "iot_spoof": {"printer", "voip", "ot"}}.items():
    APPLIES[_name] = APPLIES[_name] | _extra


# Attack steps that exist to be aimed at one node. They are single stages of a longer story, so they have no lesson of their own.
STEP_ONLY = {"lateral_movement", "implant", "data_exfil", "dns_tunnel", "ad_attack", "ot_tamper", "backup_destroy", "container_escape"}


def applicable(name: str, kind: str) -> bool:
    return kind in APPLIES.get(name, ALL_KINDS)


def simulate(name: str, target: dict | None = None) -> bool:
    """Start a scenario. With a target (see make_target) every event it produces names that node; without one it runs as before."""
    if name not in SCENARIOS:
        return False
    fn = SCENARIOS[name][1]

    def run():
        _tl.t = target
        try:
            fn()
        finally:
            _tl.t = None
    threading.Thread(target=run, daemon=True, name=f"scn-{name}").start()
    return True


# --------------------------------------------------------- background threads
def sim_state() -> dict:
    """Simulator flags. With several workers they live in Redis so a pause applies everywhere."""
    if bus.enabled:
        return {"running": bool(bus.get_flag("sim_running", False)), "paused": bool(bus.get_flag("sim_paused", False))}
    return dict(SIM)


def set_sim_paused(paused: bool) -> dict:
    SIM["paused"] = paused
    bus.set_flag("sim_paused", paused)
    return sim_state()


def _baseline_loop():
    while True:
        if sim_state()["paused"] or not bus.is_leader():
            time.sleep(0.5)
            continue
        try:
            baseline_once()
        except Exception:  # keep the simulator alive
            pass
        time.sleep(rng.uniform(0.25, 0.55))


def _boot():
    ml.warm()  # load the trained models and score the replay pools before streaming
    _baseline_loop()


def cursor(conn) -> tuple:
    """Where the live stream should start: the newest event (minus a small backlog) and alert."""
    if not bus.enabled:
        with _lock:
            return max(0, (RING[-1]["id"] if RING else 0) - 30), (ALERT_RING[-1]["id"] if ALERT_RING else 0)
    e = conn.execute("SELECT COALESCE(MAX(id), 0) FROM events").fetchone()[0]
    a = conn.execute("SELECT COALESCE(MAX(id), 0) FROM alerts").fetchone()[0]
    return max(0, e - 30), a


def since_db(conn, last_event: int, last_alert: int) -> tuple:
    """Live-stream source when more than one worker runs: only the leader holds the in-memory rings, so read from the database."""
    evs = db.rows(conn, "SELECT * FROM events WHERE id > ? ORDER BY id LIMIT 200", (last_event,))
    for e in evs:
        e["data"] = json.loads(e["data"] or "{}")
    als = db.rows(conn, "SELECT * FROM alerts WHERE id > ? ORDER BY id LIMIT 100", (last_alert,))
    for a in als:
        a["event_ids"] = json.loads(a["event_ids"] or "[]")
    return evs, als


def drain(timeout: float = 10.0) -> None:
    """Wait until every queued event has been written (used by tests and before reading back what was just ingested)."""
    if _async:
        t = threading.Thread(target=_q.join, daemon=True)
        t.start()
        t.join(timeout)


def start_writer():
    global _async
    if not _async:
        threading.Thread(target=_writer, daemon=True, name="siem-writer").start()
        _async = True


_started = False


def start_background():
    global _started
    start_writer()  # event writes are queued whenever the server is up, even with the simulator off
    if _started or not config.SIM_ENABLED:
        return
    _started = True
    SIM["running"] = True
    bus.set_flag("sim_running", True)
    bus.set_flag("sim_wanted", True)
    threading.Thread(target=_boot, daemon=True, name="siem-baseline").start()
