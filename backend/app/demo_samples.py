"""Inert demo material shared by the malware case lab and tools/make_demo_samples.py.

Nothing here is malware. The EICAR string is the industry-standard antivirus test string, assembled at run time so this file never contains it
contiguously (real antivirus would quarantine the source otherwise). The event generators describe what an EDR agent would report; they let
the SIEM's rules fire on a case without any real attack taking place.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

EICAR = "".join(["X5O!P%@AP[4\\PZX54(P^)7CC)7}$", "EICAR-STANDARD-ANTIVIRUS-TEST-FILE!", "$H+H*"])  # joined at run time: a folded constant would sit whole in the compiled file

NOISY_HOST, QUIET_HOST = "WS-RADIOLOGY-07", "WS-FRONTDESK-02"
WANNACRY_SHA256 = "24d004a104d4d54034dbcffc2a4b19a11f39008a575aa614ea04703480b1022c"

NOTE = """SYNTHETIC TRAINING SAMPLE - NOT REAL MALWARE
This text only imitates the shape of a ransom note so the lesson has something to show.
Files on this machine were "encrypted" (renamed) by a simulation. Nothing was encrypted.
There is no payment address and nothing to contact. Incident ref: DEMO-LOOKALIKE-001
"""


def file_events(start: datetime | None = None) -> list[dict]:
    """EDR-style rows for the sample file: one host renaming 700 files in 35 s, one quiet host. Trips the Sigma rule in
    frontend/public/sigma-rules/aiims-ransomware.yml (more than 500 distinct FileName per ComputerName in a minute) on the busy host only."""
    start = start or datetime(2026, 11, 6, 2, 14, 0, tzinfo=timezone.utc)
    rows = []
    for i in range(700):
        t = start + timedelta(milliseconds=i * 50)
        rows.append({"Timestamp": t.isoformat(), "EventType": "FileRename", "ComputerName": NOISY_HOST,
                     "FileName": f"D:\\PatientScans\\study_{i:04d}.dcm.WNCRY", "OriginalName": f"D:\\PatientScans\\study_{i:04d}.dcm"})
    for i in range(12):
        t = start + timedelta(seconds=i * 4)
        rows.append({"Timestamp": t.isoformat(), "EventType": "FileModify", "ComputerName": QUIET_HOST, "FileName": f"C:\\Users\\desk\\Documents\\note_{i}.docx"})
    return sorted(rows, key=lambda r: r["Timestamp"])


# ---- what each case's attack would look like to the SIEM -------------------------------------------------------------------
KINDS = {"wannacry": "WannaCry", "emotet": "Emotet", "mirai": "Mirai", "other": "Other sample"}


def lab_host(kind: str, case_id: int) -> tuple[str, str]:
    """A host name and address that are unique to one case, so alerts from two cases never fold into one incident."""
    if kind == "mirai":
        return f"CAM-LAB-{case_id:03d}", f"192.168.{case_id % 250}.50"
    return f"WIN-LAB-{case_id:03d}", f"10.20.{case_id % 250}.15"


def scenario(kind: str, case_id: int) -> list[dict]:
    """Event dicts (siem.ingest keyword arguments) for the start of a case."""
    host, ip = lab_host(kind, case_id)
    ev: list[dict] = []
    if kind == "wannacry":
        for i in range(30):  # the worm tries 30 neighbours on TCP 445
            ev.append(dict(source="network", kind="net.smb_scan", severity=2, actor=host, ip=ip, msg=f"{host} opened TCP 445 to 10.20.{case_id % 250}.{i + 20}", data={"dst": f"10.20.{case_id % 250}.{i + 20}", "port": 445}))
        ev.append(dict(source="endpoint", kind="host.persistence", severity=3, actor=host, ip=ip, msg=f"{host}: service mssecsvc2.0 installed (event 7045)",
                       data={"what": "service mssecsvc2.0", "path": "C:\\Windows\\mssecsvc.exe -m security", "sha256": WANNACRY_SHA256}))
        for i in range(700):
            ev.append(dict(source="endpoint", kind="file.rename", severity=3, actor=host, ip=ip, msg=f"{host} renamed study_{i:04d}.dcm to .WNCRY",
                           data={"host": host, "file": f"D:\\PatientScans\\study_{i:04d}.dcm.WNCRY", "new": ".WNCRY"}))
    elif kind == "emotet":
        ev.append(dict(source="endpoint", kind="host.persistence", severity=3, actor=host, ip=ip, msg=f"{host}: Run key a3f9kd2 added",
                       data={"what": "Run key a3f9kd2", "path": "C:\\Users\\analyst\\AppData\\Local\\a3f9kd2\\ghtr.exe"}))
        ev.append(dict(source="endpoint", kind="host.persistence", severity=3, actor=host, ip=ip, msg=f"{host}: scheduled task WinSvcUpdate7 created",
                       data={"what": "scheduled task WinSvcUpdate7", "path": "C:\\Users\\analyst\\AppData\\Local\\a3f9kd2\\ghtr.exe"}))
    elif kind == "mirai":
        for i in range(25):
            ev.append(dict(source="network", kind="net.telnet_scan", severity=2, actor=host, ip=ip, msg=f"{host} tried Telnet on 203.0.113.{i + 10}", data={"dst": f"203.0.113.{i + 10}", "port": 23 if i % 2 else 2323}))
    else:
        ev.append(dict(source="endpoint", kind="host.persistence", severity=3, actor=host, ip=ip, msg=f"{host}: process svch0st.exe started from a user folder",
                       data={"what": "process svch0st.exe", "path": "C:\\Users\\analyst\\AppData\\Roaming\\svch0st.exe"}))
    return ev


# which rule the scenario is expected to raise, and so which alert the case attaches to
SCENARIO_RULE = {"wannacry": "mass_rename", "emotet": "persistence", "mirai": "telnet_scan", "other": "persistence"}
