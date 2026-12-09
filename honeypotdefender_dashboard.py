"""
honeypotdefender_dashboard.py
------------------------------
Read-only localhost dashboard for Honeypot Defender.

This is a SEPARATE script. It does not install, modify, reconfigure,
or delete anything belonging to honeypotdefender.py or its scheduled
task -- it only reads:

  - the alerts log Honeypot Defender already writes
  - the quarantine folder it already fills
  - the status of the HoneypotDefender scheduled task
  - common malware-drop locations, to flag files worth reviewing
    (heuristic-only -- these are flags to look at yourself, not a
    verdict, and nothing here deletes or touches them)

Run it any time, as many times as you like -- stop it (Ctrl+C) and
it leaves everything exactly as it found it.

Requirements: none beyond the Python standard library.

Usage:
    python honeypotdefender_dashboard.py
    (then open http://localhost:8787 in a browser)
"""

import os
import re
import ctypes
import winreg
import subprocess
import http.server
import socketserver
from pathlib import Path
from datetime import datetime, timedelta
from html import escape

# --------------------------------------------------------------------------
# Config -- must match honeypotdefender.py's paths/task name
# --------------------------------------------------------------------------

PORT = 8787
TASK_NAME = "HoneypotDefender"

BASE_DIR = Path(os.environ.get("PROGRAMDATA", r"C:\ProgramData")) / "HoneypotDefender"
LOG_FILE = BASE_DIR / "alerts.log"
QUARANTINE_DIR = BASE_DIR / "quarantine"

# Where malware/stealers commonly drop or run from.
SCAN_LOCATIONS = [
    Path(os.environ.get("TEMP", "")),
    Path(os.environ.get("APPDATA", "")) if os.environ.get("APPDATA") else None,
    Path(os.environ.get("LOCALAPPDATA", "")) if os.environ.get("LOCALAPPDATA") else None,
    Path.home() / "Downloads",
    Path.home() / "Desktop",
    Path(os.environ.get("APPDATA", "")) / "Microsoft/Windows/Start Menu/Programs/Startup" if os.environ.get("APPDATA") else None,
]
SCAN_LOCATIONS = [p for p in SCAN_LOCATIONS if p and str(p)]

EXECUTABLE_EXT = {".exe", ".scr", ".pif", ".bat", ".cmd", ".vbs", ".js", ".jse", ".wsf", ".ps1", ".lnk", ".com"}
DOC_EXT = {"pdf", "docx", "doc", "xlsx", "xls", "jpg", "jpeg", "png", "txt", "zip", "rar"}

MAX_SCAN_DEPTH = 2
MAX_CANDIDATES = 400
RECENT_DAYS = 14

FILE_ATTRIBUTE_HIDDEN = 0x2
FILE_ATTRIBUTE_SYSTEM = 0x4


# --------------------------------------------------------------------------
# Helpers: reading what Honeypot Defender has already produced
# --------------------------------------------------------------------------

def get_task_status():
    try:
        result = subprocess.run(
            ["schtasks", "/Query", "/TN", TASK_NAME, "/FO", "LIST", "/V"],
            capture_output=True, text=True, timeout=10,
        )
        if result.returncode != 0:
            return {"installed": False, "status": "Not installed", "last_run": "-", "next_run": "-"}
        out = result.stdout
        def grab(label):
            m = re.search(rf"{label}:\s*(.+)", out)
            return m.group(1).strip() if m else "-"
        return {
            "installed": True,
            "status": grab("Status"),
            "last_run": grab("Last Run Time"),
            "next_run": grab("Next Run Time"),
        }
    except Exception as e:
        return {"installed": False, "status": f"Unknown ({e})", "last_run": "-", "next_run": "-"}


def read_recent_alerts(n=75):
    if not LOG_FILE.exists():
        return []
    try:
        lines = LOG_FILE.read_text(encoding="utf-8", errors="ignore").splitlines()
        return lines[-n:][::-1]
    except Exception as e:
        return [f"(could not read log: {e})"]


def list_quarantine():
    items = []
    if QUARANTINE_DIR.exists():
        for f in sorted(QUARANTINE_DIR.glob("*"), key=lambda p: p.stat().st_mtime, reverse=True):
            try:
                stat = f.stat()
                items.append({
                    "name": f.name,
                    "size": stat.st_size,
                    "modified": datetime.fromtimestamp(stat.st_mtime).strftime("%Y-%m-%d %H:%M:%S"),
                })
            except Exception:
                continue
    return items


# --------------------------------------------------------------------------
# Persistence entries (Run / RunOnce) -- read-only
# --------------------------------------------------------------------------

def get_persistence_entries():
    entries = []
    locations = [
        (winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Run"),
        (winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\RunOnce"),
        (winreg.HKEY_LOCAL_MACHINE, r"Software\Microsoft\Windows\CurrentVersion\Run"),
        (winreg.HKEY_LOCAL_MACHINE, r"Software\Microsoft\Windows\CurrentVersion\RunOnce"),
    ]
    for hive, subkey in locations:
        try:
            with winreg.OpenKey(hive, subkey) as key:
                i = 0
                while True:
                    try:
                        name, value, _ = winreg.EnumValue(key, i)
                        entries.append({"hive": "HKCU" if hive == winreg.HKEY_CURRENT_USER else "HKLM",
                                         "key": subkey, "name": name, "command": value})
                        i += 1
                    except OSError:
                        break
        except FileNotFoundError:
            continue
        except Exception:
            continue
    return entries


def extract_path_from_command(command: str):
    """Run-key values are often 'C:\\path\\app.exe --flag', sometimes quoted."""
    command = command.strip()
    if command.startswith('"'):
        end = command.find('"', 1)
        if end != -1:
            return command[1:end]
    return command.split(" ")[0]


# --------------------------------------------------------------------------
# Heuristic suspicious-file scan (read-only -- flags only, never deletes)
# --------------------------------------------------------------------------

def is_hidden(path: Path) -> bool:
    try:
        attrs = ctypes.windll.kernel32.GetFileAttributesW(str(path))
        if attrs == -1:
            return False
        return bool(attrs & FILE_ATTRIBUTE_HIDDEN)
    except Exception:
        return False


def has_double_extension(name: str) -> bool:
    parts = name.lower().split(".")
    if len(parts) >= 3:
        return parts[-2] in DOC_EXT
    return False


def looks_randomly_named(stem: str) -> bool:
    s = stem.lower()
    if len(s) < 10:
        return False
    if re.fullmatch(r"[a-f0-9]{10,}", s):          # hex blob
        return True
    if re.fullmatch(r"[a-z0-9]{12,}", s) and sum(c in "aeiou" for c in s) / len(s) < 0.15:
        return True                                 # long, almost no vowels
    return False


def check_signature(path: Path):
    """Ask Windows itself whether the file is Authenticode-signed.
    Only called for files that already tripped another flag, to keep
    the scan fast."""
    try:
        result = subprocess.run(
            ["powershell", "-NoProfile", "-Command",
             f"(Get-AuthenticodeSignature -LiteralPath '{path}').Status"],
            capture_output=True, text=True, timeout=8,
        )
        status = result.stdout.strip()
        return status or "Unknown"
    except Exception:
        return "Unknown"


def scan_suspicious_files():
    persistence = get_persistence_entries()
    persistence_paths = {extract_path_from_command(e["command"]).lower() for e in persistence}

    findings = []
    candidates_seen = 0
    recent_cutoff = datetime.now() - timedelta(days=RECENT_DAYS)

    for root in SCAN_LOCATIONS:
        if not root.exists():
            continue
        base_depth = len(root.parts)
        for dirpath, dirnames, filenames in os.walk(root):
            depth = len(Path(dirpath).parts) - base_depth
            if depth >= MAX_SCAN_DEPTH:
                dirnames[:] = []
            # skip our own quarantine / honeypot folder
            if "honeypotdefender" in dirpath.lower():
                continue
            for fname in filenames:
                ext = Path(fname).suffix.lower()
                if ext not in EXECUTABLE_EXT:
                    continue
                candidates_seen += 1
                if candidates_seen > MAX_CANDIDATES:
                    break
                fpath = Path(dirpath) / fname
                try:
                    stat = fpath.stat()
                except Exception:
                    continue

                flags = []
                if has_double_extension(fname):
                    flags.append("Disguised with a double extension (e.g. looks like a document, actually runs as a program)")
                if is_hidden(fpath):
                    flags.append("File has the Hidden attribute set -- unusual for a legitimate program")
                if looks_randomly_named(Path(fname).stem):
                    flags.append("Randomly/auto-generated-looking filename")
                if str(fpath).lower() in persistence_paths:
                    flags.append("Configured to run automatically at login/boot (found in registry Run keys)")
                if root in (Path(os.environ.get("TEMP", "")),
                            Path(os.environ.get("LOCALAPPDATA", "")) / "Temp" if os.environ.get("LOCALAPPDATA") else None) \
                        and ext == ".exe":
                    flags.append("Executable running directly from a Temp folder")
                if datetime.fromtimestamp(stat.st_mtime) > recent_cutoff and flags:
                    flags.append(f"Modified recently (within {RECENT_DAYS} days)")

                if flags:
                    sig_status = None
                    if ext in (".exe", ".scr", ".pif", ".com"):
                        sig_status = check_signature(fpath)
                        if sig_status and sig_status not in ("Valid",):
                            flags.append(f"No valid digital signature (status: {sig_status})")

                    severity = "High" if len(flags) >= 3 else ("Medium" if len(flags) == 2 else "Low")
                    findings.append({
                        "path": str(fpath),
                        "size": stat.st_size,
                        "modified": datetime.fromtimestamp(stat.st_mtime).strftime("%Y-%m-%d %H:%M:%S"),
                        "flags": flags,
                        "severity": severity,
                    })
            if candidates_seen > MAX_CANDIDATES:
                break

    findings.sort(key=lambda f: {"High": 0, "Medium": 1, "Low": 2}[f["severity"]])
    return findings


# --------------------------------------------------------------------------
# HTML rendering
# --------------------------------------------------------------------------

def render_page():
    task = get_task_status()
    alerts = read_recent_alerts()
    quarantine = list_quarantine()
    suspicious = scan_suspicious_files()

    task_color = "#2ecc71" if "running" in task["status"].lower() else "#e74c3c"

    alerts_html = "<br>".join(escape(line) for line in alerts) if alerts else "<i>No alerts logged yet.</i>"

    if quarantine:
        q_rows = "".join(
            f"<tr><td>{escape(q['name'])}</td><td>{q['size']:,} B</td><td>{q['modified']}</td></tr>"
            for q in quarantine
        )
    else:
        q_rows = "<tr><td colspan='3'><i>Quarantine is empty.</i></td></tr>"

    sev_colors = {"High": "#e74c3c", "Medium": "#f39c12", "Low": "#f1c40f"}
    if suspicious:
        s_rows = "".join(
            f"""<tr>
                <td><span style="background:{sev_colors[f['severity']]};color:#111;
                     padding:2px 8px;border-radius:10px;font-weight:600;">{f['severity']}</span></td>
                <td style="font-family:monospace;">{escape(f['path'])}</td>
                <td>{f['modified']}</td>
                <td><ul style="margin:0;padding-left:18px;">{"".join(f"<li>{escape(r)}</li>" for r in f['flags'])}</ul></td>
            </tr>"""
            for f in suspicious
        )
    else:
        s_rows = "<tr><td colspan='4'><i>No files matched the heuristics in the scanned folders.</i></td></tr>"

    return f"""<!DOCTYPE html>
<html>
<head>
<meta charset="utf-8">
<meta http-equiv="refresh" content="0; url=#" >
<title>Honeypot Defender Dashboard</title>
<style>
  body {{ font-family: Segoe UI, Arial, sans-serif; background:#0f1115; color:#e6e6e6; margin:0; padding:24px 32px; }}
  h1 {{ font-size:22px; margin-bottom:4px; }}
  h2 {{ font-size:16px; color:#9fb4c7; margin-top:36px; border-bottom:1px solid #2a2f3a; padding-bottom:6px; }}
  .sub {{ color:#8a93a6; font-size:13px; margin-bottom:20px; }}
  .status-pill {{ display:inline-block; padding:3px 12px; border-radius:12px; font-weight:600; color:#111; }}
  table {{ width:100%; border-collapse:collapse; margin-top:10px; font-size:13px; }}
  td, th {{ text-align:left; padding:6px 10px; border-bottom:1px solid #22262f; vertical-align:top; }}
  th {{ color:#9fb4c7; font-weight:600; }}
  .log-box {{ background:#15181f; border:1px solid #22262f; border-radius:8px; padding:14px; max-height:260px;
              overflow-y:auto; font-family:monospace; font-size:12px; line-height:1.5; }}
  .refresh {{ float:right; background:#2a2f3a; color:#e6e6e6; border:none; padding:6px 14px; border-radius:6px; cursor:pointer; }}
  .note {{ color:#8a93a6; font-size:12px; margin-top:6px; }}
</style>
</head>
<body>
  <form method="get"><button class="refresh" type="submit">Rescan / Refresh</button></form>
  <h1>Honeypot Defender -- Dashboard</h1>
  <div class="sub">Read-only view. Generated {datetime.now().strftime("%Y-%m-%d %H:%M:%S")}. Nothing on this page modifies your install.</div>

  <h2>Monitor status</h2>
  <p>Scheduled task <b>{TASK_NAME}</b>:
     <span class="status-pill" style="background:{task_color};">{escape(task['status'])}</span>
  </p>
  <p>Last run: {escape(task['last_run'])} &nbsp;&nbsp; Next run: {escape(task['next_run'])}</p>

  <h2>Recent alerts (decoy touched)</h2>
  <div class="log-box">{alerts_html}</div>

  <h2>Quarantined files</h2>
  <table>
    <tr><th>File</th><th>Size</th><th>Quarantined at</th></tr>
    {q_rows}
  </table>

  <h2>Suspicious files -- flags to review</h2>
  <p class="note">Heuristic only: unsigned, hidden, disguised, auto-run, or oddly-named files in common
  drop locations (Temp, AppData, Downloads, Startup). A flag means "worth a look", not "confirmed malware" --
  nothing here is deleted or touched automatically.</p>
  <table>
    <tr><th>Severity</th><th>Path</th><th>Last modified</th><th>Reasons</th></tr>
    {s_rows}
  </table>

</body>
</html>"""


# --------------------------------------------------------------------------
# Minimal HTTP server
# --------------------------------------------------------------------------

class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path in ("/", ""):
            page = render_page().encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(page)))
            self.end_headers()
            self.wfile.write(page)
        else:
            self.send_response(404)
            self.end_headers()

    def log_message(self, fmt, *args):
        pass  # quiet


def main():
    with socketserver.TCPServer(("127.0.0.1", PORT), Handler) as httpd:
        print(f"Honeypot Defender dashboard running at: http://localhost:{PORT}")
        print("This is read-only -- it does not change your existing install. Ctrl+C to stop.")
        try:
            httpd.serve_forever()
        except KeyboardInterrupt:
            print("\nStopped.")


if __name__ == "__main__":
    main()
