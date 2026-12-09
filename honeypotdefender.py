"""
honeypotdefender.py
---------------------
Decoy-credential honeypot for Windows.

What it does:
 1. Plants realistic-looking fake credential files ("canaries") in the
    locations password-stealer malware typically scans (Desktop,
    Documents, Downloads, AppData).
 2. Turns on Windows' native File System object-access auditing (SACL)
    for READ access on those specific decoy files only -- not your
    real files.
 3. Tails the Security event log for the resulting Event ID 4663
    (object access) entries tied to the decoy files.
 4. When a process reads a decoy: identifies the process via its PID,
    suspends it immediately, logs full details (path, PID, user, time),
    then terminates it and moves its executable into a quarantine
    folder (not permanently deleted, so you can inspect/submit it).

This is the same technique used by tools like Canarytokens / honeyfiles
/ Wazuh file-integrity+auditing. It does NOT attempt to detect or kill
malware generically -- it only reacts when something actually touches
a planted decoy. It is not an antivirus replacement.

Requirements:
    pip install pywin32 psutil

Must be run from an elevated (Administrator) terminal -- auditing
configuration and process termination both require admin rights.
"""

import os
import sys
import time
import json
import shutil
import ctypes
import logging
import argparse
import datetime
import subprocess
import urllib.request
import urllib.parse
from pathlib import Path

import psutil
import win32api
import win32evtlog
import win32security
import win32con
import win32file
import ntsecuritycon as ntsec

# --------------------------------------------------------------------------
# Configuration
# --------------------------------------------------------------------------

QUARANTINE_DIR = Path(os.environ.get("PROGRAMDATA", r"C:\ProgramData")) / "HoneypotDefender" / "quarantine"
LOG_FILE = Path(os.environ.get("PROGRAMDATA", r"C:\ProgramData")) / "HoneypotDefender" / "alerts.log"

DECOY_LOCATIONS = [
    Path.home() / "Desktop",
    Path.home() / "Documents",
    Path.home() / "Downloads",
    Path(os.environ.get("APPDATA", "")) if os.environ.get("APPDATA") else None,
]
DECOY_LOCATIONS = [p for p in DECOY_LOCATIONS if p]

DECOY_FILES = {
    "passwords.txt": (
        "gmail.com | sonny.b | Tr0ub4dor&3_fake\n"
        "bankofamerica.com | sonny_b_2021 | SunsetBeach!2022_fake\n"
        "steam | sonnyb | GamerTag99_fake\n"
    ),
    "chrome_passwords_export.csv": (
        "name,url,username,password\n"
        "Gmail,https://accounts.google.com,sonny.b@gmail.com,Fake_Pass_93kd!\n"
        "PayPal,https://paypal.com,sonny.b,Fake_Pp_8821!\n"
    ),
    ".env": (
        "AWS_ACCESS_KEY_ID=AKIAFAKEFAKEFAKEFAKE\n"
        "AWS_SECRET_ACCESS_KEY=fake/Secret/Key/Not/Real/0000000000000000\n"
        "DB_PASSWORD=fake_super_secret_db_pw\n"
    ),
    "crypto_wallet_seed.txt": (
        "fake decoy seed phrase: apple banana cherry decoy decoy decoy "
        "decoy decoy decoy decoy decoy decoy\n"
    ),
}

ALERT_SOUND = True

TASK_NAME = "HoneypotDefender"

# --------------------------------------------------------------------------
# Phone notifications
# --------------------------------------------------------------------------
# Fill in ONE of these so alerts reach your phone. All are free.
#
#  ntfy.sh (easiest, no account): install the "ntfy" app, subscribe to a
#  topic name of your choosing (make it long/random so strangers can't
#  guess it), and put that same name below.
#
#  Pushover: paid app ($5 one-time) but very reliable push notifications.
#  Create an app at pushover.net to get an APP_TOKEN, and get your
#  USER_KEY from your account page.

NOTIFY_CONFIG = {
    "ntfy_topic": "",          # e.g. "sonny-honeypot-8f3k2x"
    "pushover_app_token": "",  # e.g. "a1b2c3..."
    "pushover_user_key": "",   # e.g. "u9z8y7..."
}

NOTIFY_CONFIG_FILE = Path(os.environ.get("PROGRAMDATA", r"C:\ProgramData")) / "HoneypotDefender" / "notify_config.json"


def load_notify_config():
    """Config file overrides the hardcoded defaults above, so you can set
    it up once with --configure-notify without editing the script."""
    cfg = dict(NOTIFY_CONFIG)
    if NOTIFY_CONFIG_FILE.exists():
        try:
            cfg.update(json.loads(NOTIFY_CONFIG_FILE.read_text()))
        except Exception:
            pass
    return cfg


def send_phone_notification(title: str, message: str):
    cfg = load_notify_config()
    sent = False

    if cfg.get("ntfy_topic"):
        try:
            req = urllib.request.Request(
                url=f"https://ntfy.sh/{cfg['ntfy_topic']}",
                data=message.encode("utf-8"),
                headers={
                    "Title": title,
                    "Priority": "urgent",
                    "Tags": "rotating_light",
                },
                method="POST",
            )
            urllib.request.urlopen(req, timeout=10)
            sent = True
        except Exception as e:
            logging.warning(f"ntfy notification failed: {e}")

    if cfg.get("pushover_app_token") and cfg.get("pushover_user_key"):
        try:
            data = urllib.parse.urlencode({
                "token": cfg["pushover_app_token"],
                "user": cfg["pushover_user_key"],
                "title": title,
                "message": message,
                "priority": 1,
            }).encode("utf-8")
            req = urllib.request.Request("https://api.pushover.net/1/messages.json", data=data)
            urllib.request.urlopen(req, timeout=10)
            sent = True
        except Exception as e:
            logging.warning(f"Pushover notification failed: {e}")

    if not sent:
        logging.info("No phone notification backend configured (see --configure-notify).")
    return sent


def configure_notify_interactive():
    NOTIFY_CONFIG_FILE.parent.mkdir(parents=True, exist_ok=True)
    print("Set up phone notifications. Leave blank to skip a field.\n")
    ntfy_topic = input("ntfy.sh topic name (install the ntfy app, pick a private topic name): ").strip()
    pushover_token = input("Pushover app token (optional): ").strip()
    pushover_user = input("Pushover user key (optional): ").strip()
    cfg = {
        "ntfy_topic": ntfy_topic,
        "pushover_app_token": pushover_token,
        "pushover_user_key": pushover_user,
    }
    NOTIFY_CONFIG_FILE.write_text(json.dumps(cfg, indent=2))
    print(f"\nSaved to {NOTIFY_CONFIG_FILE}")
    if ntfy_topic:
        send_phone_notification("Honeypot Defender", "Test notification -- setup complete.")
        print("Sent a test notification -- check your phone.")


# --------------------------------------------------------------------------
# Persistence: run automatically in the background after one setup
# --------------------------------------------------------------------------

def install_persistence():
    """Registers a Scheduled Task that runs this script, hidden, at every
    system startup and user logon, as SYSTEM with highest privileges --
    so it's always on after this one install, surviving reboots."""
    script_path = str(Path(__file__).resolve())
    pythonw = str(Path(sys.executable).with_name("pythonw.exe"))
    if not Path(pythonw).exists():
        pythonw = sys.executable  # fallback: visible console

    cmd = f'"{pythonw}" "{script_path}" --run'

    xml = f"""<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <Triggers>
    <BootTrigger><Enabled>true</Enabled></BootTrigger>
    <LogonTrigger><Enabled>true</Enabled></LogonTrigger>
  </Triggers>
  <Principals>
    <Principal id="Author">
      <UserId>S-1-5-18</UserId>
      <RunLevel>HighestAvailable</RunLevel>
    </Principal>
  </Principals>
  <Settings>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <StartWhenAvailable>true</StartWhenAvailable>
    <RestartOnFailure><Interval>PT1M</Interval><Count>3</Count></RestartOnFailure>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
  </Settings>
  <Actions Context="Author">
    <Exec>
      <Command>{pythonw}</Command>
      <Arguments>"{script_path}" --run</Arguments>
    </Exec>
  </Actions>
</Task>"""
    xml_path = Path(os.environ["TEMP"]) / "honeypot_task.xml"
    xml_path.write_text(xml, encoding="utf-16")

    result = subprocess.run(
        ["schtasks", "/Create", "/TN", TASK_NAME, "/XML", str(xml_path), "/F"],
        capture_output=True, text=True,
    )
    xml_path.unlink(missing_ok=True)

    if result.returncode == 0:
        print(f"Installed. '{TASK_NAME}' will now run automatically at every boot/logon, hidden.")
        subprocess.run(["schtasks", "/Run", "/TN", TASK_NAME], capture_output=True)
        print("Started now as well.")
    else:
        print("Failed to install scheduled task:")
        print(result.stdout, result.stderr)


def uninstall_persistence():
    result = subprocess.run(
        ["schtasks", "/Delete", "/TN", TASK_NAME, "/F"],
        capture_output=True, text=True,
    )
    if result.returncode == 0:
        print(f"Removed scheduled task '{TASK_NAME}'. It will no longer run at startup.")
    else:
        print("Could not remove task (it may not be installed):")
        print(result.stdout, result.stderr)


# --------------------------------------------------------------------------
# Setup / logging
# --------------------------------------------------------------------------

def setup_logging():
    LOG_FILE.parent.mkdir(parents=True, exist_ok=True)
    QUARANTINE_DIR.mkdir(parents=True, exist_ok=True)
    logging.basicConfig(
        filename=str(LOG_FILE),
        level=logging.INFO,
        format="%(asctime)s | %(levelname)s | %(message)s",
    )
    logging.getLogger().addHandler(logging.StreamHandler(sys.stdout))


def require_admin():
    if not ctypes.windll.shell32.IsUserAnAdmin():
        print("This must be run from an elevated (Administrator) terminal.")
        sys.exit(1)


def enable_privilege(name: str):
    """Running as Administrator is not enough on its own -- privileges like
    SeSecurityPrivilege exist on the admin token but are disabled by
    default and must be explicitly enabled before SACL calls will work."""
    h_token = win32security.OpenProcessToken(
        win32api.GetCurrentProcess(),
        win32con.TOKEN_ADJUST_PRIVILEGES | win32con.TOKEN_QUERY,
    )
    priv_id = win32security.LookupPrivilegeValue(None, name)
    win32security.AdjustTokenPrivileges(
        h_token, False, [(priv_id, win32con.SE_PRIVILEGE_ENABLED)]
    )


# --------------------------------------------------------------------------
# Step 1: plant decoys
# --------------------------------------------------------------------------

def plant_decoys():
    planted = []
    for location in DECOY_LOCATIONS:
        try:
            location.mkdir(parents=True, exist_ok=True)
        except Exception:
            continue
        for fname, content in DECOY_FILES.items():
            fpath = location / fname
            try:
                if not fpath.exists():
                    fpath.write_text(content, encoding="utf-8")
                planted.append(fpath)
                logging.info(f"Planted decoy: {fpath}")
            except Exception as e:
                logging.warning(f"Could not plant {fpath}: {e}")
    return planted


# --------------------------------------------------------------------------
# Step 2: enable object-access auditing on the decoys (SACL + audit policy)
# --------------------------------------------------------------------------

def enable_system_auditing():
    """Turn on 'Audit File System' success auditing system-wide."""
    subprocess.run(
        ["auditpol", "/set", "/subcategory:File System", "/success:enable", "/failure:enable"],
        check=False, capture_output=True,
    )


def add_read_audit_sacl(path: Path):
    """Add a SACL entry so that any successful READ of this file is logged."""
    everyone, _, _ = win32security.LookupAccountName("", "Everyone")

    sd = win32security.GetFileSecurity(str(path), win32security.SACL_SECURITY_INFORMATION)
    sacl = sd.GetSecurityDescriptorSacl() or win32security.ACL()

    sacl.AddAuditAccessAce(
        win32security.ACL_REVISION,
        ntsec.FILE_GENERIC_READ,
        everyone,
        1,  # success
        0,  # failure
    )
    sd.SetSecurityDescriptorSacl(1, sacl, 0)
    win32security.SetFileSecurity(str(path), win32security.SACL_SECURITY_INFORMATION, sd)


def instrument_decoys(paths):
    enable_privilege("SeSecurityPrivilege")
    enable_system_auditing()
    for p in paths:
        try:
            add_read_audit_sacl(p)
            logging.info(f"Auditing enabled for: {p}")
        except Exception as e:
            logging.warning(f"Could not set audit SACL on {p}: {e}")


# --------------------------------------------------------------------------
# Step 3: watch the Security event log for 4663 (object access) hits
# --------------------------------------------------------------------------

def watch_event_log(decoy_paths, on_hit):
    decoy_names = {str(p).lower() for p in decoy_paths}
    server = None
    log_type = "Security"
    hand = win32evtlog.OpenEventLog(server, log_type)
    flags = win32evtlog.EVENTLOG_FORWARDS_READ | win32evtlog.EVENTLOG_SEQUENTIAL_READ

    # Seek to the current end so we only see *new* events from here on.
    total = win32evtlog.GetNumberOfEventLogRecords(hand)
    seen = total

    logging.info("Monitoring Security event log for decoy access (Event ID 4663)...")
    while True:
        events = win32evtlog.ReadEventLog(hand, flags, 0)
        if events:
            for ev in events:
                if ev.EventID & 0xFFFF != 4663:
                    continue
                strings = ev.StringInserts or []
                # StringInserts layout for 4663 includes the object name and PID
                obj_name = next((s for s in strings if "\\" in s and "." in s), "")
                pid_str = next((s for s in strings if s.strip().lower().startswith("0x")), "")
                if obj_name.lower() in decoy_names:
                    try:
                        pid = int(pid_str, 16) if pid_str else None
                    except ValueError:
                        pid = None
                    on_hit(obj_name, pid)
        time.sleep(1.5)


# --------------------------------------------------------------------------
# Step 4: react -- freeze, kill, quarantine
# --------------------------------------------------------------------------

def alert_popup(message):
    if ALERT_SOUND:
        try:
            ctypes.windll.user32.MessageBeep(0xFFFFFFFF)
        except Exception:
            pass
    try:
        ctypes.windll.user32.MessageBoxW(0, message, "Honeypot Defender - THREAT DETECTED", 0x30)
    except Exception:
        pass


def quarantine_process(pid: int, trigger_file: str):
    try:
        proc = psutil.Process(pid)
    except psutil.NoSuchProcess:
        logging.warning(f"Process {pid} already gone before quarantine.")
        return

    exe_path = None
    try:
        exe_path = proc.exe()
        proc_name = proc.name()
    except Exception:
        proc_name = "unknown"

    logging.warning(
        f"ALERT: PID {pid} ({proc_name}) read decoy file '{trigger_file}'. Freezing..."
    )

    # Freeze immediately so it can't exfiltrate/react.
    try:
        proc.suspend()
    except Exception as e:
        logging.warning(f"Could not suspend PID {pid}: {e}")

    alert_popup(
        f"Process '{proc_name}' (PID {pid}) just read a decoy credential file:\n"
        f"{trigger_file}\n\nIt has been frozen and will now be terminated + quarantined."
    )
    send_phone_notification(
        "Password stealer caught!",
        f"'{proc_name}' (PID {pid}) touched {trigger_file} on {os.environ.get('COMPUTERNAME', 'your PC')}. "
        f"Frozen, killed, and quarantined.",
    )

    # Terminate.
    try:
        proc.kill()
        proc.wait(timeout=5)
    except Exception as e:
        logging.warning(f"Could not kill PID {pid}: {e}")

    # Quarantine the executable (move, don't permanently destroy, so it can
    # be inspected or submitted for analysis).
    if exe_path and os.path.exists(exe_path):
        try:
            dest = QUARANTINE_DIR / f"{proc_name}_{pid}_{int(time.time())}.quarantined"
            shutil.move(exe_path, dest)
            logging.warning(f"Quarantined executable -> {dest}")
        except Exception as e:
            logging.warning(f"Could not quarantine {exe_path}: {e}")


def on_hit(obj_name, pid):
    logging.warning(f"Decoy touched: {obj_name} by PID {pid}")
    if pid:
        quarantine_process(pid, obj_name)
    else:
        alert_popup(f"Decoy file touched but PID could not be resolved:\n{obj_name}")


# --------------------------------------------------------------------------
# Main
# --------------------------------------------------------------------------

def run_monitor():
    require_admin()
    setup_logging()
    logging.info("Honeypot Defender starting up.")

    decoys = plant_decoys()
    if not decoys:
        logging.error("No decoys could be planted. Exiting.")
        return

    instrument_decoys(decoys)

    try:
        watch_event_log(decoys, on_hit)
    except KeyboardInterrupt:
        logging.info("Shutting down.")


def main():
    parser = argparse.ArgumentParser(description="Honeypot Defender")
    parser.add_argument("--run", action="store_true", help="Run the monitor in the foreground (default).")
    parser.add_argument("--install", action="store_true", help="Set up decoys/auditing + make it run automatically forever (every boot/logon), hidden.")
    parser.add_argument("--uninstall", action="store_true", help="Remove the auto-start scheduled task.")
    parser.add_argument("--configure-notify", action="store_true", help="Interactively set up phone push notifications (ntfy.sh / Pushover).")
    args = parser.parse_args()

    if args.configure_notify:
        configure_notify_interactive()
    elif args.install:
        require_admin()
        setup_logging()
        decoys = plant_decoys()
        instrument_decoys(decoys)
        install_persistence()
    elif args.uninstall:
        require_admin()
        uninstall_persistence()
    else:
        run_monitor()


if __name__ == "__main__":
    main()
