# Honeypot Defender

A decoy-credential honeypot for Windows. It plants fake passwords/keys
in the spots password-stealing malware usually scans, then watches
Windows' own security audit log for anything that *reads* them. The
moment a decoy is touched, it freezes (suspends) the offending
process, kills it, and moves its executable into a quarantine folder.

This is the real technique behind tools like Canarytokens / honeyfiles
— not a generic antivirus. It only reacts to processes that actually
touch a planted decoy, so false positives should be rare, but it also
won't catch malware that never reads those specific files.

## Setup

```
pip install pywin32 psutil
```

All commands below must be run from an **Administrator** terminal
(required — it edits file audit settings and needs permission to kill
other processes).

### 1. Set up phone notifications (one time)

Install the free **ntfy** app on your phone (App Store / Play Store),
open it, and subscribe to a topic name you make up — something private
and hard to guess, e.g. `sonny-honeypot-8f3k2x` (anyone who knows your
topic name could see your alerts, so don't use something obvious).

Then run:

```
python honeypotdefender.py --configure-notify
```

...and paste in that same topic name when asked. It'll send a test
notification right away so you know it worked. (Pushover is supported
too if you'd rather use that — same command will ask for it.)

### 2. Install it to always run in the background

```
python honeypotdefender.py --install
```

This plants the decoys, turns on auditing, and registers a Windows
Scheduled Task that silently starts the monitor at every boot and
login from then on — no need to open a terminal again. It also starts
it immediately.

To check it's running: Task Scheduler → look for **HoneypotDefender**.

### 3. (Optional) run it manually / in the foreground

```
python honeypotdefender.py --run
```

Useful for testing — you'll see log lines printed live.

### To remove it later

```
python honeypotdefender.py --uninstall
```

This only removes the scheduled task; it doesn't delete the decoy
files or quarantine folder.

## What it plants

- `passwords.txt`
- `chrome_passwords_export.csv`
- `.env` (fake AWS keys, fake DB password)
- `crypto_wallet_seed.txt`

...dropped into Desktop, Documents, Downloads, and `%APPDATA%` — the
usual stealer targets. All values are fake/dummy.

## How detection works

1. `auditpol` turns on "Audit File System" success auditing.
2. A SACL is added to each decoy file so Windows logs **Event ID 4663**
   (object access) whenever something successfully reads it.
3. The script tails the Security event log for those specific events.
4. On a hit, it resolves the PID from the event, suspends it, pops an
   alert, kills it, and moves the offending `.exe` to
   `C:\ProgramData\HoneypotDefender\quarantine`.

Logs: `C:\ProgramData\HoneypotDefender\alerts.log`

## Phone notifications

When a decoy is touched you get, on top of the on-screen popup, a push
notification to your phone (via whichever of ntfy/Pushover you
configured) saying which process, which file, and which PC.

## Limitations (please read)

- **Reads only trigger via the audit log** — this needs Windows Event
  Log access and admin rights; it won't work on a locked-down/managed
  machine without local admin.
- If malware **copies** the whole folder instead of opening the decoy
  file directly, the read event still fires (the copy operation reads
  the source), so this case is covered.
- It is **not** a replacement for real antivirus/EDR — it has no
  signature or heuristic detection of its own. It only catches things
  that interact with the planted bait.
- Quarantine moves the `.exe`, it doesn't permanently delete it, so
  you can review or submit it to VirusTotal before wiping it for good.
- Keep the decoy content obviously fake (as shipped) — never put real
  credentials in a honeypot file.
