# Usage Guide

This guide covers the `pfs` CLI commands, configuration, scheduling, notifications, and troubleshooting.

For installation instructions, see [Installation](installation.md).
For extended backup types (RRD, ZFS, archives, etc.), see [Extended Backups](extended-backups.md).
The full online manual with recipes is at https://pfs.nx1xlab.dev/docs (or run `pfs docs`).

---

## Table of Contents

1. [Backup Operations](#1-backup-operations)
2. [Device Management](#2-device-management)
3. [SSH Key Authentication](#3-ssh-key-authentication)
4. [Configuration](#4-configuration)
5. [Scheduling](#5-scheduling)
6. [Notifications](#6-notifications)
7. [Self-Update](#7-self-update)
8. [Backup Storage](#8-backup-storage)
9. [Change Detection](#9-change-detection)
10. [Troubleshooting](#10-troubleshooting)
11. [CLI Reference](#11-cli-reference)

---

## 1. Backup Operations

### Run a Backup

```bash
# Back up all enabled devices
pfs backup run

# Back up a specific device
pfs backup run -d home-fw
```

When run without `--include` or `--all-extras`, an interactive selector lets you choose which backup types to include.

### Label and Pin a Backup (since 1.1.0)

Make a backup you can always go back to, for example before an upgrade:

```bash
pfs backup run -d home-fw --label "before 2.8 upgrade" --pin
```

- `--label` puts a short text on every file of the run. `--desc` is the old name and still works.
- `--pin` pins the run. Retention never deletes a pinned backup, and `pfs backup delete` refuses it.

Pin or unpin a run later, by a file name of the run or by its run number:

```bash
pfs backup pin "home-fw_2026-12-18_101500_#142_system.xml.gz" --label "known good"
pfs backup pin --run 142 -d home-fw
pfs backup unpin --run 142 -d home-fw
```

Pinning works on the whole run: the config and every extra of that run. `pfs backup list` shows the label and the word `pinned` in a Label column. `--json` has the fields `description` and `pinned`. A backup from before 0.3.0 has no run number, so only that one file is pinned.


### Compare with a Known-Good Baseline (since 1.1.0)

Mark a config backup you trust as the device's baseline. Each new backup is then compared with it, not only with the backup before it:

```bash
pfs backup baseline set --run 142 -d home-fw     # or: pfs backup baseline set FILENAME
pfs backup baseline show                          # every device: its baseline and the newest drift
pfs backup baseline diff -d home-fw               # full text diff: baseline vs. newest config
pfs backup baseline diff -d home-fw FILENAME      # baseline vs. another config backup
pfs backup baseline diff -d home-fw --format html -o drift.html   # a report file (since 1.1.0)
pfs backup baseline clear -d home-fw
```

- `set` uses the config backup of that run and pins the run, so retention keeps it. `pfs backup unpin` refuses the baseline run until you run `baseline clear`. `clear` keeps the pin.
- Each `pfs backup run` compares the new config with the baseline, section by section: interfaces, firewall (rules, NAT and aliases), users, system, packages, DHCP, VPN, routes and DNS (DNS Resolver and DNS Forwarder). The run prints "Same as the baseline" or "Changed since the baseline: ..." and `pfs backup info` shows "Since baseline". Other sections (for example certificates or traffic shaping) are not compared; `baseline diff` shows every line.
- Alert 1010 is sent when a section starts to differ that did not differ in the previous backup. While the drift stays, no new alert is sent. To accept a change, set a new baseline.
- `baseline diff` takes the same `--format`, `--output` and `--force` options as `pfs backup diff`. See [Compare Two Backups](#compare-two-backups).

### Extended Backups

```bash
# Config + all extra targets (RRD, packages, DHCP, certs, logs)
pfs backup run --all-extras

# Config + specific extras
pfs backup run --include rrd,pkg,certs

# Config only (skip all extras)
pfs backup run --config-only
```

See [Extended Backups](extended-backups.md) for details on each target type.

### ZFS Snapshots

```bash
# Incremental ZFS snapshot
pfs backup snapshot -d home-fw

# Force a full snapshot
pfs backup snapshot -d home-fw --full

# List ZFS snapshots on the device
pfs backup snapshot-list -d home-fw
```

### Filesystem Archives

```bash
# Archive default directories
pfs backup archive -d home-fw

# Archive specific directories
pfs backup archive -d home-fw --dirs /cf/conf,/usr/local/etc
```

### List Backups

```bash
pfs backup list
pfs backup list -d home-fw
pfs list                        # shortcut
pfs list -d home-fw
```

### Run History

`pfs backup list` shows the files that exist. A run that failed made no file, so it is not in that list. `pfs backup history` shows the runs of `pfs backup run` and `pfs schedule run-now`, scheduled or by hand, with their result:

```bash
pfs backup history                 # the newest 20 runs
pfs backup history -n 100          # the newest 100 runs
pfs backup history -d home-fw      # one device
pfs backup history --problems      # only runs that are not OK
pfs backup history --json          # for scripts
```

| Result | Meaning |
|--------|---------|
| `OK` | Every part of the run worked. |
| `Partial` | The config was saved, but an extra, the ZFS snapshot, the archive or the second copy failed. The Detail column names the part. |
| `Failed` | The run made no backup. The Detail column gives the error. |
| `No end` | The run started and wrote no end. It is still running, or it was stopped before the end: the PC shut down, or the task reached its time limit. |

Things to know:

- The history starts with pfSentinel 1.0.0. Older runs are not in it.
- A run that never started is not in the history. When the PC is off at the scheduled time, the missed run starts later (see [Windows and Linux](platforms.md)), and that later run is in the history with its real start time. If the PC stays off, nothing is recorded. The no-recent-backup check covers that case (see [Alerts](#alerts)).
- `pfs backup snapshot`, `pfs backup archive` and `pfs backup watch` are not recorded.
- The history is best effort. It never stops a backup: if the history file cannot be written (a full disk, a read-only folder), the backup still runs, and that run is missing from the history.
- The history is the file `run_history.jsonl` next to `config.json`. It keeps at least the newest 1000 runs. Error texts are cut to 300 characters, and tokens in them are removed.

### Verify Integrity

```bash
pfs backup verify home-fw_2026-04-30_020000_#001_initial.xml.gz
pfs backup verify                # every backup with status ?
pfs backup verify -d home-fw     # the same, one device only
```

Re-computes the SHA-256 checksum and compares it to the stored value. Then it decrypts and reads the file: a config backup must be valid XML, an archive must be a readable tar file.

The result is saved in the backup index. `pfs backup list` shows `OK` after a passed check and `?` after a failed one. The command exits with code 1 if any check fails.

### Compare Two Backups

```bash
pfs backup diff FILE_A FILE_B                                  # plain unified diff on the screen
pfs backup diff FILE_A FILE_B --format md                      # Markdown report on the screen
pfs backup diff FILE_A FILE_B --format html --output diff.html # HTML report in a file
```

Shows a unified diff of the XML configuration, from FILE_A to FILE_B.

`--format` (since 1.1.0) selects the output:

- `text` (default): the plain unified diff, as before.
- `md`: a Markdown report.
- `html`: an HTML report in one file. It has inline styles only, no scripts and no external resources.

A Markdown or HTML report has these parts:

1. A title with the device, both file names, their dates and run numbers.
2. A warning that the report may contain secrets from the config.
3. A summary table: each tracked section (interfaces, firewall, users, system, packages, DHCP, VPN, routes, DNS) is "Changed" or "Same".
4. What changed, where pfSentinel can tell: users, packages and interfaces added or removed, and the number of firewall rules.
5. The full unified diff, in a code block.

`--output PATH` (or `-o`) writes to a file instead of the screen. pfSentinel refuses to overwrite an existing file; add `--force` to overwrite it. On Linux and macOS the file is readable by the owner only (0600). On Windows pfSentinel gives the file an owner-only access list.

> **Secrets:** the diff shows the config lines as they are. It can contain password hashes, private keys and other secrets. pfSentinel does not redact them. Store and share a report with care.

Text from the config is treated as untrusted. The HTML report escapes every value. The Markdown report escapes values in the text and puts the diff in a code fence that is longer than any backtick run in the diff.

### Restore a Backup

```bash
pfs backup restore FILENAME --target ~/Desktop/config-restored.xml
```

Extracts the backup to a plain XML file. To restore to pfSense, upload via **Diagnostics > Backup & Restore** in the pfSense web UI. The [restore guide](restore.md) has every step, also for another PC, extras and ZFS.

### Search Backups

```bash
pfs backup search --changes firewall
pfs backup search --date 2026-04-30
pfs backup search -d home-fw --changes interfaces
```

### Watch for Changes

```bash
# Poll every 5 minutes (default), auto-backup on change
pfs backup watch -d home-fw

# Custom interval
pfs backup watch -d home-fw --interval 120
```

Press `Ctrl+C` to stop.

### Delete a Backup

```bash
pfs backup delete FILENAME --yes
```

A pinned backup is refused. Unpin it first: `pfs backup unpin FILENAME`.

### Backup Info

```bash
pfs backup info FILENAME
```

Shows metadata: timestamp, checksum, size, change categories, and verification status.

### Rebuild the Backup Index

Each device folder has a `backup_index.json`. It lists the backups and the last run number. If pfSentinel cannot read this file, every command that needs it stops with one error line, for example:

```
✗ Error: Backup index of device 'home-fw' cannot be read: ...\home-fw\backup_index.json (not valid JSON at line 12). pfSentinel did not change it. ...
```

pfSentinel never replaces an unreadable index with an empty one. Backups of that device stop until you fix it. `pfs backup check-recent` also sends an alert.

To rebuild the index from the backup files on disk:

1. Run `pfs backup reindex -d home-fw --dry-run` to see what would change. Nothing is written.
2. Run `pfs backup reindex -d home-fw`.
3. Run `pfs backup list -d home-fw` to check the result.

Without `-d`, the command does every configured device.

What `reindex` does:

- A readable index keeps all its records. Files that are on disk but not in the index are added.
- An unreadable index is moved aside to `backup_index.json.broken-<YYYYMMDD-HHMMSS>`. It is never deleted.
- The SHA-256 checksum and size of each added file are computed again.
- The last run number is set to at least the highest run number found, so the next run gets a new number.
- Backup files are only read. They are never changed, moved or deleted.
- It does not follow links, and it skips any path outside the device folder.

Added records have the status `?` (not verified) and the description "Recovered by pfs backup reindex". For a config backup, the connection method is "unknown". Run `pfs backup verify` to check every added file. A passed check changes the status to `OK`.

Each save of the index also keeps the previous version as `backup_index.json.bak`, in the same folder. The index is written to a temp file first and then replaces the old one in one step, so a crash cannot leave a half-written index.

---

## 2. Device Management

### Add a Device

```bash
pfs device add
```

Interactive wizard that prompts for:

| Field | Example | Notes |
|-------|---------|-------|
| Device ID | `home-fw` | Lowercase letters, numbers, hyphens |
| Label | `Home Firewall` | Human-readable name |
| Host | `192.168.1.1` | IP or hostname |
| Connection method | `SSH` | SSH (recommended), HTTPS, or HTTP |
| SSH port | `22` | Default 22 |
| Username | `admin` | pfSense admin user |
| Password | *(hidden)* | Stored in OS keyring |

### Trust the SSH Host Key

New SSH devices use strict host key checking: pfSentinel only connects to a pfSense box whose SSH key you have confirmed once. `pfs device add` asks at the end; to do it later, or again after reinstalling pfSense:

```bash
pfs device trust-key home-fw        # shows the SHA256 fingerprint and asks
pfs device trust-key home-fw --yes  # no prompt (check the fingerprint yourself)
```

Compare the fingerprint with the pfSense console (option 8, Shell): `ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub`. Trusted keys are stored in `~/.pfsentinel/known_hosts`, and for a trusted device they override any entry in `~/.ssh/known_hosts`. If the key later changes, backups stop with a "host key CHANGED" error instead of silently connecting: that is either a reinstall (re-run `trust-key`) or someone intercepting the connection.

Devices added with older versions keep permissive checking until you run `trust-key` once, which also switches them to strict.

### List Devices

```bash
pfs device list
```

### Test Connection

```bash
pfs device test              # test all devices
pfs device test -d home-fw   # test one device
```

### Edit a Device

```bash
pfs device edit home-fw
```

Allows changing the label, host, connection method, SSL verification, and SSH key.

### Remove a Device

```bash
pfs device remove home-fw --yes
```

Removes the device from config. Existing backup files are not deleted.

---

## 3. SSH Key Authentication

SSH key auth is more secure than passwords and avoids storing a password in the keyring.

### Setup

1. Generate a key pair (if you don't have one):

   ```bash
   ssh-keygen -t ed25519 -C "pfsentinel"
   ```

2. Copy the public key to pfSense:

   ```bash
   ssh-copy-id -i ~/.ssh/id_ed25519.pub admin@192.168.1.1
   ```

   Or in the pfSense web UI: **System > User Manager** > your user > **Authorized SSH Keys**, paste the public key.

3. When running `pfs device add`, enter the private key path when prompted:

   ```
   SSH private key path (optional): ~/.ssh/id_ed25519
   ```

   If the key has a passphrase, it will be stored in the OS keyring.

### Changing the Key on an Existing Device

```bash
pfs device edit home-fw
```

Follow the prompts to update the SSH key path.

---

## 4. Configuration

Config is stored at `~/.pfsentinel/config.json`. Passwords and tokens are stored in the OS keyring, never in the config file.

### View Config

```bash
pfs config show     # print config (passwords redacted)
pfs config path     # print the config file path
```

### Initialize Config

```bash
pfs config init     # create default config
```

### Validate Config

```bash
pfs config validate
```

### Change Backup Directory

```bash
pfs config set backup-dir /path/to/backups
```

### Extras for Scheduled Backups

```bash
pfs config set extras rrd,pkg,dhcp,aliases,certs
```

Scheduled backups save the config plus these extras. Valid names: `rrd`, `pkg`, `dhcp`, `aliases`, `certs` and `logs`, or `all`, or `none`. In a new config, scheduled backups save the config only. See [Scheduled Backups](extended-backups.md#scheduled-backups).

### Release Check

```bash
pfs config set update-check off
pfs config set update-check on
```

On (the default), the check task asks GitHub for a new release each time it runs: at start-up or sign-in, daily at 12:00, and at the daily digest time if the digest is on. It alerts you once per release. Off, pfSentinel contacts GitHub only when you run `pfs update check` or `pfs update install`. `pfs notify status` shows the setting. Every network connection pfSentinel makes is listed in [Privacy and network connections](privacy.md).

### Prometheus Metrics (since 1.1.0)

pfSentinel can write its metrics to a `.prom` file for the textfile collector of node_exporter (Linux) or windows_exporter (Windows). The exporter then serves them to Prometheus. pfSentinel adds no network port and no new dependency.

```bash
pfs config metrics enable /var/lib/node_exporter/textfile_collector/pfsentinel.prom
pfs config metrics status     # on or off, the file, when it was last written
pfs config metrics write      # write the file now
pfs config metrics write --stdout   # print the metrics, write nothing
pfs config metrics disable    # stop writing (the last file stays)
```

`enable` saves the path in `metrics.textfile_path` and writes the file once. The name must end in `.prom`: the collector reads only those files. Off (no path) is the default.

When a path is set, every backup run rewrites the file at its end. This covers manual and scheduled runs, failed runs included: every run that `pfs backup history` lists. pfSentinel writes a temp file in the same folder and then renames it over the `.prom` file. The collector never reads a half file. If the write fails, pfSentinel logs a warning and the backup goes on. The next run tries again.

The values come from the run history, so the file covers every device, not only the device that just ran. Every metric except `pfsentinel_info` has the label `device`:

| Metric | Type | Value |
|---|---|---|
| `pfsentinel_info{version}` | gauge | Always 1. The label is the pfSentinel version. |
| `pfsentinel_last_run_timestamp_seconds` | gauge | Unix time when the last finished run ended. |
| `pfsentinel_last_run_success` | gauge | 1 if the last finished run had result `ok`. 0 for `partial` and `failed`. |
| `pfsentinel_last_success_timestamp_seconds` | gauge | Unix time when the last run with result `ok` ended. Missing if no run was `ok`. |
| `pfsentinel_last_run_duration_seconds` | gauge | How long the last finished run took. |
| `pfsentinel_last_run_size_bytes` | gauge | Total size of the files that the last finished run saved. |
| `pfsentinel_last_run_files` | gauge | Number of files that the last finished run saved. |
| `pfsentinel_runs_total{result}` | counter | Runs in the run history with result `ok`, `partial` or `failed`. |
| `pfsentinel_backups` | gauge | Backup files in the backup index of the device. Missing if the index cannot be read. |

Things to know:

- A `partial` run saved the config, but another part failed (see [Run History](#run-history)). It counts as 0 in `pfsentinel_last_run_success`. Use `pfsentinel_runs_total{result="partial"}` to tell it apart from a failed run.
- A run that has not ended (still going, or stopped by a shutdown) is not the "last run".
- The run history keeps the newest 1000 to 1500 runs, so `pfsentinel_runs_total` can drop. Prometheus handles that as a counter reset in `rate()` and `increase()`.
- node_exporter adds `node_textfile_mtime_seconds` for each file. Use it to see when pfSentinel last wrote the file.

Example alert rule (no successful backup for 2 days):

```yaml
- alert: PfSentinelNoRecentBackup
  expr: time() - pfsentinel_last_success_timestamp_seconds > 2 * 86400
```

**Linux.** node_exporter reads the folder given by `--collector.textfile.directory`. `/var/lib/node_exporter/textfile_collector` is a common choice, but your distribution can use another folder. pfSentinel runs as your user (also from the systemd user timer), so your user must be able to write to the folder. For example, run `sudo setfacl -m u:$USER:rwx /var/lib/node_exporter/textfile_collector`. Or point node_exporter at a folder that you own. pfSentinel makes the file readable for all users (mode 0644), so the exporter user can read it.

**Windows.** windows_exporter also has a textfile collector. Its folder is often `C:\Program Files\windows_exporter\textfile_inputs`. Usually only an administrator can write to that folder. Give your user write access to it, or set the exporter's textfile folder to one that you own. We did not test pfSentinel with windows_exporter.

### Key Config Fields

```json
{
  "devices": [...],
  "backup_policy": {
    "backup_root": "~/Documents/pfSentinel",
    "max_backups_per_device": 30,
    "compress": true,
    "validate_after_backup": true,
    "keep_days": 30,
    "extras": {
      "rrd": false,
      "package_configs": false,
      "dhcp_leases": false,
      "certificates": false,
      "logs": false
    },
    "max_backups_per_type": {
      "config": 30, "rrd": 10, "pkg": 10,
      "dhcp": 10, "certs": 10, "logs": 7,
      "zfs": 5, "archive": 5
    }
  },
  "schedule": { "enabled": false, "daily_time": "02:00" },
  "notifications": { "telegram_enabled": false, "slack_enabled": false },
  "metrics": { "textfile_path": null }
}
```

---

## 5. Scheduling

### Enable Scheduled Backups

```bash
pfs schedule enable --daily-time 02:00
```

`pfs schedule enable` hands the schedule to your operating system, so backups keep running after the command exits and after reboots.

**Windows:** registers the daily (and weekly) backup task in Task Scheduler. Run it in a normal PowerShell: it creates `pfSentinel-DailyBackup` and `pfSentinel-WeeklyBackup` in the Task Scheduler root and needs no administrator. In an Administrator PowerShell it creates them in the `pfSentinel` folder (`pfSentinel\DailyBackup`) instead. A normal run removes the `pfSentinel\` folder tasks. A run as administrator does not remove the root tasks; it names them and gives the `schtasks /Delete` command. So pick one kind of shell and keep it. Tasks run while you are signed in (a locked screen counts). A run missed while you were signed out or the machine was off starts at your next sign-in. [Windows and Linux](platforms.md) has a table for a PC that is off, asleep or signed out.

It also registers the check task (`pfSentinel-BackupCheck`, or `pfSentinel\BackupCheck` as administrator), which runs `pfs backup check-recent` 5 minutes after each sign-in and daily at 12:00 (see [No recent backup](#no-recent-backup)), and the Windows Event Log source `pfSentinel`.

To check a task, use `schtasks` (on some PCs `Get-ScheduledTask` fails with "The system cannot find the file specified"):

```powershell
schtasks /Query /TN "pfSentinel-DailyBackup" /V /FO LIST     # normal shell
schtasks /Query /TN "pfSentinel\DailyBackup" /V /FO LIST     # administrator
```

**Linux:** installs systemd user timers (`pfsentinel-daily.timer`, `pfsentinel-weekly.timer`, and `pfsentinel-check.timer` for the no-recent-backup check). A run missed while the machine was off starts at the next boot. By default, user timers only fire while you are logged in. To back up while logged out (servers, headless boxes), enable lingering once:

```bash
loginctl enable-linger $USER
```

Logs: `journalctl --user -u pfsentinel-backup.service`

**No systemd (WSL without systemd, containers, macOS):** falls back to cron. pfSentinel adds its own tagged lines to your crontab and leaves the rest alone. Logs go to `~/.pfsentinel/logs/scheduled.log`.

**Credentials and unattended runs:** on a Linux desktop, passwords live in your desktop keyring (GNOME Keyring or KWallet), which stays locked until you log in. A backup that runs before login cannot read them. On headless systems pfSentinel uses its encrypted file store, which works unattended.

To run the scheduler only inside the current process instead (for example inside a container whose main process is pfSentinel), pass `--no-task-scheduler`.

### Disable

```bash
pfs schedule disable
```

### Check Status

```bash
pfs schedule status
```

---

## 6. Notifications

### Telegram

1. Create a bot via [@BotFather](https://t.me/BotFather) on Telegram and get the bot token.
2. Start a conversation with your bot (send any message).
3. Run the setup wizard:

   ```bash
   pfs notify telegram setup
   ```

   This auto-detects your Chat ID and stores the token in the OS keyring.

4. Test:

   ```bash
   pfs notify test
   ```

### Slack

1. Create a Slack app at [api.slack.com/apps](https://api.slack.com/apps).
2. Enable **Incoming Webhooks** and add one to your channel.
3. Run the setup:

   ```bash
   pfs notify slack setup
   ```

4. Test:

   ```bash
   pfs notify test
   ```

Since 1.1.0, Slack alerts use Block Kit: a header with the title, a row of fields (level, device, kind, event ID), the message, and a footer with the pfSentinel version and the time. A plain `text` copy of the alert goes with it, so the notification on your phone still shows the text.

### Discord

1. In Discord, open **Server Settings**, then **Integrations**, then **Webhooks**.
2. Select **New Webhook**, pick the channel, and select **Copy Webhook URL**.
3. Run the setup and paste the URL:

   ```bash
   pfs notify discord setup
   ```

4. Test:

   ```bash
   pfs notify discord test
   ```

The URL must be `https://discord.com/api/webhooks/...` (or `discordapp.com`, `ptb.discord.com`, `canary.discord.com`). pfSentinel refuses any other host, so a typo cannot send your alerts to someone else. Each alert is one embed, colored by level: red for an error, yellow for a warning and green for information. Mentions are off, so an alert never pings `@everyone`.

### Generic webhook

The generic webhook sends every alert as a JSON POST to one URL. Use it for a chat tool, a ticket system, or your own script.

```bash
pfs notify webhook setup                          # no auth header
pfs notify webhook setup --header Authorization   # also asks for the header value
pfs notify webhook test
```

- The URL must use `https://`. Plain `http://` works only for a host on your local network: a private IP address, `localhost`, `*.home.arpa` or `*.local`. Setup asks you to allow it. pfSentinel refuses plain http to any other host.
- `--header NAME` sends one extra header with each request, for example `Authorization: Bearer ...` or `X-Api-Key: ...`. Setup asks for the value and does not show it.
- pfSentinel sends each alert once. It waits at most 10 seconds and does not follow redirects. A redirect counts as a failure.

The payload is described in [alerts.md](alerts.md#generic-webhook-payload).

### Other commands for Discord and the webhook

| Command | What it does |
|---|---|
| `pfs notify discord enable` / `pfs notify webhook enable` | Turn the channel on again after setup |
| `pfs notify discord disable` / `pfs notify webhook disable` | Turn the channel off. The URL stays stored |
| `pfs notify discord status` / `pfs notify webhook status` | Show if it is set up and turned on. Never shows the URL or the header value |
| `pfs notify discord test` / `pfs notify webhook test` | Send a test message to this channel only |

The Discord URL, the webhook URL and the header value are secrets. They go to the OS keystore (or the encrypted file store on a headless system), never to `config.json`. Error messages and logs never show them.

### Windows Event Log (syslog on Linux)

```bash
pfs notify eventlog enable
```

Writes every alert to the Application log with source `pfSentinel` (Linux: syslog/journald, tag `pfsentinel`). On Windows, registering the source needs an Administrator PowerShell once; `pfs schedule enable` does that too. Each kind of alert has a fixed event ID, so you can filter or forward them:

| Event ID | Level | Alert |
|----------|-------|-------|
| 1000 | Information | Backup OK (only with `notify_on_success`) |
| 1001 | Error | Backup failed |
| 1002 | Warning | Risky change |
| 1003 | Error | No recent backup, or the backup index cannot be read |
| 1004 | Error | Restore check failed |
| 1005 | Error | Second copy failed |
| 1006 | Information | A new pfSentinel release is out (once per release; turn off with `pfs config set update-check off`) |
| 1008 | Warning | Backup partly failed: the config was saved, but an extra, the ZFS snapshot or the archive failed |
| 1009 | Warning | The backup folder cannot be locked (some SMB and NFS shares), so two runs at once can lose index records. At most once in 7 days per device |
| 1010 | Warning | A config section differs from the baseline (`pfs backup baseline`) and did not differ in the previous backup. One alert per new drift, not one every day |
| 1011 | Information | pfSense was updated: the release (read from `/etc/version`, SSH only) or the config format version differs from the previous backup. One alert per change |

### Alerts

Every alert goes to every enabled channel (Slack, Telegram, Discord, the generic webhook, email, Windows toast, Event Log). If one channel fails, the others still get the alert. `notify_on_failure` turns all of them on or off; `notify_on_success` controls only the "backup OK" message.

**Backup OK.** With `notify_on_success` on and the daily digest off, each run sends one message for all of its files. For example:

```text
pfSentinel - 6 Backups Complete
Device: Home firewall (home-fw)
Host: pfsense.home.arpa
pfSense: 2.8.1-RELEASE
Run: #11 at 2026-11-22 03:00
Files: 6, 4.3 MB in total, encrypted
- config: 289.1 KB, changes: minor
- rrd: 3.0 MB
- pkg: 10.1 KB
- dhcp: 0.5 KB
- aliases: 458.7 KB
- certs: 519.0 KB
pfSentinel: 1.0.0
```

Before 1.0.0 this message named only the config file, even when the run also saved extras. The host name and the pfSense version come from the config backup. A line is left out when its value is unknown.

**Risky change.** After each config backup, pfSentinel compares the config with the previous one and sends one alert per security-relevant change:

- a sharp drop in firewall rules, port forwards, users, certificates, CAs or interfaces: 20% or more and at least two items, or down to zero

- a new admin user, a user or group that gained admin rights, or a changed admin user (for example a new password)
- a changed GUI authentication server (for example a switch to RADIUS)
- a new or changed WAN pass rule, or a new or changed port forward
- SSH login with a password alone turned on
- the anti-lockout rule turned on or off
- a changed web GUI protocol, port or certificate

Alerts name the setting, user or rule only; never a password hash, key or other secret. The changes are also stored with the backup (`pfs backup info FILE`).

**Restore check.** After each config backup, pfSentinel checks that config.xml parses and has users, an admin user, interfaces and a firewall filter section, and counts the CAs and certificates. A failed check is an alert; the backup is still kept. Run it on any backup with `pfs backup check [FILE]`.

<a id="no-recent-backup"></a>**No recent backup.** `pfs backup check-recent` alerts when a device has had no successful backup for `notifications.stale_after_days` days (default 3). A PC that is off, or a schedule that stopped running, gives no error on its own; this check catches it. `pfs schedule enable` runs it at sign-in and daily. If the backup index of a device cannot be read, the check sends the same alert kind (event 1003) with the title "Backup index of DEVICE cannot be read". See [Rebuild the Backup Index](#rebuild-the-backup-index).

### Check Status

```bash
pfs notify status
```

---

## 7. Self-Update

```bash
pfs update check              # is there a newer release?
pfs update install            # install it
pfs update install --pre      # also accept a release candidate
pfs update revert             # go back to the version before the last update
```

`pfs update install` works by install kind:

| Install | What `pfs update install` does |
|---------|--------------------------------|
| Binary (`pfs.exe`, `pfs`) | Downloads the new binary from GitHub Releases. It replaces the old one only after the SHA-256 matches the release checksums and the signed build attestation verifies. |
| pipx | Runs `pipx upgrade pfsentinel`. |
| pip | Runs `pip install --upgrade pfsentinel`. |
| winget (planned from 1.0.0) | Changes nothing, and tells you to run `winget upgrade NX1X.pfSentinel`. winget records the version it installed, so pfSentinel does not replace that file itself. A new release can take a few days to reach winget, and winget has no release candidates. |

Before `winget uninstall NX1X.pfSentinel`, run `pfs schedule disable`. If you do not, the scheduled tasks stay and point at a file that is gone.

---

## 8. Backup Storage

### Directory Layout

Since 0.3.0, each backup run has one folder. The config and every extra of that run are in it:

```
~/Documents/pfSentinel/
└── home-fw/
    ├── backup_index.json
    ├── backup_index.json.bak                    # the previous version
    ├── zfs_snapshots.json
    └── 2026/11/20/
        ├── 020000_#141/                         # run 141
        │   ├── home-fw_2026-11-20_020000_#141_minor.xml.gz
        │   ├── home-fw_2026-11-20_020000_#141_rrd.tar.gz
        │   └── home-fw_2026-11-20_020000_#141_dhcp.txt.gz
        └── 085016_#142/                         # run 142
            └── home-fw_2026-11-20_085016_#142_firewall.xml.gz
```

The folder name is `<HHMMSS>_#<run number>`. The run number counts the device's runs and never resets, so "run #142" names one run.

Backups made before 0.3.0 keep their old paths: config files in `<device>/YYYY/MM/DD/`, and each extra in `<device>/<type>/YYYY/MM/DD/`. `backup list`, `verify`, `diff`, `restore` and retention still work on them. New run numbers continue after the old runs.

### Filename Format

```
{device-id}_{YYYY-MM-DD}_{HHMMSS}_#{RUN}_{changes}.{ext}
```

Example:

```
home-fw_2026-11-20_085016_#142_interfaces+system.xml.gz
```

| Component | Meaning |
|-----------|---------|
| `home-fw` | Device ID |
| `2026-11-20` | Backup date |
| `085016` | Backup time (24h) |
| `#142` | Run number (before 0.3.0: daily sequence number) |
| `interfaces+system` | Changed config sections |
| `.xml.gz` | Compressed XML config |

### Retention

Retention is enforced automatically after each backup. Configurable per backup type via `max_backups_per_type` and globally via `keep_days` in the config file.

**Pinned backups (since 1.1.0)** are never deleted by retention. They do not count toward `max_backups_per_type` and do not expire with `keep_days`. See [Label and Pin a Backup](#label-and-pin-a-backup-since-110).

**Long-term retention (since 0.3.0).** Besides those limits, pfSentinel keeps the newest config backup of every week for 12 weeks (about 3 months) and of every month for 12 months. These keepers do not count toward `max_backups_per_type` and do not expire with `keep_days`. Settings in `backup_policy.long_term`:

```json
{
  "long_term": {
    "enabled": true,
    "weekly_weeks": 12,
    "monthly_months": 12,
    "types": ["config"]
  }
}
```

With daily backups and the defaults (30 per type, `keep_days` 30), this keeps about 48 config backups: the last 30 days, 8 weekly and 10 monthly ones. Only `config` is listed by default; the extras of an old run are removed by their own limits, and its folder keeps the config.

### Second Copy

Keep a second copy of the encrypted backups on a target you run yourself. Turn on encryption first: only encrypted files leave the PC.

```bash
pfs copy setup     # folder or SFTP
pfs copy now       # copy the existing encrypted backups
pfs copy status
pfs copy disable   # copies already made stay on the target
```

- **folder:** a local path, for example a network share or a folder that the Nextcloud desktop client syncs.
- **sftp:** an SSH server with key login. Setup shows the server's host key fingerprint, and pfSentinel then refuses any other key, as it does for pfSense.

After each backup run, pfSentinel copies every encrypted backup that the target does not have yet, into the same `<device>/YYYY/MM/DD/<run>/` folders. A failed copy never fails the backup: it is an alert (event ID 1005), and the next run copies what is missing. On the target, day folders older than `keep_days` (default 90) are removed. Backups from before 0.3.0 are not copied.

---

## 9. Change Detection

Each backup is compared to the previous one. pfSentinel parses the XML and diffs each major section, and puts the changed sections in the file name. Every run saves a config backup, also when nothing changed (then the label is `minor`). Only `pfs backup watch` waits for a change before it backs up.

| Category | Triggered When |
|----------|---------------|
| `initial` | First backup for this device |
| `interfaces` | WAN/LAN/OPT interface changes |
| `firewall` | Firewall rules, NAT or aliases changed |
| `system` | Hostname, DNS, system settings |
| `users` | User accounts changed |
| `packages` | Installed packages changed |
| `dhcp` | DHCP configuration changed |
| `vpn` | OpenVPN / IPsec configuration |
| `routes` | Static routes changed |
| `dns` | DNS Resolver or DNS Forwarder changed (for example a host override) |
| `minor` | No change in the tracked sections (or a change outside them) |

Multiple categories are joined with `+` in the filename. All categories are stored in `backup_index.json`.

---

## 10. Troubleshooting

**Windows: scheduled task fails with `0x80070002`.** The task points at a pfs executable that is no longer there (moved, uninstalled, or registered by an older pfSentinel version). Re-run `pfs schedule enable` from an Administrator PowerShell to re-register it against the current executable, then check `pfs schedule status`.


### Backup index cannot be read

The error names the device, the file and a short reason. pfSentinel did not change the file. Common reasons:

- "Permission denied": another program holds the file, or its permissions changed. On Windows, check that no sync tool or virus scanner locks the backup folder.
- "not valid JSON": the file is damaged, for example after a disk error.

If the file has a permission problem, fix the permission and run the command again. If the file is damaged, run `pfs backup reindex -d DEVICE`. See [Rebuild the Backup Index](#rebuild-the-backup-index).

### SSH connection refused

Verify SSH is enabled on pfSense: **System > Advanced > Admin Access > Enable Secure Shell**.

Check host and port: `pfs device list`, then `pfs device test -d home-fw`.

### SSL certificate errors (HTTPS)

pfSense uses a self-signed certificate by default. Set `verify_ssl` to `false` for the device:

```bash
pfs device edit home-fw
```

SSH is recommended over HTTPS to avoid this entirely.

### Keyring errors on WSL / headless Linux

If you see `keyring.errors.NoKeyringError`, the `keyrings.alt` package provides a file-based fallback. pfSentinel detects this automatically. If it still fails:

```bash
export PYTHON_KEYRING_BACKEND=keyrings.alt.file.PlaintextKeyring
pfs device add
```

Secure the file: `chmod 600 ~/.local/share/python_keyring/keyring_pass.cfg`

### See what a past run did

Run `pfs backup history`. It lists every run with its result and, for a failed run, the error. See [Run History](#run-history).

### Enable debug logging

pfSentinel writes its log to the console (stderr), not to a file. To see more detail:

1. Open `config.json` (`pfs config path` shows where it is).
2. Set `"log_level": "DEBUG"`.
3. Run the command again, and save the output to a file:

   ```bash
   pfs backup run --non-interactive 2>&1 | tee pfs-debug.log        # Linux
   cmd /c "pfs backup run --non-interactive > pfs-debug.log 2>&1"   # Windows
   ```

4. Set `"log_level"` back to `"INFO"`.

Tokens and webhook addresses are removed from the log lines. Still read the file before you share it: it names your hosts and paths.

---

## 11. CLI Reference

### Global Options

| Flag | Description |
|------|-------------|
| `--version` | Show version and exit |
| `--help` | Show help |

### `pfs backup`

| Command | Description |
|---------|-------------|
| `backup run` | Backup all devices |
| `backup run -d ID` | Backup one device |
| `backup run --all-extras` | Include all extended targets |
| `backup run --include rrd,pkg,...` | Include specific extras |
| `backup run --config-only` | Config only, skip extras |
| `backup run --non-interactive` | Never prompt; use the backup policy from config (what scheduled runs use) |
| `backup run --label TEXT --pin` | Label the run and pin it (retention keeps it) |
| `backup list` | List all backups |
| `backup list -d ID` | List backups for one device |
| `backup history [-d ID] [-n N] [--problems]` | Show past runs with their result, failed runs included |
| `backup verify FILENAME` | Verify one file and save the result |
| `backup verify [-d ID]` | Verify every backup with status `?` |
| `backup diff FILE_A FILE_B` | Diff two backup configs |
| `backup diff FILE_A FILE_B --format text\|md\|html` | Plain diff (default), Markdown report or HTML report |
| `backup diff ... --output PATH [--force]` | Write to a file (owner-only); `--force` overwrites |
| `backup restore FILE --target PATH` | Extract backup to file |
| `backup delete FILE --yes` | Delete a backup |
| `backup pin FILE` or `backup pin --run N -d ID` | Pin a run: retention never deletes it |
| `backup unpin FILE` or `backup unpin --run N -d ID` | Unpin a run |
| `backup baseline set FILE` or `--run N -d ID` | Mark a run's config as the known-good baseline (pins it) |
| `backup baseline show [-d ID]` | Show the baseline and the newest drift |
| `backup baseline diff -d ID [FILE]` | Text diff: baseline vs. the newest (or given) config |
| `backup baseline diff -d ID [FILE] --format md\|html [--output PATH] [--force]` | Baseline diff as a Markdown or HTML report, or to a file |
| `backup baseline clear -d ID` | Remove the baseline (the run stays pinned) |
| `backup info FILE` | Show backup metadata |
| `backup search --changes TYPE` | Search by change category |
| `backup search --date YYYY-MM-DD` | Search by date |
| `backup watch -d ID` | Auto-backup on change |
| `backup snapshot -d ID` | ZFS incremental snapshot |
| `backup snapshot -d ID --full` | ZFS full snapshot |
| `backup snapshot-list -d ID` | List ZFS snapshots |
| `backup archive -d ID` | Filesystem tar archive |
| `backup check [FILE]` | Restore check of a config backup (default: the latest) |
| `backup check-recent` | Alert when a device has no recent backup |
| `backup reindex [-d ID] [--dry-run]` | Rebuild the backup index from the files on disk |
| `backup decrypt FILE` | Decrypt one `.enc` file (`--recovery-key`, `--passphrase`) |

### `pfs device`

| Command | Description |
|---------|-------------|
| `device add` | Interactive device setup |
| `device list` | List all devices |
| `device test` | Test all connections |
| `device test -d ID` | Test one connection |
| `device edit ID` | Edit device settings |
| `device trust-key ID` | Trust (or re-trust) the device's SSH host key |
| `device remove ID --yes` | Remove a device |

### `pfs config`

| Command | Description |
|---------|-------------|
| `config show` | Print config (redacted) |
| `config init` | Create default config |
| `config validate` | Validate config file |
| `config path` | Print config file path |
| `config set backup-dir PATH` | Change backup directory |
| `config set extras LIST` | Extras for scheduled backups (`rrd,pkg,...`, `all` or `none`) |
| `config set update-check on\|off` | Turn the release check of the check task on or off |
| `config metrics enable PATH` | Write Prometheus metrics to a `.prom` file after every backup run, and once now |
| `config metrics disable` | Stop writing the metrics file (the last file stays) |
| `config metrics write [--stdout]` | Write the metrics file now, or print the metrics |
| `config metrics status` | Show whether metrics are on, the file, and when it was last written |

### `pfs schedule`

| Command | Description |
|---------|-------------|
| `schedule enable --daily-time HH:MM` | Enable daily backups |
| `schedule disable` | Disable scheduled backups |
| `schedule status` | Show schedule status |

### `pfs notify`

| Command | Description |
|---------|-------------|
| `notify telegram setup` | Configure Telegram bot |
| `notify slack setup` | Configure Slack webhook |
| `notify discord setup` | Configure a Discord webhook |
| `notify discord enable\|disable\|status\|test` | Turn Discord on or off, show it, send a test |
| `notify webhook setup [--header NAME]` | Configure the generic JSON webhook, with an optional auth header |
| `notify webhook enable\|disable\|status\|test` | Turn the webhook on or off, show it, send a test |
| `notify eventlog enable` | Write alerts to the Windows Event Log (syslog on Linux) |
| `notify test` | Send test notification |
| `notify status` | Show notification status |

### `pfs copy`

| Command | Description |
|---------|-------------|
| `copy setup` | Set up the second copy target (folder or SFTP) |
| `copy now [-d ID]` | Copy every encrypted backup the target does not have yet |
| `copy status` | Show the target |
| `copy disable` | Stop copying |

### `pfs encryption`

| Command | Description |
|---------|-------------|
| `encryption setup` | Turn on encryption at rest (keystore or passphrase) |
| `encryption status` | Mode, key ID, encrypted and plain backup counts |
| `encryption recovery-key` | Show the recovery key again (keystore mode) |
| `encryption encrypt-existing [--wipe]` | Encrypt older plain backups |
| `encryption disable` | Write new backups plain again |

### `pfs update`

| Command | Description |
|---------|-------------|
| `update check [--pre]` | Check for a newer release |
| `update install [--pre] [--yes]` | Install the newest release (a winget install is updated with `winget upgrade NX1X.pfSentinel`) |
| `update revert` | Go back to the version before the last update |

### Top-Level Commands

| Command | Description |
|---------|-------------|
| `pfs setup` | First-time setup wizard |
| `pfs status` | Overview of devices and backups |
| `pfs list` | Shortcut for `backup list` |
| `pfs docs` | Open the online manual (`--no-browser` to only print the link) |
