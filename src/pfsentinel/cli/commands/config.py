"""CLI commands for configuration management."""

from __future__ import annotations

import json
from pathlib import Path

import typer
from rich.panel import Panel
from rich.syntax import Syntax

from pfsentinel.cli.formatters import console, print_error, print_info, print_success
from pfsentinel.models.config import AppConfig

app = typer.Typer(help="Configuration management", no_args_is_help=True)


@app.command("show")
def config_show() -> None:
    """Show current configuration (passwords hidden)."""
    config = AppConfig.load()
    config_path = AppConfig.config_path()

    # Build safe display dict (no passwords)
    data = json.loads(config.model_dump_json())

    # Show resolved backup_root (with default if not explicitly set)
    if "backup_policy" in data:
        data["backup_policy"]["backup_root"] = str(config.backup_policy.resolved_root)
        if config.backup_policy.backup_root is None:
            data["backup_policy"]["backup_root"] += "  (default - not yet configured)"

    json_str = json.dumps(data, indent=2)
    syntax = Syntax(json_str, "json", theme="monokai", line_numbers=False)
    console.print(Panel(syntax, title=f"Config: {config_path}", border_style="cyan"))


@app.command("init")
def config_init(
    force: bool = typer.Option(False, "--force", help="Overwrite existing config"),
) -> None:
    """Create a default configuration file."""
    config_path = AppConfig.config_path()

    if config_path.exists() and not force:
        print_info(f"Config already exists at {config_path}")
        print_info("Use --force to overwrite")
        return

    config = AppConfig()

    default_root = config.backup_policy.resolved_root
    console.print(f"[dim]Default backup location: {default_root}[/]")
    raw = typer.prompt("Where should backups be saved?", default=str(default_root))
    config.backup_policy.backup_root = Path(raw).expanduser().resolve()

    config.save()
    print_success(f"Config created at {config_path}")
    print_info(f"Backup location: {config.backup_policy.backup_root}")
    print_info("Next step: pfs device add")


@app.command("validate")
def config_validate() -> None:
    """Validate configuration and check credential availability."""
    from pfsentinel.services.credentials import CredentialService

    config_path = AppConfig.config_path()
    if not config_path.exists():
        print_error(f"Config file not found at {config_path}")
        print_info("Run: pfs config init")
        raise typer.Exit(1)

    try:
        config = AppConfig.load()
        print_success("Config file is valid")
    except Exception as e:
        print_error(f"Config file is invalid: {e}")
        raise typer.Exit(1)

    if not config.devices:
        print_info("No devices configured")
        return

    creds = CredentialService()
    missing_password = False
    missing_key = False
    for device in config.devices:
        # A configured key is checked first: a stored password does not make a
        # missing key file work. A device with a key needs no password (SSH
        # only, no HTTPS fallback).
        if device.ssh_key_path is not None:
            if device.ssh_key_path.expanduser().is_file():
                status = "[green]✓ SSH key[/]"
            else:
                status = f"[red]✗ SSH key file not found: {device.ssh_key_path}[/]"
                missing_key = True
        elif creds.has_password(device.id):
            status = "[green]✓[/]"
        else:
            status = "[red]✗ missing password[/]"
            missing_password = True
        console.print(f"  Device [cyan]{device.id}[/]: {status}")

    if missing_password:
        print_info("Run: pfs device add  (or device edit) to set passwords")
    if missing_key:
        print_info("Run: pfs device edit  to fix the SSH key path")


@app.command("set")
def config_set(
    key: str = typer.Argument(..., help="Setting key: backup-dir, extras or update-check"),
    value: str = typer.Argument(..., help="New value"),
) -> None:
    """Change a configuration setting.

    Supported keys:
      backup-dir   Path where backups are saved
      extras       What scheduled backups save in addition to the config:
                   a comma list of rrd, pkg, dhcp, aliases, certs, logs;
                   or all; or none. Example: pfs config set extras rrd,pkg,certs
      update-check on or off. On (the default): each time the check task
                   runs (at start-up or sign-in, at 12:00, and at the digest
                   time), it asks GitHub for a new release. It alerts once per
                   release. Off: pfSentinel contacts GitHub only when you
                   run pfs update check or pfs update install.
    """
    config = AppConfig.load()

    if key == "extras":
        _set_extras(config, value)
        return

    if key == "update-check":
        _set_update_check(config, value)
        return

    if key == "backup-dir":
        new_path = Path(value).expanduser().resolve()
        old_path = config.backup_policy.backup_root or config.backup_policy.resolved_root
        config.backup_policy.backup_root = new_path
        config.save()
        print_success(f"Backup directory changed: {old_path} → {new_path}")
        if not new_path.exists():
            print_info("Directory will be created on next backup run")
    else:
        print_error(f"Unknown setting '{key}'. Supported: backup-dir, extras, update-check")
        raise typer.Exit(1)


_ON = {"on", "true", "yes", "1"}
_OFF = {"off", "false", "no", "0"}


def _set_update_check(config: AppConfig, value: str) -> None:
    """Turn the release check of the check task on or off."""
    choice = value.strip().lower()
    if choice not in _ON | _OFF:
        print_error(f"Unknown value {value!r} for update-check. Use on or off.")
        raise typer.Exit(1)
    config.notifications.update_alerts = choice in _ON
    config.save()
    if config.notifications.update_alerts:
        print_success("Release check: on")
        print_info(
            "The check task asks GitHub for a new release each time it runs, and alerts once per release."
        )
    else:
        print_success("Release check: off")
        print_info(
            "pfSentinel contacts GitHub only when you run pfs update check or pfs update install."
        )


def _set_extras(config: AppConfig, value: str) -> None:
    """Save the extra targets that runs without --include back up."""
    from pfsentinel.models.config import EXTRA_TARGET_FIELDS

    choice = value.strip().lower()
    if choice == "all":
        names = list(EXTRA_TARGET_FIELDS)
    elif choice == "none":
        names = []
    else:
        names = [n.strip() for n in choice.split(",") if n.strip()]
    unknown = [n for n in names if n not in EXTRA_TARGET_FIELDS]
    if unknown or not names and choice != "none":
        valid = ", ".join(EXTRA_TARGET_FIELDS)
        print_error(f"Unknown extra target: {', '.join(unknown) or value!r}")
        print_info(f"Valid: {valid}; or all; or none")
        raise typer.Exit(1)

    config.backup_policy.extras.set_targets(names)
    config.save()
    print_success(f"Scheduled backups now save: {config.backup_policy.run_contents()}")


@app.command("path")
def config_path() -> None:
    """Print the config file path."""
    console.print(str(AppConfig.config_path()))


# ---------------------------------------------------------------------------
# Prometheus metrics (textfile collector)
# ---------------------------------------------------------------------------

metrics_app = typer.Typer(
    help="Prometheus metrics as a .prom file for the node_exporter or windows_exporter "
    "textfile collector",
    no_args_is_help=True,
)
app.add_typer(metrics_app, name="metrics")


def _write_metrics_now(config: AppConfig) -> bool:
    """Write the metrics file and say where. False (with the reason) on error."""
    from pfsentinel.services import metrics

    path = metrics.textfile_path(config)
    if path is None:
        return False
    try:
        metrics.write_textfile(path, metrics.render(config))
    except OSError as e:
        print_error(f"Could not write {path}: {e.strerror or e}")
        if not path.parent.is_dir():
            print_info(f"The folder {path.parent} does not exist. Create it first.")
        else:
            print_info("Make the folder writable for your user, or choose another folder.")
        return False
    print_success(f"Metrics written to {path}")
    return True


@metrics_app.command("enable")
def metrics_enable(
    path: str = typer.Argument(
        ...,
        help="Full path of the .prom file, for example "
        "/var/lib/node_exporter/textfile_collector/pfsentinel.prom",
    ),
) -> None:
    """Write metrics to PATH after every backup run, and once now."""
    from pfsentinel.services.metrics import SUFFIX

    target = Path(path).expanduser().resolve()
    if target.suffix != SUFFIX:
        print_error(f"The file name must end in {SUFFIX}: the textfile collector reads only those")
        raise typer.Exit(2)
    if target.is_dir():
        print_error(f"{target} is a folder. Give the full path of a .prom file in it.")
        raise typer.Exit(2)
    config = AppConfig.load()
    config.metrics.textfile_path = str(target)
    config.save()
    print_success(f"Prometheus metrics: on ({target})")
    if not _write_metrics_now(config):
        print_info("The setting is saved. Each backup run tries again.")
        raise typer.Exit(1)


@metrics_app.command("disable")
def metrics_disable() -> None:
    """Stop writing the metrics file. The last file stays where it is."""
    config = AppConfig.load()
    old = config.metrics.textfile_path
    config.metrics.textfile_path = None
    config.save()
    print_success("Prometheus metrics: off")
    if old:
        print_info(f"pfSentinel did not delete {old}. Delete it if the exporter should drop it.")


@metrics_app.command("write")
def metrics_write(
    stdout: bool = typer.Option(
        False, "--stdout", help="Print the metrics instead of writing the file"
    ),
) -> None:
    """Write the metrics file now (or print the metrics with --stdout)."""
    from pfsentinel.services import metrics

    config = AppConfig.load()
    if stdout:
        typer.echo(metrics.render(config), nl=False)
        return
    if metrics.textfile_path(config) is None:
        print_error("No metrics file is set. Run: pfs config metrics enable PATH")
        raise typer.Exit(1)
    if not _write_metrics_now(config):
        raise typer.Exit(1)


@metrics_app.command("status")
def metrics_status() -> None:
    """Show whether metrics are on, the file path and when it was last written."""
    from datetime import datetime

    from pfsentinel.services import metrics

    config = AppConfig.load()
    path = metrics.textfile_path(config)
    if path is None:
        console.print("  Enabled:  [dim]No[/]")
        print_info("Run: pfs config metrics enable PATH")
        return
    console.print("  Enabled:  [green]Yes[/]")
    console.print(f"  File:     {path}", markup=False, highlight=False)
    try:
        written = datetime.fromtimestamp(path.stat().st_mtime).strftime("%Y-%m-%d %H:%M:%S")
    except OSError:
        written = "not written yet"
    console.print(f"  Written:  {written}", markup=False, highlight=False)
