from __future__ import annotations

from datetime import datetime
import getpass
from pathlib import Path
from string import Template
import tempfile

from .build import build_server
from .caddy import setup_caddy
from .config import DeployConfig
from .ssh import scp_from, scp_to, ssh, tunnel

TEMPLATES = Path(__file__).resolve().parent / "templates"
SERVICE = "simona"
BIN_DIR = "/opt/simona"
BIN_PATH = f"{BIN_DIR}/simona-server"
DATA_DIR = "/var/lib/simona"
STATE_DIR = f"{DATA_DIR}/state"


def _prompt_password(nick: str) -> str:
    while True:
        pwd = getpass.getpass(f"New panel password for '{nick}' (12–128 bytes): ")
        if 12 <= len(pwd.encode("utf-8")) <= 128:
            return pwd
        print("Must be 12–128 bytes. Try again.")


def _render_unit(cfg: DeployConfig) -> str:
    allowed = [f"127.0.0.1:{cfg.local_port}", f"localhost:{cfg.local_port}"]
    if cfg.domain:
        allowed += [f"{cfg.domain}:{cfg.https_port}", cfg.domain]
    raw = (TEMPLATES / "simona.service.tmpl").read_text(encoding="utf-8")
    return Template(raw).substitute(
        app_port=str(cfg.app_port),
        allowed_hosts=",".join(allowed),
    )


def _ensure_remote_layout(cfg: DeployConfig) -> None:
    ssh(
        cfg,
        f"id -u {SERVICE} >/dev/null 2>&1 || useradd --system --home-dir {DATA_DIR} --shell /usr/sbin/nologin {SERVICE}",
    )
    ssh(cfg, f"install -d -o root -g root -m 0755 {BIN_DIR}")
    ssh(cfg, f"install -d -o {SERVICE} -g {SERVICE} -m 0700 {DATA_DIR} {STATE_DIR}")

    # One-time migration if an older service directory exists on the host.
    legacy_present = (
        ssh(cfg, f"test -d /var/lib/loader/state && test ! -f {STATE_DIR}/key", check=False).returncode
        == 0
    )
    if legacy_present:
        print("[deploy] Migrating state to /var/lib/simona/state...")
        ssh(cfg, "systemctl disable --now loader 2>/dev/null || true")
        ssh(cfg, f"cp -a /var/lib/loader/state/. {STATE_DIR}/")
        ssh(cfg, f"chown -R {SERVICE}:{SERVICE} {STATE_DIR} && chmod 0700 {STATE_DIR}")
        ssh(cfg, "rm -f /etc/systemd/system/loader.service && rm -rf /opt/loader")


def _install_binary(cfg: DeployConfig, binary: Path) -> None:
    tmp_bin = f"{BIN_PATH}.new"
    scp_to(cfg, binary, tmp_bin)
    ssh(cfg, f"chmod 0755 {tmp_bin} && mv -f {tmp_bin} {BIN_PATH}")


def _read_owner_password(cfg: DeployConfig, nick: str) -> str:
    if cfg.owner_pass_file and Path(cfg.owner_pass_file).is_file():
        return Path(cfg.owner_pass_file).read_text(encoding="utf-8").splitlines()[0]
    return _prompt_password(nick)


def cmd_deploy(root: Path, cfg: DeployConfig) -> None:
    binary = build_server(root, cfg)
    print(f"[deploy] Preparing {cfg.user}@{cfg.host}:{cfg.port}...")
    _ensure_remote_layout(cfg)
    _install_binary(cfg, binary)

    unit = _render_unit(cfg)
    ssh(cfg, f"cat > /etc/systemd/system/{SERVICE}.service", input_bytes=unit.encode("utf-8"))
    ssh(cfg, "systemctl daemon-reload")

    has_db = (
        ssh(cfg, f"test -f {STATE_DIR}/simona.sqlite3 -o -f {STATE_DIR}/loader.sqlite3", check=False).returncode
        == 0
    )
    if not has_db:
        nick = cfg.owner_nick or input("Initial owner username: ").strip()
        pwd = _read_owner_password(cfg, nick)
        ssh(
            cfg,
            f"su -s /bin/sh {SERVICE} -c 'cd {DATA_DIR} && {BIN_PATH} init {nick}'",
            input_bytes=(pwd + "\n").encode("utf-8"),
        )

    ssh(cfg, f"systemctl enable {SERVICE} && systemctl restart {SERVICE} && sleep 0.5 && systemctl is-active {SERVICE}")
    setup_caddy(cfg)
    print("[deploy] Done.")


def cmd_update(root: Path, cfg: DeployConfig) -> None:
    binary = build_server(root, cfg)
    print(f"[update] Uploading binary to {cfg.host}...")
    _install_binary(cfg, binary)
    ssh(cfg, f"systemctl restart {SERVICE} && sleep 0.5 && systemctl is-active {SERVICE}")
    ssh(cfg, f"curl -fsS http://127.0.0.1:{cfg.app_port}/ | grep -q 'Simona'")
    print("[update] Updated and healthy.")


def cmd_tunnel(cfg: DeployConfig) -> None:
    tunnel(cfg)


def cmd_backup(root: Path, cfg: DeployConfig, out: str | None) -> None:
    stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
    dest = Path(out) if out else root / f"simona-backup-{stamp}.tar.gz"
    print(f"[backup] Creating backup from {cfg.host} -> {dest}...")
    ssh(cfg, f"tar -C / -czf /tmp/simona-backup.tar.gz {STATE_DIR.lstrip('/')}")
    scp_from(cfg, "/tmp/simona-backup.tar.gz", dest)
    ssh(cfg, "rm -f /tmp/simona-backup.tar.gz")
    dest.chmod(0o600)
    print(f"[backup] Saved: {dest}")


def cmd_restore(cfg: DeployConfig, archive: str) -> None:
    src = Path(archive)
    if not src.is_file():
        raise SystemExit(f"Backup archive not found: {src}")
    print(f"[restore] Restoring {src} to {cfg.host}...")
    scp_to(cfg, src, "/tmp/simona-restore.tar.gz")
    ssh(cfg, f"systemctl stop {SERVICE} 2>/dev/null || true")
    ssh(cfg, "tar -C / -xzf /tmp/simona-restore.tar.gz && rm -f /tmp/simona-restore.tar.gz")
    ssh(cfg, f"chown -R {SERVICE}:{SERVICE} {STATE_DIR} && chmod 0700 {STATE_DIR}")
    ssh(cfg, f"chmod 0600 {STATE_DIR}/key {STATE_DIR}/*.sqlite3 2>/dev/null || true")
    ssh(cfg, f"systemctl start {SERVICE} && systemctl is-active {SERVICE}")
    print("[restore] Done.")


def cmd_migrate(root: Path, cfg: DeployConfig, new_host: str, new_port: int | None) -> None:
    with tempfile.TemporaryDirectory() as tmp:
        archive = Path(tmp) / "migrate.tar.gz"
        cmd_backup(root, cfg, str(archive))
        cfg.host = new_host
        if new_port is not None:
            cfg.port = new_port
        cmd_deploy(root, cfg)
        cmd_restore(cfg, str(archive))
    print(f"[migrate] Migration to {cfg.host}:{cfg.port} complete.")


def cmd_set_owner(cfg: DeployConfig, nick: str | None) -> None:
    target_nick = nick or cfg.owner_nick or input("New owner username: ").strip()
    pwd = _read_owner_password(cfg, target_nick)
    print(f"[set-owner] Updating admin credentials on {cfg.host}...")
    ssh(cfg, f"systemctl stop {SERVICE}")
    ssh(
        cfg,
        f"su -s /bin/sh {SERVICE} -c 'cd {DATA_DIR} && {BIN_PATH} set-owner {target_nick}'",
        input_bytes=(pwd + "\n").encode("utf-8"),
    )
    ssh(cfg, f"systemctl start {SERVICE} && sleep 0.5 && systemctl is-active {SERVICE}")
    print("[set-owner] Done.")


def cmd_status(cfg: DeployConfig) -> None:
    ssh(cfg, f"systemctl status {SERVICE} --no-pager -l")
    ssh(cfg, f"journalctl -u {SERVICE} -n 25 --no-pager")


def cmd_remove(cfg: DeployConfig) -> None:
    print(f"[remove] Removing Simona Server from {cfg.host} (purge={cfg.purge_data})...")
    ssh(cfg, f"systemctl disable --now {SERVICE} 2>/dev/null || true")
    ssh(cfg, f"rm -f /etc/systemd/system/{SERVICE}.service && systemctl daemon-reload && rm -rf {BIN_DIR}")
    if cfg.purge_data:
        ssh(cfg, f"rm -rf {DATA_DIR} && (id -u {SERVICE} >/dev/null 2>&1 && userdel {SERVICE} || true)")
    print("[remove] Done.")
