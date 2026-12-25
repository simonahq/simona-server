from __future__ import annotations

from pathlib import Path
from string import Template

from .config import DeployConfig
from .ssh import scp_to, ssh

TEMPLATES = Path(__file__).resolve().parent / "templates"


def _render(name: str, **values: object) -> str:
    raw = (TEMPLATES / name).read_text(encoding="utf-8")
    return Template(raw).substitute({k: str(v) for k, v in values.items()})


def _render_routes(app_port: int, panel_public: bool, panel_secret: str) -> str:
    secret_block = (
        _render("caddy_secret.tmpl", app_port=app_port, panel_secret=panel_secret)
        if panel_secret
        else ""
    )
    tmpl = "caddy_public.tmpl" if panel_public else "caddy_restricted.tmpl"
    return _render(tmpl, app_port=app_port, secret_block=secret_block)


def setup_caddy(cfg: DeployConfig) -> None:
    if not cfg.domain:
        return
    secret = cfg.resolve_panel_secret()
    print(f"[tls] Configuring Caddy on {cfg.domain}:{cfg.https_port}...")

    routes_block = _render_routes(cfg.app_port, cfg.panel_public, secret)
    if cfg.caddy_file:
        patcher = TEMPLATES / "patch_caddy_file.py"
        scp_to(cfg, patcher, "/tmp/patch_caddy_file.py")
        ssh(
            cfg,
            f"python3 /tmp/patch_caddy_file.py {cfg.caddy_file} && rm -f /tmp/patch_caddy_file.py",
            input_bytes=routes_block.encode("utf-8"),
        )
        ssh(cfg, f"systemctl restart {cfg.caddy_service}")
        return

    has_caddy = ssh(cfg, "command -v caddy >/dev/null 2>&1", check=False).returncode == 0
    if not has_caddy:
        ssh(cfg, "apt-get update -qq && apt-get install -y -qq caddy")

    site = _render(
        "caddy_site.tmpl",
        domain=cfg.domain,
        https_port=cfg.https_port,
        routes_block=routes_block,
    )
    ssh(cfg, "cat > /etc/caddy/Caddyfile", input_bytes=site.encode("utf-8"))
    ssh(
        cfg,
        f'command -v ufw >/dev/null 2>&1 && ufw allow "{cfg.https_port}/tcp" comment "Simona HTTPS" || true',
    )
    ssh(cfg, f"systemctl enable --now {cfg.caddy_service} && (systemctl reload {cfg.caddy_service} || systemctl restart {cfg.caddy_service})")
