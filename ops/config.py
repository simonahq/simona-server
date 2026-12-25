from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
import tomllib


def expand_path(raw: str) -> str:
    return str(Path(raw).expanduser()) if raw else ""


@dataclass
class DeployConfig:
    host: str = ""
    port: int = 22
    user: str = "root"
    key: str = ""
    pass_file: str = ""
    domain: str = ""
    https_port: int = 443
    app_port: int = 8787
    panel_public: bool = False
    panel_secret: str = ""
    panel_secret_file: str = ""
    caddy_file: str = ""
    caddy_service: str = "caddy"
    local_port: int = 8788
    build_mode: str = "musl"
    owner_nick: str = ""
    owner_pass_file: str = ""
    fresh_init: bool = False
    purge_data: bool = False

    def load_toml(self, path: Path) -> None:
        if not path.is_file():
            return
        with path.open("rb") as fh:
            data = tomllib.load(fh)
        ssh = data.get("ssh", {})
        srv = data.get("server", {})
        if not isinstance(ssh, dict) or not isinstance(srv, dict):
            return

        if "host" in ssh:
            self.host = str(ssh["host"])
        if "port" in ssh:
            self.port = int(ssh["port"])
        if "user" in ssh:
            self.user = str(ssh["user"])
        if "key" in ssh:
            self.key = expand_path(str(ssh["key"]))
        if "pass_file" in ssh:
            self.pass_file = expand_path(str(ssh["pass_file"]))

        if "domain" in srv:
            self.domain = str(srv["domain"])
        if "https_port" in srv:
            self.https_port = int(srv["https_port"])
        if "app_port" in srv:
            self.app_port = int(srv["app_port"])
        if "panel_public" in srv:
            self.panel_public = bool(srv["panel_public"])
        if "panel_secret" in srv:
            self.panel_secret = str(srv["panel_secret"]).strip()
        if "panel_secret_file" in srv:
            self.panel_secret_file = expand_path(str(srv["panel_secret_file"]))
        if "caddy_file" in srv:
            self.caddy_file = str(srv["caddy_file"]).strip()
        if "caddy_service" in srv:
            self.caddy_service = str(srv["caddy_service"]).strip() or "caddy"
        if "local_port" in srv:
            self.local_port = int(srv["local_port"])
        if "build_mode" in srv:
            self.build_mode = str(srv["build_mode"])
        if "owner_nick" in srv:
            self.owner_nick = str(srv["owner_nick"])
        if "owner_pass_file" in srv:
            self.owner_pass_file = expand_path(str(srv["owner_pass_file"]))

    def resolve_panel_secret(self) -> str:
        if self.panel_secret:
            return self.panel_secret
        if self.panel_secret_file:
            p = Path(self.panel_secret_file)
            if p.is_file():
                return p.read_text(encoding="utf-8").splitlines()[0].strip()
        return ""

    def require_host(self) -> None:
        if not self.host:
            raise SystemExit("Specify -h/--host or set [ssh].host in server.toml")
