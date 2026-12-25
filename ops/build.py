from __future__ import annotations

import os
from pathlib import Path
import shutil
import subprocess

from .config import DeployConfig


def build_panel(root: Path) -> None:
    tsc = shutil.which("tsc")
    if not tsc:
        fallback = Path.home() / "Projects" / "simona-studio" / "node_modules" / ".bin" / "tsc"
        if fallback.is_file():
            tsc = str(fallback)
    if not tsc:
        return
    tsconfig = root / "panel" / "tsconfig.json"
    if tsconfig.is_file():
        subprocess.run([tsc, "-p", str(tsconfig)], cwd=root, check=True)


def build_server(root: Path, cfg: DeployConfig) -> Path:
    build_panel(root)
    mode = cfg.build_mode
    if mode == "musl":
        print("[build] Static simona-server (x86_64-unknown-linux-musl)...")
        env = os.environ.copy()
        env.setdefault("CC_x86_64_unknown_linux_musl", "musl-gcc")
        subprocess.run(
            [
                "cargo",
                "build",
                "--release",
                "--locked",
                "--offline",
                "--target",
                "x86_64-unknown-linux-musl",
            ],
            cwd=root,
            env=env,
            check=True,
        )
        return root / "target" / "x86_64-unknown-linux-musl" / "release" / "simona-server"

    if mode == "local":
        print("[build] Local simona-server (release)...")
        subprocess.run(
            ["cargo", "build", "--release", "--locked", "--offline"],
            cwd=root,
            check=True,
        )
        return root / "target" / "release" / "simona-server"

    if mode == "podman":
        print("[build] Rootless Podman container simona-server...")
        img = "localhost/simona-server:latest"
        subprocess.run(
            ["podman", "build", "-f", str(root / "Containerfile"), "-t", img, str(root)],
            check=True,
        )
        cid = subprocess.check_output(["podman", "create", img], text=True).strip()
        out_dir = root / "target" / "container"
        out_dir.mkdir(parents=True, exist_ok=True)
        out = out_dir / "simona-server"
        try:
            subprocess.run(["podman", "cp", f"{cid}:/usr/local/bin/simona-server", str(out)], check=True)
        finally:
            subprocess.run(["podman", "rm", cid], stdout=subprocess.DEVNULL, check=False)
        return out

    raise SystemExit(f"Unknown build_mode: {mode} (expected: musl | local | podman)")
