from __future__ import annotations

from contextlib import contextmanager
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
from typing import Iterator

from .config import DeployConfig


def _ssh_opts(cfg: DeployConfig, control_master: bool = True) -> list[str]:
    opts = [
        "-o", "StrictHostKeyChecking=accept-new",
        "-o", "ServerAliveInterval=30",
        "-o", "ServerAliveCountMax=3",
        "-o", "ConnectTimeout=15",
    ]
    if control_master:
        opts += [
            "-o", "ControlMaster=auto",
            "-o", "ControlPersist=60",
            "-o", "ControlPath=/tmp/simona-vps-%C",
        ]
    else:
        opts += [
            "-o", "ControlMaster=no",
            "-o", "ControlPath=none",
            "-o", "ExitOnForwardFailure=yes",
        ]
    if cfg.key:
        opts += ["-i", cfg.key, "-o", "IdentitiesOnly=yes"]
    return opts


@contextmanager
def _auth_env(cfg: DeployConfig) -> Iterator[tuple[list[str], dict[str, str]]]:
    env = os.environ.copy()
    if cfg.key or not cfg.pass_file or not Path(cfg.pass_file).is_file():
        yield [], env
        return
    if shutil.which("sshpass"):
        yield ["sshpass", "-f", cfg.pass_file], env
        return
    fd, ask_path = tempfile.mkstemp(prefix="simona-ask-")
    try:
        os.chmod(ask_path, 0o700)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(f'#!/bin/sh\nexec head -n 1 "{cfg.pass_file}"\n')
        env.setdefault("DISPLAY", ":0")
        env["SSH_ASKPASS"] = ask_path
        env["SSH_ASKPASS_REQUIRE"] = "force"
        yield ["setsid", "-w"], env
    finally:
        try:
            os.unlink(ask_path)
        except OSError:
            pass


def ssh(
    cfg: DeployConfig,
    remote_cmd: str,
    *,
    input_bytes: bytes | None = None,
    capture: bool = False,
    check: bool = True,
) -> subprocess.CompletedProcess[bytes]:
    cfg.require_host()
    with _auth_env(cfg) as (prefix, env):
        cmd = [
            *prefix,
            "ssh",
            *_ssh_opts(cfg),
            "-p",
            str(cfg.port),
            f"{cfg.user}@{cfg.host}",
            remote_cmd,
        ]
        return subprocess.run(
            cmd,
            input=input_bytes,
            stdout=subprocess.PIPE if capture else None,
            env=env,
            check=check,
        )


def scp_to(cfg: DeployConfig, local_path: Path, remote_path: str) -> None:
    cfg.require_host()
    with _auth_env(cfg) as (prefix, env):
        cmd = [
            *prefix,
            "scp",
            *_ssh_opts(cfg),
            "-P",
            str(cfg.port),
            str(local_path),
            f"{cfg.user}@{cfg.host}:{remote_path}",
        ]
        subprocess.run(cmd, env=env, check=True)


def scp_from(cfg: DeployConfig, remote_path: str, local_path: Path) -> None:
    cfg.require_host()
    with _auth_env(cfg) as (prefix, env):
        cmd = [
            *prefix,
            "scp",
            *_ssh_opts(cfg),
            "-P",
            str(cfg.port),
            f"{cfg.user}@{cfg.host}:{remote_path}",
            str(local_path),
        ]
        subprocess.run(cmd, env=env, check=True)


def tunnel(cfg: DeployConfig) -> None:
    cfg.require_host()
    print(
        f"[tunnel] http://127.0.0.1:{cfg.local_port} -> "
        f"{cfg.host}:127.0.0.1:{cfg.app_port} (Ctrl+C to stop)"
    )
    with _auth_env(cfg) as (prefix, env):
        cmd = [
            *prefix,
            "ssh",
            "-N",
            *_ssh_opts(cfg, control_master=False),
            "-p",
            str(cfg.port),
            "-L",
            f"127.0.0.1:{cfg.local_port}:127.0.0.1:{cfg.app_port}",
            f"{cfg.user}@{cfg.host}",
        ]
        proc = subprocess.Popen(cmd, env=env, stdin=subprocess.DEVNULL)
        try:
            proc.wait()
        except KeyboardInterrupt:
            proc.terminate()
            try:
                proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                proc.kill()
