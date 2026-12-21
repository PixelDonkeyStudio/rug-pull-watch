"""Rug-pull watch core: fingerprint installed skills / MCP configs / files,
then detect changes later. Read-only on targets: nothing is executed,
fetched, or modified. The only file written is the baseline state file
the user points at.

A clean check means "unchanged since baseline", never "safe". If the
baseline was taken after a compromise, this tool will faithfully watch
the compromised version. Baseline at install time, from a source you
trust.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import stat
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlparse

VERSION = 1
FULL_HASH_LIMIT = 64 * 1024 * 1024      # above this: size + head/tail sample
SAMPLE = 1024 * 1024
SKIP_DIRS = {".git", "__pycache__", ".venv", "venv"}
BINARY_EXTS = {".exe", ".dll", ".so", ".dylib", ".bin", ".com", ".msi",
               ".dmg", ".elf", ".node", ".wasm"}
SHELL_COMMANDS = {"sh", "bash", "zsh", "cmd", "cmd.exe", "powershell",
                  "powershell.exe", "pwsh", "fish"}
SECRET_KEY_RE = re.compile(r"(key|token|secret|password|passwd|auth|credential)",
                           re.IGNORECASE)


def _hash_file(path: Path, size: int) -> tuple[str, bool]:
    """Return (sha256 hex, sampled?). Large files (GGUF weights) are
    sampled head+tail so a scheduled check stays cheap; a same-size
    middle-of-file edit to a huge file can slip past -- stated in README."""
    h = hashlib.sha256()
    with path.open("rb") as fh:
        if size <= FULL_HASH_LIMIT:
            for chunk in iter(lambda: fh.read(1024 * 1024), b""):
                h.update(chunk)
            return h.hexdigest(), False
        h.update(str(size).encode())
        h.update(fh.read(SAMPLE))
        fh.seek(max(0, size - SAMPLE))
        h.update(fh.read(SAMPLE))
        return h.hexdigest(), True


def _fingerprint_file(path: Path) -> dict:
    st = path.lstat()
    entry = {"size": st.st_size,
             "exec": bool(st.st_mode & (stat.S_IXUSR | stat.S_IXGRP
                                        | stat.S_IXOTH))}
    if path.is_symlink():
        entry["symlink"] = os.readlink(path)
        entry["sha256"] = hashlib.sha256(
            entry["symlink"].encode()).hexdigest()
        return entry
    if not path.is_file():
        entry["sha256"] = ""
        entry["special"] = True
        return entry
    digest, sampled = _hash_file(path, st.st_size)
    entry["sha256"] = digest
    if sampled:
        entry["sampled"] = True
    return entry


def _walk(root: Path) -> dict:
    files = {}
    if root.is_file() or root.is_symlink():
        files[root.name] = _fingerprint_file(root)
        return files
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
        base = Path(dirpath)
        for name in sorted(filenames + [d for d in dirnames
                                        if (base / d).is_symlink()]):
            p = base / name
            rel = p.relative_to(root).as_posix()
            try:
                files[rel] = _fingerprint_file(p)
            except OSError as exc:
                files[rel] = {"size": -1, "exec": False, "sha256": "",
                              "error": str(exc)}
    return files


def _permissions(server: dict) -> list:
    perms = set()
    cmd = Path(str(server.get("command", ""))).name.lower()
    args = [str(a) for a in server.get("args", [])]
    if cmd in SHELL_COMMANDS or "-c" in args or "/c" in args:
        perms.add("shell")
    if server.get("url"):
        perms.add("network")
    if any(a.startswith(("/", "~")) or ":\\" in a for a in args):
        perms.add("filesystem")
    if "filesystem" in str(server.get("_name", "")).lower():
        perms.add("filesystem")
    env = server.get("env") or {}
    if any(SECRET_KEY_RE.search(k) for k in env):
        perms.add("secrets")
    return sorted(perms)


def _mcp_servers(path: Path) -> dict:
    """Extract MCP server fingerprints from a JSON config. Args are hashed,
    env values never stored (key names only), URLs reduced to host."""
    if path.suffix.lower() != ".json" or not path.is_file() \
            or path.stat().st_size > 5 * 1024 * 1024:
        return {}
    try:
        data = json.loads(path.read_text(encoding="utf-8", errors="replace"))
    except (ValueError, OSError):
        return {}
    if not isinstance(data, dict):
        return {}
    raw = data.get("mcpServers") or data.get("servers") or {}
    if not isinstance(raw, dict) or not raw:
        return {}
    servers = {}
    for name, cfg in sorted(raw.items()):
        if not isinstance(cfg, dict):
            continue
        cfg = dict(cfg, _name=name)
        args = [str(a) for a in cfg.get("args", [])]
        url = str(cfg.get("url", ""))
        servers[name] = {
            "command": Path(str(cfg.get("command", ""))).name,
            "args_sha256": hashlib.sha256(
                "\0".join(args).encode()).hexdigest(),
            "url_host": urlparse(url).hostname or "",
            "env_keys": sorted((cfg.get("env") or {}).keys()),
            "permissions": _permissions(cfg),
        }
    return servers


def fingerprint_target(path: Path) -> dict:
    path = path.expanduser()
    target = {"files": _walk(path), "mcp_servers": {}}
    candidates = [path] if path.is_file() else \
        [path / rel for rel in target["files"]
         if rel.lower().endswith(".json") and "/" not in rel]
    for cand in candidates:
        target["mcp_servers"].update(_mcp_servers(cand))
    return target


def make_baseline(paths) -> dict:
    return {
        "version": VERSION,
        "created": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "targets": {str(Path(p).expanduser().resolve()):
                    fingerprint_target(Path(p)) for p in paths},
    }


def baseline_digest(baseline: dict) -> str:
    return hashlib.sha256(json.dumps(
        baseline, sort_keys=True, ensure_ascii=False).encode()).hexdigest()


def save_baseline(baseline: dict, state: Path) -> None:
    state.parent.mkdir(parents=True, exist_ok=True)
    state.write_text(json.dumps(baseline, ensure_ascii=False, indent=2),
                     encoding="utf-8")


def load_baseline(state: Path) -> dict:
    data = json.loads(state.read_text(encoding="utf-8"))
    if not isinstance(data, dict) or data.get("version") != VERSION \
            or not isinstance(data.get("targets"), dict):
        raise ValueError("not a rug-pull-watch baseline")
    return data


def _is_binary(rel: str, entry: dict) -> bool:
    return Path(rel).suffix.lower() in BINARY_EXTS or bool(entry.get("exec"))


def diff_baseline(baseline: dict) -> dict:
    """Re-fingerprint every baselined target and diff. Read-only."""
    changes = []          # {target, kind, detail, escalation: bool}

    def add(target, kind, detail, escalation=False):
        changes.append({"target": target, "kind": kind, "detail": detail,
                        "escalation": escalation})

    for target_path, old in sorted(baseline["targets"].items()):
        p = Path(target_path)
        if not p.exists() and not p.is_symlink():
            add(target_path, "target-missing",
                "baselined target is gone / 基线目标已消失")
            continue
        new = fingerprint_target(p)
        old_files, new_files = old.get("files", {}), new["files"]
        for rel in sorted(set(new_files) - set(old_files)):
            esc = _is_binary(rel, new_files[rel])
            add(target_path, "file-added", rel, escalation=esc)
        for rel in sorted(set(old_files) - set(new_files)):
            add(target_path, "file-removed", rel)
        for rel in sorted(set(old_files) & set(new_files)):
            o, n = old_files[rel], new_files[rel]
            if o.get("sha256") != n.get("sha256") \
                    or o.get("symlink") != n.get("symlink"):
                esc = _is_binary(rel, n) and not _is_binary(rel, o)
                add(target_path, "file-changed", rel, escalation=esc)
            elif not o.get("exec") and n.get("exec"):
                add(target_path, "file-became-executable", rel,
                    escalation=True)
        old_srv, new_srv = old.get("mcp_servers", {}), new["mcp_servers"]
        for name in sorted(set(new_srv) - set(old_srv)):
            add(target_path, "mcp-server-added", name, escalation=True)
        for name in sorted(set(old_srv) - set(new_srv)):
            add(target_path, "mcp-server-removed", name)
        for name in sorted(set(old_srv) & set(new_srv)):
            o, n = old_srv[name], new_srv[name]
            if o["command"] != n["command"]:
                add(target_path, "mcp-command-changed",
                    f"{name}: {o['command']} -> {n['command']}",
                    escalation=True)
            if o["url_host"] != n["url_host"]:
                add(target_path, "mcp-url-host-changed",
                    f"{name}: {o['url_host'] or '-'} -> "
                    f"{n['url_host'] or '-'}", escalation=True)
            gained = sorted(set(n["permissions"]) - set(o["permissions"]))
            if gained:
                add(target_path, "mcp-permission-gained",
                    f"{name}: +{', '.join(gained)}", escalation=True)
            new_env = sorted(set(n["env_keys"]) - set(o["env_keys"]))
            if new_env:
                add(target_path, "mcp-env-key-added",
                    f"{name}: {', '.join(new_env)}",
                    escalation=any(SECRET_KEY_RE.search(k)
                                   for k in new_env))
            if o["args_sha256"] != n["args_sha256"] \
                    and o["command"] == n["command"] and not gained:
                add(target_path, "mcp-args-changed", name)
    if any(c["escalation"] for c in changes):
        verdict, code = "ALERT", 2
    elif changes:
        verdict, code = "CHANGED", 1
    else:
        verdict, code = "UNCHANGED", 0
    return {"verdict": verdict, "exit_code": code, "changes": changes,
            "targets": len(baseline["targets"]),
            "baseline_created": baseline.get("created", "")}
