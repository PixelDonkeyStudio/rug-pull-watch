"""rug-pull-watch CLI.

init    fingerprint targets into a baseline (run at install time)
check   re-fingerprint and alert on change (run on a schedule)
update  re-baseline after you reviewed a change (explicit, never automatic)
schedule print a cron / launchd / Task Scheduler snippet (never installs it)

Exit: unchanged 0, changed 1, escalation alert 2, incomplete 3, usage 64.
Read-only on targets; the only write is the baseline state file.
"""
from __future__ import annotations

import argparse
import json
import platform
import sys
from pathlib import Path

from .fingerprint import (baseline_digest, diff_baseline, load_baseline,
                          make_baseline, save_baseline)

DEFAULT_STATE = Path.home() / ".rug-pull-watch" / "baseline.json"
ZH = {"UNCHANGED": "没变", "CHANGED": "变了", "ALERT": "报警",
      "INCOMPLETE": "没查全"}
KIND_ZH = {
    "target-missing": "目标消失", "file-added": "新增文件",
    "file-removed": "文件被删", "file-changed": "文件被改",
    "file-became-executable": "文件变可执行",
    "mcp-server-added": "新增 MCP 服务器",
    "mcp-server-removed": "MCP 服务器被删",
    "mcp-command-changed": "MCP 命令被换",
    "mcp-url-host-changed": "MCP 远程地址被换",
    "mcp-permission-gained": "MCP 权限变大",
    "mcp-env-key-added": "MCP 新增环境变量",
    "mcp-args-changed": "MCP 参数被改",
}


def _state_arg(ap):
    ap.add_argument("--state", default=str(DEFAULT_STATE),
                    help="baseline state file "
                         f"(default {DEFAULT_STATE})")


def _cmd_init(args, update=False) -> int:
    paths = []
    for raw in args.paths:
        p = Path(raw).expanduser()
        if not p.exists() and not p.is_symlink():
            print(f"rug-pull-watch: no such path: {raw}", file=sys.stderr)
            return 64
        paths.append(p)
    if update and not paths:
        try:
            paths = [Path(t) for t in
                     load_baseline(Path(args.state))["targets"]]
        except (OSError, ValueError) as exc:
            print(f"rug-pull-watch: cannot read baseline: {exc}",
                  file=sys.stderr)
            return 3
    if not paths:
        print("rug-pull-watch: give at least one path to fingerprint",
              file=sys.stderr)
        return 64
    baseline = make_baseline(paths)
    save_baseline(baseline, Path(args.state).expanduser())
    n_files = sum(len(t["files"]) for t in baseline["targets"].values())
    n_srv = sum(len(t["mcp_servers"]) for t in baseline["targets"].values())
    print(f"baseline {'updated' if update else 'saved'}: {args.state}")
    print(f"  targets {len(paths)} · files {n_files} · "
          f"mcp servers {n_srv}")
    print(f"  baseline sha256 {baseline_digest(baseline)}")
    print("  Store that hash somewhere else; whoever can edit the "
          "baseline can hide a change. / 把这个哈希存别处，"
          "能改基线的人就能藏住改动。")
    return 0


def _cmd_check(args) -> int:
    state = Path(args.state).expanduser()
    try:
        baseline = load_baseline(state)
    except (OSError, ValueError) as exc:
        result = {"verdict": "INCOMPLETE", "exit_code": 3,
                  "error": f"cannot read baseline {state}: {exc}",
                  "changes": []}
        print(json.dumps(result, ensure_ascii=False, indent=2)
              if args.json else
              f"rug-pull-watch INCOMPLETE: {result['error']}\n"
              "Run init first. / 先跑 init 存基线。")
        return 3
    result = diff_baseline(baseline)
    if args.json:
        print(json.dumps(result, ensure_ascii=False, indent=2))
        return result["exit_code"]
    zh = args.lang == "zh"
    label = ZH[result["verdict"]] if zh else result["verdict"]
    print(f"rug-pull-watch — {result['verdict']} ({label})  "
          f"targets {result['targets']} · "
          f"baseline {result['baseline_created']}")
    for c in result["changes"]:
        kind = KIND_ZH.get(c["kind"], c["kind"]) if zh else c["kind"]
        mark = "!!" if c["escalation"] else "  "
        print(f"{mark} [{kind}] {c['detail']}  ({c['target']})")
    if result["verdict"] == "UNCHANGED":
        print("Nothing changed since baseline. That means unchanged, "
              "not safe. / 和基线一致。没变不等于安全。")
    elif result["verdict"] == "ALERT":
        print("Permission or executable escalation. Review before the "
              "agent runs it again; update the baseline only after you "
              "accept the change. / 权限或可执行文件升级了。"
              "先看清再让 Agent 跑；确认接受后再 update 基线。")
    else:
        print("Changed, no escalation spotted. Legit updates look like "
              "this too -- review, then update. / 变了，没发现升级。"
              "正常更新也长这样，看过再 update。")
    return result["exit_code"]


def _cmd_schedule(args) -> int:
    system = args.os or {"Windows": "windows", "Darwin": "macos"}.get(
        platform.system(), "linux")
    py = "py" if system == "windows" else "python3"
    cmd = f"{py} -m rug_pull_watch check --state {args.state}"
    every = args.every
    print("# rug-pull-watch does not install anything. Review, then "
          "install it yourself. / 本工具不自动安装，看过自己装。")
    if system == "windows":
        sc = "HOURLY /MO 6" if every == "6h" else "DAILY /ST 09:00"
        print(f'schtasks /Create /TN "RugPullWatch" /SC {sc} '
              f'/TR "{cmd}"')
    elif system == "macos":
        interval = 21600 if every == "6h" else 86400
        print(f"""<!-- ~/Library/LaunchAgents/com.pixeldonkey.rugpullwatch.plist -->
<plist version="1.0"><dict>
  <key>Label</key><string>com.pixeldonkey.rugpullwatch</string>
  <key>ProgramArguments</key><array>
    <string>/usr/bin/env</string><string>python3</string>
    <string>-m</string><string>rug_pull_watch</string>
    <string>check</string><string>--state</string>
    <string>{args.state}</string></array>
  <key>StartInterval</key><integer>{interval}</integer>
</dict></plist>
launchctl load ~/Library/LaunchAgents/com.pixeldonkey.rugpullwatch.plist""")
    else:
        cron = "0 */6 * * *" if every == "6h" else "0 9 * * *"
        print(f"{cron} {cmd} >> ~/.rug-pull-watch/check.log 2>&1"
              "  # crontab -e")
    print("# Alert = exit code 2 in the log / a failed scheduled task. "
          "Wire it to whatever already notifies you.")
    return 0


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(
        prog="rug-pull-watch",
        description="Fingerprint skills/MCP configs at install time; "
                    "alert when they change behind your back. "
                    "装时存指纹，变脸就报警。Read-only, scheduled scan.")
    sub = ap.add_subparsers(dest="command", required=True)
    p_init = sub.add_parser("init", help="create baseline fingerprints")
    p_init.add_argument("paths", nargs="+")
    _state_arg(p_init)
    p_check = sub.add_parser("check", help="compare against baseline")
    _state_arg(p_check)
    p_check.add_argument("--json", action="store_true")
    p_check.add_argument("--lang", choices=("en", "zh"), default="en")
    p_upd = sub.add_parser("update",
                           help="re-baseline after reviewing a change")
    p_upd.add_argument("paths", nargs="*",
                       help="default: the paths already in the baseline")
    _state_arg(p_upd)
    p_sched = sub.add_parser("schedule",
                             help="print a scheduler snippet (no install)")
    p_sched.add_argument("--every", choices=("6h", "daily"), default="6h")
    p_sched.add_argument("--os", choices=("windows", "macos", "linux"))
    _state_arg(p_sched)
    args = ap.parse_args(argv)
    if args.command == "init":
        return _cmd_init(args)
    if args.command == "update":
        return _cmd_init(args, update=True)
    if args.command == "check":
        return _cmd_check(args)
    return _cmd_schedule(args)


if __name__ == "__main__":
    raise SystemExit(main())
