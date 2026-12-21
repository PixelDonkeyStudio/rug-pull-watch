---
name: rug-pull-watch
description: Fingerprint installed skills and MCP configs at install time and alert when they change later — command swaps, new servers, permission escalation, new binaries. Use after installing a skill/MCP server, on a schedule, or when the user asks whether their agent setup changed behind their back. Windows, macOS, Linux.
license: MIT
---

# Rug-pull watch / 变脸哨兵

One-time scanning answers "was it clean when I looked?" This answers
"is it still what I approved?" Skills and MCP servers update quietly;
a clean tool can ship a malicious update under the same name.

## Do this

1. At install time, after the user approved the skill/MCP config:
   `PYTHONPATH=src python -m rug_pull_watch init <skill-dir> <mcp.json>`
   (Windows `py`, macOS/Linux `python3`.) Report the baseline SHA-256
   and tell the user to store it elsewhere.
2. On a schedule (or when asked): `python -m rug_pull_watch check --json`.
   Exit 0 unchanged, 1 changed, 2 escalation alert, 3 no baseline.
   `schedule` prints a cron/launchd/Task Scheduler snippet — show it,
   never install it without the user saying so.
3. ALERT: stop and review with the user before the agent runs the
   changed thing again. Name what escalated (command swapped, new
   server, permission gained, new binary).
4. CHANGED: likely a legit update, but read the change list with the
   user. Only run `update` after the user accepts the change — never
   auto-update the baseline, that defeats the whole tool.
5. Say the limits out loud: unchanged is not safe; this watches change,
   not malice; whoever can edit the baseline can hide a change.

## Stop signs

- MCP command changed to a shell, or args gained a download-and-run
- New MCP server or remote host nobody remembers adding
- Permission gained: shell / network / filesystem / secrets
- New binary or executable inside a skill that was text-only
