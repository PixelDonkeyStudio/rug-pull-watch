# rug-pull-watch

English | [简体中文](README.zh-CN.md)

**You approved it at install. Did it stay that way? Fingerprint skills and
MCP configs when you install them; get alerted when they change behind
your back.**

![rug-pull-watch — terminal](assets/demo.svg)

Skills and MCP servers update quietly. A clean tool can ship a malicious
update later — same name, same listing, new behavior. One-time scanning
can't catch that. A fingerprint taken at install time can.

```bash
# install time: fingerprint what you approved
PYTHONPATH=src python -m rug_pull_watch init ~/.claude/skills ~/.config/claude/mcp.json

# scheduled check (cron / launchd / Task Scheduler -- see `schedule`)
PYTHONPATH=src python -m rug_pull_watch check            # exit 0/1/2
PYTHONPATH=src python -m rug_pull_watch check --lang zh --json

# print a scheduler snippet for your OS (installs nothing)
PYTHONPATH=src python -m rug_pull_watch schedule --every 6h

# after you reviewed a change and accept it
PYTHONPATH=src python -m rug_pull_watch update
```

Zero dependencies, Python 3.10+, Windows / macOS / Linux. Not resident:
no daemon, no memory footprint between checks. Read-only on targets —
nothing executed, fetched, or modified; the only write is the baseline
state file (`~/.rug-pull-watch/baseline.json` by default). Secrets are
never stored: MCP args are hashed, env values dropped (key names only),
URLs reduced to host.

## What counts as what

- `UNCHANGED` exit 0 — identical to baseline.
- `CHANGED` exit 1 — files edited/added/removed, MCP args changed.
  Legit updates look like this too. Review, then `update`.
- `ALERT` exit 2 — escalation: MCP command swapped, remote host changed,
  new MCP server appeared, permission gained (shell / network /
  filesystem / secrets), secret env key added, new binary or executable
  file, file became executable. Review before your agent runs it again.
- `INCOMPLETE` exit 3 — no readable baseline. Run `init` first.

Per-file SHA-256 (files over 64 MB, e.g. GGUF weights, are sampled
head+tail+size so scheduled checks stay cheap). MCP servers are
fingerprinted semantically too: command, args hash, URL host, env key
names, inferred permissions — so the alert says *what* escalated, not
just "a file changed".

Demo (safe, temp folder, touches nothing real):

```bash
PYTHONPATH=src python demo.py
```

## Honest limits

**Unchanged is not safe.** This watches for change, not malice — pair it
with a scanner at install time. Baseline at install, from a source you
trust; a baseline taken after a compromise faithfully watches the
compromised version. Whoever can edit the baseline file can hide a
change — `init` prints the baseline's SHA-256, store it elsewhere.
Sampled hashing of huge files can miss a same-size middle edit. MCP
tool lists are a runtime thing; this fingerprints the config that
launches the server, not what the server later claims. Permission
labels are inferred from config. 12 tests passing on the build machine;
Windows/macOS scheduler snippets are printed, not auto-installed, and
not yet run on real hardware of those systems.

By PixelDonkeyStudio. Measured, not estimated. MIT licensed.
