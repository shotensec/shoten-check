# shoten-check

Deterministic static security scanner for AI agent setups, MCP configurations, Python startup hooks, and chat-template renderers.

`shoten-check` runs 17 rules across three layers of an AI repository: **L6 Agent Harness**, **L3 Runner and Startup**, and **L2 Chat Template**. It uses only the Python 3.11+ standard library, runs completely offline, sends zero telemetry, and is licensed under Apache-2.0.

Findings never print secret values or copy raw source lines.

## Quickstart

### Install

```bash
pip install shoten-check
```

Or run directly from a local checkout:

```bash
git clone https://github.com/shotensec/shoten-check.git
python3 -m shoten_check /path/to/repo
```

### Common commands

```bash
# Scan the current repository
shoten-check .

# Output a single JSON document (schema v1)
shoten-check . --json

# Fail a build when any high or critical finding is present
shoten-check . --fail-on high

# Treat every file as tracked (for exported trees without a .git folder)
shoten-check /path/to/export --assume-tracked

# Print installed version
shoten-check --version
```

### Exit codes

| Code | Meaning |
|---|---|
| `0` | The check completed. Without `--fail-on`, `0` is returned even when findings exist. |
| `1` | At least one finding met or exceeded the `--fail-on` threshold (`high` or `critical`). |
| `2` | Invalid arguments, or the target path could not be read. |

### GitHub Actions example

```yaml
name: AI harness hygiene
on: [pull_request]

jobs:
  shoten-check:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-python@v5
        with:
          python-version: "3.12"
      - run: pip install shoten-check
      - run: shoten-check . --fail-on high
```

## Rule coverage (v0.1.0)

`shoten-check` inspects instruction files (`AGENTS.md`, `CLAUDE.md`, `GEMINI.md`, `SKILL.md`, `.cursorrules`, `.windsurfrules`, `.clinerules`, `.goosehints`, `copilot-instructions.md`, and harness rule/command/agent folders), MCP configs, Git config/attributes, CI workflows, Python startup hooks, and dependency pins.

Severity below is the highest level each rule can report. Some rules emit lower severities for narrower exposure.

| ID | Layer | Max severity | What it checks |
|---|---|---|---|
| `L2-R03` | L2 | high | Chat-template renderer pinned below the sandboxed-Jinja version |
| `L3-R05` | L3 | critical | Python startup hook (`*.pth`, `sitecustomize.py`, `usercustomize.py`) that executes code on interpreter start |
| `L6-R01` | L6 | high | Secret file (`.env*`, `*.pem`, `*.key`, `.npmrc`, `.netrc`, `credentials.json`) inside the agent working tree |
| `L6-R02` | L6 | high | Hardcoded credential written into an agent or MCP config |
| `L6-R03` | L6 | high | Broad allow rule for a shell, interpreter, or read-anything command |
| `L6-R04` | L6 | high | Permission prompts bypassed or auto-approved (`bypassPermissions`, `approval_policy = never` outside read-only) |
| `L6-R05` | L6 | medium | Agent sandbox disabled (`sandbox.enabled: false`, `danger-full-access`) or workspace network left open |
| `L6-R06` | L6 | medium | MCP server launched via `npx`, `bunx`, `pnpm dlx`, `uvx`, or `pipx` without an exact version pin |
| `L6-R08` | L6 | high | Hidden or injected text in agent-loaded files (Unicode tags, bidi controls, override phrases, directive HTML comments) |
| `L6-R09` | L6 | medium | Local agent state (`settings.local.json`, `CLAUDE.local.md`) committed or missing from `.gitignore` |
| `L6-R10` | L6 | medium | Skill or command frontmatter pre-approves shell access in `allowed-tools` |
| `L6-R11` | L6 | medium | Agent instruction files present without `CODEOWNERS` review coverage |
| `L6-R20` | L6 | medium | Duplicate JSON key in an agent or MCP config (including escape variants) |
| `L6-R25` | L6 | high | CI workflow or script lets outside input execute code or drive an unattended AI CLI |
| `L6-R29` | L6 | high | Repository `.git/config` or `.gitattributes` selects a program git executes (`textconv`, `fsmonitor`, diff, filters) |
| `L6-R33` | L6 | medium | Skill or instruction text downloads and executes remote code, exfiltrates data, or reads credential stores |
| `L6-R34` | L6 | medium | Skill documentation launches an MCP server without an exact version pin |

## Scoring and grades

Every scan starts at **100** and applies deterministic deductions:

1. Severity weights: `critical` = 40, `high` = 20, `medium` = 8, `low` = 2.
2. For each rule that fires, subtract the weight of its worst finding, plus one quarter of the weight of each additional finding from that same rule, capped at twice that rule's worst finding weight.
3. Score caps: any `critical` finding caps the total score at **39**; any `high` finding caps it at **79**.
4. Letter grades:
   - **A**: 90 to 100
   - **B**: 80 to 89
   - **C**: 70 to 79
   - **D**: 60 to 69
   - **F**: below 60

If `ai_files_found` is `0`, most L6 rules had nothing to inspect. An `A` on a repository with zero agent or MCP files means nothing was found to check, not that an AI stack was audited.

## Honest limits

Static pattern matching is fast and repeatable, and it has clear boundaries:

- **Paraphrased attacks:** Deterministic rules miss novel, obfuscated, or paraphrased prompt-injection wording that avoids known patterns. An `A` means these 17 rules found little or nothing; it is not a security certificate.
- **Code fences:** Override phrases and directive HTML comments inside Markdown code fences are skipped. An unclosed code fence hides the rest of that file from those two checks.
- **File and volume bounds:** Files larger than 1 MB, symlinks, `node_modules`, and cache folders are skipped. Each run examines at most 20,000 candidate files and reports at most 20 findings per rule per file.
- **Out of scope:** Running services, installed OS or Python packages, model weights, network reachability, and live MCP server tool descriptions are not inspected by `shoten-check`.

## Where shoten-check fits in Shoten

`shoten-check` is the open-source baseline. Use it standalone in your terminal or CI, or pair it with hosted Shoten when you need deeper coverage.

| Tier | What it covers | Best for |
|---|---|---|
| **shoten-check (Open Source, Apache-2.0)** | 17 deterministic rules across L6, L3, and L2. Offline, zero telemetry, Python 3.11+ stdlib. | Fast, repeatable baseline hygiene in local dev and CI. Shows how Shoten models AI repo risk. |
| **Shoten Free Login (`/check` and `/app`)** | Public repo checks on [shotensec.com/check](https://www.shotensec.com/check) with full `file:line` findings unlocked (including masked credential locations), plus local CLI scanning for private or self-hosted repositories via [shotensec.com/app](https://www.shotensec.com/app). | Maintainers and teams who want full locations for public checks or private-repo deterministic scans without sending raw source code. |
| **Shoten Full / AI-Verified (`/app`)** | All 72 rules plus the AI Judge (catches paraphrased prompt injection and multi-file logic that static patterns miss) and Nightly Watcher for ongoing drift. | Engineering and security teams auditing active agent estates, MCP servers, model files, and chat templates. |

## License

Apache License 2.0. Built and maintained by [Shoten](https://www.shotensec.com).
