# Rules manifest

`shoten-check` 0.1.0 ships 17 rules. All of them are deterministic, run offline and use only the Python standard library (3.11 or later).

Layers: **L2** chat template, **L3** runner and startup, **L6** agent harness.

## Rules

Severity is the highest a rule can report. The next table says when it reports less.

| ID | Layer | Max severity | Title |
|---|---|---|---|
| `L2-R03` | L2 | high | Chat-template renderer below the sandboxed-Jinja version |
| `L3-R05` | L3 | critical | Python startup hook runs code at every interpreter start |
| `L6-R01` | L6 | high | Secret file inside the agent's working tree |
| `L6-R02` | L6 | high | Credential written into an agent or MCP config |
| `L6-R03` | L6 | high | Broad allow rule for a shell, interpreter or read-anything command |
| `L6-R04` | L6 | high | Permission prompts bypassed or auto-approved |
| `L6-R05` | L6 | medium | Agent sandbox off or its network open |
| `L6-R06` | L6 | medium | MCP server launched without an exact version |
| `L6-R08` | L6 | high | Hidden or injected text in files an agent loads |
| `L6-R09` | L6 | medium | Local agent state is committed or not git-ignored |
| `L6-R10` | L6 | medium | Skill or command pre-approves the shell |
| `L6-R11` | L6 | medium | Agent instruction files have no code-owner review |
| `L6-R20` | L6 | medium | Duplicate JSON key in an agent or MCP config |
| `L6-R25` | L6 | high | CI workflow or script lets outside input run code or drive an unattended AI CLI |
| `L6-R29` | L6 | high | Repository git config or attributes choose a program that git runs |
| `L6-R33` | L6 | medium | Skill or rules text runs remote code, sends data out or reads credential stores |
| `L6-R34` | L6 | medium | Skill docs launch an MCP server without an exact version |

## What each rule reads and reports

| ID | Files | When it fires |
|---|---|---|
| `L2-R03` | requirements*.txt, constraints*.txt, pyproject.toml, poetry.lock, uv.lock, pdm.lock | An exact pin, lock entry or upper bound that can only resolve below the fixed version. Open ranges are not reported. |
| `L3-R05` | *.pth, sitecustomize.py, usercustomize.py (also inside .venv) | critical: the hook decodes, executes or reaches the network. medium: any other unknown executable hook. |
| `L6-R01` | .env*, *.pem, *.key, *.p12, .npmrc, .netrc, credentials.json and similar | high: a real-looking secret is present. low: the same under a test, example or docs folder. Placeholders and *.example files are ignored. |
| `L6-R02` | agent and MCP configs | Provider tokens anywhere in the file, and literal values in env, headers, args and URL parameters. |
| `L6-R03` | agent settings | high: wildcard shell or interpreter. medium: wildcard on a command that reads any file, such as cat or grep. |
| `L6-R04` | agent settings | bypassPermissions, approval_policy = never outside a read-only sandbox, and auto-run switches. |
| `L6-R05` | agent settings | sandbox.enabled false, danger-full-access, or workspace network access on. |
| `L6-R06` | agent and MCP configs | npx, bunx, pnpm dlx, uvx and pipx launches without an exact version. |
| `L6-R08` | instruction, skill and agent config files | high: Unicode tags, bidi controls, or hidden characters next to directive text. medium: other hidden characters, override phrases, HTML comments that instruct the agent. low: one stray zero-width character. |
| `L6-R09` | settings.local.json, CLAUDE.local.md | medium: committed. low: not covered by the repository's .gitignore. Needs a Git checkout or --assume-tracked. |
| `L6-R10` | skill and command frontmatter | medium: unrestricted Bash in allowed-tools. low: a scoped Bash command. |
| `L6-R11` | whole repository | medium: more than three instruction files and no CODEOWNERS. low: one to three. Needs a Git checkout or --assume-tracked. |
| `L6-R20` | agent and MCP configs (JSON) | The same key twice in one object, including keys that differ only by escaping. |
| `L6-R25` | .github/workflows, package.json, shell scripts, Makefile | high: event text in a script on an outsider-triggered workflow, pull request code checked out in pull_request_target, or an AI CLI with approvals off on outside input or at install. medium: the same patterns with less exposure. |
| `L6-R29` | .git/config, embedded bare repositories, .gitattributes | high: textconv, diff command or fsmonitor program. medium: pager, ssh command, filter or merge driver, shell alias. low: editor, hooks path, credential helper, custom driver names. |
| `L6-R33` | instruction and skill files | Download-and-run, decode-and-run, data-sink endpoints, file uploads, credential store reads. |
| `L6-R34` | SKILL.md and documents in a skill folder | MCP launch commands and JSON snippets without an exact version. Shell lines count only when they mention MCP. |

Instruction files are `AGENTS.md`, `CLAUDE.md`, `GEMINI.md`, `SKILL.md`, `.cursorrules`, `.windsurfrules`, `.clinerules`, `.goosehints`, `copilot-instructions.md` and the rule, command and agent folders of the common harnesses.

## Command line

```
shoten-check <path> [--json] [--fail-on high|critical] [--assume-tracked] [--version]
```

| Option | Effect |
|---|---|
| `--json` | Print one JSON document instead of text. |
| `--fail-on` | Exit 1 when a finding has this severity or worse. |
| `--assume-tracked` | Treat every file as committed. Use it on an exported tree that has no `.git` folder. |

| Exit code | Meaning |
|---|---|
| 0 | The check ran. Without `--fail-on` this is returned even when there are findings. |
| 1 | A finding reached the `--fail-on` severity. |
| 2 | Wrong arguments, or the path could not be checked. |

## JSON output

| Field | Type | Meaning |
|---|---|---|
| `schema_version` | integer | `1` |
| `tool`, `tool_version` | string | `shoten-check` and its version |
| `grade` | string | `A`, `B`, `C`, `D` or `F` |
| `score` | integer | 0 to 100 |
| `findings_total` | integer | Number of findings |
| `severity_counts` | object | Counts for `critical`, `high`, `medium`, `low` |
| `layer_summary` | object | For `L2`, `L3` and `L6`: `total` and the four severity counts |
| `rules_checked` | array of strings | Rule IDs in this version |
| `ai_files_found` | integer | Agent instruction and config files found. With `0`, most rules had nothing to check. |
| `files_examined`, `files_skipped` | integer | Files read; files too large, binary or unreadable |
| `complete` | boolean | `false` when the file limit was reached |
| `notes` | array of strings | Limits that applied to this run |
| `findings` | array | Sorted by severity, rule, path and line |

Each finding has `rule_id`, `layer`, `severity`, `title`, `path`, `line`, `location` (`path:line`), `message` and `fix`. Paths are relative to the checked folder. Findings never contain a secret value or a copy of the source line. Findings about a whole file use line 1.

## Score

1. Start at 100.
2. Each rule that fired subtracts the weight of its worst finding (critical 40, high 20, medium 8, low 2), plus a quarter of the weight of every further finding, up to twice the weight of the worst one.
3. A critical finding caps the score at 39. A high finding caps it at 79.
4. A is 90 or more, B 80, C 70, D 60, and F is anything lower.

## Limits

- Pattern checks miss paraphrased or purpose-built malicious text. An A means these 17 rules found little or nothing. It does not mean the repository is safe.
- Text inside code fences is not checked for override phrases or HTML comments. An unclosed fence hides the rest of a file from those two checks.
- Files over 1 MB, symlinks, `node_modules` and cache folders are not read. At most 20,000 candidate files are read per run.
- At most 20 findings are reported per rule and file.
- Running services, installed packages, model weights and MCP tool descriptions are out of scope.
