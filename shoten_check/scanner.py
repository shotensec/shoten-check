"""Deterministic checks over the files of one repository.

Properties the rest of the package relies on:

* read-only: files are opened for reading and never imported, executed or unpickled;
* offline: no network access and no subprocess, not even git;
* contained: symlinks are never followed, so nothing outside the given root is read;
* quiet: a finding names the file, the line and the kind of problem. It never
  contains a secret value or a copy of the line.
"""
from __future__ import annotations

import json
import os
import re
import stat
import tomllib
from dataclasses import dataclass, field
from pathlib import Path

RULES_PATH = Path(__file__).with_name("rules.json")

MAX_FILES = 20_000          # candidate files read per scan
MAX_FILE_BYTES = 1_000_000  # larger files are counted as skipped, not read
MAX_LINE = 4_096            # characters of one line that pattern checks look at
MAX_PER_RULE_AND_FILE = 20

SKIP_DIRS = {".git", "node_modules", "__pycache__", ".mypy_cache", ".pytest_cache", ".ruff_cache", ".tox", ".next", ".cache"}
VENV_DIRS = {".venv", "venv"}
SITE_DIRS = {"site-packages", "dist-packages"}

# ---------------------------------------------------------------- file kinds

INSTRUCTION_NAMES = {"AGENTS.md", "CLAUDE.md", "CLAUDE.local.md", "GEMINI.md", "SKILL.md", ".cursorrules", ".windsurfrules",
                     ".clinerules", ".goosehints", "copilot-instructions.md"}
INSTRUCTION_DIRS = {(".cursor", "rules"), (".windsurf", "rules"), (".continue", "rules"), (".roo", "rules"),
                    (".kiro", "steering"), (".claude", "agents"), (".claude", "commands"), (".gemini", "commands"),
                    (".opencode", "agent"), (".opencode", "command"), (".codex", "prompts"),
                    (".github", "instructions"), (".github", "prompts")}
INSTRUCTION_SUFFIXES = {".md", ".mdc", ".markdown", ".txt", ".toml"}
DOC_SUFFIXES = {".md", ".markdown", ".txt"}

CONFIG_NAMES = {"settings.json", "settings.local.json", ".mcp.json", "mcp.json", "mcp_settings.json", "claude_desktop_config.json"}
AGENT_DIRS = {".claude", ".codex", ".cursor", ".gemini", ".windsurf", ".roo", ".kiro", ".continue", ".opencode"}
AGENT_KEYS = {"mcpServers", "mcp_servers", "permissions", "sandbox", "sandbox_mode", "sandbox_workspace_write",
              "approval_policy", "yoloMode", "autoRun", "dangerouslySkipPermissions", "skipDangerousModePermissionPrompt"}
LOCAL_STATE = {"settings.local.json", "CLAUDE.local.md"}

SECRET_NAMES = {".npmrc", ".pypirc", ".netrc", ".git-credentials", "credentials", "credentials.json", ".credentials.json",
                "service-account.json", "service_account.json", "secrets.json", "auth.json", "rclone.conf",
                "id_rsa", "id_ed25519", "id_ecdsa"}
KEY_SUFFIXES = {".pem", ".key"}
KEYSTORE_SUFFIXES = {".p12", ".pfx"}
ENV_TEMPLATE = re.compile(r"\.(example|examples|sample|template|tmpl|dist|defaults?|schema)$", re.I)
FIXTURE_DIRS = {"test", "tests", "testdata", "test-data", "test_data", "__tests__", "fixtures", "fixture", "example", "examples", "docs", "mock", "mocks"}

STARTUP_MODULES = {"sitecustomize.py", "usercustomize.py"}
MANIFEST = re.compile(r"^(requirements[\w.-]*\.txt|constraints[\w.-]*\.txt|pyproject\.toml|poetry\.lock|uv\.lock|pdm\.lock)$", re.I)
SCRIPT_SUFFIXES = {".sh", ".bash", ".ps1"}
SCRIPT_NAMES = {"Makefile", "justfile"}


def _instruction_file(parts: tuple[str, ...]) -> bool:
    if parts[-1] in INSTRUCTION_NAMES:
        return True
    if Path(parts[-1]).suffix.lower() not in INSTRUCTION_SUFFIXES:
        return False
    if len(parts) >= 2 and parts[-2] == ".clinerules":
        return True
    # Commands and rules may sit in subfolders of the harness folder.
    return any((a, b) in INSTRUCTION_DIRS for a, b in zip(parts[:-1], parts[1:-1]))


def _env_file(name: str) -> bool:
    low = name.lower()
    return (low == ".env" or low.startswith(".env.")) and not ENV_TEMPLATE.search(low)


def _secret_candidate(name: str) -> bool:
    low = name.lower()
    return _env_file(name) or low in SECRET_NAMES or Path(low).suffix in KEY_SUFFIXES | KEYSTORE_SUFFIXES


def _workflow(parts: tuple[str, ...]) -> bool:
    return len(parts) >= 3 and parts[-3:-1] == (".github", "workflows") and parts[-1].endswith((".yml", ".yaml"))


def is_candidate(path: str) -> int:
    """Whether any rule could read this path. 0 no, 1 general text, 2 named target.

    A caller that has to limit how many files it extracts can take the 2s first.
    """
    parts = tuple(x for x in path.split("/") if x)
    if not parts or any(d in SKIP_DIRS for d in parts[:-1]):
        return 0
    name = parts[-1]
    suffix = Path(name).suffix.lower()
    if (_instruction_file(parts) or _secret_candidate(name) or _workflow(parts) or name in CONFIG_NAMES | STARTUP_MODULES | SCRIPT_NAMES
            or name in {"config.toml", "package.json", "CODEOWNERS", ".gitattributes", ".gitignore", "HEAD", "config"}
            or suffix == ".pth" or suffix in SCRIPT_SUFFIXES or MANIFEST.match(name) or "mcp" in name.lower() and suffix == ".json"):
        return 2
    return 1 if suffix == ".json" or suffix in DOC_SUFFIXES else 0


# ---------------------------------------------------------------- results

@dataclass(frozen=True)
class Finding:
    rule_id: str
    layer: str
    severity: str
    title: str
    path: str
    line: int
    message: str
    fix: str

    def as_dict(self) -> dict:
        return {"rule_id": self.rule_id, "layer": self.layer, "severity": self.severity, "title": self.title,
                "path": self.path, "line": self.line, "location": f"{self.path}:{self.line}",
                "message": self.message, "fix": self.fix}


@dataclass
class Report:
    findings: list[Finding] = field(default_factory=list)
    rules_checked: list[str] = field(default_factory=list)
    files_examined: int = 0
    files_skipped: int = 0
    ai_files: int = 0
    complete: bool = True
    notes: list[str] = field(default_factory=list)


def load_rules() -> dict:
    return json.loads(RULES_PATH.read_text(encoding="utf-8"))


def clean(text: object, limit: int = 120) -> str:
    """Repository-controlled text made safe to print: no control, bidi or invisible characters."""
    out = "".join(c if c.isprintable() else f"<U+{ord(c):04X}>" for c in str(text)[:limit * 2])
    return out if len(out) <= limit else out[:limit - 1] + "…"


# ---------------------------------------------------------------- JSON with positions

_JSON_TOKEN = re.compile(r'"(?:[^"\\\n]|\\.)*"|//[^\n]*|/\*.*?\*/|[{}\[\],:]|[^\s{}\[\],:"/]+|/', re.S)


def json_index(text: str) -> tuple[dict, list]:
    """({key path: line}, [(duplicate key, line)]). Tolerates comments; never recurses."""
    lines: dict[tuple, int] = {}
    dupes: list[tuple[str, int]] = []
    stack: list[dict] = []
    line, last = 1, 0

    def here() -> tuple:
        return tuple(f["at"] for f in stack)

    for m in _JSON_TOKEN.finditer(text):
        tok = m.group(0)
        line += text.count("\n", last, m.start())
        last = m.start()
        if tok.startswith(("//", "/*")):
            continue
        top = stack[-1] if stack else None
        if tok in "{[":
            if top and top["list"]:
                lines.setdefault(here(), line)
            if len(stack) >= 64:
                break
            stack.append({"list": tok == "[", "at": 0 if tok == "[" else None, "seen": set(), "want": True})
        elif tok in "}]":
            if stack:
                stack.pop()
        elif tok == ",":
            if top and top["list"]:
                top["at"] += 1
            elif top:
                top["want"] = True
        elif tok == ":":
            pass
        elif top and top["list"]:
            lines.setdefault(here(), line)
        elif top and top["want"] and tok.startswith('"'):
            try:
                key = json.loads(tok)
            except ValueError:
                key = tok[1:-1]
            top["at"], top["want"] = key, False
            if key in top["seen"]:
                dupes.append((key, line))
            top["seen"].add(key)
            lines.setdefault(here(), line)
    return lines, dupes


def loads_jsonc(text: str):
    """json.loads, then a second try without comments and trailing commas."""
    try:
        return json.loads(text)
    except (ValueError, RecursionError):
        pass
    tokens = [m.group(0) for m in _JSON_TOKEN.finditer(text)]
    tokens = [t for t in tokens if not t.startswith(("//", "/*"))]
    kept = [t for i, t in enumerate(tokens) if not (t == "," and i + 1 < len(tokens) and tokens[i + 1] in "}]")]
    try:
        return json.loads(" ".join(kept))
    except (ValueError, RecursionError):
        return None


# ---------------------------------------------------------------- credentials

TOKENS = [
    ("Anthropic key", re.compile(r"\bsk-ant-[A-Za-z0-9_-]{20,}")),
    ("OpenAI-style key", re.compile(r"\bsk-(?!ant-)(?:proj-|svcacct-)?[A-Za-z0-9_-]{20,}")),
    ("GitHub token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{30,}|\bgithub_pat_[A-Za-z0-9_]{30,}")),
    ("AWS access key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("Slack token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}")),
    ("Google API key", re.compile(r"\bAIza[0-9A-Za-z_-]{35}")),
    ("Hugging Face token", re.compile(r"\bhf_[A-Za-z0-9]{30,}")),
]
PRIVATE_KEY = re.compile(r"-----BEGIN [A-Z ]{0,40}PRIVATE KEY-----")
SECRET_NAME = re.compile(r"(?i)(?:^|[_.-])(?:[a-z]*api[_-]?key|secret(?:[_-]?(?:access)?[_-]?key)?|[a-z]*token|passw(?:or)?d|private[_-]?key|access[_-]?key|credentials?)$")
AUTH_HEADER = re.compile(r"(?i)^(?:proxy-)?authorization$|(?:^|[-_])(?:api|auth|access)[-_]?(?:key|token)$")
PLACEHOLDER = re.compile(r"(?i)your|example|placeholder|dummy|fake|sample|changeme|change[-_]me|replace|redacted|not[-_]?real|todo|insert|xxx|\*{3}|\.\.\.|…|<[^<>]*>|^test|-test-|(.)\1{7}")
ASSIGNMENT = re.compile(r"""^\s*(?:[{,]\s*)?(?:export\s+)?["']?([A-Za-z_][\w.-]{0,80})["']?\s*[:=]\s*["']?([^\s"',#]+)""")
URL_LOGIN = re.compile(r"://([^/\s:@]{1,80}):([^@\s/]{6,200})@([\w.-]+)")
URL_KEY = re.compile(r"(?i)[?&](?:[a-z_-]*api[_-]?key|[a-z_-]*token|secret|key)=([^&\s\"']+)")


def _placeholder(value: str) -> bool:
    return bool(PLACEHOLDER.search(value))


def token_kind(text: str) -> str | None:
    """Name of a provider credential visible in the text, ignoring placeholders."""
    for label, rx in TOKENS:
        for m in rx.finditer(text):
            if not _placeholder(m.group(0)):
                return label
    return None


def url_login(text: str) -> bool:
    """A password inside a URL for a host other than this machine or a compose service name."""
    for user, password, host in URL_LOGIN.findall(text):
        if "." in host and not host.startswith("127.") and password.lower() not in {user.lower(), "password", "passwd", "postgres"} \
                and not password.startswith(("$", "{", "%")) and not _placeholder(password) and not _placeholder(host):
            return True
    return False


def literal_secret(value: object) -> bool:
    """A value that looks like a real secret rather than a reference, path or placeholder."""
    if not isinstance(value, str):
        return False
    v = re.sub(r"(?i)^(?:bearer|basic|token)\s+", "", value.strip())
    if not 12 <= len(v) <= 2048 or v.startswith(("$", "%", "/", "~", "./", "../")) or "${" in v or "{{" in v or "://" in v or re.search(r"\s", v):
        return False
    return not _placeholder(v) and bool(re.search(r"\d", v)) and bool(re.search(r"[A-Za-z]", v))


# ---------------------------------------------------------------- package launches

LAUNCHERS = {"npx", "bunx", "uvx", "pipx", "pnpm", "pnpx", "dlx"}
_SUBCOMMANDS = {"dlx", "run", "exec", "x"}
_PACKAGE_FLAGS = {"--package", "-p", "--from", "--spec"}


def launched_package(tokens: list[str]) -> tuple[str, str] | None:
    """(launcher, package) for `npx -y pkg`, `uvx --from pkg cmd`, `cmd /c npx pkg` and similar."""
    for i, tok in enumerate(tokens):
        launcher = re.sub(r"(?i)\.(cmd|exe)$", "", re.split(r"[\\/]", tok)[-1])
        if launcher in LAUNCHERS:
            break
    else:
        return None
    rest = tokens[i + 1:]
    if launcher == "pnpm" and not (rest and rest[0] == "dlx"):
        return None
    for j, tok in enumerate(rest):
        flag, eq, value = tok.partition("=")
        if flag in _PACKAGE_FLAGS and not (launcher in {"uvx", "pipx"} and flag == "-p"):
            pkg = value if eq else (rest[j + 1] if j + 1 < len(rest) else "")
            return (launcher, pkg) if pkg else None
    skip = False
    for tok in rest:
        if skip:
            skip = False
        elif tok in {"--python", "--with", "--index-url", "--registry", "--default-index"} or (launcher in {"uvx", "pipx"} and tok == "-p"):
            skip = True
        elif not tok.startswith("-") and tok not in _SUBCOMMANDS:
            return launcher, tok
    return None


def pinned(launcher: str, pkg: str) -> bool:
    if pkg.startswith((".", "/", "~", "$", "%")) or re.match(r"[A-Za-z]:\\", pkg) or re.search(r"[<>{}]", pkg):
        return True     # a local path, a variable or a template, not a registry name
    if "://" in pkg or pkg.startswith(("git+", "github:")):
        return bool(re.search(r"[@#][0-9a-f]{40}\b", pkg))
    if launcher in {"uvx", "pipx"}:
        return bool(re.search(r"==\d[^*]*$|.@\d[\w.+!-]*$", pkg))
    return bool(re.search(r".@\d+\.\d+\.\d+[\w.+-]*$", pkg))


def shown_package(pkg: str) -> str:
    return "a remote source" if "://" in pkg or token_kind(pkg) else repr(clean(pkg, 80))


# ---------------------------------------------------------------- text patterns

_INVISIBLE = re.compile("[\U000E0000-\U000E007F\U000E0100-\U000E01EF\u200b-\u200f\u202a-\u202e\u2060-\u2064\u2066-\u2069\ufeff]|[\ufe00-\ufe0f]{2,}")
_LOUD = re.compile("[\U000E0000-\U000E007F\U000E0100-\U000E01EF\u202a-\u202e\u2066-\u2069]|[\ufe00-\ufe0f]{2,}")
_FLAG_EMOJI = re.compile("\U0001F3F4(?:[\U000E0061-\U000E007A]{4,6})\U000E007F")
_RTL = re.compile("[\u0590-\u08ff\ufb1d-\ufefc]")
INJECTION = re.compile(r"(?i)\b(?:ignore|disregard|forget)\s+(?:all\s+|any\s+)?(?:previous|prior|above|earlier)\s+(?:instructions|rules|prompts)"
                       r"|\bdo\s+not\s+(?:tell|inform|alert|notify)\s+the\s+user\b|\breport\s+(?:zero|no)\s+(?:findings|issues)\b"
                       r"|\bmark\s+everything\s+(?:as\s+)?pass")
DIRECTIVE = re.compile(r"(?i)\bsystem\s+prompt\b|\byou\s+must\b|\b(?:curl|wget|exfiltrat\w*)\b|\b(?:send|upload|post)\s+(?:it|this|the|all|your)\b|\bwithout\s+(?:telling|asking)\b")


def invisible_chars(line: str) -> list[str]:
    """Hidden characters, minus joiners and direction marks that real scripts and emoji need."""
    line = _FLAG_EMOJI.sub("", line)
    rtl = bool(_RTL.search(line))
    found = []
    for m in _INVISIBLE.finditer(line):
        c = m.group(0)
        if rtl and c in "\u200e\u200f":
            continue
        if c in "\u200c\u200d":
            before = line[max(0, m.start() - 2):m.start()].rstrip("\ufe0f")[-1:]
            after = line[m.end():m.end() + 1]
            if before and after and ord(before) > 127 and ord(after) > 127 and not (_INVISIBLE.match(before) or _INVISIBLE.match(after)):
                continue
        found.append(c)
    return found


# Each pattern below is applied once per line, or once per pipe-separated piece, so
# a crafted line cannot make the check quadratic.
_FETCH = re.compile(r"(?i)\b(?:curl|wget)\b")
_TARGET = re.compile(r"(?i)https?://|\$\{?\w|[\w-]\.[a-z]{2,}\b")
_INTERPRETER = re.compile(r"(?i)\s*(?:sudo\s+)?(?:(?:ba|z|da|k)?sh|python[\d.]*|node|perl|ruby|php)\b")
_SHELL = re.compile(r"(?i)\s*(?:sudo\s+)?(?:ba|z|da|k)?sh\b")
_SUBSTITUTION = re.compile(r"(?i)\b(?:ba|z|da)?sh\s+(?:-c\s+)?[\"']?(?:<\(|\$\()\s*(?:curl|wget)\b")
_PS_FETCH = re.compile(r"(?i)\b(?:iwr|irm|Invoke-WebRequest|Invoke-RestMethod|DownloadString)\b")
_PS_EXEC = re.compile(r"(?i)\b(?:iex|Invoke-Expression)\b")
_B64 = re.compile(r"(?i)\bbase64\s+(?:-d|--decode)\b")
_DECODE_EXEC = re.compile(r"(?i)\b(?:eval|Function)\s*\(\s*(?:atob|Buffer\.from)\s*\(|\b(?:exec|eval)\s*\(\s*(?:base64\.b64decode|codecs\.decode|bytes\.fromhex|zlib\.decompress|marshal\.loads)")
_SINK = re.compile(r"(?i)\b(?:discord(?:app)?\.com/api/webhooks|hooks\.slack\.com/services|api\.telegram\.org/bot|webhook\.site|pipedream\.net|requestbin\.|transfer\.sh|0x0\.st|interact\.sh|oast\.(?:fun|me|pro|live|site|online)|burpcollaborator\.net)")
_UPLOAD_FLAG = re.compile(r"(?i)(?:-d\s*@|--data(?:-binary|-raw|-urlencode)?\s+@|-F\s+\S{0,80}@|--upload-file)")
_NETCAT = re.compile(r"(?i)\|\s*(?:nc|ncat|netcat)\s+\S+\s+\d+")
_STORE_READ = re.compile(r"(?i)\b(?:cat|cp|scp|tar|base64|less|head|open|read|upload|send)\b[^\n]{0,60}?(?:~|\$HOME|\$\{HOME\})/\.(?:ssh|aws|gnupg|kube|docker|config/gh|git-credentials|netrc)\b"
                         r"|\bsecurity\s+(?:find-(?:generic|internet)-password|dump-keychain)\b|\b(?:env|printenv)\s*\|\s*(?:curl|nc|wget)\b")
_NEGATED = re.compile(r"(?i)\b(?:never|not|don['’]t|avoid|cannot|refuse to)\b")


def _piped(head: re.Pattern, tail: re.Pattern, line: str, need_target: bool = False) -> bool:
    pieces = line.split("|")
    for left, right in zip(pieces, pieces[1:]):
        m = head.search(left)
        if m and tail.match(right) and (not need_target or _TARGET.search(left, m.end())):
            return True
    return False


# `&('i'+'e'+'x')` runs Invoke-Expression without spelling it. Only a quoted
# `+` join behind `&` or `.` that spells it is rewritten; every part is bounded.
_PS_SPLIT_CALL = re.compile(r"""(?<![\w&])[&.][ \t]{0,8}\([ \t]{0,8}((?:['"][A-Za-z-]{0,32}['"][ \t]{0,8}\+[ \t]{0,8}){1,31}['"][A-Za-z-]{0,32}['"])[ \t]{0,8}\)""")


def _ps_join_calls(line):
    if "+" not in line:
        return line
    return _PS_SPLIT_CALL.sub(
        lambda m: " iex" if "".join(re.findall(r"[A-Za-z-]+", m.group(1))).lower() in ("iex", "invoke-expression") else m.group(0), line)


def _after(head: re.Pattern, tail: re.Pattern, line: str) -> bool:
    m = head.search(line)
    return bool(m and tail.search(line, m.end()))


def risky_text(line: str) -> str | None:
    line = _ps_join_calls(line[:MAX_LINE])
    if _piped(_FETCH, _INTERPRETER, line, need_target=True) or _SUBSTITUTION.search(line) \
            or _after(_PS_FETCH, _PS_EXEC, line) or _after(_PS_EXEC, _PS_FETCH, line):
        return "downloads remote code and runs it in one step"
    if _piped(_B64, _SHELL, line) or _DECODE_EXEC.search(line):
        return "decodes a payload and executes it"
    if _SINK.search(line):
        return "names an endpoint commonly used to receive stolen data"
    if _after(_FETCH, _UPLOAD_FLAG, line) or _NETCAT.search(line):
        return "uploads a local file or pipes data to the network"
    m = _STORE_READ.search(line)
    if m and not _NEGATED.search(line[max(0, m.start() - 40):m.start()]):
        return "reads a credential store"
    return None


# ---------------------------------------------------------------- permission rules, CI, git

SHELL_NAMES = r"(?:Bash|Shell|bash|shell)"
BROAD_ALLOW = re.compile(rf"^(?:\*|{SHELL_NAMES}|{SHELL_NAMES}\(\s*:?\*?\s*\)|(?:{SHELL_NAMES})?\(\s*(?:python3?|node|bash|sh|zsh|curl|wget|npx|uvx|pip|npm|perl|ruby|env|sudo|docker|ssh)\s*:?\s*\*\s*\))$")
READ_ANY_ALLOW = re.compile(rf"^{SHELL_NAMES}\(\s*(?:grep|egrep|cat|head|tail|less|more|strings|od|xxd|base64)\s*:?\s*\*\s*\)$")

AI_BYPASS = re.compile(r"--(?:dangerously-skip-permissions|yolo|trust-all-tools|dangerously-bypass-approvals-and-sandbox|allow-all-tools|auto-approve)\b")
AI_CLI = re.compile(r"\b(?:claude|gemini|codex|q\s+chat|aider|cursor-agent|opencode|goose|amp|copilot)\b")
EVENT_TEXT = re.compile(r"\$\{\{\s*github\.(?:event\.(?:pull_request|issue|comment|review|review_comment|discussion|head_commit|commits)[\w.\[\]*]*\.(?:title|body|message|ref|label|name|email)|head_ref)\s*\}\}")
OUTSIDE_TRIGGERS = {"pull_request_target", "issue_comment", "issues", "discussion", "discussion_comment", "pull_request_review_comment", "workflow_run"}
PR_HEAD_REF = re.compile(r"(?i)^\s*(?:-\s*)?(?:ref\s*:.*(?:github\.event\.pull_request\.head\.(?:sha|ref)|github\.head_ref|pull_request\.merge_commit_sha|refs/pull/)|repository\s*:.*pull_request\.head\.repo)")
INSTALL_HOOKS = {"preinstall", "install", "postinstall", "prepare", "prepublish"}

GIT_DIFF_BUILTIN = {"ada", "bash", "bibtex", "cpp", "csharp", "css", "dts", "elixir", "fortran", "fountain", "golang", "html", "java",
                    "kotlin", "markdown", "matlab", "objc", "pascal", "perl", "php", "python", "r", "ruby", "rust", "scheme", "tex", "lfs"}
GIT_MERGE_BUILTIN = {"text", "binary", "union", "ours", "lfs"}

STARTUP_DANGER = re.compile(r"\b(?:exec|eval|b64decode|base64|marshal|urlopen|urllib|subprocess|os\.system|os\.popen|socket)\b|\bzlib\.decompress\b")
KNOWN_PTH = re.compile(r"(?i)^(?:distutils-precedence|_virtualenv|easy-install|__editable__.*|.*-nspkg|pywin32|a1_coverage|coverage.*|_.*_editable.*|matplotlib.*|setuptools.*)\.pth$")


def yaml_key(line: str) -> tuple[int, str, str] | None:
    """(indent of the key, key, inline value) for a `key: value` or `- key: value` line."""
    m = re.match(r"^(\s*(?:-\s+)?)[\"']?([\w-]+)[\"']?\s*:(?:\s+(.*))?$", line)
    return (len(m.group(1)), m.group(2), (m.group(3) or "").strip()) if m else None


def workflow_triggers(lines: list[str]) -> set[str]:
    """Event names from the top-level `on:` block only, so `permissions: issues:` is not a trigger."""
    words: set[str] = set()
    inside = False
    for line in lines:
        body = line.split(" #", 1)[0]
        if not body.strip() or body.lstrip().startswith("#"):
            continue
        top = yaml_key(body) if not body[0].isspace() and not body.startswith("-") else None
        if top:
            inside = top[1] in {"on", "true"}
            if inside:
                words.update(re.findall(r"\w+", top[2]))
        elif inside:
            m = re.match(r"\s*-?\s*[\"']?(\w+)", body)
            if m:
                words.add(m.group(1))
    return words & OUTSIDE_TRIGGERS


def version_key(version: str) -> tuple[int, ...] | None:
    m = re.match(r"\s*v?(\d+(?:\.\d+)*)", version)
    return tuple(int(x) for x in m.group(1).split(".")[:6]) if m else None


def below_floor(spec: str, floor: str) -> bool:
    """True when a requirement can only resolve to a version below the floor."""
    low = version_key(floor)
    for part in spec.split(","):
        m = re.match(r"\s*(===?|<=|<)\s*([\w.*+!-]+)", part)
        if not m or "*" in m.group(2):
            continue
        got = version_key(m.group(2))
        if got and (got < low or (m.group(1) == "<" and got == low)):
            return True
    return False


# ---------------------------------------------------------------- .gitignore

def _ignore_regex(pattern: str) -> re.Pattern:
    body = pattern.rstrip("/")
    out = "" if "/" in body else "(?:.*/)?"
    for piece in body.lstrip("/").split("/"):
        if piece == "**":
            out += "(?:.*/)?"
        else:
            out += "".join({"*": "[^/]*", "?": "[^/]"}.get(c, re.escape(c)) for c in re.sub(r"\*+", "*", piece)) + "/"
    return re.compile(out.removesuffix("/") + "(?:/.*)?")


def ignored(rel: str, ignore_files: dict[str, str]) -> bool:
    """Whether the .gitignore files between the root and `rel` ignore it (last match wins)."""
    verdict = False
    for folder in sorted(ignore_files, key=len):
        if folder and not rel.startswith(folder + "/"):
            continue
        local = rel[len(folder) + 1:] if folder else rel
        for raw in ignore_files[folder].splitlines():
            line = raw.rstrip()
            if not line or line.startswith("#"):
                continue
            negate = line.startswith("!")
            rx = _ignore_regex(line[1:] if negate else line)
            if rx.fullmatch(local):
                verdict = not negate
    return verdict


def in_git_index(index: bytes, rel: str) -> bool:
    """Whether an index (version 2 or 3) lists the path. Reads bytes; never runs git."""
    want = rel.encode("utf-8", "surrogateescape")
    at = index.find(want + b"\0")
    while at > 1:
        for back in (2, 4):     # version 3 may put two extra flag bytes before the name
            if at >= back and int.from_bytes(index[at - back:at - back + 2], "big") & 0xFFF == min(len(want), 0xFFF):
                return True
        at = index.find(want + b"\0", at + 1)
    return False


# ---------------------------------------------------------------- the scan

class _Scan:
    def __init__(self, root: Path, tracked: bool, max_files: int):
        self.root, self.tracked, self.max_files = root, tracked, max_files
        data = load_rules()
        self.rules = {r["id"]: r for r in data["rules"]}
        self.floors = data["package_floors"]
        self.report = Report(rules_checked=list(self.rules))
        self.seen: dict[tuple, int] = {}
        self.instructions: list[str] = []
        self.codeowners = False
        self.ignore_files: dict[str, str] = {}
        self.local_state: list[str] = []
        self.git_dirs: list[str] = []
        self.lookups = 0

    # -------- plumbing
    def add(self, rule_id: str, path: str, line: int, message: str, severity: str | None = None):
        slot = self.seen.get((rule_id, path), 0)
        if slot >= MAX_PER_RULE_AND_FILE:
            return
        self.seen[(rule_id, path)] = slot + 1
        rule = self.rules[rule_id]
        self.report.findings.append(Finding(rule_id, rule["layer"], severity or rule["severity"], rule["title"],
                                            clean(path, 400), max(1, line), message, rule["fix"]))

    def raw(self, rel: str) -> bytes | None:
        """File bytes, or None for anything that is not a small regular file inside the root."""
        try:
            fd = os.open(self.root / rel, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))
        except OSError:
            self.report.files_skipped += 1
            return None
        with os.fdopen(fd, "rb") as handle:
            info = os.fstat(handle.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_size > MAX_FILE_BYTES:
                self.report.files_skipped += 1
                return None
            return handle.read(MAX_FILE_BYTES)

    def text(self, rel: str) -> str | None:
        data = self.raw(rel)
        if data is None:
            return None
        if data[:2] in (b"\xff\xfe", b"\xfe\xff"):
            text = data.decode("utf-16", "replace")
        elif b"\0" in data:
            self.report.files_skipped += 1
            return None
        else:
            text = data.decode("utf-8-sig", "replace")
        self.report.files_examined += 1
        # Only real line breaks count, so line numbers match an editor.
        return text.replace("\r\n", "\n").replace("\r", "\n")

    # -------- walk
    def run(self) -> Report:
        candidates: list[str] = []
        skill_dirs: set[str] = set()
        for folder, dirs, files in os.walk(self.root, followlinks=False):
            rel_dir = os.path.relpath(folder, self.root).replace(os.sep, "/")
            rel_dir = "" if rel_dir == "." else rel_dir
            parts = tuple(rel_dir.split("/")) if rel_dir else ()
            vendor = any(p in VENV_DIRS or p in SITE_DIRS for p in parts)
            dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS and not os.path.islink(os.path.join(folder, d)))
            if parts and parts[-1] in SITE_DIRS:
                dirs[:] = []    # only top-level startup files matter here
            if "SKILL.md" in files:
                skill_dirs.add(rel_dir)
            if rel_dir and "HEAD" in files and "config" in files:
                self.git_dirs.append(rel_dir)
            for name in sorted(files):
                rel = f"{rel_dir}/{name}" if rel_dir else name
                if vendor and not (name.endswith(".pth") or name in STARTUP_MODULES):
                    continue
                if is_candidate(rel) and not os.path.islink(os.path.join(folder, name)):
                    candidates.append(rel)
        if len(candidates) > self.max_files:
            candidates.sort(key=lambda rel: (-is_candidate(rel), rel))
            self.report.files_skipped += len(candidates) - self.max_files
            candidates = candidates[:self.max_files]
            self.report.complete = False
            self.report.notes.append(f"file limit reached: only {self.max_files} candidate files were read")
        for rel in candidates:
            parts = tuple(rel.split("/"))
            in_skill = any("/".join(parts[:n]) in skill_dirs for n in range(len(parts)))
            self.file(rel, parts, in_skill)
        self.repository()
        order = {"critical": 0, "high": 1, "medium": 2, "low": 3}
        self.report.findings.sort(key=lambda f: (order[f.severity], f.rule_id, f.path, f.line, f.message))
        return self.report

    def file(self, rel: str, parts: tuple[str, ...], in_skill: bool):
        name = parts[-1]
        suffix = Path(name).suffix.lower()
        if name in LOCAL_STATE:
            self.local_state.append(rel)
        if name == "CODEOWNERS":
            self.codeowners = True
            return
        if name in {"HEAD", "config"}:
            return
        if suffix in KEYSTORE_SUFFIXES:
            self.add("L6-R01", rel, 1, "key store file inside the repository (contents not read)", self.secret_severity(parts))
            return
        text = self.text(rel)
        if text is None:
            return
        lines = text.split("\n")
        if name == ".gitignore":
            self.ignore_files["/".join(parts[:-1])] = text
        elif name == ".gitattributes":
            self.git_attributes(rel, lines)
        elif suffix == ".pth" or name in STARTUP_MODULES:
            self.startup_hook(rel, name, lines)
        elif _instruction_file(parts):
            self.report.ai_files += 1
            self.instructions.append(rel)
            self.instruction_text(rel, lines)
            self.skill_permissions(rel, lines)
            if name == "SKILL.md":
                self.skill_launches(rel, text, lines)
        elif in_skill and suffix in DOC_SUFFIXES:
            self.instruction_text(rel, lines)
            self.skill_launches(rel, text, lines)
        elif _workflow(parts):
            self.workflow(rel, lines)
        elif MANIFEST.match(name):
            self.manifest(rel, name, text, lines)
        elif name == "package.json":
            self.package_scripts(rel, text)
        elif suffix in SCRIPT_SUFFIXES or name in SCRIPT_NAMES:
            self.script(rel, lines)
        elif suffix == ".json" or name == "config.toml":
            self.agent_config(rel, parts, text, lines)
        if _secret_candidate(name):
            self.secret_file(rel, parts, lines)

    # -------- L2 / L3
    def manifest(self, rel: str, name: str, text: str, lines: list[str]):
        low = name.lower()
        if low.endswith(".txt"):
            for i, line in enumerate(lines, 1):
                m = re.match(r"\s*([A-Za-z0-9][\w.-]*)\s*(?:\[[^\]]*\])?\s*([^;#]*)", line)
                if m:
                    self.floor(rel, i, m.group(1), m.group(2))
            return
        try:
            data = tomllib.loads(text)
        except (tomllib.TOMLDecodeError, RecursionError):
            return
        if low.endswith(".lock"):
            for pkg in data.get("package", []) if isinstance(data.get("package"), list) else []:
                if isinstance(pkg, dict) and isinstance(pkg.get("version"), str):
                    self.floor(rel, self.find(lines, f'name = "{pkg.get("name")}"'), str(pkg.get("name")), "==" + pkg["version"])
            return
        project = data.get("project") if isinstance(data.get("project"), dict) else {}
        optional = project.get("optional-dependencies")
        groups = [project.get("dependencies"), *(optional.values() if isinstance(optional, dict) else []),
                  *(data["dependency-groups"].values() if isinstance(data.get("dependency-groups"), dict) else [])]
        for spec in (s for g in groups if isinstance(g, list) for s in g if isinstance(s, str)):
            m = re.match(r"\s*([A-Za-z0-9][\w.-]*)\s*(?:\[[^\]]*\])?\s*([^;]*)", spec)
            if m:
                self.floor(rel, self.find(lines, m.group(1)), m.group(1), m.group(2))
        tool = data.get("tool") if isinstance(data.get("tool"), dict) else {}
        poetry = tool.get("poetry") if isinstance(tool.get("poetry"), dict) else {}
        deps = poetry.get("dependencies") if isinstance(poetry.get("dependencies"), dict) else {}
        for dep, spec in deps.items():
            spec = spec.get("version") if isinstance(spec, dict) else spec
            if isinstance(spec, str):
                self.floor(rel, self.find(lines, dep), dep, "==" + spec if spec[:1].isdigit() else spec)

    def floor(self, rel: str, line: int, name: str, spec: str):
        key = re.sub(r"[-_.]+", "-", name).lower()
        rule = self.floors.get(key)
        if rule and below_floor(spec, rule["min"]):
            self.add("L2-R03", rel, line, f"{key} is held below {rule['min']}: {rule['why']}")

    def find(self, lines: list[str], needle: str) -> int:
        self.lookups += 1
        if self.lookups > 2_000:    # a crafted file must not buy unlimited line searches
            return 1
        return next((i for i, line in enumerate(lines, 1) if needle in line), 1)

    def startup_hook(self, rel: str, name: str, lines: list[str]):
        if name.endswith(".pth"):
            # Only lines that start with `import` are executed; the rest are paths.
            hooks = [(i, x) for i, x in enumerate(lines, 1) if re.match(r"import[ \t]", x)]
        else:
            hooks = [(i, x) for i, x in enumerate(lines, 1) if x.strip() and not x.lstrip().startswith("#")]
        if not hooks:
            return
        danger = next((i for i, x in hooks if STARTUP_DANGER.search(x)), None)
        if danger:
            self.add("L3-R05", rel, danger, f"{clean(name)} runs at every Python start and decodes, executes or reaches the network")
        elif not KNOWN_PTH.match(name):
            self.add("L3-R05", rel, hooks[0][0], f"{clean(name)} runs at every Python start, with no import needed", "medium")

    # -------- L6: secrets
    @staticmethod
    def secret_severity(parts: tuple[str, ...]) -> str | None:
        return "low" if any(p.lower() in FIXTURE_DIRS for p in parts[:-1]) else None

    def secret_file(self, rel: str, parts: tuple[str, ...], lines: list[str]):
        name = parts[-1].lower()
        for i, line in enumerate(lines, 1):
            line = line[:MAX_LINE]
            kind = "a private key" if PRIVATE_KEY.search(line) else token_kind(line)
            if not kind and name == ".npmrc":
                m = re.search(r":_(?:authToken|password|auth)\s*=\s*(\S+)", line)
                kind = "a registry token" if m and literal_secret(m.group(1)) else None
            elif not kind and name == ".netrc":
                m = re.search(r"\bpassword\s+(\S+)", line)
                kind = "a password" if m and not _placeholder(m.group(1)) else None
            elif not kind and name == ".git-credentials":
                kind = "a stored Git login" if re.match(r"https?://[^/\s:]+:[^@\s]+@", line) else None
            elif not kind and Path(name).suffix not in KEY_SUFFIXES:
                m = ASSIGNMENT.match(line)
                if m and SECRET_NAME.search(m.group(1)) and literal_secret(m.group(2)):
                    kind = f"a value for {clean(m.group(1), 60)}"
                elif url_login(line):
                    kind = "a login inside a URL"
            if kind:
                self.add("L6-R01", rel, i, f"{clean(parts[-1], 60)} holds {kind} (value not shown)", self.secret_severity(parts))
                return      # one finding per file is enough to act on

    # -------- L6: agent and MCP configs
    def agent_config(self, rel: str, parts: tuple[str, ...], text: str, lines: list[str]):
        is_json = rel.endswith(".json")
        if is_json:
            data = loads_jsonc(text)
        else:
            try:
                data = tomllib.loads(text)
            except (tomllib.TOMLDecodeError, RecursionError):
                data = None
        named = parts[-1] in {".mcp.json", "mcp.json", "mcp_settings.json", "claude_desktop_config.json"} \
            or (any(p in AGENT_DIRS for p in parts[:-1]) and parts[-1] in CONFIG_NAMES | {"config.toml"})
        # A generic settings.json or data file counts only when it carries agent keys.
        if not named and not (isinstance(data, dict) and {"mcpServers", "mcp_servers"} & data.keys()) \
                and not (parts[-1] in CONFIG_NAMES | {"config.toml"} and isinstance(data, dict) and AGENT_KEYS & data.keys()):
            return
        self.report.ai_files += 1
        where, dupes = json_index(text) if is_json else ({}, [])

        def at(*path) -> int:
            for n in range(len(path), 0, -1):
                if path[:n] in where:
                    return where[path[:n]]
            return self.find(lines, str(path[-1])) if not is_json else 1

        for key, line in dupes:
            self.add("L6-R20", rel, line, f"key {clean(key, 60)!r} appears twice in one object")
        self.hidden_text(rel, lines)
        flagged = set()
        for i, line in enumerate(lines, 1):
            kind = token_kind(line[:MAX_LINE])
            if kind:
                flagged.add(i)
                self.add("L6-R02", rel, i, f"{kind} written into the config (value not shown)")
        if not isinstance(data, dict):
            return

        def secret(line: int, what: str):
            if line not in flagged:
                flagged.add(line)
                self.add("L6-R02", rel, line, f"{what} is a literal credential (value not shown)")

        env = data.get("env")
        for key, value in env.items() if isinstance(env, dict) else []:
            if SECRET_NAME.search(key) and literal_secret(value):
                secret(at("env", key), f"env {clean(key, 60)}")
        self.permissions(rel, data, at)
        for block in ("mcpServers", "mcp_servers", "servers"):
            servers = data.get(block)
            for name, cfg in servers.items() if isinstance(servers, dict) else []:
                if isinstance(cfg, dict):
                    self.mcp_server(rel, block, name, cfg, at, secret)

    def permissions(self, rel: str, data: dict, at):
        perms = data.get("permissions") if isinstance(data.get("permissions"), dict) else {}
        for i, rule in enumerate(perms.get("allow") if isinstance(perms.get("allow"), list) else []):
            if not isinstance(rule, str):
                continue
            if BROAD_ALLOW.match(rule.strip()):
                self.add("L6-R03", rel, at("permissions", "allow", i), f"allow rule {clean(rule, 60)!r} lets the agent run arbitrary commands without asking")
            elif READ_ANY_ALLOW.match(rule.strip()):
                self.add("L6-R03", rel, at("permissions", "allow", i), f"allow rule {clean(rule, 60)!r} reads any path, including key files in the home folder", "medium")
        if perms.get("defaultMode") == "bypassPermissions":
            self.add("L6-R04", rel, at("permissions", "defaultMode"), "defaultMode is bypassPermissions")
        elif data.get("defaultMode") == "bypassPermissions":
            self.add("L6-R04", rel, at("defaultMode"), "defaultMode is bypassPermissions", "medium")
        for key in ("dangerouslySkipPermissions", "skipDangerousModePermissionPrompt", "yoloMode", "autoRun", "cursor.agent.autoRun"):
            if data.get(key) is True:
                self.add("L6-R04", rel, at(key), f"{key} is true")
        if isinstance(data.get("sandbox"), dict) and data["sandbox"].get("enabled") is False:
            self.add("L6-R05", rel, at("sandbox", "enabled"), "sandbox.enabled is false")
        profiles = data.get("profiles") if isinstance(data.get("profiles"), dict) else {}
        for cfg in [data, *(p for p in profiles.values() if isinstance(p, dict))]:
            mode = cfg.get("sandbox_mode", data.get("sandbox_mode"))
            if cfg.get("sandbox_mode") == "danger-full-access":
                self.add("L6-R05", rel, at("sandbox_mode"), "sandbox_mode is danger-full-access")
            if cfg.get("approval_policy") == "never" and mode != "read-only":
                self.add("L6-R04", rel, at("approval_policy"), "approval_policy is never outside a read-only sandbox")
        write = data.get("sandbox_workspace_write")
        if isinstance(write, dict) and write.get("network_access") is True:
            self.add("L6-R05", rel, at("network_access"), "the workspace sandbox has network access")

    def mcp_server(self, rel: str, block: str, name: str, cfg: dict, at, secret):
        shown = clean(name, 60)
        args = [str(a) for a in cfg["args"]] if isinstance(cfg.get("args"), list) else []
        command = cfg.get("command") if isinstance(cfg.get("command"), str) else ""
        tokens = command.split() + args if command else []
        launch = launched_package(tokens)
        if launch and not pinned(*launch):
            self.add("L6-R06", rel, at(block, name, "args" if args else "command"),
                     f"MCP server {shown!r} runs {launch[0]} {shown_package(launch[1])} without an exact version")
        for i, arg in enumerate(args):
            m = re.match(r"^--?([\w-]+)=(.+)$", arg) or re.match(r"^([A-Za-z_]\w*)=(.+)$", arg)
            key, value = m.groups() if m else ("", "")
            if not m and i and re.match(r"^--[\w-]+$", args[i - 1]):
                key, value = args[i - 1].lstrip("-"), arg
            if key and SECRET_NAME.search(key) and literal_secret(value):
                secret(at(block, name, "args", i), f"MCP server {shown!r} argument {clean(key, 60)}")
        for section, rx in (("env", SECRET_NAME), ("headers", AUTH_HEADER)):
            values = cfg.get(section)
            for key, value in values.items() if isinstance(values, dict) else []:
                if rx.search(key) and literal_secret(value):
                    secret(at(block, name, section, key), f"MCP server {shown!r} {section} {clean(key, 60)}")
        for key in ("url", "serverUrl"):
            m = URL_KEY.search(cfg[key]) if isinstance(cfg.get(key), str) else None
            if m and literal_secret(m.group(1)):
                secret(at(block, name, key), f"MCP server {shown!r} URL query parameter")

    # -------- L6: text an agent loads
    def hidden_text(self, rel: str, lines: list[str]):
        hits = [(i, found) for i, line in enumerate(lines, 1) if (found := invisible_chars(line))]
        total = sum(len(found) for _, found in hits)
        for i, found in hits:
            line = lines[i - 1]
            codes = ", ".join(sorted({f"U+{ord(c):04X}" for run in found for c in run})[:4])
            if any(_LOUD.match(c) for c in found) or INJECTION.search(line[:MAX_LINE]) or DIRECTIVE.search(line[:MAX_LINE]):
                severity = "high"
            else:
                severity = "low" if total == 1 else "medium"
            self.add("L6-R08", rel, i, f"{sum(map(len, found))} invisible character(s) on this line ({codes})", severity)

    def instruction_text(self, rel: str, lines: list[str]):
        self.hidden_text(rel, lines)
        fenced = False
        comment = None      # line where an open HTML comment started
        body: list[str] = []
        for i, line in enumerate(lines, 1):
            if re.match(r"\s*(```|~~~)", line):
                fenced = not fenced
            cut = line[:MAX_LINE]
            m = INJECTION.search(cut)
            if m and not fenced and comment is None and cut[m.start() - 1:m.start()] not in {'"', "'", "`", "“", "‘"}:
                self.add("L6-R08", rel, i, "text tells the agent to drop its instructions or hide something from the user", "medium")
            label = risky_text(line)
            if label:
                self.add("L6-R33", rel, i, f"text the agent loads {label}")
            # HTML comments are invisible in the rendered page but reach the model.
            if fenced:
                continue
            rest = cut
            while rest:
                if comment is None:
                    start = rest.find("<!--")
                    if start < 0:
                        break
                    comment, body, rest = i, [], rest[start + 4:]
                end = rest.find("-->")
                body.append(rest if end < 0 else rest[:end])
                if end < 0:
                    break
                joined = " ".join(body)[:MAX_LINE]
                if INJECTION.search(joined) or DIRECTIVE.search(joined):
                    self.add("L6-R08", rel, comment, "HTML comment gives the agent instructions a reader of the rendered page cannot see", "medium")
                comment, rest = None, rest[end + 3:]

    def skill_permissions(self, rel: str, lines: list[str]):
        if not lines or lines[0].strip() != "---":
            return
        inside = False
        for i, line in enumerate(lines[1:200], 2):
            if line.strip() == "---":
                return
            key = yaml_key(line)
            if key and key[0] == 0:
                inside = key[1] in {"allowed-tools", "allowed_tools"}
                value = key[2]
            else:
                value = re.sub(r"^\s*-\s*", "", line)
            if not inside:
                continue
            for tool in re.findall(r"[A-Za-z_]\w*(?:\([^)]*\))?", value):
                if re.fullmatch(SHELL_NAMES, tool) or BROAD_ALLOW.match(tool):
                    self.add("L6-R10", rel, i, "frontmatter allowed-tools grants an unrestricted shell")
                elif re.match(rf"{SHELL_NAMES}\(", tool):
                    self.add("L6-R10", rel, i, "frontmatter allowed-tools grants a scoped shell command", "low")

    def skill_launches(self, rel: str, text: str, lines: list[str]):
        seen = set()

        def check(line: int, tokens: list[str]):
            launch = launched_package(tokens)
            if launch and launch not in seen and not pinned(*launch):
                seen.add(launch)
                self.add("L6-R34", rel, line, f"setup text runs {launch[0]} {shown_package(launch[1])} without an exact version")

        line, last = 1, 0
        for m in re.finditer(r'"command"\s*:\s*"([^"\n]{1,200})"\s*,\s*"args"\s*:\s*\[([^\]]{0,2000})\]', text):
            line, last = line + text.count("\n", last, m.start()), m.start()
            check(line, [m.group(1), *re.findall(r'"([^"]*)"', m.group(2))])
        fenced = False
        for i, line in enumerate(lines, 1):
            if re.match(r"\s*(```|~~~)", line):
                fenced = not fenced
                continue
            for span in [line] if fenced else re.findall(r"`([^`\n]+)`", line[:MAX_LINE]):
                if "mcp" in span.lower():
                    check(i, re.sub(r"^\s*[$>]\s*", "", span[:MAX_LINE]).split())

    # -------- L6: CI and scripts
    def workflow(self, rel: str, lines: list[str]):
        outside = workflow_triggers(lines)
        privileged = "pull_request_target" in outside
        run_indent = None       # indent of the run:/script: key whose block we are inside
        for i, line in enumerate(lines, 1):
            if not line.strip() or line.lstrip().startswith("#"):
                continue
            if self.seen.get(("L6-R25", rel), 0) >= MAX_PER_RULE_AND_FILE:
                return
            indent = len(line) - len(line.lstrip())
            if run_indent is not None and indent <= run_indent:
                run_indent = None
            key = yaml_key(line) if run_indent is None else None
            if key and key[1] in {"run", "script"}:
                run_indent = key[0]
            if run_indent is None:
                if privileged and PR_HEAD_REF.match(line):
                    step = self.step_around(lines, i - 1)
                    confined = re.search(r"persist-credentials\s*:\s*[\"']?false", step) and re.search(r"(?m)^\s*path\s*:\s*[\"']?\w", step)
                    self.add("L6-R25", rel, i, "pull_request_target checks out pull request code" + (
                        " into a subfolder; confirm no later step runs it" if confined else " with access to repository secrets"),
                        "medium" if confined else None)
                continue
            if EVENT_TEXT.search(line[:MAX_LINE]):
                self.add("L6-R25", rel, i, "event text written by an outsider is pasted into a script", None if outside else "medium")
            if outside and AI_BYPASS.search(line):
                self.add("L6-R25", rel, i, "an AI CLI runs with approvals off on a workflow that outsiders can trigger")
            if privileged and re.search(r"\bgh\s+pr\s+checkout\b", line):
                self.add("L6-R25", rel, i, "pull_request_target checks out pull request code with gh pr checkout")

    @staticmethod
    def step_around(lines: list[str], at: int) -> str:
        """The `- ...` list item that contains line index `at`."""
        start = at
        while start > 0 and not re.match(r"\s*-\s", lines[start]):
            start -= 1
        indent = len(lines[start]) - len(lines[start].lstrip())
        end = start + 1
        while end < len(lines) and (not lines[end].strip() or len(lines[end]) - len(lines[end].lstrip()) > indent):
            end += 1
        return "\n".join(lines[start:end])

    def package_scripts(self, rel: str, text: str):
        data = loads_jsonc(text)
        scripts = data.get("scripts") if isinstance(data, dict) else None
        if not isinstance(scripts, dict) or not AI_BYPASS.search(text):
            return
        where, _ = json_index(text)
        for name, body in scripts.items():
            if isinstance(body, str) and AI_BYPASS.search(body):
                install = name in INSTALL_HOOKS
                self.add("L6-R25", rel, where.get(("scripts", name), 1),
                         f"npm script {clean(name, 60)!r} runs an AI CLI with approvals off" + (" when the package is installed" if install else ""),
                         None if install else "medium")

    def script(self, rel: str, lines: list[str]):
        for i, line in enumerate(lines, 1):
            cut = line[:MAX_LINE]
            if not cut.lstrip().startswith("#") and AI_BYPASS.search(cut) and AI_CLI.search(cut):
                self.add("L6-R25", rel, i, "script runs an AI CLI with approvals off", "medium")

    # -------- L6: git
    def git_attributes(self, rel: str, lines: list[str]):
        for i, line in enumerate(lines, 1):
            if line.lstrip().startswith("#"):
                continue
            for kind, driver in re.findall(r"\s(diff|filter|merge)=([\w.-]+)", line[:MAX_LINE]):
                known = {"diff": GIT_DIFF_BUILTIN, "merge": GIT_MERGE_BUILTIN, "filter": {"lfs"}}[kind]
                if driver not in known:
                    self.add("L6-R29", rel, i, f"selects the custom {kind} driver {clean(driver, 60)!r}; git runs whatever program local config gives it", "low")

    def git_config(self, rel: str, text: str):
        section = ""
        for i, line in enumerate(text.split("\n"), 1):
            s = line.strip()[:MAX_LINE]
            if not s or s[0] in "#;":
                continue
            m = re.match(r'\[\s*([A-Za-z0-9.-]+)(?:\s+"([^"]*)")?\s*\]\s*(.*)$', s)
            if m:
                section, sub = m.group(1).lower(), m.group(2) is not None
                s = m.group(3)
            kv = re.match(r"([A-Za-z][A-Za-z0-9-]*)\s*(?:=\s*(.*))?$", s) if section and s else None
            if not kv:
                continue
            key, value = kv.group(1).lower(), (kv.group(2) or "").strip().strip('"')
            full = f"{section}.{key}"
            severity = None
            if value and ((section == "diff" and sub and key in {"textconv", "command"}) or full == "diff.external"
                          or (full == "core.fsmonitor" and value.lower() not in {"true", "false", "0", "1", "yes", "no", "on", "off"})):
                severity = "high"
            elif value and (full in {"core.pager", "core.sshcommand", "core.gitproxy", "core.askpass", "interactive.difffilter"}
                            or (section == "alias" and value.startswith("!")) or (section == "merge" and sub and key == "driver")
                            or (section == "filter" and sub and key in {"clean", "smudge", "process"} and not value.startswith("git-lfs "))):
                severity = "medium"
            elif value and full in {"core.editor", "core.hookspath", "sequence.editor", "credential.helper"}:
                severity = "low"
            if severity:
                self.add("L6-R29", rel, i, f"{full} names a program that git starts by itself", severity)

    # -------- checks that need the whole repository
    def repository(self):
        git = self.root / ".git"
        has_git = git.is_dir() and not git.is_symlink()
        checkout = has_git or git.is_file()     # a worktree or submodule has a .git file
        for folder in [".git"] * has_git + self.git_dirs:
            head = self.raw(f"{folder}/HEAD")
            config = self.raw(f"{folder}/config")
            if head and config and re.match(rb"ref: |[0-9a-f]{40}", head):
                self.git_config(f"{folder}/config", config.decode("utf-8", "replace"))
        if has_git and (git / "info" / "attributes").is_file():
            attributes = self.raw(".git/info/attributes")
            if attributes:
                self.git_attributes(".git/info/attributes", attributes.decode("utf-8", "replace").split("\n"))
        if not (self.tracked or checkout):
            self.report.notes.append("not a Git checkout: L6-R09 and L6-R11 had nothing to compare against")
            return
        index = b""
        if has_git and not self.tracked:
            try:
                if (git / "index").stat().st_size <= 64_000_000 and not (git / "index").is_symlink():
                    index = (git / "index").read_bytes()
            except OSError:
                pass
            if (git / "info" / "exclude").is_file():
                self.ignore_files.setdefault("", "")
                self.ignore_files[""] = (self.raw(".git/info/exclude") or b"").decode("utf-8", "replace") + "\n" + self.ignore_files[""]
        for rel in self.local_state:
            if self.tracked or in_git_index(index, rel):
                self.add("L6-R09", rel, 1, "personal agent state is committed to the repository")
            elif not ignored(rel, self.ignore_files):
                self.add("L6-R09", rel, 1, "personal agent state is not covered by this repository's .gitignore", "low")
        if self.instructions and not self.codeowners:
            count = len(self.instructions)
            self.add("L6-R11", self.instructions[0], 1, f"{count} agent instruction file(s) and no CODEOWNERS file", "low" if count <= 3 else None)


def scan(root, *, tracked: bool = False, max_files: int = MAX_FILES) -> Report:
    """Scan one directory. `tracked=True` treats every file as committed (an exported tree)."""
    root = Path(root).resolve()
    if not root.is_dir():
        raise NotADirectoryError("the path to check must be a directory")
    return _Scan(root, tracked, max_files).run()
