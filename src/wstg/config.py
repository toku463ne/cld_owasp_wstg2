"""Configuration and the "data lives outside the repository" startup check.

Settings come from environment variables, optionally pre-loaded from a
KEY=VALUE file named by WSTG_CONFIG. The file itself must be outside the
repository. Explicit environment variables win over the file.

    WSTG_CONFIG             path to a KEY=VALUE file (optional; default
                            ~/.config/wstg2/wstg2.env when that file exists)
    WSTG_EVIDENCE_ROOT      absolute path of the evidence root (required)
    WSTG_DB_PATH            absolute path of the SQLite database (required)
    WSTG_SECRET_KEY         Flask session key, or
    WSTG_SECRET_KEY_FILE    file holding it (one of the two is required to serve)
    WSTG_APP_PORT           loopback port of the app behind nginx (default 5083)
    WSTG_ALLOWED_NETWORKS   comma-separated client networks the app accepts
                            (default 192.168.0.0/16,127.0.0.0/8); nginx enforces
                            the same list, this is a second line of defense
    WSTG_HTTP_PROXY         proxy for collection commands (http_proxy/https_proxy of the
                            child processes, plus `proxy_args` of tools that ignore
                            those), e.g. http://127.0.0.1:8080; empty = none
    WSTG_DIRECT_SSH         jump host for tools that cannot use a proxy (whois,
                            traceroute, nmap, sslscan): user@host or a Host alias of
                            ~/.ssh/config; key authentication, host key in known_hosts
    WSTG_PAUSE              seconds between requests for tools with a delay option
                            (nikto -Pause, ffuf -p with one thread), 0..60; 0 or empty =
                            full speed. Use 2 for weak targets (3 to 5 if they still fail)
    WSTG_JOB_STALE_SECONDS  a running job without a heartbeat for this long is marked
                            interrupted (default 120)
    WSTG_CAPTURE_DISPLAY    X display the browser of a capture started from the web opens (default:
                            the web service's DISPLAY, else the desktop session's - systemd user
                            environment, then this user's own X server, e.g. xrdp's :10 - else :0)
    WSTG_CHROME             Chrome/Chromium binary for a capture that launches its own browser
                            to attach to (default: google-chrome/chromium found on PATH)
    WSTG_CHROME_PROFILE     user-data-dir for that browser, kept between captures so logins
                            persist and bot checks see a warmed profile (default $HOME/.wstg-chrome)
                            on (the Kali desktop); default the app's DISPLAY, else :0
    WSTG_WEB_PORT           nginx port (default 8083); read by scripts/setup-kali.sh,
                            not by the app
    WSTG_VERTEX_PROJECT     Google Cloud project id for `wstg ai-run` (Vertex AI); the
                            organization's sanctioned, DPA-covered account. Auth is standard
                            Application Default Credentials (GOOGLE_APPLICATION_CREDENTIALS or
                            `gcloud auth application-default login`)
    WSTG_VERTEX_LOCATION    Vertex AI region (default us-central1)
    WSTG_VERTEX_MODEL       Gemini model id for `wstg ai-run` (default gemini-2.5-flash, a
                            low-cost tier; override to the current cheap model in your project,
                            or a stronger one with --model)
    WSTG_VERTEX_INPUT_PRICE  optional price per 1,000,000 input tokens, for the cost estimate
    WSTG_VERTEX_OUTPUT_PRICE optional price per 1,000,000 output tokens, for the cost estimate
    WSTG_VERTEX_CACHE       context caching for `wstg ai-run` (default on; "off"/"0"/"no" to
                            disable): evidence shared by several tests is uploaded once as a
                            Vertex context cache and read at the cached-input price
    WSTG_VERTEX_CACHED_PRICE optional price per 1,000,000 cached input tokens, for the cost
                            estimate (default: 10% of WSTG_VERTEX_INPUT_PRICE)
    WSTG_VERTEX_CACHE_TTL   seconds a context cache may live if the run dies before deleting
                            it (default 3600); storage is billed per token-hour until then
    WSTG_VERTEX_CURRENCY    currency label shown with the estimate (default USD)
    WSTG_VERTEX_PROXY       proxy for the Vertex AI calls, passed to the client explicitly
                            (not read from http_proxy/https_proxy, which some proxies reject on
                            the SDK's code path). Unset = use the environment proxy explicitly;
                            "direct"/"none"/"off" = go direct, ignoring any environment proxy
    WSTG_ZAP_TEMPLATE       ZAP Automation Framework template that `wstg zap-gen` fills in
                            (default catalog/zap/full-auth.yaml.j2 of the repository)
    WSTG_ZAP_IMAGE          docker image `wstg zap-run` starts, pinned to a tag or digest
                            (default zaproxy/zap-stable:2.17.1; setup-kali.sh pulls it)
    WSTG_ZAP_TIMEOUT        seconds a ZAP run may take before it is stopped (default 21600 = 6 h)
    WSTG_ZAP_MEMORY         memory limit of the ZAP container, docker syntax (default 4g); the JVM
                            heap gets 60 %, the rest the JVM itself and the spiderAjax browser.
                            A run killed with "out of memory" needs more (e.g. 8g)
    WSTG_ZAP_PART_SIZE      a ZAP run in parts: at most this many requests per part (default 40)
    WSTG_ZAP_SESSION_EVERY  a ZAP run with a person's session: seconds between session checks
                            while a container runs (default 300; 0 = only before each container)
    WSTG_NUCLEI_IMAGE       docker image `wstg nuclei-run` starts, pinned to a tag or digest
                            (default projectdiscovery/nuclei:v3.11.1; setup-kali.sh pulls it)
    WSTG_NUCLEI_TEMPLATES   folder of nuclei-templates, mounted read-only into the run
                            (default <evidence root>/../nuclei-templates; setup-kali.sh fills it)
    WSTG_NUCLEI_TEMPLATE    Jinja template of the Nuclei plan (default catalog/nuclei/plan.yaml.j2)
    WSTG_NUCLEI_TIMEOUT     seconds a Nuclei run may take before it is stopped (default 7200 = 2 h)
    WSTG_NUCLEI_MEMORY      memory limit of the Nuclei container, docker syntax (default 2g)
    WSTG_VERTEX_TIMEOUT     seconds to wait for one Vertex request before giving up, so a stalled
                            upload fails instead of hanging (default 180)
"""

from __future__ import annotations

import ipaddress
import os
import re
import subprocess
from dataclasses import dataclass, field
from pathlib import Path

PACKAGE_DIR = Path(__file__).resolve().parent
DEFAULT_APP_PORT = 5083
DEFAULT_ALLOWED_NETWORKS = "192.168.0.0/16,127.0.0.0/8"
DEFAULT_VERTEX_LOCATION = "us-central1"
DEFAULT_VERTEX_MODEL = "gemini-2.5-flash"
DEFAULT_ZAP_IMAGE = "zaproxy/zap-stable:2.17.1"
DEFAULT_NUCLEI_IMAGE = "projectdiscovery/nuclei:v3.11.1"


class ConfigError(Exception):
    pass


def repo_root() -> Path | None:
    """The working tree that contains this package, if any."""
    try:
        out = subprocess.run(
            ["git", "-C", str(PACKAGE_DIR), "rev-parse", "--show-toplevel"],
            capture_output=True, text=True, check=True,
        ).stdout.strip()
        if out:
            return Path(out).resolve()
    except (OSError, subprocess.CalledProcessError):
        pass
    for parent in [PACKAGE_DIR, *PACKAGE_DIR.parents]:
        if (parent / ".git").exists():
            return parent.resolve()
    return None


def is_inside(path: Path, root: Path) -> bool:
    path, root = path.resolve(), root.resolve()
    return path == root or root in path.parents


_KEY_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")


def load_env_file(path: Path) -> dict[str, str]:
    """Parse KEY=VALUE lines: comments at line start, optional `export `,
    one pair of matching quotes removed, no variable expansion. On an unquoted
    value, a ` #` (whitespace then `#`) starts an inline comment and is dropped,
    so `KEY=value   # note` yields `value`; a quoted value and a `#` not preceded
    by whitespace (e.g. `pass#word`) are kept verbatim."""
    values: dict[str, str] = {}
    for raw in path.read_text().splitlines():
        line = raw.replace("\r", "").strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("export "):
            line = line[len("export "):].strip()
        key, sep, value = line.partition("=")
        if not sep:
            continue
        key, value = key.strip(), value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
            value = value[1:-1]
        else:
            cut = next((i for i in range(1, len(value)) if value[i] == "#" and value[i - 1] in " \t"), None)
            if cut is not None:
                value = value[:cut].rstrip()
        if _KEY_RE.fullmatch(key):
            values[key] = value
    return values


def pinned_image(image: str) -> bool:
    """A docker image reference with a version tag or a digest (never latest/stable/weekly)."""
    return bool(re.fullmatch(r"[a-z0-9][a-z0-9._/-]*(:[A-Za-z0-9._-]+)?(@sha256:[0-9a-f]{64})?", image)) \
        and (":" in image.rsplit("/", 1)[-1] or "@" in image) \
        and not image.endswith((":latest", ":stable", ":weekly", ":v3", ":v2"))


@dataclass(frozen=True)
class Config:
    evidence_root: Path
    db_path: Path
    secret_key: str = ""
    app_port: int = DEFAULT_APP_PORT
    allowed_networks: tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...] = field(default_factory=tuple)
    http_proxy: str = ""
    direct_ssh: str = ""
    pause: int = 0
    job_stale_seconds: int = 120
    capture_display: str = ""
    chrome: str = ""
    chrome_profile: str = ""
    vertex_project: str = ""
    vertex_location: str = DEFAULT_VERTEX_LOCATION
    vertex_model: str = DEFAULT_VERTEX_MODEL
    vertex_input_price: float = 0.0
    vertex_output_price: float = 0.0
    vertex_currency: str = "USD"
    vertex_proxy: str = ""
    vertex_timeout: int = 180
    vertex_retries: int = 2
    vertex_cache: bool = True
    vertex_cached_price: float = 0.0
    vertex_cache_ttl: int = 3600
    zap_template: str = ""
    zap_image: str = DEFAULT_ZAP_IMAGE
    zap_timeout: int = 21600
    zap_memory: str = "4g"
    zap_part_size: int = 40
    zap_session_every: int = 300
    nuclei_image: str = DEFAULT_NUCLEI_IMAGE
    nuclei_templates: str = ""
    nuclei_template: str = ""
    nuclei_timeout: int = 7200
    nuclei_memory: str = "2g"

    def nuclei_templates_dir(self) -> Path:
        if self.nuclei_templates:
            return Path(self.nuclei_templates).expanduser()
        return self.evidence_root.parent / "nuclei-templates"

    def guarded_paths(self) -> dict[str, Path]:
        return {"evidence root": self.evidence_root, "database": self.db_path}

    def client_allowed(self, addr: str | None) -> bool:
        if not addr:
            return False
        try:
            ip = ipaddress.ip_address(addr)
        except ValueError:
            return False
        if ip.version == 6 and ip.ipv4_mapped:
            ip = ip.ipv4_mapped
        return any(ip in net for net in self.allowed_networks)


def _parse_networks(value: str):
    nets = []
    for part in value.split(","):
        part = part.strip()
        if not part:
            continue
        try:
            nets.append(ipaddress.ip_network(part, strict=False))
        except ValueError as e:
            raise ConfigError(f"WSTG_ALLOWED_NETWORKS: {e}") from None
    return tuple(nets)


def _ssh_dest(value: str) -> str:
    # user@host or a Host alias from ~/.ssh/config; never an ssh option.
    if value and not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.-]*(@[A-Za-z0-9_.-]+)?", value):
        raise ConfigError(f"WSTG_DIRECT_SSH must be user@host or an ssh Host alias: {value!r}")
    return value


def _int(env: dict[str, str], name: str, default: int) -> int:
    try:
        return int(env.get(name) or default)
    except ValueError:
        raise ConfigError(f"{name} must be a number") from None


def _float(env: dict[str, str], name: str, default: float) -> float:
    try:
        return float(env.get(name) or default)
    except ValueError:
        raise ConfigError(f"{name} must be a number") from None


def default_config_file() -> Path:
    return Path.home() / ".config" / "wstg2" / "wstg2.env"


def load(env: dict[str, str] | None = None, check_repo: bool = True) -> Config:
    from_process = env is None
    env = dict(os.environ if env is None else env)
    cfg_file = env.get("WSTG_CONFIG")
    if not cfg_file and from_process and default_config_file().is_file():
        # The file setup-kali.sh writes, so commands work without exporting WSTG_CONFIG.
        cfg_file = str(default_config_file())
    if cfg_file:
        cfg_path = Path(cfg_file)
        root = repo_root()
        if root and is_inside(cfg_path, root):
            raise ConfigError(f"config file {cfg_path} is inside the repository {root}")
        if not cfg_path.is_file():
            raise ConfigError(f"config file not found: {cfg_path}")
        env = {**load_env_file(cfg_path), **env}

    def path(name: str) -> Path:
        value = env.get(name)
        if not value:
            raise ConfigError(f"{name} is not set")
        p = Path(value).expanduser()
        if not p.is_absolute():
            raise ConfigError(f"{name} must be an absolute path: {value}")
        return p

    secret = env.get("WSTG_SECRET_KEY", "")
    if not secret and env.get("WSTG_SECRET_KEY_FILE"):
        secret = Path(env["WSTG_SECRET_KEY_FILE"]).expanduser().read_text().strip()

    try:
        port = int(env.get("WSTG_APP_PORT", DEFAULT_APP_PORT))
    except ValueError:
        raise ConfigError("WSTG_APP_PORT must be a number") from None

    cfg = Config(
        evidence_root=path("WSTG_EVIDENCE_ROOT"),
        db_path=path("WSTG_DB_PATH"),
        secret_key=secret,
        app_port=port,
        allowed_networks=_parse_networks(env.get("WSTG_ALLOWED_NETWORKS", DEFAULT_ALLOWED_NETWORKS)),
        http_proxy=env.get("WSTG_HTTP_PROXY", "").strip(),
        direct_ssh=_ssh_dest(env.get("WSTG_DIRECT_SSH", "").strip()),
        pause=_int(env, "WSTG_PAUSE", 0),
        job_stale_seconds=_int(env, "WSTG_JOB_STALE_SECONDS", 120),
        capture_display=env.get("WSTG_CAPTURE_DISPLAY", "").strip(),
        chrome=env.get("WSTG_CHROME", "").strip(),
        chrome_profile=env.get("WSTG_CHROME_PROFILE", "").strip(),
        vertex_project=env.get("WSTG_VERTEX_PROJECT", "").strip(),
        vertex_location=env.get("WSTG_VERTEX_LOCATION", "").strip() or DEFAULT_VERTEX_LOCATION,
        vertex_model=env.get("WSTG_VERTEX_MODEL", "").strip() or DEFAULT_VERTEX_MODEL,
        vertex_input_price=_float(env, "WSTG_VERTEX_INPUT_PRICE", 0.0),
        vertex_output_price=_float(env, "WSTG_VERTEX_OUTPUT_PRICE", 0.0),
        vertex_currency=env.get("WSTG_VERTEX_CURRENCY", "").strip() or "USD",
        vertex_proxy=env.get("WSTG_VERTEX_PROXY", "").strip(),
        vertex_timeout=_int(env, "WSTG_VERTEX_TIMEOUT", 180),
        vertex_retries=_int(env, "WSTG_VERTEX_RETRIES", 2),
        vertex_cache=env.get("WSTG_VERTEX_CACHE", "").strip().lower()
        not in ("off", "0", "no", "false", "none"),
        vertex_cached_price=_float(env, "WSTG_VERTEX_CACHED_PRICE", 0.0),
        vertex_cache_ttl=_int(env, "WSTG_VERTEX_CACHE_TTL", 3600),
        zap_template=env.get("WSTG_ZAP_TEMPLATE", "").strip(),
        zap_image=env.get("WSTG_ZAP_IMAGE", "").strip() or DEFAULT_ZAP_IMAGE,
        zap_timeout=_int(env, "WSTG_ZAP_TIMEOUT", 21600),
        zap_memory=env.get("WSTG_ZAP_MEMORY", "").strip().lower() or "4g",
        zap_part_size=_int(env, "WSTG_ZAP_PART_SIZE", 40),
        zap_session_every=_int(env, "WSTG_ZAP_SESSION_EVERY", 300),
        nuclei_image=env.get("WSTG_NUCLEI_IMAGE", "").strip() or DEFAULT_NUCLEI_IMAGE,
        nuclei_templates=env.get("WSTG_NUCLEI_TEMPLATES", "").strip(),
        nuclei_template=env.get("WSTG_NUCLEI_TEMPLATE", "").strip(),
        nuclei_timeout=_int(env, "WSTG_NUCLEI_TIMEOUT", 7200),
        nuclei_memory=env.get("WSTG_NUCLEI_MEMORY", "").strip().lower() or "2g",
    )
    if not 0 <= cfg.pause <= 60:
        raise ConfigError("WSTG_PAUSE must be 0..60 seconds")
    for key, value in (("WSTG_ZAP_MEMORY", cfg.zap_memory), ("WSTG_NUCLEI_MEMORY", cfg.nuclei_memory)):
        if not re.fullmatch(r"\d+[kmg]", value):
            raise ConfigError(f"{key} must be a docker memory size such as 4g or 4096m")
    if not 1 <= cfg.zap_part_size <= 1000:
        raise ConfigError("WSTG_ZAP_PART_SIZE must be 1..1000 requests")
    if cfg.zap_session_every and cfg.zap_session_every < 60:
        raise ConfigError("WSTG_ZAP_SESSION_EVERY must be 0 or at least 60 seconds")
    for key, value in (("WSTG_ZAP_TIMEOUT", cfg.zap_timeout), ("WSTG_NUCLEI_TIMEOUT", cfg.nuclei_timeout)):
        if value < 60:
            raise ConfigError(f"{key} must be at least 60 seconds")
    for key, value, example in (("WSTG_ZAP_IMAGE", cfg.zap_image, DEFAULT_ZAP_IMAGE),
                                ("WSTG_NUCLEI_IMAGE", cfg.nuclei_image, DEFAULT_NUCLEI_IMAGE)):
        if not pinned_image(value):
            raise ConfigError(f"{key} must be pinned to a version tag or a digest (e.g. {example}), "
                              "not latest/stable/weekly")
    if check_repo:
        check_outside_repo(cfg)
    return cfg


def check_outside_repo(cfg: Config, root: Path | None = None) -> None:
    """Refuse to run when any data path resolves inside the repository.

    Path.resolve() follows symlinks: a symlink outside pointing into the
    repository is rejected.
    """
    root = root or repo_root()
    if root is None:
        return
    for label, p in cfg.guarded_paths().items():
        if is_inside(p, root):
            raise ConfigError(f"{label} {p} resolves inside the repository {root}; refusing to start")


def ensure_dirs(cfg: Config) -> None:
    """Create the data directories, readable by the owner only."""
    for p in (cfg.evidence_root, cfg.db_path.parent):
        p.mkdir(parents=True, exist_ok=True, mode=0o700)
