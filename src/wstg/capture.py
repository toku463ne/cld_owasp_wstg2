"""Record a browsing session as a HAR with a headful browser (M9 part 2).

`wstg capture TARGET` launches a real Chromium window on the Kali host through
Playwright. The tester logs in and walks the application by hand (no login
automation); the browser records every request to a HAR, and the context's
storage state (cookies, localStorage, sessionStorage) is saved too, and every
few seconds the rendered DOM of each open page of the target (the page after
JavaScript ran) is kept, newest per URL. On finish all are stored as a new version of the target's `har-browse` evidence, which
the existing `wstg-har` analysis and the WSTG steps already read. The dedicated
captures go to their own evidence: `--role logout` to `har-logout` (WSTG-SESS-06)
and `--role timeout` / `timeout-active` to `har-timeout` (WSTG-SESS-07).

This replaces the manual "enable Preserve log, Save all as HAR, upload" dance;
the login and navigation stay manual. The browser window opens on the host that
runs this command, so the tester works on the Kali desktop (or over VNC).

The HAR and the storage state hold real cookies and credentials, so, like an
imported HAR, they live only in the evidence folder and are never put in a
finding or an AI chat (the AI prompt excludes HAR content, and `wstg-har`
prints no values).
"""

from __future__ import annotations

import json
import os
import re
import tempfile
import threading
import time
from pathlib import Path
from urllib.parse import parse_qsl, urlsplit

from . import db as dbmod
from . import evidence as evmod
from . import targets as tmod
from .config import Config

EVIDENCE_ID = "har-browse"


def evidence_for_role(role: str) -> str:
    """The manual evidence a capture of this role is stored in."""
    r = (role or "").lower()
    if r == "logout" or r.startswith("logout-"):
        return "har-logout"
    if r == "timeout" or r.startswith("timeout-"):
        return "har-timeout"
    return EVIDENCE_ID
GOTO_TIMEOUT_MS = 60_000


class CaptureError(Exception):
    pass


DOM_EVERY_S = 3                     # seconds between DOM snapshots of the open pages
DOM_MAX_PAGE = 2 * 1024 * 1024      # characters kept per page
DOM_MAX_TOTAL = 40 * 1024 * 1024    # all snapshots (the evidence file limit is 45 MB)
DOM_MAX_PAGES = 400                 # distinct URLs
DOM_MAX_PER_URL = 100               # distinct states kept per URL (the oldest go first)


def dom_path_for(har_path: Path) -> Path:
    """Where `_drive` writes the DOM snapshots that go with `har_path`."""
    return har_path.with_name(f"dom-{har_path.stem}.jsonl")


class DomRecorder:
    """The rendered page (DOM after JavaScript) of every screen the tester opens, target host
    only (WSTG-INFO-05: content that scripts build after the page loads, which the HAR holds
    only as scripts and JSON). Each distinct state of a URL is kept, not only the last one: an
    older application shows many screens under one URL (ASP.NET postbacks to Manager.aspx), and
    the screen that showed a stored value must not be replaced by the next one."""

    def __init__(self, start_url: str):
        self.host = (urlsplit(start_url).hostname or "").lower()
        self.snaps: list[tuple[str, str]] = []          # (url, html), oldest first
        self._seen: set[tuple[str, int]] = set()

    @property
    def pages(self) -> dict[str, str]:
        """The newest snapshot of each URL."""
        return {u: h for u, h in self.snaps}

    def _ours(self, url: str) -> bool:
        u = urlsplit(url)
        h = (u.hostname or "").lower()
        return u.scheme in ("http", "https") and bool(h) and (
            h == self.host or h.endswith("." + self.host) or self.host.endswith("." + h))

    def add(self, url: str, html: str) -> None:
        url = url.split("#", 1)[0]
        if not self._ours(url):
            return
        html = html[:DOM_MAX_PAGE]
        key = (url, hash(html))
        if key in self._seen:
            return
        urls = {u for u, _ in self.snaps}
        if url not in urls and len(urls) >= DOM_MAX_PAGES:
            return
        same = [i for i, (u, _) in enumerate(self.snaps) if u == url]
        if len(same) >= DOM_MAX_PER_URL:
            self._drop(same[0])
        while sum(len(h) for _, h in self.snaps) + len(html) > DOM_MAX_TOTAL:
            # make room from the oldest state of a URL that has several; else keep what we have
            counts: dict[str, int] = {}
            for u, _ in self.snaps:
                counts[u] = counts.get(u, 0) + 1
            old = next((i for i, (u, _) in enumerate(self.snaps) if counts[u] > 1), None)
            if old is None:
                return
            self._drop(old)
        self.snaps.append((url, html))
        self._seen.add(key)

    def _drop(self, i: int) -> None:
        u, h = self.snaps.pop(i)
        self._seen.discard((u, hash(h)))

    def snap(self, page) -> None:
        try:
            self.add(page.url, page.content())
        except Exception:   # noqa: BLE001 - the page may be navigating or closed
            pass
        # Frames: an older application shows its screens in (i)frames, whose content is not
        # in the main page's DOM; each frame of the target host is kept under its own URL.
        try:
            frames = list(page.frames)[1:]
        except Exception:   # noqa: BLE001
            frames = []
        for fr in frames:
            try:
                self.add(fr.url, fr.content())
            except Exception:   # noqa: BLE001 - detached or navigating
                pass

    def write(self, path: Path) -> bool:
        if not self.snaps:
            return False
        with open(path, "w", encoding="utf-8") as f:
            for url, html in self.snaps:
                f.write(json.dumps({"url": url, "html": html}, ensure_ascii=False) + "\n")
        return True


def _stamp() -> str:
    # utcnow() is like 2026-11-08T01:21:12Z; make it file-name safe.
    return dbmod.utcnow().replace(":", "").replace("-", "").replace("T", "-").rstrip("Z")


def _start_url(target: tmod.Target, scope: tmod.Scope, override: str | None) -> str:
    url = (override or scope.base_url or f"https://{target.name}").strip().rstrip("/")
    u = urlsplit(url)
    if u.scheme not in ("http", "https") or not u.hostname:
        raise CaptureError(f"not a usable start URL: {url!r}")
    host = u.hostname.lower()
    port = u.port or (443 if u.scheme == "https" else 80)
    if not any(tmod.host_matches(host, p) for p in scope.allowed_hosts):
        raise tmod.ScopeError(f"start host {host} is not in the scope of {target.name}")
    if port not in scope.allowed_ports:
        raise tmod.ScopeError(f"start port {port} is not in the scope of {target.name}")
    return url


def _wait_for_finish() -> None:
    print("\n  A browser window has opened on this host.")
    print("  Log in and walk the target by hand (the recording runs in the background).")
    print("  Do NOT close the window; when you are finished, come back here and press Enter.")
    try:
        input("  Press Enter to save the recording... ")
    except EOFError:
        pass


def _drive(start_url: str, har_path: Path, state_path: Path, *, headless: bool,
           on_request, wait=_wait_for_finish, proxy: str = "") -> None:
    """Open a headful Chromium, record to `har_path`, save storage to `state_path`.

    Isolated so the rest of this module (scope checks, storing the result) is
    testable without a real browser: a test passes its own `drive`.
    """
    try:
        from playwright.sync_api import sync_playwright
    except ImportError as e:
        raise CaptureError(
            "Playwright is not installed. On Kali run scripts/setup-kali.sh, or: "
            "uv sync && uv run playwright install chromium") from e
    with sync_playwright() as pw:
        try:
            browser = pw.chromium.launch(headless=headless,
                                         proxy={"server": proxy} if proxy else None)
        except Exception as e:   # noqa: BLE001 - surface a clear hint for the missing browser binary
            raise CaptureError(
                f"cannot launch Chromium ({e}). Install the browser: "
                "uv run playwright install chromium") from e
        context = browser.new_context(record_har_path=str(har_path), record_har_mode="full",
                                      ignore_https_errors=True)
        context.on("request", lambda req: on_request(req.url))
        page = context.new_page()
        print(f"  opening {start_url}" + (f" through the proxy {proxy}" if proxy else " (no proxy)"), flush=True)
        try:
            resp = page.goto(start_url, wait_until="domcontentloaded", timeout=GOTO_TIMEOUT_MS)
            print(f"  opened: {resp.status if resp else '-'} {page.url}", flush=True)
        except Exception as e:   # noqa: BLE001 - navigation can fail; the tester can still browse
            print(f"  (could not open {start_url}: {str(e).splitlines()[0]}; check the network or proxy "
                  "of this host, or navigate manually)", flush=True)
        # The tester's Enter is read on a thread; meanwhile this thread keeps the DOM
        # of each open page (Playwright's sync API stays on this thread).
        dom = DomRecorder(start_url)
        done = threading.Event()
        threading.Thread(target=lambda: (wait(), done.set()), daemon=True).start()
        while not done.is_set():
            pages = list(context.pages)
            for pg in pages:
                dom.snap(pg)
            try:
                pages[0].wait_for_timeout(DOM_EVERY_S * 1000)
            except Exception:   # noqa: BLE001 - no page open, or it is closing
                time.sleep(DOM_EVERY_S)
        for pg in list(context.pages):
            dom.snap(pg)
        dom.write(dom_path_for(har_path))
        try:
            context.storage_state(path=str(state_path))
        except Exception as e:   # noqa: BLE001
            print(f"  (could not save storage state: {e})")
        context.close()   # flushes the HAR to disk
        browser.close()


# --- Origin-direct / real-browser path: attach to a Chrome the tester started -------------
#
# The launch path above lets Playwright start Chromium, which marks the browser as automated
# (navigator.webdriver = true, --enable-automation): bot checks such as reCAPTCHA then refuse
# the login. The attach path instead connects to a Chrome the tester started themselves with
# --remote-debugging-port, so the browser is an ordinary one (their profile, webdriver false)
# and the login goes through. Playwright's own HAR recorder is a context-creation option and
# cannot be bolted onto the tester's already-open context, so the HAR is assembled here from
# the network events; the DOM snapshots and the storage state are taken the same way as above.

_BODY_TEXT_CAP = 10_000_000       # bytes of one text body kept in the HAR
HAR_BODY_BUDGET = 20_000_000      # bytes of response text kept across the whole HAR (JSON escaping
#                                   inflates it, headers add more, and the evidence limit is 45 MB)
# A long walk loads the same scripts and styles on every screen; spent first come, first served
# they used up the budget and the later screens (the ones showing stored values) were kept
# without a body. So: a body seen before is kept once; scripts, styles and other hosts' bodies
# get a smaller share; and once the budget is spent, pages and data responses of the target
# still keep their first part from a reserve.
HAR_ASSET_SHARE = 6_000_000       # of the budget, at most this for scripts / styles / other hosts
HAR_RESERVE = 8_000_000           # after the budget: the first HAR_RESERVE_EACH of each page / data body
HAR_RESERVE_EACH = 100_000
_ASSET_RE = re.compile(r"(javascript|ecmascript|css)", re.I)
_TEXTY_RE = re.compile(r"(html|json|xml|javascript|ecmascript|css|text/|urlencoded|svg)", re.I)


def _header_value(headers: list[dict], name: str) -> str:
    name = name.lower()
    for h in headers:
        if str(h.get("name", "")).lower() == name:
            return str(h.get("value", ""))
    return ""


def _query_string(url: str) -> list[dict]:
    q = urlsplit(url).query
    return [{"name": k, "value": v} for k, v in parse_qsl(q, keep_blank_values=True)]


def _headers_array(obj) -> list[dict]:
    """[{name, value}] for a Playwright request or response, keeping repeats (Set-Cookie)."""
    try:
        return [{"name": h["name"], "value": h["value"]} for h in obj.headers_array()]
    except Exception:   # noqa: BLE001 - older Playwright, or a round-trip that failed
        try:
            return [{"name": k, "value": v} for k, v in (obj.headers or {}).items()]
        except Exception:   # noqa: BLE001
            return []


def _keep_text(text: str, url: str, mime: str, budget: dict | None) -> tuple[str, str]:
    """(text to keep, why not) for one response body under the HAR budget (see HAR_ASSET_SHARE).
    `budget` is shared across the HAR: {"left", "assets", "reserve", "seen", "host"}."""
    if not text:
        return "", ""
    if budget is None:
        return text, ""
    import hashlib
    digest = hashlib.sha1(text.encode("utf-8", "replace")).hexdigest()
    seen = budget.setdefault("seen", set())
    if digest in seen:
        return "", "the same body was kept for an earlier response"
    host = (urlsplit(url).hostname or "").lower()
    own = budget.get("host") or ""          # the target host, from the capture's start URL
    ours = not own or host == own or host.endswith("." + own) or own.endswith("." + host)
    asset = bool(_ASSET_RE.search(mime)) or not ours
    n = len(text)
    if n <= budget["left"] and (not asset or n <= budget.setdefault("assets", HAR_ASSET_SHARE)):
        budget["left"] -= n
        if asset:
            budget["assets"] -= n
        seen.add(digest)
        return text, ""
    if asset:
        return "", "over the HAR size share for scripts, styles and other hosts"
    part = text[:min(HAR_RESERVE_EACH, budget.setdefault("reserve", HAR_RESERVE))]
    if part:
        budget["reserve"] -= len(part)
        seen.add(digest)
        return part, ""
    return "", "over the HAR size budget"


def _har_entry(response, body_budget: dict | None = None) -> dict:
    """One HAR 1.2 entry built from a Playwright Response (and its Request). Only the response
    bodies the analysis reads (HTML, JSON, XML, JavaScript, CSS, text) are kept, as text and
    within `body_budget` (a `{"left": bytes}` the caller shares across the HAR); binary bodies
    (images, fonts, media) are recorded by size only, so the stored HAR stays under the 45 MB
    evidence limit while keeping everything wstg-har actually searches."""
    req = response.request
    url = req.url
    req_headers = _headers_array(req)
    resp_headers = _headers_array(response)
    try:
        post_text = req.post_data
    except Exception:   # noqa: BLE001
        post_text = None
    request = {
        "method": req.method,
        "url": url,
        "httpVersion": "HTTP/1.1",
        "headers": req_headers,
        "queryString": _query_string(url),
        "cookies": [],
        "headersSize": -1,
        "bodySize": len(post_text.encode("utf-8", "replace")) if post_text else 0,
    }
    if post_text:
        request["postData"] = {
            "mimeType": _header_value(req_headers, "content-type") or "application/octet-stream",
            "text": post_text, "params": []}
    content: dict = {"size": 0, "mimeType": _header_value(resp_headers, "content-type")}
    try:
        body = response.body()
    except Exception:   # noqa: BLE001 - redirects and cached/empty responses have no body
        body = b""
    if body:
        mime = content["mimeType"]
        content["size"] = len(body)
        if _TEXTY_RE.search(mime):
            try:
                text = body[:_BODY_TEXT_CAP].decode("utf-8")
            except UnicodeDecodeError:
                text = ""
            kept, note = _keep_text(text, url, mime, body_budget)
            if kept:
                content["text"] = kept
                if len(kept) < len(text):
                    content["comment"] = f"body cut: first {len(kept)} of {len(body)} bytes (HAR size budget)"
                elif len(body) > _BODY_TEXT_CAP:
                    content["comment"] = f"body cut: first {_BODY_TEXT_CAP} of {len(body)} bytes"
            elif note:
                content["comment"] = f"body not included ({note}; {len(body)} bytes, {mime})"
        else:
            content["comment"] = f"body not included ({len(body)} bytes, {mime or 'no type'})"
    return {
        "startedDateTime": dbmod.utcnow(),
        "time": -1,
        "request": request,
        "response": {
            "status": response.status,
            "statusText": getattr(response, "status_text", "") or "",
            "httpVersion": "HTTP/1.1",
            "headers": resp_headers,
            "cookies": [],
            "content": content,
            "redirectURL": _header_value(resp_headers, "location"),
            "headersSize": -1,
            "bodySize": content["size"],
        },
        "cache": {},
        "timings": {"send": -1, "wait": -1, "receive": -1},
    }


class HarBuilder:
    """Collects a HAR 1.2 log from Playwright network events (the attach path)."""

    def __init__(self, body_budget: int = HAR_BODY_BUDGET, host: str = ""):
        """`host`: the target host (from the start URL); its pages and data responses are kept
        before scripts, styles and other hosts' bodies."""
        self.entries: list[dict] = []
        self._budget = {"left": body_budget, "host": host.lower()}

    def on_response(self, response) -> None:
        try:
            self.entries.append(_har_entry(response, self._budget))
        except Exception:   # noqa: BLE001 - one bad response must not stop the recording
            pass

    def write(self, path: Path) -> bool:
        """Write the HAR; leave the file absent when nothing was recorded, so the caller
        reports "no HAR" (as the launch path does when the browser produced no traffic)."""
        if not self.entries:
            return False
        log = {"version": "1.2", "creator": {"name": "wstg-capture-attach", "version": "1"},
               "pages": [], "entries": self.entries}
        path.write_text(json.dumps({"log": log}, ensure_ascii=False), encoding="utf-8")
        return True


def _bypass_proxy_for_loopback() -> None:
    """Keep the CDP endpoint (a loopback debug port) out of any configured HTTP proxy. Without
    this, when http_proxy/https_proxy is set, Playwright sends its discovery request
    `GET http://127.0.0.1:PORT/json/version` through the proxy, which cannot reach loopback and
    answers 503 - so the capture never attaches."""
    import os
    for key in ("no_proxy", "NO_PROXY"):
        parts = [p.strip() for p in os.environ.get(key, "").split(",") if p.strip()]
        for host in ("127.0.0.1", "localhost", "::1"):
            if host not in parts:
                parts.append(host)
        os.environ[key] = ",".join(parts)


def _drive_cdp(start_url: str, har_path: Path, state_path: Path, *, headless: bool = False,
               on_request, wait=_wait_for_finish, proxy: str = "", cdp_url: str) -> None:
    """Attach to the tester's own Chrome over CDP and record there.

    `headless` and `proxy` are ignored (the attached browser is the tester's, already headful
    and with its own proxy); they are accepted so this has the same shape as `_drive`.
    """
    _bypass_proxy_for_loopback()
    try:
        from playwright.sync_api import sync_playwright
    except ImportError as e:
        raise CaptureError(
            "Playwright is not installed. On Kali run scripts/setup-kali.sh, or: "
            "uv sync && uv run playwright install chromium") from e
    with sync_playwright() as pw:
        try:
            browser = pw.chromium.connect_over_cdp(cdp_url)
        except Exception as e:   # noqa: BLE001 - surface a clear hint for a Chrome that is not listening
            raise CaptureError(
                f"cannot attach to Chrome at {cdp_url} ({str(e).splitlines()[0]}). Start your own "
                "Chrome first, for example: google-chrome --remote-debugging-port=9222 "
                "--user-data-dir=$HOME/.wstg-chrome , then pass --cdp http://127.0.0.1:9222") from e
        try:
            contexts = browser.contexts
            if not contexts:
                raise CaptureError("the attached Chrome exposes no browser context")
            context = contexts[0]
            har = HarBuilder(host=urlsplit(start_url).hostname or "")
            context.on("request", lambda req: on_request(req.url))
            context.on("response", har.on_response)
            open_pages = [p for p in context.pages if not p.is_closed()]
            page = open_pages[0] if open_pages else context.new_page()
            print(f"  attached to Chrome at {cdp_url}; opening {start_url}", flush=True)
            try:
                resp = page.goto(start_url, wait_until="domcontentloaded", timeout=GOTO_TIMEOUT_MS)
                print(f"  opened: {resp.status if resp else '-'} {page.url}", flush=True)
            except Exception as e:   # noqa: BLE001 - navigation can fail; the tester can still browse
                print(f"  (could not open {start_url}: {str(e).splitlines()[0]}; navigate manually)", flush=True)
            dom = DomRecorder(start_url)
            done = threading.Event()
            threading.Thread(target=lambda: (wait(), done.set()), daemon=True).start()
            while not done.is_set():
                pages = [p for p in context.pages if not p.is_closed()]
                for pg in pages:
                    dom.snap(pg)
                try:
                    pages[0].wait_for_timeout(DOM_EVERY_S * 1000)
                except Exception:   # noqa: BLE001 - no page open, or it is closing
                    time.sleep(DOM_EVERY_S)
            print(f"{PROGRESS} saving the open pages (DOM) and the browser storage state", flush=True)
            for pg in [p for p in context.pages if not p.is_closed()]:
                dom.snap(pg)
            dom.write(dom_path_for(har_path))
            try:
                context.storage_state(path=str(state_path))
            except Exception as e:   # noqa: BLE001
                print(f"  (could not save storage state: {e})")
            print(f"{PROGRESS} writing the HAR", flush=True)
            har.write(har_path)
            print(f"{PROGRESS} HAR written ({har_path.stat().st_size / 1e6:.1f} MB); closing the browser", flush=True)
        finally:
            try:
                browser.close()   # detaches the CDP connection; leaves the tester's Chrome running
            except Exception:   # noqa: BLE001
                pass


PROGRESS = "  > stop:"   # progress lines after Stop and save; the web page shows the last one


CHROME_BINARIES = ("google-chrome", "google-chrome-stable", "chromium", "chromium-browser", "chrome")


def find_chrome(explicit: str = "") -> str:
    """The Chrome/Chromium binary to launch for the attach path, or raise with a clear hint."""
    import shutil
    if explicit:
        p = shutil.which(explicit) or (explicit if Path(explicit).is_file() else "")
        if not p:
            raise CaptureError(f"WSTG_CHROME is set to {explicit!r}, which was not found")
        return p
    for name in CHROME_BINARIES:
        p = shutil.which(name)
        if p:
            return p
    raise CaptureError("no Chrome/Chromium found on PATH; install it or set WSTG_CHROME")


CHROME_LOG = "wstg-chrome.log"       # Chrome's own output, in the profile folder


def _chrome_tail(log: Path | None, lines: int = 8) -> str:
    try:
        rows = [ln.strip() for ln in log.read_text(errors="replace").splitlines() if ln.strip()] if log else []
    except OSError:
        return ""
    return "\n".join(rows[-lines:])


def _exit_hint(tail: str) -> str:
    low = tail.lower()
    if "missing x server" in low or "cannot open display" in low or "$display" in low:
        return ("Chrome cannot open the screen: the web service has no access to the desktop's display. "
                "Set WSTG_CAPTURE_DISPLAY (e.g. :0), make sure the desktop session is logged in and its "
                "~/.Xauthority is readable, then restart the web service")
    if "profile" in low and ("in use" in low or "singleton" in low or "locked" in low):
        return ("the profile is locked by another Chrome: close that window (pkill -f wstg-chrome) and start again")
    return ""


def _wait_devtools_port(active: Path, proc, timeout: float = 30.0, log: Path | None = None) -> int:
    """Wait for Chrome to write its chosen debugging port to the DevToolsActivePort file."""
    deadline = time.time() + timeout
    while time.time() < deadline:
        if proc.poll() is not None:
            tail = _chrome_tail(log)
            hint = _exit_hint(tail)
            raise CaptureError(f"Chrome exited before it was ready (exit code {proc.returncode})"
                               + (f"; {hint}" if hint else "")
                               + (f"\n  Chrome said ({log}):\n    " + tail.replace("\n", "\n    ") if tail else ""))
        try:
            port = int(active.read_text().splitlines()[0])
            if port > 0:
                return port
        except (OSError, ValueError, IndexError):
            pass
        time.sleep(0.2)
    raise CaptureError("Chrome did not open a debugging port within 30 s")


def profile_in_use(profile: str | Path) -> int | None:
    """The pid of a Chrome of this host still running on the profile (its SingletonLock is a
    link to "<host>-<pid>"), else None. A second Chrome on a locked profile hands its URL to the
    first one and exits at once, so the capture could not attach."""
    import socket
    try:
        target = os.readlink(Path(profile) / "SingletonLock")
    except OSError:
        return None
    host, _, pid = target.rpartition("-")
    if host != socket.gethostname() or not pid.isdigit():
        return None
    try:
        os.kill(int(pid), 0)
    except ProcessLookupError:
        return None
    except PermissionError:
        return int(pid)
    return int(pid)


def _refuse_if_in_use(profile: str | Path) -> None:
    pid = profile_in_use(profile)
    if pid:
        raise CaptureError(f"a Chrome is still running on this profile (pid {pid}), probably left from an earlier "
                           f"capture or warm-up: close its window (or `kill {pid}`), then start the capture again")


def profile_for(cfg, target: "tmod.Target", role: str = "") -> str:
    """The persistent Chrome profile for a target (and role), under WSTG_CHROME_PROFILE (default
    $HOME/.wstg-chrome). One profile per target+role so a warm login never bleeds from one target
    or role into another (e.g. an admin login into an anon walk), and two targets never collide on
    one user-data-dir."""
    base = Path(cfg.chrome_profile) if cfg.chrome_profile else (Path.home() / ".wstg-chrome")
    label = evmod.safe_name(target.name) or "target"
    if role:
        label += "-" + evmod.safe_name(role)
    return str(base / label)


WARMED_MARKER = ".wstg-warmed"


def profile_warmed(profile: str) -> bool:
    """Whether this profile has been warmed (the tester signed in once). A brand-new profile
    fails strict bot checks; a warmed one passes, so the capture warms a cold one first."""
    return (Path(profile) / WARMED_MARKER).is_file()


def mark_warmed(profile: str) -> None:
    try:
        Path(profile).mkdir(parents=True, exist_ok=True)
        (Path(profile) / WARMED_MARKER).write_text(dbmod.utcnow())
    except OSError:
        pass


def warm_up_profile(chrome: str, profile: str, start_url: str, *, proxy: str = "", wait=None) -> bool:
    """Open the per-(target,role) Chrome profile so the tester can sign in and build the history
    and cookies a strict bot check (reCAPTCHA) wants, WITHOUT recording. The profile persists, so
    later captures of that target+role reuse it warm. No CDP, no automation: an ordinary browser,
    with the same proxy the capture uses so the target is reachable. Returns True when the tester
    closed the window or `wait` returned "proceed" (the web's "Warm-up done - start recording":
    the warm-up Chrome is ended); the profile is then marked warmed. False when `wait` returned
    anything else first (Stop or Discard during the warm-up): Chrome is ended, nothing more is done.
    Chrome's own output goes to <profile>/wstg-chrome.log, not to the capture log."""
    import subprocess
    binary = find_chrome(chrome)
    Path(profile).mkdir(parents=True, exist_ok=True)
    _refuse_if_in_use(profile)
    args = [binary, f"--user-data-dir={profile}", "--no-first-run", "--no-default-browser-check"]
    if proxy:
        args.append(f"--proxy-server={proxy}")
    args.append(start_url)
    print(f"  opening {binary} on the profile for warm-up (profile {profile})", flush=True)
    print("  Sign in (Google and the target), browse a little, then press Warm-up done in the web page "
          "(or quit that Chrome: a Chrome signed in to Google may keep running after its window closes). "
          "Nothing is recorded in this window.", flush=True)
    with open(Path(profile) / CHROME_LOG, "w") as log:
        proc = subprocess.Popen(args, stdin=subprocess.DEVNULL, stdout=log, stderr=subprocess.STDOUT)
    if wait is None:
        proc.wait()                       # the tester closes the window
        mark_warmed(profile)
        return True
    done, got = threading.Event(), {}     # web: "Warm-up done" or Stop/Discard ends the warm-up too
    threading.Thread(target=lambda: (got.update(v=wait()), done.set()), daemon=True).start()
    while proc.poll() is None and not done.is_set():
        time.sleep(0.5)
    if proc.poll() is None:
        # A Chrome signed in to Google may keep running in the background after its last window
        # closes, so the tester says when the warm-up is done instead; SIGTERM lets Chrome save
        # its cookies and release the profile before the recorded browser opens on it.
        proc.terminate()
        try:
            proc.wait(timeout=15)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=5)
        if got.get("v") != "proceed":
            return False
    mark_warmed(profile)
    return True


def _launch_or_fallback(start_url: str, har_path: Path, state_path: Path, *, headless: bool = False,
                        on_request, wait=_wait_for_finish, proxy: str = "",
                        chrome: str = "", profile: str = "") -> None:
    """The default driver: launch a real Chrome and attach to it (past reCAPTCHA), but when no
    Chrome/Chromium is installed fall back to Playwright's built-in browser so a capture still
    runs (that browser is marked automated, so strict bot checks may refuse the login)."""
    try:
        find_chrome(chrome)
    except CaptureError as e:
        print(f"  ({e}; using the built-in browser instead)", flush=True)
        _drive(start_url, har_path, state_path, headless=headless, on_request=on_request,
               wait=wait, proxy=proxy)
        return
    _launch_chrome_and_attach(start_url, har_path, state_path, headless=headless,
                              on_request=on_request, wait=wait, proxy=proxy,
                              chrome=chrome, profile=profile)


def _launch_chrome_and_attach(start_url: str, har_path: Path, state_path: Path, *,
                              headless: bool = False, on_request, wait=_wait_for_finish,
                              proxy: str = "", chrome: str = "", profile: str = "") -> None:
    """Launch an ordinary Chrome ourselves (not through Playwright, so no automation flags and
    navigator.webdriver stays false) with a debugging port and a persistent profile, wait until
    it is listening, then attach and record as in `_drive_cdp`. We started it, so we close it on
    the way out. The persistent profile (WSTG_CHROME_PROFILE) keeps logins between captures."""
    import subprocess
    binary = find_chrome(chrome)
    profile_dir = Path(profile or (Path.home() / ".wstg-chrome"))
    profile_dir.mkdir(parents=True, exist_ok=True)
    _refuse_if_in_use(profile_dir)
    active = profile_dir / "DevToolsActivePort"
    active.unlink(missing_ok=True)
    args = [binary, f"--user-data-dir={profile_dir}", "--remote-debugging-port=0",
            "--remote-allow-origins=*", "--no-first-run", "--no-default-browser-check"]
    if proxy:
        args.append(f"--proxy-server={proxy}")
    if headless:
        args.append("--headless=new")
    print(f"  launching {binary} with a debugging port (profile {profile_dir})", flush=True)
    log = profile_dir / CHROME_LOG
    with open(log, "w") as fh:            # Chrome's messages: kept apart, quoted when it fails to start
        proc = subprocess.Popen(args, stdin=subprocess.DEVNULL, stdout=fh, stderr=subprocess.STDOUT)
    try:
        port = _wait_devtools_port(active, proc, log=log)
        print(f"  Chrome is listening on port {port}; attaching", flush=True)
        _drive_cdp(start_url, har_path, state_path, headless=headless, on_request=on_request,
                   wait=wait, proxy=proxy, cdp_url=f"http://127.0.0.1:{port}")
    finally:
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                proc.kill()


def record_session(cfg: Config, db: dbmod.Database, store: evmod.Store, target: tmod.Target, *,
                   role: str = "", actor: str = "cli", headless: bool = False,
                   start_url: str | None = None, drive=_drive) -> dict:
    """Validate scope, drive the browser, and store the HAR + storage state.

    A domain target is passive only, so a browser capture needs an FQDN target
    with a valid, authorized scope record. Returns a summary dict.
    """
    if target.type != "fqdn":
        raise CaptureError(f"{target.name} is a {target.type} target: browser capture needs an FQDN target")
    scope = tmod.get_scope(db, target)
    problems = tmod.scope_problems(scope)
    if problems:
        raise tmod.ScopeError(f"{target.name}: scope record does not allow capture ({'; '.join(problems)})")
    url = _start_url(target, scope, start_url)

    contacted: set[tuple[str, int | None]] = set()

    def on_request(req_url: str) -> None:
        u = urlsplit(req_url)
        if u.hostname:
            contacted.add((u.hostname.lower(), u.port))

    tmp = Path(tempfile.mkdtemp(prefix="wstg-capture-"))
    label = evmod.safe_name(role) if role else "session"
    stamp = _stamp()
    har_path = tmp / f"{label}-{stamp}.har"
    state_path = tmp / f"storage-state-{label}-{stamp}.json"
    stored = False
    try:
        drive(url, har_path, state_path, headless=headless, on_request=on_request, proxy=cfg.http_proxy)
        if not har_path.is_file() or har_path.stat().st_size == 0:
            raise CaptureError("no HAR was recorded (the browser produced no traffic)")
        in_scope = sorted(h for h in contacted
                          if any(tmod.host_matches(h[0], p) for p in scope.allowed_hosts))
        out_scope = sorted(h for h in contacted if h not in set(in_scope))
        caption = f"HAR capture ({role or 'session'}) from {url}"
        if out_scope:
            caption += f"; {len(out_scope)} out-of-scope host(s) contacted"
        eid = evidence_for_role(role)
        har_bytes = har_path.read_bytes()
        if len(har_bytes) > evmod.MAX_FILE_BYTES:
            print(f"{PROGRESS} slimming the HAR ({len(har_bytes) / 1e6:.1f} MB) to fit the evidence limit", flush=True)
            # A long walk (above all, the launch path, which embeds image/font/media bodies)
            # can exceed the evidence limit; slim it (binary bodies dropped, text bodies cut)
            # rather than fail. Still a loadable HAR for wstg-har.
            from . import har as harmod
            slim = harmod.slim(har_path)
            if slim is not None:
                har_bytes = slim
                caption += "; slimmed to fit (binary bodies dropped, text bodies cut)"
        print(f"{PROGRESS} storing the HAR ({len(har_bytes) / 1e6:.1f} MB) as {eid}, after a scan for WAF/CDN "
              "block pages (a big HAR takes a few minutes)", flush=True)
        har_ver = store.add_file(target, eid, har_bytes, har_path.name, caption, actor)
        print(f"{PROGRESS} HAR stored as {eid} v{har_ver.version}; storing the storage state and the pages", flush=True)
        state_ver = None
        if state_path.is_file() and state_path.stat().st_size:
            state_ver = store.add_file(target, eid, state_path.read_bytes(), state_path.name,
                                       f"browser storage state ({role or 'session'})", actor)
        dom_path = dom_path_for(har_path)
        dom_ver = None
        if dom_path.is_file() and dom_path.stat().st_size:
            dom_ver = store.add_file(target, eid, dom_path.read_bytes(), dom_path.name,
                                     f"rendered pages after JavaScript ({role or 'session'})", actor)
        stored = True
    finally:
        import shutil
        if not stored and har_path.is_file() and har_path.stat().st_size:
            # The walk was recorded but storing it failed: keep the files rather than lose the walk.
            keep = tmod.evidence_dir(cfg, target) / "_capture" / f"unsaved-{label}-{stamp}"
            try:
                keep.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
                shutil.move(str(tmp), str(keep))
                print(f"  the recorded files were NOT stored as evidence; they are kept in {keep} - add them on "
                      f"the {evidence_for_role(role)} evidence page (Add a file), or capture again", flush=True)
            except OSError as e:
                print(f"  (could not keep the recorded files: {e})", flush=True)
        shutil.rmtree(tmp, ignore_errors=True)
    return {
        "evidence": eid,
        "har_file": har_path.name,
        "har_version": har_ver.version,
        "state_file": state_path.name if state_ver else None,
        "dom_file": dom_path.name if dom_ver else None,
        "version": (dom_ver or state_ver or har_ver).version,
        "in_scope_hosts": [h[0] for h in in_scope],
        "out_of_scope_hosts": [h[0] for h in out_scope],
    }
