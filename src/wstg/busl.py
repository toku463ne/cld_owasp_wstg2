"""Server-side validation / boundary probe for WSTG-BUSL-01 step 2.

The crawl's HTML carries the *client* constraints on each business field: a number input's
min/max, a maxlength, a required flag, a pattern, or a typed input (number/email/date/url).
This reads those forms, submits each form once with values that respect the constraints (the
baseline), then submits it again with one field at a time set to a value that BREAKS its
client constraint - below min, above max, over maxlength, the wrong type, empty when
required - and compares the responses:

  the server answers the violation like the valid baseline  -> SUSPECTED-accepted
  the server rejects it (4xx, or a validation message)       -> enforced

A client constraint the server does not re-check is exactly the WSTG-BUSL-01 failure (client
-only validation). Submitting a form can change state (it may place an order), so this
evidence is mutating: it runs only by the owner's agreement (--agree) and is kept out of the
read-only recon run. It submits only same-origin forms, reuses a captured session, and
contacts only the host of --base. The per-WSTG judge decides the business effect; a server
that enforces the constraint is a pass.

    wstg-busl --base URL [--katana DIR] [--har DIR] (--list | --all | --request N ...)
              [--agree] [--pause S] [--stop-file F] [--max N]
"""
from __future__ import annotations

import argparse
import re
import sys
import time
from dataclasses import dataclass, field as dfield
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import quote, urlencode, urljoin, urlsplit

from . import entrypoints as ep
from . import har as harmod
from . import reflect as reflmod

MAX_FORMS = 25
MAX_FIELDS = 8

_REJECT = re.compile(
    r"\b(invalid|must be|out of range|too (?:long|large|small|short|big)|not a valid|"
    r"required|please (?:enter|provide|select)|does not match|is not allowed|"
    r"maximum|minimum|exceeds)\b", re.I)


@dataclass
class Field:
    name: str
    value: str = ""
    type: str = "text"
    minv: str = ""
    maxv: str = ""
    maxlen: str = ""
    pattern: str = ""
    required: bool = False

    def constrained(self) -> bool:
        return bool(self.minv or self.maxv or self.maxlen or self.pattern or self.required
                    or self.type.lower() in ("number", "range", "email", "date", "url", "tel"))


@dataclass
class Form:
    page: str
    action: str
    method: str
    fields: list[Field] = dfield(default_factory=list)

    @property
    def names(self) -> list[str]:
        return [f.name for f in self.fields if f.name]


class _FormParser(HTMLParser):
    def __init__(self, page: str):
        super().__init__(convert_charrefs=True)
        self.page = page
        self.forms: list[Form] = []
        self._cur: Form | None = None
        self._select: Field | None = None

    def handle_starttag(self, tag, attrs):
        a = {k.lower(): (v or "") for k, v in attrs}
        if tag == "form":
            self._cur = Form(self.page, a.get("action", ""), (a.get("method", "get") or "get").upper())
        elif tag in ("input", "textarea", "select") and self._cur is not None:
            name = a.get("name", "")
            if not name:
                return
            f = Field(name, a.get("value", ""), a.get("type", "text") or "text",
                      a.get("min", ""), a.get("max", ""), a.get("maxlength", ""),
                      a.get("pattern", ""), "required" in a)
            if tag == "select":
                self._select = f
            self._cur.fields.append(f)
        elif tag == "option" and self._select is not None and "value" in a and not self._select.value:
            self._select.value = a["value"]

    def handle_endtag(self, tag):
        if tag == "select":
            self._select = None
        elif tag == "form" and self._cur is not None:
            if self._cur.names:
                self.forms.append(self._cur)
            self._cur = None


def _valid(f: Field) -> str:
    if f.value:
        return f.value
    t = f.type.lower()
    if t in ("number", "range"):
        return f.minv or "1"
    return {"email": "wstg@example.com", "date": "2024-06-15", "url": "https://example.com/",
            "tel": "0000000000", "password": "Wstg-Passw0rd!"}.get(t, "wstg")


def _violations(f: Field) -> list[tuple[str, str]]:
    out = []
    t = f.type.lower()
    if f.minv and re.fullmatch(r"-?\d+(\.\d+)?", f.minv):
        out.append(("below-min", str(float(f.minv) - 1)))
    if f.maxv and re.fullmatch(r"-?\d+(\.\d+)?", f.maxv):
        out.append(("above-max", str(float(f.maxv) + 1000000)))
    if t in ("number", "range"):
        out.append(("negative", "-1"))
        out.append(("non-numeric", "wstg-not-a-number"))
    if f.maxlen and f.maxlen.isdigit():
        out.append(("over-maxlength", "A" * (int(f.maxlen) + 25)))
    if t == "email":
        out.append(("bad-email", "wstg-not-an-email"))
    if t == "date":
        out.append(("bad-date", "9999-99-99"))
    if f.required:
        out.append(("empty-required", ""))
    # de-duplicate by label, cap
    seen, uniq = set(), []
    for lab, val in out:
        if lab not in seen:
            seen.add(lab)
            uniq.append((lab, val))
    return uniq[:4]


def _parse(text: str, page: str) -> list[Form]:
    p = _FormParser(page)
    try:
        p.feed(text)
    except Exception:   # noqa: BLE001 - malformed HTML should not crash the probe
        pass
    return p.forms


def _iter_response_files(folder: Path):
    for sub in ("responses", "."):
        d = folder / sub if sub != "." else folder
        if d.is_dir():
            for f in sorted(d.glob("*.html")) + sorted(d.glob("*.htm")):
                yield f


def candidates(base: str, katana: Path | None, har: Path | None, cap: int = MAX_FORMS) -> list[Form]:
    sp = urlsplit(base.rstrip("/"))
    host = (sp.hostname or "").lower()
    origin = f"{sp.scheme}://{sp.netloc}"
    out, seen = [], set()
    folders = [p for p in (katana, har) if p]
    for folder in folders:
        for fp in _iter_response_files(folder):
            page = origin + "/" + fp.stem
            try:
                text = fp.read_text(errors="replace")
            except OSError:
                continue
            for form in _parse(text, page):
                action_url = urljoin(page + "/", form.action) if form.action else page
                ah = (urlsplit(action_url).hostname or host).lower()
                if ah != host:
                    continue
                if not any(f.constrained() for f in form.fields):
                    continue
                key = (form.method, urlsplit(action_url).path, tuple(sorted(form.names)))
                if key in seen:
                    continue
                seen.add(key)
                form.action = action_url
                out.append(form)
                if len(out) >= cap:
                    return out
    return out


def _submit(form: Form, overrides: dict[str, str], cookie: str) -> ep.Answer:
    pairs = [(f.name, overrides.get(f.name, _valid(f))) for f in form.fields if f.name]
    if form.method == "POST":
        data = urlencode(pairs, quote_via=quote).encode()
        return ep.fetch(form.action, cookie=cookie, data=data, method="POST",
                        extra_headers={"Content-Type": "application/x-www-form-urlencoded"})
    url = form.action + ("&" if "?" in form.action else "?") + urlencode(pairs, quote_via=quote)
    return ep.fetch(url, cookie=cookie)


def _rejected(a: ep.Answer, baseline: ep.Answer) -> bool:
    if a.status is not None and a.status >= 400:
        return True
    body, base = a.body or "", baseline.body or ""
    m = _REJECT.search(body)
    return bool(m and not _REJECT.search(base))


@dataclass
class Finding:
    form: Form
    verdict: str                 # SUSPECTED-accepted | enforced | error
    detail: str
    sent: int = 0


def probe(form: Form, cookie: str, pause: float, should_stop) -> Finding:
    try:
        baseline = _submit(form, {}, cookie)
    except OSError as e:
        return Finding(form, "error", f"baseline failed: {e}")
    if baseline.status is None:
        return Finding(form, "error", "baseline got no answer", 1)
    accepted, enforced, sent = [], 0, 1
    for f in [x for x in form.fields if x.constrained()][:MAX_FIELDS]:
        for label, val in _violations(f):
            if should_stop():
                break
            if pause:
                time.sleep(pause)
            try:
                a = _submit(form, {f.name: val}, cookie)
            except OSError:
                continue
            sent += 1
            if a.status is None:
                continue
            if _rejected(a, baseline):
                enforced += 1
            elif a.status == baseline.status:
                accepted.append(f"{f.name}:{label} [{a.status}]")
    if accepted:
        return Finding(form, "SUSPECTED-accepted",
                       f"the server accepted {len(accepted)} out-of-constraint value(s): "
                       + ", ".join(accepted[:6]), sent)
    if enforced:
        return Finding(form, "enforced", f"the server rejected all {enforced} violation(s)", sent)
    return Finding(form, "enforced", "no constrained field accepted a violation", sent)


def _session(base: str, har: Path | None) -> tuple[str, str]:
    """(cookie header, role) of the first logged-in HAR session, or ("", "")."""
    if not har:
        return "", ""
    sp = urlsplit(base.rstrip("/"))
    try:
        states = ep.read_har(ep.Inventory(base.rstrip("/") + "/"), har)
        return reflmod._cookie_for(states, sp.scheme, (sp.hostname or "").lower())
    except Exception:   # noqa: BLE001 - a bad HAR just means anonymous
        return "", ""


def run(args) -> int:
    base = args.base.rstrip("/")
    host = (urlsplit(base).hostname or "").lower()
    katana = Path(args.katana) if args.katana else None
    har = Path(args.har) if args.har else None
    cands = candidates(base, katana, har, args.max)

    print(f"# business-logic validation probe (WSTG-BUSL-01) on {host}; {len(cands)} constrained form(s); "
          "submits each form once valid then once per violated field; same-origin only")

    if args.list:
        for i, f in enumerate(cands, 1):
            ncon = sum(1 for x in f.fields if x.constrained())
            print(f"{i}\t{f.method}\t{urlsplit(f.action).path}\t{ncon} constrained / {len(f.names)} field(s)")
        if not cands:
            print("(no form with client constraints in the crawl/HAR)")
        return 0

    chosen = set(range(1, len(cands) + 1)) if args.all else set(args.request)
    if args.all and not chosen:
        print("\n# nothing to probe: no candidate found in the crawl/HAR (see --list).", flush=True)
        return 0
    if not chosen:
        print("give --request N (repeatable) or --all (see --list)", file=sys.stderr)
        return 2
    if any(not 1 <= n <= len(cands) for n in chosen):
        print(f"--request out of range 1..{len(cands)} (run --list)", file=sys.stderr)
        return 2
    if not args.agree:
        print("this submits forms and may change state (mutating); pass --agree to confirm the owner agreed",
              file=sys.stderr)
        return 2

    cookie, role = _session(base, har)
    if role:
        print(f"# using the captured {role} session")
    stop = Path(args.stop_file) if args.stop_file else None

    def should_stop() -> bool:
        return bool(stop and stop.is_file())

    suspected = 0
    for pos, n in enumerate(sorted(chosen), 1):
        if should_stop():
            print(f"\n# stopped: {pos - 1}/{len(chosen)} done.", flush=True)
            break
        form = cands[n - 1]
        if args.pause and pos > 1:
            time.sleep(args.pause)
        f = probe(form, cookie, args.pause, should_stop)
        print(f"\n[{pos}/{len(chosen)}] #{n} {form.method} {urlsplit(form.action).path}", flush=True)
        if f.verdict == "SUSPECTED-accepted":
            suspected += 1
        print(f"    => {f.verdict}: {f.detail} [{f.sent} submissions]", flush=True)

    print(f"\n# verdict: {suspected} form(s) accepted an out-of-constraint value (client-only validation). The "
          "WSTG-BUSL-01 judge decides the business effect; a server that enforces the constraint is a pass.")
    return 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="wstg-busl", description=__doc__.split("\n\n")[0])
    ap.add_argument("--base", required=True, help="base URL of the target (the only host contacted)")
    ap.add_argument("--katana", help="katana-crawl evidence version folder (the forms)")
    ap.add_argument("--har", help="har-browse evidence version folder")
    ap.add_argument("--list", action="store_true", help="list the constrained forms, submit nothing")
    ap.add_argument("--request", type=int, action="append", default=[], metavar="N",
                    help="1-based form to probe (repeatable; see --list)")
    ap.add_argument("--all", action="store_true", help="probe every constrained form")
    ap.add_argument("--max", type=int, default=MAX_FORMS, help="forms at most")
    ap.add_argument("--pause", type=float, default=0, help="seconds between submissions")
    ap.add_argument("--stop-file", help="stop gracefully as soon as this file exists")
    ap.add_argument("--agree", action="store_true", help="confirm the owner agreed (submitting forms may change state)")
    return run(ap.parse_args(argv))


if __name__ == "__main__":
    raise SystemExit(main())
