"""Application-misuse probe for WSTG-BUSL-07 step 1 (the active-defence half).

WSTG-BUSL-07 asks whether the application detects and responds to misuse - rapid repeats,
bulk requests, automated tooling. That splits in two:

  active, client-observable defence  a rate limit, a block, or a bot/WAF challenge that the
                                     client can see (429/503, a Retry-After header, a 403
                                     block, a captcha / "unusual traffic" / Cloudflare-style
                                     challenge page, or the connection dropped). THIS tool
                                     probes it.
  passive detection                  logging and alerting that fired without changing the
                                     response. A black-box client cannot see it; it stays
                                     the owner's logs plus the monitoring interview
                                     (evidence monitoring-answer).

It takes one request from the capture and sends a burst of --burst copies as fast as it can,
watching for the first request where a defensive response appears (reporting the count, so
"a block kicked in after ~N") or, when none does over the whole burst,
SUSPECTED-no-active-defence. With --bot-ua it also sends one request as a browser and one as
an obvious scanner User-Agent and reports whether the scanner is treated differently (an
active bot defence) or the same (none observed).

A fast burst is effectively a load test and may hit a state-changing endpoint, so this is
mutating: it needs --agree, stays out of the read-only recon run, and ramps only to --burst
(capped). It reuses the request's own captured session and contacts only the host of --base.
No-active-defence is not automatically a fail - passive logging may still catch it; the
per-WSTG judge reads this together with monitoring-answer.

    wstg-misuse --base URL [--har DIR] (--list | --request N [--request M ...]) [--burst N] [--bot-ua]
                [--pause S] [--agree] [--stop-file F]
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
import time
from pathlib import Path
from urllib.parse import parse_qsl, quote, urlencode, urlsplit

from . import entrypoints as ep
from . import forge as fmod
from . import har as harmod

MAX_REQUESTS = 80
DEFAULT_BURST = 30
MAX_BURST = 120

BROWSER_UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) "
              "Chrome/124.0 Safari/537.36")
SCANNER_UA = "sqlmap/1.8 (http://sqlmap.org)"

# Markers of an interstitial rate-limit / bot / WAF challenge page (not the real content).
_CHALLENGE = re.compile(
    r"(?i)\b(captcha|recaptcha|hcaptcha|are you (?:a )?human|just a moment|attention required|"
    r"unusual traffic|automated (?:requests|traffic)|rate[ -]?limit|too many requests|"
    r"request (?:blocked|denied)|access denied|cloudflare|incapsula|akamai|"
    r"please (?:verify|wait)|bot detect)\b")


def _sig(a) -> str | None:
    if a.status is None:
        return None
    h = hashlib.sha1((a.body or "").encode("utf-8", "replace")).hexdigest()[:8]
    return f"{a.status} {a.size}B {h}"


def _send(r, ua: str | None = None):
    sp = urlsplit(r.url)
    url = f"{sp.scheme}://{sp.netloc}{sp.path}"
    if r.query:
        url += "?" + urlencode(r.query, quote_via=quote)
    extra: dict[str, str] = {}
    if ua:
        extra["User-Agent"] = ua
    data = None
    if r.is_json:
        data = json.dumps(dict(r.body_params)).encode()
        extra["Content-Type"] = "application/json"
    elif r.body_params:
        data = urlencode(r.body_params, quote_via=quote).encode()
        extra["Content-Type"] = "application/x-www-form-urlencoded"
    elif r.body_text:
        data = r.body_text.encode()
        if r.content_type:
            extra["Content-Type"] = r.content_type
    return ep.fetch(url, cookie=r.cookie, extra_headers=extra or None, data=data, method=r.method)


def defence_signal(base_status: int | None, prior_ok: bool, a) -> str | None:
    """A client-observable defensive response, or None. base_status is the first answered
    status (so a block that differs from the normal answer is caught); prior_ok means at
    least one request already got an answer (so a drop now looks like a block)."""
    if a.status is None:
        return "connection-dropped" if prior_ok and a.error else None
    if a.status in (429, 503):
        return str(a.status)
    if any(h.lower() == "retry-after" for h, _ in a.headers):
        return "Retry-After header"
    if a.status in (403, 406) and base_status not in (403, 406):
        return f"{a.status} block"
    if _CHALLENGE.search(a.body or ""):
        return "challenge/block page"
    return None


def gather_all(base: str, har: Path | None) -> list:
    """Every non-static request to the target host (any method), deduplicated by method,
    path template, and query names. Unlike forge's gather this keeps plain GETs too - a
    burst of page GETs is the usual rate-limit test."""
    host = (urlsplit(base).hostname or "").lower()
    out: list = []
    seen = set()
    for f in ep._files(har):
        if f.suffix.lower() != ".har":
            continue
        role = harmod._role(f.name)
        for e in harmod._load(f) or []:
            req = e.get("request") or {}
            method = str(req.get("method", "")).upper()
            url = str(req.get("url", ""))
            up = urlsplit(url)
            if (up.hostname or "").lower() != host or harmod._STATIC_RE.search(up.path):
                continue
            hdr = fmod._headers(req)
            ct = hdr.get("content-type", "") or (req.get("postData") or {}).get("mimeType", "")
            query = parse_qsl(up.query, keep_blank_values=True)
            body_params, body_text, is_json = fmod._body(req, ct)
            key = (method, harmod._template(up.path), tuple(sorted(n for n, _ in query)))
            if key in seen:
                continue
            seen.add(key)
            out.append(fmod.Req(method, url, role, hdr.get("cookie", ""), ct.split(";")[0].strip(),
                                query, body_params, body_text, is_json))
            if len(out) >= MAX_REQUESTS:
                return out
    return out


def run(args) -> int:
    base = args.base.rstrip("/")
    har = Path(args.har) if args.har else None
    reqs = gather_all(base, har)

    if args.list:
        print(f"# {len(reqs)} request(s) from the capture (no request sent). "
              "Probe with --request N --burst B --agree.")
        for i, r in enumerate(reqs, 1):
            print(f"{i}\t{r.method} {harmod._template(urlsplit(r.url).path) or '/'}"
                  f"\tparams={','.join(r.names) or '-'}\trole={r.role or 'anonymous'}")
        if not reqs:
            print("\n(no request in har-browse: collect a capture first)")
        return 0

    chosen = args.request if isinstance(args.request, list) else [args.request] if args.request else []
    chosen = list(dict.fromkeys(chosen))
    if not chosen or any(not 1 <= (n or 0) <= len(reqs) for n in chosen):
        print(f"--request must be 1..{len(reqs)} (run --list)", file=sys.stderr)
        return 2
    burst = max(2, min(args.burst, MAX_BURST))
    if not args.agree:
        print("a burst is a load test and may hit a state-changing endpoint; pass --agree to confirm the "
              "owner agreed and the target can bear it", file=sys.stderr)
        return 2

    stop = Path(args.stop_file) if args.stop_file else None
    verdicts: list[tuple[int, str, str]] = []
    for k, n in enumerate(chosen):
        if stop and stop.is_file():
            print(f"\n# stopped: {len(chosen) - k} selected request(s) not probed.")
            break
        if len(chosen) > 1:
            print(f"\n{'=' * 8} request #{n} ({k + 1}/{len(chosen)}) {'=' * 8}", flush=True)
        r = reqs[n - 1]
        path = harmod._template(urlsplit(r.url).path) or "/"
        verdicts.append((n, f"{r.method} {path}", _probe_one(args, base, r, path, burst, stop)))
        if args.pause and k + 1 < len(chosen):
            time.sleep(args.pause)

    if len(chosen) > 1 and verdicts:
        print(f"\n# summary: {len(verdicts)} request(s) probed")
        for n, label, v in verdicts:
            print(f"    #{n} {label} : {v}")
    if verdicts and all(v == "no-answer" for _, _, v in verdicts):
        return 4
    return 0


def _probe_one(args, base: str, r, path: str, burst: int, stop: Path | None) -> str:
    """Probe one captured request; print its lines and verdict; return the verdict name
    (or "no-answer")."""
    print(f"# misuse probe on {urlsplit(base).hostname}: {r.method} {path} (role {r.role or 'anonymous'}), "
          f"a burst of {burst} rapid requests" + (f"; ~{args.pause}s apart" if args.pause else "") + ".")
    print("# looking for a client-observable defence (429/503, Retry-After, a 403 block, a challenge page, "
          "a dropped connection). Bodies are not printed. Passive logging/alerting is monitoring-answer.")

    base_status = None
    onset = None
    answered = 0
    for i in range(burst):
        if stop and stop.is_file():
            print(f"\n# stopped: {i}/{burst} sent.", flush=True)
            break
        if i and args.pause:
            time.sleep(args.pause)
        a = _send(r)
        if a.status is not None:
            if base_status is None:
                base_status = a.status
            answered += 1
        sig = defence_signal(base_status, answered > 0, a)
        shortsig = _sig(a) or f"no answer ({a.error})"
        print(f"  req #{i + 1:<3}: {shortsig}" + (f"  <- {sig}" if sig else ""), flush=True)
        if sig and onset is None:
            onset = (i + 1, sig)

    if not answered and onset is None:
        print("\nno request got an answer; check the scope and the capture.", file=sys.stderr)
        print("\n# verdict: no-answer - no request got an answer")
        return "no-answer"

    if onset:
        verdict = ("active-defence-observed", f"a defensive response appeared at request #{onset[0]} "
                   f"({onset[1]}); the app throttles/blocks/challenges rapid repeats of this request.")
    else:
        verdict = ("SUSPECTED-no-active-defence", f"{answered} rapid requests drew no 429/503/Retry-After/block/"
                   "challenge/drop; no client-observable rate limit or block. Passive logging may still catch it "
                   "(see monitoring-answer) - that is not visible here.")
    print(f"\n# verdict: {verdict[0]} - {verdict[1]}")
    result = verdict[0]

    if args.bot_ua:
        print("# bot-UA check: one request as a browser vs one as an obvious scanner User-Agent.", flush=True)
        normal = _send(r, BROWSER_UA)
        if args.pause:
            time.sleep(args.pause)
        scanner = _send(r, SCANNER_UA)
        print(f"  browser UA: {_sig(normal) or 'no answer'}", flush=True)
        print(f"  scanner UA: {_sig(scanner) or 'no answer'}", flush=True)
        nd = defence_signal(normal.status, normal.status is not None, normal)
        sd = defence_signal(normal.status, True, scanner)
        if sd and not nd:
            result += " + bot-defence-observed"
            print(f"\n# verdict: bot-defence-observed - the scanner User-Agent was met with {sd} "
                  "while the browser was not; the app treats an obvious bot differently.")
        elif _sig(normal) == _sig(scanner) and _sig(normal) is not None:
            result += " + SUSPECTED-no-bot-defence"
            print("\n# verdict: SUSPECTED-no-bot-defence - the scanner User-Agent got the same response as a "
                  "browser; no User-Agent-based bot defence observed.")
        else:
            print("\n# bot-UA: the two responses differ but neither is a clear block; inspect the groups above.")

    print("# Record it in misuse-defense-tests, and keep the owner's monitoring/alerting answer in "
          "monitoring-answer. The judge (step 2) reads both; no active defence alone is not a fail if passive "
          "detection fired.")
    return result


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="wstg-misuse", description=__doc__.split("\n\n")[0])
    ap.add_argument("--base", required=True, help="base URL (the only host contacted)")
    ap.add_argument("--har", help="har-browse evidence folder (the captured request and its session)")
    ap.add_argument("--list", action="store_true", help="list candidate requests, send nothing")
    ap.add_argument("--request", type=int, metavar="N", action="append",
                    help="1-based request to burst (see --list); repeat the option to probe several in turn")
    ap.add_argument("--burst", type=int, default=DEFAULT_BURST,
                    help=f"requests to send rapidly (2..{MAX_BURST}, default {DEFAULT_BURST})")
    ap.add_argument("--bot-ua", action="store_true", help="also compare a browser vs a scanner User-Agent")
    ap.add_argument("--pause", type=float, default=0, help="seconds between requests (0 = as fast as possible)")
    ap.add_argument("--stop-file", help="stop gracefully as soon as this file exists")
    ap.add_argument("--agree", action="store_true",
                    help="confirm the owner agreed (a burst is a load test and may hit a state-changing endpoint)")
    return run(ap.parse_args(argv))


if __name__ == "__main__":
    raise SystemExit(main())
