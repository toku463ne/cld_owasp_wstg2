"""Usage-limit probe for WSTG-BUSL-05 step 2.

A function that should be usable only so many times (a coupon applied once, one vote, a
capped number of OTP attempts, a single withdrawal) fails the test when the server does not
count or lock it: it can be repeated past the limit, or a per-session counter resets when
the session is dropped. This takes one state-changing request from the logged-in capture
and:

  repetition   sends the SAME request --repeat times in a row and watches the response
               signature (status, size, body hash - the body is never printed). When every
               response matches the first, nothing stopped the repetition -> SUSPECTED-no-limit.
               When the response changes at use #k, the server started refusing there (the
               limit looks like k-1 uses).
  session reset (--reset-session) after a limit was observed, sends a few more copies with
               the session cookie removed; if they come back like the first success, a fresh
               session slipped past the counter -> SUSPECTED-session-reset-bypass.

The concurrency bypass (slipping a one-time action through several times at once) is the
WSTG-BUSL-04 Race probe (`wstg-timing race`); run that for the race half.

Repeating a real function on purpose can cause real side effects (withdrawals, OTP sends),
so this is mutating: it needs --agree, stays out of the read-only recon run, and keeps the
count small (default 12, capped). It reuses the request's own captured session and contacts
only the host of --base; the per-WSTG judge (step 3) decides whether the limit held.

    wstg-limit --base URL [--har DIR] (--list | --request N [--request M ...]) [--repeat N]
               [--reset-session] [--pause S] [--agree] [--stop-file F]
"""
from __future__ import annotations

import argparse
import dataclasses
import hashlib
import sys
import time
from pathlib import Path
from urllib.parse import urlsplit

from . import forge as fmod
from . import har as harmod

DEFAULT_REPEAT = 12
MAX_REPEAT = 30
RESET_TRIES = 3


def _sig(a) -> str | None:
    """A short signature grouping like answers without printing the body (it may hold
    customer data): status, size, and a hash of the body. None when there was no answer."""
    if a.status is None:
        return None
    h = hashlib.sha1((a.body or "").encode("utf-8", "replace")).hexdigest()[:8]
    return f"{a.status} {a.size}B {h}"


def _send(r):
    return fmod._send(r, r.query, r.body_params, r.body_text, r.is_json)


def _first_change(sigs: list[str | None], baseline: str) -> int | None:
    """1-based index of the first attempt (after the first) whose signature differs from
    the baseline; None when none differ."""
    for i, s in enumerate(sigs[1:], start=2):
        if s is not None and s != baseline:
            return i
    return None


def run(args) -> int:
    base = args.base.rstrip("/")
    har = Path(args.har) if args.har else None
    reqs = fmod.gather_requests(base, har)

    if args.list:
        print(f"# {len(reqs)} state-changing request(s) from the capture (no request sent). "
              "Probe with --request N --repeat R --agree.")
        for i, r in enumerate(reqs, 1):
            print(f"{i}\t{r.method} {harmod._template(urlsplit(r.url).path) or '/'}"
                  f"\tparams={','.join(r.names) or '-'}\trole={r.role or 'anonymous'}")
        if not reqs:
            print("\n(no state-changing request in har-browse: collect a logged-in capture first)")
        return 0

    chosen = args.request if isinstance(args.request, list) else [args.request] if args.request else []
    chosen = list(dict.fromkeys(chosen))
    if not chosen or any(not 1 <= (n or 0) <= len(reqs) for n in chosen):
        print(f"--request must be 1..{len(reqs)} (run --list)", file=sys.stderr)
        return 2
    repeat = max(2, min(args.repeat, MAX_REPEAT))
    if not args.agree:
        print("repeating a limited function performs the action each time; pass --agree to confirm the "
              "owner agreed and the data can be rolled back", file=sys.stderr)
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
        verdicts.append((n, f"{r.method} {path}", _probe_one(args, base, r, path, repeat, stop)))
        if args.pause and k + 1 < len(chosen):
            time.sleep(args.pause)

    if len(chosen) > 1 and verdicts:
        print(f"\n# summary: {len(verdicts)} request(s) probed")
        for n, label, v in verdicts:
            print(f"    #{n} {label} : {v}")
    if verdicts and all(v == "no-answer" for _, _, v in verdicts):
        return 4
    return 0


def _probe_one(args, base: str, r, path: str, repeat: int, stop: Path | None) -> str:
    """Probe one captured request; print its lines and verdict; return the verdict name
    (or "no-answer")."""
    print(f"# usage-limit probe on {urlsplit(base).hostname}: {r.method} {path} "
          f"(role {r.role or 'anonymous'}), the same request {repeat} times in a row"
          + (f"; ~{args.pause}s apart" if args.pause else "") + ".")
    print("# a counted/locked function refuses after its limit; an unchanged response every time "
          "means nothing stopped the repetition. Bodies are not printed.")

    sigs: list[str | None] = []
    for i in range(repeat):
        if stop and stop.is_file():
            print(f"\n# stopped: {i}/{repeat} sent.", flush=True)
            break
        if i and args.pause:
            time.sleep(args.pause)
        a = _send(r)
        sigs.append(_sig(a))
        line = f"no answer ({a.error})" if a.status is None else f"{a.status}, {a.size} bytes"
        print(f"  use #{i + 1:<2}: {line}", flush=True)

    answered = [s for s in sigs if s is not None]
    if not answered:
        print("\nno request got an answer; check the scope and the capture.", file=sys.stderr)
        print("\n# verdict: no-answer - no request got an answer")
        return "no-answer"
    baseline = answered[0]
    change = _first_change(sigs, baseline)

    if change is None:
        verdict = ("SUSPECTED-no-limit", f"all {len(answered)} uses returned the same response "
                   f"({baseline}); no limit was observed. Confirm the action really happened each time "
                   "(e.g. the coupon counted, the vote tallied, the amount moved).")
    else:
        verdict = ("limit-observed", f"the response changed at use #{change} "
                   f"(first {change - 1} like the baseline {baseline}, then {sigs[change - 1]}); the server "
                   "looks like it started refusing there. Confirm that change is a refusal, not variance.")
    print(f"\n# verdict: {verdict[0]} - {verdict[1]}")
    result = verdict[0]

    if args.reset_session:
        if change is None:
            print("# session-reset check skipped: no limit was observed to bypass.")
        elif not r.cookie:
            print("# session-reset check skipped: the captured request carried no session cookie.")
        else:
            print(f"# session-reset bypass: resending up to {RESET_TRIES} time(s) with the session cookie removed "
                  "(a fresh/anonymous session).", flush=True)
            r0 = dataclasses.replace(r, cookie="")
            bypass = False
            for j in range(RESET_TRIES):
                if stop and stop.is_file():
                    break
                if args.pause:
                    time.sleep(args.pause)
                s = _sig(_send(r0))
                print(f"  no-session #{j + 1}: {s or 'no answer'}", flush=True)
                if s == baseline:
                    bypass = True
            if bypass:
                result += " + SUSPECTED-session-reset-bypass"
                print("\n# verdict: SUSPECTED-session-reset-bypass - after the limit, a request with no session "
                      "succeeded like the first use; the counter is per-session and a new session resets it.")
            else:
                print("\n# no-session requests did not reproduce the first success; the limit does not look "
                      "per-session (or the function needs the session).")

    print("# Record it in function-limit-tests. The concurrency bypass is the BUSL-04 Race probe "
          "(wstg-timing race). The judge (step 3) decides whether the limit held.")
    return result


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="wstg-limit", description=__doc__.split("\n\n")[0])
    ap.add_argument("--base", required=True, help="base URL (the only host contacted)")
    ap.add_argument("--har", help="har-browse evidence folder (the captured request and its session)")
    ap.add_argument("--list", action="store_true", help="list candidate state-changing requests, send nothing")
    ap.add_argument("--request", type=int, metavar="N", action="append",
                    help="1-based request to repeat (see --list); repeat the option to probe several in turn")
    ap.add_argument("--repeat", type=int, default=DEFAULT_REPEAT,
                    help=f"times to repeat the request (2..{MAX_REPEAT}, default {DEFAULT_REPEAT})")
    ap.add_argument("--reset-session", action="store_true",
                    help="after a limit is observed, resend with the session cookie removed (per-session bypass)")
    ap.add_argument("--pause", type=float, default=0, help="seconds between requests")
    ap.add_argument("--stop-file", help="stop gracefully as soon as this file exists")
    ap.add_argument("--agree", action="store_true",
                    help="confirm the owner agreed (repeating the function performs the action each time)")
    return run(ap.parse_args(argv))


if __name__ == "__main__":
    raise SystemExit(main())
