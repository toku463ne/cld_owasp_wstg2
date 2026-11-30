"""Response-timing side-channel measurement (WSTG-BUSL-04 step 1, measurement half).

`wstg-timing diff --base URL --url URL --param NAME --value-a A --value-b B
                  [--fixed NAME=VALUE ...] [--method GET|POST] [--body]
                  [--har DIR] [--samples N] [--warmup N] [--pause S]`

Measures whether one request parameter's value changes the server's response time enough
to tell two states apart (for example a valid vs an unknown user name, or an existing vs
an absent record). The tester names the request, the parameter, and the two values to
compare; the tool sends the two classes interleaved (A, B, A, B, ...) so clock drift and
load trends cancel out, discards a few warm-up requests, and reports per class the median
and inter-quartile range of the round-trip time, the median response size, and the status
codes. A two-sided Mann-Whitney U test (standard library, no SciPy) says whether the two
timing distributions differ; the verdict is DISTINGUISHABLE only when the test is
significant and the median gap is above measurement noise.

This is a measurement, not an attack: GET by default (or a POST the tester chooses), only
the --base host is contacted, logged-in requests reuse the har-browse session, and the two
compared values are not printed (class A / class B, length only). Exit 4 when no request
got an answer.

The `race` subcommand is the timing-window / race (double-apply) half of WSTG-BUSL-04 step
2: it takes a state-changing request from the capture and fires N identical copies
concurrently (a barrier releases every thread at once), then groups the answers by
status/size/body-hash and flags SUSPECTED-double-apply when more than one concurrent
request succeeded - a one-time guard that is not atomic. It actually performs the action,
so it needs --agree and test data that can be rolled back; the per-WSTG judge confirms the
business effect. Bodies are never printed (they may hold data).

    wstg-timing race --base URL [--har DIR] (--list | --request N [--request M ...]) [--count C]
                     [--agree] [--stop-file F]

Several --request values race each chosen request in turn (one concurrent burst per
request, never two requests at once); the stop file is checked before each burst.
"""
from __future__ import annotations

import argparse
import hashlib
import math
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from statistics import median
from urllib.parse import urlencode, urljoin, urlsplit

from . import entrypoints as ep
from . import forge as fmod
from . import har as harmod

DEFAULT_SAMPLES = 30
DEFAULT_WARMUP = 3
DEFAULT_RACE_COUNT = 20
MAX_RACE_COUNT = 60


def _quartiles(xs: list[float]) -> tuple[float, float]:
    """(25th, 75th) percentile with linear interpolation; stable for small n."""
    s = sorted(xs)
    n = len(s)
    if n == 1:
        return s[0], s[0]

    def q(p: float) -> float:
        h = (n - 1) * p
        lo = int(math.floor(h))
        hi = min(lo + 1, n - 1)
        return s[lo] + (h - lo) * (s[hi] - s[lo])

    return q(0.25), q(0.75)


def mann_whitney_p(a: list[float], b: list[float]) -> float | None:
    """Two-sided p-value of the Mann-Whitney U test (normal approximation with tie
    correction). None when it cannot be computed (too few points or no variance)."""
    n1, n2 = len(a), len(b)
    if n1 < 3 or n2 < 3:
        return None
    combined = sorted([(v, 0) for v in a] + [(v, 1) for v in b])
    ranks = [0.0] * len(combined)
    i = 0
    ties: list[int] = []
    while i < len(combined):
        j = i
        while j + 1 < len(combined) and combined[j + 1][0] == combined[i][0]:
            j += 1
        avg = (i + j) / 2 + 1          # average rank (1-based) of the tie group
        for k in range(i, j + 1):
            ranks[k] = avg
        ties.append(j - i + 1)
        i = j + 1
    r1 = sum(r for r, (_, grp) in zip(ranks, combined) if grp == 0)
    u1 = r1 - n1 * (n1 + 1) / 2
    u = min(u1, n1 * n2 - u1)
    n = n1 + n2
    tie_term = sum(t ** 3 - t for t in ties) / (n * (n - 1)) if n > 1 else 0
    var = (n1 * n2 / 12) * ((n + 1) - tie_term)
    if var <= 0:
        return None
    z = (u - n1 * n2 / 2) / math.sqrt(var)
    return math.erfc(abs(z) / math.sqrt(2))


def _mask(value: str) -> str:
    return f"{len(value)} chars"


def _build(base: str, url: str, method: str, param: str, value: str,
           fixed: list[tuple[str, str]], body: bool):
    """(url, body bytes, method, extra headers) for one request."""
    pairs = list(fixed) + [(param, value)]
    if method == "POST" and body:
        return url, urlencode(pairs).encode(), "POST", {"Content-Type": "application/x-www-form-urlencoded"}
    sp = urlsplit(url)
    existing = sp.query + "&" if sp.query else ""
    full = f"{sp.scheme}://{sp.netloc}{sp.path}?{existing}{urlencode(pairs)}"
    return full, None, method, None


def _session_cookie(base: str, har) -> str:
    sp = urlsplit(base)
    host = (sp.hostname or "").lower()
    if not har:
        return ""
    inv = ep.Inventory(base.rstrip("/") + "/")
    for role, st in ep.read_har(inv, Path(har)):
        if harmod._ANON_ROLE_RE.match(role):
            continue
        ck = ep.cookie_header(st, sp.scheme, host, "/")
        if ck:
            return ck
    return ""


def run(args) -> int:
    base = args.base.rstrip("/")
    url = urljoin(base + "/", args.url) if args.url else base + "/"
    sp, bp = urlsplit(url), urlsplit(base)
    if (sp.hostname or "").lower() != (bp.hostname or "").lower():
        print(f"--url host must be {bp.hostname} (only the base host is contacted)", file=sys.stderr)
        return 2
    method = args.method.upper()
    fixed = []
    for f in args.fixed or []:
        if "=" not in f:
            print(f"--fixed must be NAME=VALUE: {f}", file=sys.stderr)
            return 2
        n, v = f.split("=", 1)
        fixed.append((n, v))
    cookie = _session_cookie(base, args.har)

    print(f"# response-timing side-channel on {bp.hostname}: parameter '{args.param}', "
          f"class A ({_mask(args.value_a)}) vs class B ({_mask(args.value_b)})")
    print(f"# {method} {sp.path or '/'}; {args.samples} samples/class (+{args.warmup} warm-up), "
          f"interleaved; {'logged-in session (from har-browse)' if cookie else 'anonymous'}; "
          "values not shown")

    times = {"A": [], "B": []}
    sizes = {"A": [], "B": []}
    statuses = {"A": [], "B": []}
    total = args.samples + args.warmup
    for i in range(total):
        for cls, value in (("A", args.value_a), ("B", args.value_b)):
            u, data, m, extra = _build(base, url, method, args.param, value, fixed, args.body)
            if (i or cls == "B") and args.pause:
                time.sleep(args.pause)
            t0 = time.perf_counter()
            a = ep.fetch(u, cookie=cookie, extra_headers=extra, data=data, method=m)
            dt = (time.perf_counter() - t0) * 1000
            if a.status is None:
                continue
            if i >= args.warmup:                 # discard warm-up rounds
                times[cls].append(dt)
                sizes[cls].append(a.size)
                statuses[cls].append(a.status)

    if not times["A"] and not times["B"]:
        print(f"\nno request to {bp.hostname} got an answer; check the scope and the URL", file=sys.stderr)
        return 4

    for cls in ("A", "B"):
        t = times[cls]
        if not t:
            print(f"\nclass {cls}: no answer")
            continue
        q1, q3 = _quartiles(t)
        st = sorted(set(statuses[cls]))
        print(f"\nclass {cls}: n={len(t)}, median={median(t):.1f} ms, IQR={q1:.1f}-{q3:.1f} ms, "
              f"median size={int(median(sizes[cls]))} bytes, status={','.join(map(str, st))}")

    if not (times["A"] and times["B"]):
        print("\n# verdict: inconclusive (one class got no answer)")
        return 0

    med_a, med_b = median(times["A"]), median(times["B"])
    diff = med_b - med_a
    p = mann_whitney_p(times["A"], times["B"])
    noise = max(2.0, 0.10 * min(med_a, med_b))
    size_gap = abs(median(sizes["A"]) - median(sizes["B"]))
    if set(statuses["A"]) != set(statuses["B"]):
        verdict = ("STATUS-DIFFERS", "the two classes return different status codes - a direct "
                   "state oracle, independent of timing")
    elif p is not None and p < 0.01 and abs(diff) >= noise:
        note = (" (but the response sizes differ by %d bytes, so transfer time may explain part "
                "of it - confirm with equal-size responses)" % size_gap) if size_gap > 256 else ""
        verdict = ("DISTINGUISHABLE", f"median gap {diff:+.1f} ms, Mann-Whitney p={p:.4f} (< 0.01){note}")
    elif p is None:
        verdict = ("INCONCLUSIVE", "too few points or no timing variance to test")
    else:
        verdict = ("NOT-DISTINGUISHABLE", f"median gap {diff:+.1f} ms, Mann-Whitney "
                   f"p={p:.3f}; within measurement noise")
    print(f"\n# verdict: {verdict[0]} - {verdict[1]}")
    print("# the timing-window / race (double-apply) half of BUSL-04 stays manual: "
          "fire concurrent state-changing requests by hand, with the owner's agreement.")
    return 0


# ---- race / timing-window (double-apply) half, WSTG-BUSL-04 step 2 -----------------

def _sig(a: ep.Answer) -> str:
    """A short signature grouping like answers without printing the body (which may hold
    customer data): status, size, and a hash of the body."""
    h = hashlib.sha1((a.body or "").encode("utf-8", "replace")).hexdigest()[:8]
    return f"{a.status} {a.size}B {h}"


def _fire_concurrent(req, count: int):
    """Send `count` identical copies of req as simultaneously as possible (a barrier holds
    every thread until all are ready, then they fire together). Returns (results, t_start)
    where results is [(t0, t1, Answer)] in perf_counter seconds."""
    results: list = []
    lock = threading.Lock()
    barrier = threading.Barrier(count)

    def one(_i: int):
        try:
            barrier.wait(timeout=15)
        except threading.BrokenBarrierError:
            pass
        t0 = time.perf_counter()
        a = fmod._send(req, req.query, req.body_params, req.body_text, req.is_json)
        t1 = time.perf_counter()
        with lock:
            results.append((t0, t1, a))

    with ThreadPoolExecutor(max_workers=count) as ex:
        list(ex.map(one, range(count)))
    return results


def run_race(args) -> int:
    base = args.base.rstrip("/")
    har = Path(args.har) if args.har else None
    reqs = fmod.gather_requests(base, har)

    if args.list:
        print(f"# {len(reqs)} state-changing request(s) from the capture (no request sent). "
              "Race with --request N --count C --agree.")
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
    count = max(2, min(args.count, MAX_RACE_COUNT))
    if not args.agree:
        print("a race fires concurrent state-changing requests and actually performs the action; "
              "pass --agree to confirm the owner agreed and the data can be rolled back", file=sys.stderr)
        return 2

    verdicts: list[tuple[int, str, str]] = []
    for i, n in enumerate(chosen):
        if args.stop_file and Path(args.stop_file).is_file():
            print("# stop file present before firing; nothing sent." if i == 0 else
                  f"\n# stopped: {len(chosen) - i} selected request(s) not raced.")
            break
        if len(chosen) > 1:
            print(f"\n{'=' * 8} request #{n} ({i + 1}/{len(chosen)}) {'=' * 8}")
        r = reqs[n - 1]
        path = harmod._template(urlsplit(r.url).path) or "/"
        verdicts.append((n, f"{r.method} {path}", _race_one(base, r, path, count)))

    if len(chosen) > 1 and verdicts:
        print(f"\n# summary: {len(verdicts)} request(s) raced, {count} concurrent copies each")
        for n, label, v in verdicts:
            print(f"    #{n} {label} : {v}")
    if verdicts and all(v == "no-answer" for _, _, v in verdicts):
        return 4
    return 0


def _race_one(base: str, r, path: str, count: int) -> str:
    """Race one captured request; print its groups and verdict; return the verdict name
    (or "no-answer")."""
    print(f"# timing-window / race on {urlsplit(base).hostname}: {r.method} {path} "
          f"(role {r.role or 'anonymous'}), {count} identical requests fired concurrently.")
    print("# a correct one-time guard lets ONE succeed and rejects the rest; several successes "
          "mean the check is not atomic (double-apply). The judge confirms the business effect.")

    results = _fire_concurrent(r, count)
    answered = [(t0, t1, a) for t0, t1, a in results if a.status is not None]
    if not answered:
        errs = {a.error for _, _, a in results if a.status is None}
        print(f"\nno request got an answer ({'; '.join(sorted(e for e in errs if e)) or 'unknown'}); "
              "check the scope and the capture.", file=sys.stderr)
        print("\n# verdict: no-answer - no concurrent request got an answer")
        return "no-answer"

    t_send0 = min(t0 for t0, _, _ in answered)
    send_window = (max(t0 for t0, _, _ in answered) - t_send0) * 1000
    resp_window = (max(t1 for _, t1, _ in answered) - min(t1 for _, t1, _ in answered)) * 1000

    groups: dict[str, int] = {}
    for _, _, a in answered:
        groups[_sig(a)] = groups.get(_sig(a), 0) + 1
    success = sum(1 for _, _, a in answered if a.status is not None and 200 <= a.status < 400)

    print(f"\n# {len(answered)}/{count} answered. Send spread {send_window:.0f} ms, "
          f"response spread {resp_window:.0f} ms (smaller = more truly concurrent).")
    print("# response groups (status size body-hash : count):")
    for sig, n in sorted(groups.items(), key=lambda kv: -kv[1]):
        print(f"    {sig} : {n}")

    if success >= 2:
        verdict = ("SUSPECTED-double-apply", f"{success} of {len(answered)} concurrent requests succeeded "
                   "(2xx/3xx); a one-time operation should let only one through. Confirm the state changed "
                   "more than once (e.g. the balance, the stock, the coupon count).")
    elif success == 1:
        verdict = ("single-success", "exactly one concurrent request succeeded and the rest were rejected - "
                   "the guard looks atomic. Confirm the rejections are 'already done', not an unrelated error.")
    else:
        verdict = ("none-succeeded", "no concurrent request returned a success status; the action may need a "
                   "different precondition, or the baseline itself fails - verify with a single request first.")
    if send_window > 250:
        verdict = (verdict[0], verdict[1] + f" NOTE: the send spread is {send_window:.0f} ms, so the requests "
                   "may have serialized rather than raced; re-run, or fire from closer to the target.")
    print(f"\n# verdict: {verdict[0]} - {verdict[1]}")
    print("# Record it in process-timing-tests. Bodies are not printed (they may hold data); "
          "the status/size/hash groups tell successes from rejections.")
    return verdict[0]



def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="wstg-timing", description=__doc__.split("\n\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    d = sub.add_parser("diff", help="measure a response-timing difference between two input classes")
    d.add_argument("--base", required=True, help="base URL (the only host contacted)")
    d.add_argument("--url", help="request URL or path (default: --base)")
    d.add_argument("--method", default="GET", help="GET or POST")
    d.add_argument("--param", required=True, help="the parameter toggled between the two classes")
    d.add_argument("--value-a", required=True, help="class A value")
    d.add_argument("--value-b", required=True, help="class B value")
    d.add_argument("--fixed", action="append", help="NAME=VALUE held constant (repeatable)")
    d.add_argument("--body", action="store_true", help="send parameters in the POST body (with --method POST)")
    d.add_argument("--har", help="har-browse evidence folder, to reuse a logged-in session")
    d.add_argument("--samples", type=int, default=DEFAULT_SAMPLES, help="requests per class")
    d.add_argument("--warmup", type=int, default=DEFAULT_WARMUP, help="warm-up requests per class to discard")
    d.add_argument("--pause", type=float, default=0, help="seconds between requests")

    rc = sub.add_parser("race", help="fire concurrent copies of a captured request and look for double-apply")
    rc.add_argument("--base", required=True, help="base URL (the only host contacted)")
    rc.add_argument("--har", help="har-browse evidence folder (the captured request and its session)")
    rc.add_argument("--list", action="store_true", help="list candidate state-changing requests, send nothing")
    rc.add_argument("--request", type=int, metavar="N", action="append",
                    help="1-based request to race (see --list); repeat to race several in turn")
    rc.add_argument("--count", type=int, default=DEFAULT_RACE_COUNT,
                    help=f"concurrent copies to fire (2..{MAX_RACE_COUNT}, default {DEFAULT_RACE_COUNT})")
    rc.add_argument("--stop-file", help="do not fire if this file exists")
    rc.add_argument("--agree", action="store_true",
                    help="confirm the owner agreed (a race actually performs the action concurrently)")

    args = ap.parse_args(argv)
    return run_race(args) if args.cmd == "race" else run(args)


if __name__ == "__main__":
    raise SystemExit(main())
