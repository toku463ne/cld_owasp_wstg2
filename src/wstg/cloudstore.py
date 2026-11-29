"""Cloud storage anonymous-access probe for WSTG-CONF-11 step 4.

Given a list of storage URLs (the ones the owner confirmed as theirs, recorded in the
cloud-storage-ownership evidence), it groups them by bucket / container and checks, per
bucket, whether an anonymous client can

  list        S3-compatible ?list-type=2 -> <ListBucketResult>; Azure
              ?restype=container&comp=list -> <EnumerationResults>; Google Cloud Storage XML
              and JSON listing; Oracle /o -> {"objects": ...};
  read meta   S3 ?acl / ?policy, GCS /iam: readable at all, and whether they grant to
              everyone (AllUsers / allUsers / Principal "*"), writing included;
  read        each object URL given, with any signature removed (anonymous GET).

Per bucket the verdict is LISTABLE (a fail), PUBLIC-GRANT (the ACL / policy / IAM grants to
everyone - review, a fail when it includes write), DANGLING (the bucket does not exist: the
page references a name anyone could register - a takeover risk), denied, or unknown.

It also reads the given URLs offline for signed URLs (AWS SigV2/V4, Azure SAS, GCS V2/V4,
Oracle pre-authenticated requests) and reports their lifetime and permissions, flagging
LONG-LIVED (more than a day) and write permissions. Signature and key values are not printed.

It sends only GET requests, so it changes nothing; the write check (step 5) stays a manual
step with the owner's agreement. The hosts belong to the cloud provider: every bucket host
must match an --allow-host pattern (the web passes the hosts of cloud-storage-ownership and
the scope record), and only recognised storage hosts are contacted.

    wstg-cloud --urls FILE --allow-host H [--allow-host H ...] (--list | --all)
               [--pause S] [--stop-file F]
"""
from __future__ import annotations

import argparse
import json
import re
import sys
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import parse_qs, quote, urlsplit

from . import entrypoints as ep
from .targets import host_matches

LONG_LIVED = 24 * 3600
MAX_BUCKETS = 50
MAX_OBJECTS = 10           # object reads per bucket
SHOW_KEYS = 10             # listed key names shown per bucket

_URL_RE = re.compile(r"https?://[^\s\"'<>`]+", re.I)

# (provider, host regex). Group "b" = bucket in a virtual-hosted name, "acct" = Azure account.
_HOSTS = [
    ("s3", re.compile(r"^(?:(?P<b>[a-z0-9.-]+)\.)?s3(?:[.-][a-z0-9-]+)*\.amazonaws\.com(?:\.cn)?$")),
    ("azure", re.compile(r"^(?P<acct>[a-z0-9]+)\.blob\.core\.windows\.net$")),
    ("gcs", re.compile(r"^(?:(?P<b>[a-z0-9._-]+)\.)?storage\.googleapis\.com$")),
    ("gcs", re.compile(r"^storage\.cloud\.google\.com$")),
    ("spaces", re.compile(r"^(?:(?P<b>[a-z0-9-]+)\.)?[a-z0-9-]+\.(?:cdn\.)?digitaloceanspaces\.com$")),
    ("r2", re.compile(r"^(?:(?P<b>[a-z0-9-]+)\.)?[a-z0-9]+\.r2\.cloudflarestorage\.com$")),
    ("r2dev", re.compile(r"^pub-[a-z0-9]+\.r2\.dev$")),
    ("oracle", re.compile(r"^(?:[a-z0-9-]+\.)?objectstorage\.[a-z0-9-]+\.oraclecloud\.com$")),
    ("oss", re.compile(r"^(?:(?P<b>[a-z0-9-]+)\.)?oss-[a-z0-9-]+\.aliyuncs\.com$")),
]
S3_LIKE = {"s3", "spaces", "r2", "oss"}


@dataclass
class Bucket:
    provider: str
    host: str              # the host contacted
    name: str              # bucket / container ("" when unknown)
    base: str              # https://host[/bucket] - listing requests are built on it
    key: str = ""          # Oracle: namespace
    objects: list[str] = field(default_factory=list)   # object URLs given, without query
    note: str = ""

    @property
    def label(self) -> str:
        return f"{self.provider}:{self.name or '?'} ({self.host})"


def provider_of(host: str):
    host = host.lower().rstrip(".")
    for prov, rx in _HOSTS:
        m = rx.match(host)
        if m:
            return prov, m.groupdict()
    return None, {}


def read_urls(text: str) -> list[str]:
    """Every http(s) URL in the text (one per line, or pasted with prose around it)."""
    out, seen = [], set()
    for ln in text.splitlines():
        if ln.lstrip().startswith("#"):
            continue
        for u in _URL_RE.findall(ln):
            u = u.rstrip(".,;)]")
            if u not in seen:
                seen.add(u)
                out.append(u)
    return out


def parse(url: str) -> Bucket | None:
    """The bucket a storage URL belongs to, or None when the host is not a storage host."""
    sp = urlsplit(url)
    host = (sp.hostname or "").lower()
    prov, g = provider_of(host)
    if not prov:
        return None
    parts = [p for p in sp.path.split("/") if p]
    scheme_host = f"https://{host}"
    if prov == "azure":
        name = parts[0] if parts else ""
        obj = f"{scheme_host}/{'/'.join(parts)}" if len(parts) > 1 else ""
        b = Bucket(prov, host, name, f"{scheme_host}/{name}" if name else scheme_host,
                   key=g.get("acct") or "", note="" if name else "container name missing in the URL")
    elif prov == "oracle":
        # /n/<namespace>/b/<bucket>/o/<object>, or a pre-authenticated /p/<token>/n/...
        if parts[:1] == ["p"] and len(parts) > 2:
            parts = parts[2:]
        ns = parts[1] if len(parts) > 1 and parts[0] == "n" else ""
        name = parts[3] if len(parts) > 3 and parts[2] == "b" else ""
        obj = (f"{scheme_host}/{'/'.join(parts)}"
               if len(parts) > 5 and parts[4] == "o" else "")
        b = Bucket(prov, host, name, f"{scheme_host}/n/{ns}/b/{name}" if ns and name else scheme_host,
                   key=ns, note="" if name else "namespace/bucket missing in the URL")
    elif prov == "r2dev":
        obj = f"{scheme_host}/{'/'.join(parts)}" if parts else ""
        b = Bucket(prov, host, host.split(".")[0], scheme_host,
                   note="r2.dev public bucket URL: public by design, no listing API")
    elif g.get("b"):                                   # virtual-hosted style
        obj = f"{scheme_host}/{'/'.join(parts)}" if parts else ""
        b = Bucket(prov, host, g["b"], scheme_host)
    else:                                              # path style: host/bucket/key
        name = parts[0] if parts else ""
        obj = f"{scheme_host}/{'/'.join(parts)}" if len(parts) > 1 else ""
        b = Bucket(prov, host, name, f"{scheme_host}/{name}" if name else scheme_host,
                   note="" if name else "bucket name missing in the URL")
    if prov == "gcs" and host == "storage.cloud.google.com":
        b.host, b.base = "storage.googleapis.com", f"https://storage.googleapis.com/{b.name}"
        obj = obj.replace("storage.cloud.google.com", "storage.googleapis.com", 1)
    if obj:
        b.objects.append(obj)
    return b


def group(urls: list[str]) -> tuple[list[Bucket], list[str]]:
    """(buckets, URLs that are not on a recognised storage host)."""
    buckets: dict[tuple, Bucket] = {}
    other = []
    for u in urls:
        b = parse(u)
        if not b:
            other.append(u)
            continue
        k = (b.provider, b.host, b.name, b.key)
        cur = buckets.setdefault(k, b)
        if cur is not b:
            for o in b.objects:
                if o not in cur.objects:
                    cur.objects.append(o)
    return list(buckets.values()), other


# --------------------------------------------------------------------------
# Signed URLs (offline)


def _ts(value: str) -> datetime | None:
    for fmt in ("%Y%m%dT%H%M%SZ", "%Y-%m-%dT%H:%M:%SZ", "%Y-%m-%dT%H:%MZ", "%Y-%m-%d"):
        try:
            return datetime.strptime(value, fmt).replace(tzinfo=timezone.utc)
        except ValueError:
            pass
    return None


def _human(sec: float) -> str:
    sec = int(sec)
    if abs(sec) >= 86400:
        return f"{sec / 86400:.1f} days"
    if abs(sec) >= 3600:
        return f"{sec / 3600:.1f} h"
    return f"{sec} s"


def signed_info(url: str, now: datetime | None = None) -> dict | None:
    """{'kind', 'lifetime' (s or None), 'remaining' (s or None), 'perms', 'flags'} or None."""
    now = now or datetime.now(timezone.utc)
    sp = urlsplit(url)
    q = {k.lower(): v[0] for k, v in parse_qs(sp.query, keep_blank_values=True).items()}
    info = None
    if "x-amz-signature" in q or "x-goog-signature" in q:
        pre = "x-amz-" if "x-amz-signature" in q else "x-goog-"
        start = _ts(q.get(pre + "date", ""))
        life = int(q[pre + "expires"]) if q.get(pre + "expires", "").isdigit() else None
        rem = (start.timestamp() + life - now.timestamp()) if start and life is not None else None
        info = {"kind": "AWS SigV4" if pre == "x-amz-" else "GCS V4", "lifetime": life, "remaining": rem,
                "perms": "", "flags": []}
        if q.get("x-amz-security-token"):
            info["flags"].append("carries a session token")
    elif "signature" in q and ("awsaccesskeyid" in q or "googleaccessid" in q) and q.get("expires", "").isdigit():
        rem = int(q["expires"]) - now.timestamp()
        info = {"kind": "AWS SigV2" if "awsaccesskeyid" in q else "GCS V2", "lifetime": None,
                "remaining": rem, "perms": "", "flags": []}
        kid = q.get("awsaccesskeyid", "")
        if kid.startswith("AKIA"):
            info["flags"].append(f"long-term access key id {kid[:4]}...{kid[-4:]} in the URL")
    elif "sig" in q and ("se" in q or "sp" in q):
        exp, st = _ts(q.get("se", "")), _ts(q.get("st", ""))
        rem = exp.timestamp() - now.timestamp() if exp else None
        life = int(exp.timestamp() - st.timestamp()) if exp and st else None
        perms = q.get("sp", "")
        info = {"kind": "Azure SAS" + (" (account)" if "srt" in q or "ss" in q else ""), "lifetime": life,
                "remaining": rem, "perms": perms, "flags": []}
        if "srt" in q or "ss" in q:
            info["flags"].append("account SAS (covers the whole storage account)")
        if set(perms) & set("wdcaxu"):
            info["flags"].append(f"write/delete permission sp={perms}")
        if not exp:
            info["flags"].append("no expiry (se) in the URL - a stored access policy may set it")
    elif provider_of(sp.hostname or "")[0] == "oracle" and sp.path.startswith("/p/"):
        info = {"kind": "Oracle pre-authenticated request", "lifetime": None, "remaining": None,
                "perms": "", "flags": ["the expiry is not in the URL - check it in the console"]}
    if not info:
        return None
    longest = max(x for x in (info["lifetime"], info["remaining"], 0) if x is not None)
    if longest > LONG_LIVED:
        info["flags"].insert(0, "LONG-LIVED")
    if info["remaining"] is not None and info["remaining"] < 0:
        info["flags"].append("expired")
    return info


def signed_line(url: str, info: dict) -> str:
    sp = urlsplit(url)
    parts = [info["kind"]]
    if info["lifetime"] is not None:
        parts.append(f"lifetime {_human(info['lifetime'])}")
    if info["remaining"] is not None:
        parts.append(f"{'expired' if info['remaining'] < 0 else 'valid'} {_human(abs(info['remaining']))}"
                     + (" ago" if info["remaining"] < 0 else " more"))
    if info["perms"]:
        parts.append(f"sp={info['perms']}")
    flags = [f for f in info["flags"] if f != "expired"]
    return f"{sp.hostname}{sp.path}: " + ", ".join(parts) + (f"  <== {'; '.join(flags)}" if flags else "")


# --------------------------------------------------------------------------
# Requests (GET only)


_fetch = ep.fetch          # injectable for tests


def _get(url: str):
    return _fetch(url, extra_headers={"User-Agent": "wstg-cloud", "Accept": "*/*"})


_ERR_RE = re.compile(r"<Code>([A-Za-z]+)</Code>")


def _err_code(a) -> str:
    m = _ERR_RE.search(a.body or "")
    if m:
        return m.group(1)
    try:
        j = json.loads(a.body or "")
        e = j.get("error") if isinstance(j, dict) else None
        if isinstance(e, dict):
            return str(e.get("code") or e.get("message") or "")[:60]
        if isinstance(j, dict) and j.get("code"):
            return str(j["code"])[:60]
    except ValueError:
        pass
    return ""


_KEY_RES = [re.compile(r"<Key>([^<]{1,300})</Key>"), re.compile(r"<Name>([^<]{1,300})</Name>")]


def _keys(body: str, provider: str) -> list[str]:
    if body.lstrip().startswith("{"):
        try:
            j = json.loads(body)
        except ValueError:
            return []
        items = j.get("items") or j.get("objects") or []
        return [str(i.get("name", "")) for i in items if isinstance(i, dict)][:SHOW_KEYS]
    if provider == "azure":
        return _KEY_RES[1].findall(body.split("<Blobs>", 1)[-1])[:SHOW_KEYS]
    return _KEY_RES[0].findall(body)[:SHOW_KEYS]


def _list_urls(b: Bucket) -> list[tuple[str, str, str]]:
    """(label, URL, marker of a successful anonymous listing)."""
    if not b.name:
        return []
    if b.provider in S3_LIKE:
        return [("list", b.base + "/?list-type=2&max-keys=5", "<ListBucketResult")]
    if b.provider == "azure":
        return [("list", b.base + "?restype=container&comp=list&maxresults=5", "<EnumerationResults")]
    if b.provider == "gcs":
        n = quote(b.name, safe="")
        return [("list-xml", f"https://storage.googleapis.com/{n}?max-keys=5", "<ListBucketResult"),
                ("list-json", f"https://storage.googleapis.com/storage/v1/b/{n}/o?maxResults=5", '"kind": "storage#objects"')]
    if b.provider == "oracle":
        return [("list", b.base + "/o?limit=5", '"objects"')]
    return []


def _meta_urls(b: Bucket) -> list[tuple[str, str]]:
    if not b.name:
        return []
    if b.provider == "s3":
        return [("acl", b.base + "/?acl"), ("policy", b.base + "/?policy")]
    if b.provider == "gcs":
        return [("iam", f"https://storage.googleapis.com/storage/v1/b/{quote(b.name, safe='')}/iam")]
    return []


_EVERYONE = re.compile(r"(acs\.amazonaws\.com/groups/global/(AllUsers|AuthenticatedUsers)"
                       r"|\"allUsers\"|\"allAuthenticatedUsers\"|\"Principal\"\s*:\s*(\"\*\"|\{\s*\"AWS\"\s*:\s*\"\*\"))")
_WRITE = re.compile(r"(<Permission>(WRITE|WRITE_ACP|FULL_CONTROL)</Permission>|s3:Put|s3:Delete|s3:\*"
                    r"|roles/storage\.(objectAdmin|objectCreator|admin|legacyBucketWriter))")


def _meta_verdict(label: str, a) -> tuple[str, bool, bool]:
    """(text, grants to everyone, includes write)."""
    if a.status is None:
        return f"{label}=no-answer", False, False
    if a.status != 200:
        code = _err_code(a)
        return f"{label}={a.status}{'/' + code if code else ''}", False, False
    body = a.body or ""
    everyone = bool(_EVERYONE.search(body))
    if not everyone:
        return f"{label}=readable (no grant to everyone)", False, False
    # write only counts when it appears in a grant/statement that also names everyone; keep it
    # simple and conservative: report and let the judge read the body.
    write = bool(_WRITE.search(body))
    return f"{label}=readable, grants to EVERYONE{' incl. WRITE' if write else ''}", True, write


def probe(b: Bucket, *, pause: float = 0, stop: Path | None = None) -> dict:
    res = {"verdict": "unknown", "lines": [], "keys": []}
    sent = 0

    def get(url):
        nonlocal sent
        if pause and sent:
            time.sleep(pause)
        sent += 1
        return _get(url)

    listed = dangling = denied = everyone = write = False
    for label, url, marker in _list_urls(b):
        if stop and stop.is_file():
            return res
        a = get(url)
        code = _err_code(a) if a.status is not None else ""
        if a.status == 200 and marker in (a.body or "").replace('":"', '": "'):
            listed = True
            res["keys"] = _keys(a.body, b.provider)
            res["lines"].append(f"{label}: 200 LISTED ({len(res['keys'])} key(s) shown)")
        elif a.status is None:
            res["lines"].append(f"{label}: no answer ({a.error})")
        else:
            # Oracle answers 404 BucketNotFound to an anonymous client for private buckets too,
            # so only the providers that tell "does not exist" apart count as dangling.
            if a.status == 404 and code in ("NoSuchBucket", "ContainerNotFound") and b.provider != "oracle":
                dangling = True
            if a.status in (401, 403):
                denied = True
            res["lines"].append(f"{label}: {a.status}{' ' + code if code else ''}")
    for label, url in _meta_urls(b):
        if stop and stop.is_file() or dangling:
            break
        text, ev, wr = _meta_verdict(label, get(url))
        everyone, write = everyone or ev, write or wr
        res["lines"].append(text)
    reads = []
    for obj in b.objects[:MAX_OBJECTS]:
        if stop and stop.is_file() or dangling:
            break
        a = get(obj)
        path = urlsplit(obj).path
        reads.append(f"{path}: {a.short() if a.status is not None else 'no answer (' + a.error + ')'}"
                     + (" READABLE" if a.status == 200 else ""))
    if reads:
        res["lines"].append("anonymous read of the given objects (signature removed):")
        res["lines"] += ["  " + r for r in reads]
    if len(b.objects) > MAX_OBJECTS:
        res["lines"].append(f"  ... {len(b.objects) - MAX_OBJECTS} more object URL(s) not read")
    if dangling:
        res["verdict"] = "DANGLING"
    elif listed:
        res["verdict"] = "LISTABLE"
    elif everyone:
        res["verdict"] = "PUBLIC-GRANT" + ("+WRITE" if write else "")
    elif denied:
        res["verdict"] = "denied"
    return res


DANGER = {"LISTABLE", "DANGLING", "PUBLIC-GRANT+WRITE"}


# --------------------------------------------------------------------------


def run(args) -> int:
    text = Path(args.urls).read_text(errors="replace") if args.urls != "-" else sys.stdin.read()
    urls = read_urls(text)
    buckets, other = group(urls)
    allowed = [h.strip() for h in args.allow_host if h.strip()]
    ok, refused = [], []
    for b in buckets[:args.max]:
        (ok if any(host_matches(b.host, p) for p in allowed) else refused).append(b)

    print(f"# Cloud storage probe (WSTG-CONF-11 step 4): {len(urls)} URL(s), {len(buckets)} bucket(s)/container(s)")
    for u in other:
        print(f"# not a recognised storage host, skipped: {urlsplit(u).hostname}")
    for b in refused:
        print(f"# NOT CONFIRMED, skipped: {b.label} - the host is not in cloud-storage-ownership or the scope")

    signed = [(u, signed_info(u)) for u in urls]
    signed = [(u, i) for u, i in signed if i]
    if signed:
        print("\n## Signed URLs (read offline, nothing sent; signatures hidden)")
        for u, i in signed:
            print("  " + signed_line(u, i))

    if args.list:
        print("\n## Buckets to probe")
        for i, b in enumerate(ok, 1):
            print(f"{i}\t{b.label}  objects={len(b.objects)}{'  (' + b.note + ')' if b.note else ''}")
        if not ok:
            print("(no confirmed bucket)")
        return 0
    if not args.all:
        print("give --all to probe every confirmed bucket (see --list)", file=sys.stderr)
        return 2
    if not ok:
        print("no confirmed bucket to probe", file=sys.stderr)
        return 4

    stop = Path(args.stop_file) if args.stop_file else None
    print("\n## Anonymous access (GET only, no credentials; nothing changes)")
    danger = answered = 0
    for pos, b in enumerate(ok, 1):
        if stop and stop.is_file():
            print("# stopped.", flush=True)
            break
        r = probe(b, pause=args.pause, stop=stop)
        if any(not ln.split(": ", 1)[-1].startswith("no answer") for ln in r["lines"] if ": " in ln):
            answered += 1
        flag = "  <== DANGER" if r["verdict"] in DANGER else ""
        danger += bool(flag)
        print(f"[{pos}/{len(ok)}] {b.label}: {r['verdict']}{flag}" + (f"  ({b.note})" if b.note else ""), flush=True)
        for ln in r["lines"]:
            print("    " + ln)
        if r["keys"]:
            print("    listed keys: " + ", ".join(r["keys"]))
    if ok and answered == 0:
        print("\nno storage host answered; check the network / proxy.", file=sys.stderr)
        return 4
    print()
    if danger:
        print(f"# SUSPECTED-public-storage: {danger} bucket(s) listable anonymously, granting write to everyone, "
              "or dangling (the name can be registered by anyone).")
    else:
        print("# no bucket listed anonymously; review READABLE objects (meant to be public?) and LONG-LIVED signed URLs.")
    print("# Anonymous writing is step 5 (manual, with the owner's agreement). The WSTG-CONF-11 judge (step 6) decides.")
    return 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="wstg-cloud", description=__doc__.split("\n\n")[0])
    ap.add_argument("--urls", required=True, help="file with storage URLs (one per line; '-' = stdin)")
    ap.add_argument("--allow-host", action="append", default=[],
                    help="storage host (or *.pattern) the owner confirmed; repeat. Others are skipped")
    ap.add_argument("--list", action="store_true", help="list the buckets and signed URLs, send nothing")
    ap.add_argument("--all", action="store_true", help="probe every confirmed bucket")
    ap.add_argument("--max", type=int, default=MAX_BUCKETS, help="buckets at most")
    ap.add_argument("--pause", type=float, default=0, help="seconds between requests")
    ap.add_argument("--stop-file", help="stop gracefully as soon as this file exists")
    return run(ap.parse_args(argv))


if __name__ == "__main__":
    raise SystemExit(main())
