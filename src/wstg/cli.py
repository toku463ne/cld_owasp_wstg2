"""Command line: `uv run wstg <command>`."""

from __future__ import annotations

import argparse
import getpass
import os
import sys
from pathlib import Path

from . import catalog, config, db as dbmod, users


def _cfg() -> config.Config:
    return config.load()


def _db(cfg: config.Config) -> dbmod.Database:
    return dbmod.Database(cfg.db_path)


def _new_password(args) -> str:
    pw = os.environ.get("WSTG_NEW_USER_PASSWORD")
    if pw:
        return pw
    if not sys.stdin.isatty():
        raise users.UserError("set WSTG_NEW_USER_PASSWORD or run in a terminal")
    pw = getpass.getpass("Password: ")
    if pw != getpass.getpass("Again: "):
        raise users.UserError("passwords do not match")
    return pw


def cmd_check_config(args) -> int:
    cfg = _cfg()
    print(f"evidence root : {cfg.evidence_root}")
    print(f"database      : {cfg.db_path}")
    print(f"app port      : 127.0.0.1:{cfg.app_port}")
    print(f"allowed nets  : {', '.join(str(n) for n in cfg.allowed_networks)}")
    print(f"secret key    : {'set' if cfg.secret_key else 'NOT SET'}")
    print("OK: data paths are outside the repository")
    return 0


def cmd_migrate(args) -> int:
    cfg = _cfg()
    config.ensure_dirs(cfg)
    db = _db(cfg)
    applied = dbmod.migrate(db)
    print("applied: " + ", ".join(applied) if applied else "up to date")
    # Targets that got tags before the AI files were kept per tag (see Store.adopt_ai).
    from . import evidence as evmod, targets as tmod
    store = evmod.Store(cfg, db)
    for t in tmod.list_all(db):
        if store.adopt_ai(t):
            print(f"{t.name}: _ai is now kept per tag (_ai-tags/)")
    return 0


def cmd_user_add(args) -> int:
    db = _db(_cfg())
    users.add(db, args.username, _new_password(args), args.role, actor="cli")
    print(f"added {args.username} ({args.role})")
    return 0


def cmd_user_passwd(args) -> int:
    db = _db(_cfg())
    users.set_password(db, args.username, _new_password(args), actor="cli")
    print(f"password changed: {args.username}")
    return 0


def cmd_user_disable(args) -> int:
    users.set_disabled(_db(_cfg()), args.username, not args.enable, actor="cli")
    print(f"{'enabled' if args.enable else 'disabled'} {args.username}")
    return 0


def cmd_user_list(args) -> int:
    for u in users.list_all(_db(_cfg())):
        state = "disabled" if u["disabled"] else "active"
        print(f"{u['username']:<24} {u['role']:<6} {state:<8} {u['created_at']}")
    return 0


def cmd_catalog_check(args) -> int:
    c = catalog.load()
    autos = [e for e in c.evidence.values() if e.kind == "auto"]
    print(f"WSTG {c.wstg_version}: {len(c.tests)} tests, {len(c.scenarios)} scenarios")
    print(f"evidence: {len(c.evidence)} ({len(autos)} auto, "
          f"{sum(e.level == 'light' for e in autos)} light, {len(c.evidence) - len(autos)} manual)")
    missing = [t.id for t in c.tests.values() if not t.merged_into and t.id not in c.scenarios]
    print(f"tests without a scenario: {len(missing)}")
    if args.verbose and missing:
        print("  " + " ".join(missing))
    unused = [e for e in c.evidence if not c.tests_using(e)]
    if unused:
        print("evidence not used by any scenario: " + ", ".join(unused))
    from . import zapgen
    probs = zapgen.check_tables(zapgen.load_tables())
    for p in probs:
        print(f"  {p}")
    if probs:
        print(f"{len(probs)} problem(s) in catalog/zap/")
        return 1
    print("OK")
    return 0


def cmd_evidence_classify(args) -> int:
    """Split every evidence into read-only reconnaissance and may-change-the-target
    (needs the owner's agreement), so the classification can be reviewed."""
    c = catalog.load()
    evs = sorted(c.evidence.values(), key=lambda e: (e.kind, e.id))
    # Needs the owner's agreement: anything that may change the target (mutating) or sends
    # active payloads (the Active probes tier, level active).
    needs_agree = [e for e in evs if e.mutating or e.level == "active"]
    recon = [e for e in evs if not (e.mutating or e.level == "active")]

    def line(e):
        tags = []
        if e.kind == "auto":
            tags.append(e.level or "?")
            if e.passive:
                tags.append("passive")
            if e.heavy:
                tags.append("heavy")
            if e.after_capture:
                tags.append("after-capture")
        return f"  {e.id:28} [{e.kind}{', ' + ', '.join(tags) if tags else ''}] {e.title}"

    print(f"MAY CHANGE THE TARGET OR SEND ACTIVE PAYLOADS - needs the owner's agreement ({len(needs_agree)}): "
          f"{sum(e.kind == 'auto' for e in needs_agree)} auto, {sum(e.kind == 'manual' for e in needs_agree)} manual")
    for e in needs_agree:
        print(line(e))
    print(f"\nREAD-ONLY RECONNAISSANCE - no agreement needed ({len(recon)}): "
          f"{sum(e.kind == 'auto' for e in recon)} auto, {sum(e.kind == 'manual' for e in recon)} manual")
    if args.verbose:
        for e in recon:
            print(line(e))
    else:
        print("  (use -v to list them)")
    return 0


def cmd_tools_check(args) -> int:
    import os
    import shutil
    c = catalog.load()
    tools = list(c.tools.values())
    if args.remote:
        return _tools_check_remote(c)
    if args.packages:
        for t in tools:
            if t.install == args.packages:
                print(t.package)
        return 0
    used = {}
    for e in c.evidence.values():
        if e.kind == "auto":
            used.setdefault(e.argv[0], []).append(e.id)
    path = os.environ.get("PATH", "/usr/bin:/bin") + os.pathsep + os.path.expanduser("~/.local/bin")
    missing = []
    for t in tools:
        found = (t.path if os.path.exists(t.path) else None) if t.path else shutil.which(t.name, path=path)
        if not found:
            missing.append(t)
        how = "base system" if t.install == "none" else f"{t.install} {t.package}"
        line = f"{'ok     ' if found else 'MISSING'} {t.name:<14} {found or '(' + how + ')'}"
        if t.name in used and not found:
            line += "  needed by " + ", ".join(used[t.name])
        if t.note and not found:
            line += f"  [{t.note}]"
        print(line)
    if shutil.which("docker", path=path):
        from . import zap_run
        try:
            cfg = config.load()
        except config.ConfigError:
            cfg = config.Config(evidence_root=Path("/nonexistent"), db_path=Path("/nonexistent"))
        ok, detail = zap_run.image_present(cfg)
        print(f"{'ok     ' if ok else 'MISSING'} {'zap image':<14} {detail}")
        from . import nuclei, nuclei_run
        ok, detail = nuclei_run.image_present(cfg)
        print(f"{'ok     ' if ok else 'MISSING'} {'nuclei image':<14} {detail}")
        prob = nuclei.templates_problem(cfg)
        print(f"{'MISSING' if prob else 'ok     '} {'nuclei tmpl':<14} {prob or cfg.nuclei_templates_dir()}")
    if missing:
        print(f"{len(missing)} missing; install with scripts/setup-kali.sh (without --no-packages)")
        return 1 if args.strict else 0
    print("OK")
    return 0


def _tools_check_remote(c) -> int:
    """Check the tools of `direct` evidence on the jump host (WSTG_DIRECT_SSH)."""
    import shlex
    from . import runner as rmod
    cfg = config.load()
    if not cfg.direct_ssh:
        print("WSTG_DIRECT_SSH is not set; direct tools (whois, traceroute, nmap, sslscan) run on this host")
        return 0
    names = sorted({e.argv[0] for e in c.evidence.values() if e.kind == "auto" and e.direct})
    names += ["tar", "timeout", "mktemp"]
    script = "; ".join(f"printf '%s %s\\n' {shlex.quote(n)} \"$(command -v {shlex.quote(n)} || echo -)\""
                       for n in names)
    try:
        r = rmod.Remote(cfg.direct_ssh, dict(os.environ)).run(script, 60)
    except rmod.RunError as e:
        print(f"error: {e}")
        return 1
    if r.returncode != 0:
        print(f"error: ssh to {cfg.direct_ssh} failed (exit {r.returncode}): "
              f"{r.stderr.decode(errors='replace').strip()}")
        print("  check: key authentication works and the host key is in ~/.ssh/known_hosts"
              f" (run `ssh {cfg.direct_ssh} true` once by hand)")
        return 1
    missing = []
    for line in r.stdout.decode(errors="replace").splitlines():
        name, _, where = line.partition(" ")
        ok = where != "-"
        if not ok:
            missing.append(c.tools[name].package if name in c.tools else name)
        print(f"{'ok     ' if ok else 'MISSING'} {name:<14} on {cfg.direct_ssh}  {where if ok else ''}")
    if missing:
        print(f"install on the jump host: sudo apt install {' '.join(missing)}")
        return 1
    print("OK")
    return 0


def _runner(cfg):
    from . import evidence as evmod, runner as rmod
    db = _db(cfg)
    if dbmod.pending_migrations(db):
        raise config.ConfigError("database has pending migrations; run `wstg migrate`")
    return rmod.Runner(cfg, db, catalog.load(), evmod.Store(cfg, db))


def cmd_worker(args) -> int:
    r = _runner(_cfg())
    if args.busy:
        live = [j for j in r.db.query("SELECT * FROM jobs WHERE status IN ('running', 'cancelling')")
                if not r._dead(j)]
        for j in live:
            print(f"job {j['id']} is running (worker {j['worker']})")
        return 0 if live else 1
    print(f"worker {r.worker} polling for jobs", flush=True)
    r.serve(once=args.once)
    return 0


def _tag_target(args):
    """(runner, target) for the tag commands and `collect --tag`."""
    from . import targets as tmod
    r = _runner(_cfg())
    t = tmod.get(r.db, args.target)
    if not t:
        raise config.ConfigError(f"no such target: {args.target}")
    return r, t


def cmd_tag_list(args) -> int:
    from . import tags as tagmod
    r, t = _tag_target(args)
    sel = tagmod.selected_name(r.db, t)
    rows = tagmod.list_all(r.db, t)
    for g in rows:
        print(f"{'*' if g['name'] == sel else ' '} {g['name']:<32} evidence {g['evidence']:<4} versions {g['versions']:<5} "
              f"{g['created_at']}  {g['note']}")
    print(f"selected: {sel or '(no tag: the newest version of every evidence is used)'}" if rows
          else f"{t.name} has no tags")
    return 0


def cmd_tag_add(args) -> int:
    from . import tags as tagmod
    r, t = _tag_target(args)
    try:
        tag = tagmod.create(r.db, t, args.name, "cli", args.note)
        print(f"created tag {tag['name']} for {t.name}")
        if args.latest:
            print(f"  tagged {r.store.tag_latest(t, tag['name'], 'cli')} current latest version(s)")
        if args.select:
            r.store.select_tag(t, tag["name"], "cli")
            print("  selected")
    except tagmod.TagError as e:
        raise config.ConfigError(str(e)) from None
    return 0


def cmd_tag_select(args) -> int:
    from . import tags as tagmod
    r, t = _tag_target(args)
    if bool(args.name) == args.none:
        raise config.ConfigError("give a tag name, or --none to select no tag")
    try:
        tag = r.store.select_tag(t, args.name or "", "cli")
    except tagmod.TagError as e:
        raise config.ConfigError(str(e)) from None
    print(f"{t.name}: selected tag {tag['name']}" if tag else f"{t.name}: no tag selected")
    return 0


def cmd_tag_set(args) -> int:
    from . import evidence as evmod, tags as tagmod
    r, t = _tag_target(args)
    try:
        if args.latest:
            if args.evidence or args.version or args.remove:
                raise config.ConfigError("--latest tags the current latest version of every evidence; "
                                         "it does not take --evidence, --version or --remove")
            print(f"tagged {r.store.tag_latest(t, args.name, 'cli')} current latest version(s) {args.name}")
            return 0
        if not args.evidence:
            raise config.ConfigError("give --evidence ID [--version N], or --latest")
        version = args.version
        if version is None:
            v = r.store.load(t.name, args.evidence)
            if v is None:
                raise config.ConfigError(f"{args.evidence} has no current latest version; give --version N")
            version = v.version
        fn = r.store.untag_version if args.remove else r.store.tag_version
        changed = fn(t, args.evidence, version, args.name, "cli")
        print(f"{args.evidence} v{version}: tag {args.name} "
              f"{('removed' if args.remove else 'added') if changed else 'unchanged'}")
    except (tagmod.TagError, evmod.EvidenceError) as e:
        raise config.ConfigError(str(e)) from None
    return 0


def cmd_compare(args) -> int:
    import json
    from . import compare as cmpmod
    from . import targets as tmod
    r = _runner(_cfg())
    t = tmod.get(r.db, args.target)
    if not t:
        raise config.ConfigError(f"no such target: {args.target}")
    bt = t
    if args.with_target:
        bt = tmod.get(r.db, args.with_target)
        if not bt:
            raise config.ConfigError(f"no such target: {args.with_target}")
    # a/b are tag names; "-" means the no-tag state (evidence collected before tags, or on a
    # second host name that was never tagged).
    a = "" if args.a == "-" else args.a
    b = "" if args.b == "-" else args.b
    try:
        data = cmpmod.build(r.cfg, r.db, r.cat, r.store, t, a, b, b_target=bt)
    except cmpmod.CompareError as e:
        raise config.ConfigError(str(e)) from None
    text = cmpmod.to_markdown(data) if args.format == "md" else json.dumps(data, indent=2, ensure_ascii=False) + "\n"
    if args.out:
        Path(args.out).write_text(text)
        print(f"wrote {args.out}")
    else:
        sys.stdout.write(text)
    return 0


def cmd_tag_conditions(args) -> int:
    from . import tags as tagmod
    r, t = _tag_target(args)
    try:
        tagmod.set_conditions(r.db, t, args.name, args.text, "cli")
    except tagmod.TagError as e:
        raise config.ConfigError(str(e)) from None
    print(f"{t.name}: conditions of {args.name} set")
    return 0


def cmd_tag_origin(args) -> int:
    from . import tags as tagmod, targets as tmod
    r, t = _tag_target(args)
    scope = tmod.get_scope(r.db, t)
    origin = "" if args.clear else args.origin
    if origin is None:
        raise config.ConfigError("give an origin (ip or ip:port), or --clear")
    try:
        stored = tagmod.set_origin(r.db, t, args.name, origin, set(scope.origin_ips), "cli")
    except tagmod.TagError as e:
        raise config.ConfigError(str(e)) from None
    if stored:
        print(f"{t.name}: tag {args.name} runs against origin {stored} (host name and TLS SNI stay {t.name})")
    else:
        print(f"{t.name}: origin of tag {args.name} cleared (normal DNS)")
    return 0


def cmd_collect(args) -> int:
    from . import runner as rmod, tags as tagmod, targets as tmod
    r = _runner(_cfg())
    t = tmod.get(r.db, args.target)
    if not t:
        raise config.ConfigError(f"no such target: {args.target}")
    if args.tag:
        # Collect under this tag: it becomes the target's selected tag (as in the web UI).
        try:
            r.store.select_tag(t, args.tag, "cli")
        except tagmod.TagError as e:
            raise config.ConfigError(str(e)) from None
        print(f"{t.name}: selected tag {args.tag}")
    if args.stale and (args.evidence or args.force):
        raise config.ConfigError("--stale collects every stale evidence; it does not take --evidence or --force")
    if args.from_ids and not args.stale:
        raise config.ConfigError("--from needs --stale")
    try:
        if args.stale:
            mode = args.mode or "full"
            job, evs, notes = rmod.enqueue_stale(r.db, r.cat, r.store, r.cfg, t, mode, actor="cli",
                                                 from_ids=tuple(args.from_ids or ()), agreed=args.agree)
            print(f"queued job {job} (stale, {mode}) for {t.name}: {', '.join(e.id for e in evs)}")
            for n in notes:
                print(f"  left out: {n}")
        else:
            job = rmod.enqueue(r.db, r.cat, t, args.mode or "light", actor="cli", evidence_id=args.evidence or "",
                               force=args.force, agreed=args.agree, inputs_from=args.inputs_from or "", cfg=r.cfg)
            print(f"queued job {job} ({args.evidence or args.mode or 'light'}) for {t.name}")
    except rmod.RunError as e:
        raise config.ConfigError(str(e)) from None
    if args.run:
        r.recover()                     # leaves a job of a live worker alone
        if r.claim(job) is None:        # the worker took it first
            print(f"job {job} is being run by the worker; see the Automatic evidence tab")
            return 0
        r.run_job(job)
        for it in rmod.job_items(r.db, job):
            print(f"  {it['status']:<9} {it['evidence_id']:<24} {it['message']}")
    return 0


def cmd_capture(args) -> int:
    from . import capture as capmod, targets as tmod
    r = _runner(_cfg())
    t = _target(r, args.target)
    import functools
    if args.warm_up:
        # Open the per-(target,role) profile so the tester can sign in / warm it; no recording.
        try:
            if t.type != "fqdn":
                raise capmod.CaptureError(f"{t.name} is a {t.type} target: capture needs an FQDN target")
            scope = tmod.get_scope(r.db, t)
            probs = tmod.scope_problems(scope)
            if probs:
                raise tmod.ScopeError(f"{t.name}: scope record does not allow capture ({'; '.join(probs)})")
            url = capmod._start_url(t, scope, args.url)
            profile = capmod.profile_for(r.cfg, t, args.role or "")
            wait = None
            if args.stop_file:
                from . import capture_run
                wait = capture_run.wait_for_warm_up_end(Path(args.stop_file))
            capmod.warm_up_profile(r.cfg.chrome, profile, url, proxy=r.cfg.http_proxy, wait=wait)
        except (capmod.CaptureError, tmod.TargetError) as e:
            raise config.ConfigError(str(e)) from None
        print(f"warmed the capture profile for {t.name}"
              + (f" (role {args.role})" if args.role else "") + f": {profile}")
        return 0
    profile = ""
    if args.cdp:
        base_drive = functools.partial(capmod._drive_cdp, cdp_url=args.cdp)
    elif args.no_launch_chrome:
        base_drive = capmod._drive          # the built-in automated browser (opt-out)
    else:
        # Default: launch a real Chrome and attach (past reCAPTCHA), per-target+role profile,
        # falling back to the built-in browser when no Chrome is installed.
        profile = capmod.profile_for(r.cfg, t, args.role or "")
        base_drive = functools.partial(capmod._launch_or_fallback, chrome=r.cfg.chrome, profile=profile)
    # A brand-new profile fails reCAPTCHA, so when it is cold, open it once (no recording) for the
    # tester to sign in and warm it, then record - one button, warm-up only when it is needed.
    rewarm = getattr(args, "rewarm", False)
    if profile and not args.no_warm_up and (rewarm or not capmod.profile_warmed(profile)):
        try:
            scope = tmod.get_scope(r.db, t)
            if not tmod.scope_problems(scope) and capmod.find_chrome(r.cfg.chrome):
                url = capmod._start_url(t, scope, args.url)
                if rewarm:
                    print("  warming the profile up again first (no recording): sign in to Google, and to the "
                          "target if the recorded browser was refused; then press Warm-up done in the web page (or quit "
                          "that Chrome) - recording starts "
                          "with that session", flush=True)
                else:
                    print("  new profile for this role: warming it up first "
                          "(sign in to Google and the target, then press Warm-up done in the web page, or quit that "
                          "Chrome, to start recording)", flush=True)
                wait = None
                if args.stop_file:          # web: Stop / Discard during the warm-up ends it, nothing recorded
                    from . import capture_run
                    wait = capture_run.wait_for_warm_up_end(Path(args.stop_file))
                if capmod.warm_up_profile(r.cfg.chrome, profile, url, proxy=r.cfg.http_proxy, wait=wait) is False:
                    print("stopped during the warm-up: nothing was recorded (the warm-up Chrome was closed)")
                    return 0
        except (capmod.CaptureError, tmod.TargetError):
            pass                            # no Chrome, or scope not ready: let the capture handle it
    drive = base_drive
    actor = "cli"
    if args.stop_file:
        from . import capture_run
        stop = Path(args.stop_file)
        actor = args.actor or "web"

        def drive(*a, **kw):
            base_drive(*a, wait=capture_run.wait_for_stop_file(stop), **kw)
            if stop.read_text().strip() == "discard":
                raise capmod.CaptureError("discarded by the tester: nothing was stored")
    try:
        res = capmod.record_session(r.cfg, r.db, r.store, t, role=args.role or "", actor=actor,
                                    headless=args.headless, start_url=args.url, drive=drive)
    except (capmod.CaptureError, tmod.TargetError) as e:
        raise config.ConfigError(str(e)) from None
    print(f"saved HAR {res['har_file']} as {res['evidence']} v{res['har_version']} for {t.name}")
    if res["state_file"]:
        print(f"saved storage state {res['state_file']} (v{res['version']})")
    if res["out_of_scope_hosts"]:
        print(f"  WARNING: contacted {len(res['out_of_scope_hosts'])} host(s) outside the scope: "
              + ", ".join(res["out_of_scope_hosts"]))
    print(f"  analyse it with the WSTG pages, or: uv run wstg-har cookies "
          f"{tmod.evidence_dir(r.cfg, t) / res['evidence'] / 'latest' / 'items'}/*.har")
    from . import runner as rmod
    waiting = [e for e in r.cat.evidence.values()
               if e.after_capture and e.target_type == t.type and rmod.capture_status(r.cfg, t, e)[0]
               and _role_kind(args.role or "") == e.after_capture]
    if waiting:
        print("  automatic evidence that this capture makes ready (collect it now):")
        for e in waiting:
            print(f"    uv run wstg collect {t.name} --evidence {e.id} --force --run")
    stale, _ = rmod.stale_plan(r.cat, r.store, r.cfg, t, "full", from_ids=(res["evidence"],))
    if stale:
        print(f"  {len(stale)} collected evidence read an older {res['evidence']}: "
              + ", ".join(e.id for e in stale))
        print(f"    uv run wstg collect {t.name} --stale --from {res['evidence']} --run")
    return 0


def _role_kind(role: str) -> str:
    """Which after_capture kind a `wstg capture --role` serves."""
    from . import har as harmod, session as se
    if se.LOGOUT_ROLE_RE.match(role):
        return "logout"
    if role.lower() == "timeout":
        return "timeout"
    if role and not harmod._ANON_ROLE_RE.match(role) and not se.DEDICATED_ROLE_RE.match(role):
        return "login"
    return ""


def _target(r, name, tag=None):
    """The target; with `tag` (the --tag option of the ai-* commands) that tag is selected
    first, so the command works on the evidence, verdicts and _ai folder of that tag."""
    from . import tags as tagmod, targets as tmod
    t = tmod.get(r.db, name)
    if not t:
        raise config.ConfigError(f"no such target: {name}")
    if tag:
        try:
            r.store.select_tag(t, tag, "cli")
        except tagmod.TagError as e:
            raise config.ConfigError(str(e)) from None
        print(f"{t.name}: selected tag {tag}")
    return t


def cmd_ai_prompts(args) -> int:
    from . import ai_files
    r = _runner(_cfg())
    t = _target(r, args.target, args.tag)
    for tid in args.test or []:
        if tid not in ai_files.tests_with_scenarios(r.cat, t):
            raise config.ConfigError(f"{tid} has no scenario for {t.type} targets")
    res = ai_files.save_prompts(r.cfg, r.db, r.cat, r.store, t, args.test or None,
                                evidence=args.evidence, existing=args.existing)
    for p in res["saved"]:
        print(f"  saved    {p}")
    for tid in res["skipped_existing"]:
        print(f"  skipped  {tid} (prompt file exists; --existing overwrite to rewrite)")
    for tid in res["skipped_evidence"]:
        print(f"  skipped  {tid} (evidence not collected; --evidence all to save anyway)")
    print(f"{ai_files.summary(res)}; instructions for an AI agent: {ai_files.folder(r.cfg, t) / 'README.md'}")
    return 0


def cmd_ai_import(args) -> int:
    from . import ai_files
    r = _runner(_cfg())
    t = _target(r, args.target, args.tag)
    results = ai_files.import_answers(r.cfg, r.db, r.cat, r.store, t, args.actor,
                                      overwrite=args.overwrite, create_findings=args.findings)
    if not results:
        print(f"no answer files in {ai_files.folder(r.cfg, t) / 'answers'}")
    for x in results:
        print(f"  {x['status']:<8} {x['file']:<24} {x['message']}")
    return 1 if any(x["status"] == "error" for x in results) else 0


def _fmt_finding(f: dict) -> str:
    sev = f["cvss"]["severity"] if f.get("cvss") else "unrated"
    key = f" [{f['kind']}: {f['subject']}]" if f.get("kind") else " [no kind]"
    return f"#{f['id']} ({sev}, {f['status']}){key} {f['title']}"


def cmd_finding_dups(args) -> int:
    """List findings that share a title, and optionally delete the kind-less copies."""
    from . import findings as fmod
    from . import targets as tmod
    r = _runner(_cfg())
    t = _target(r, args.target)
    groups = fmod.duplicate_groups(r.db, t)
    if not groups:
        print(f"{t.name}: no duplicate findings (none share a title)")
        return 0
    print(f"{t.name}: {len(groups)} group(s) of findings sharing a title")
    for g in groups:
        print("")
        for f in g:
            print(f"  {_fmt_finding(f)}")
    if not args.remove:
        print("\nre-run with --remove to delete the kind-less copies (keeps one per title; "
              "never deletes a finding that has a kind)")
        return 0
    try:
        res = fmod.remove_duplicates(r.db, t, args.actor, dry_run=args.dry_run)
    except (fmod.FindingError, tmod.TargetError) as e:
        raise config.ConfigError(str(e)) from None
    print("")
    for f in res["kept"]:
        print(f"  kept     {_fmt_finding(f)}")
    for f in res["deleted"]:
        print(f"  {'would delete' if args.dry_run else 'deleted'} {_fmt_finding(f)}")
    for g in res["manual"]:
        print(f"  manual   {len(g)} findings share a title but each has a kind (distinct issues) "
              f"- resolve by hand: {', '.join('#' + str(f['id']) for f in g)}")
    verb = "would be deleted" if args.dry_run else "deleted"
    print(f"\n{len(res['deleted'])} finding(s) {verb}, {len(res['kept'])} kept, "
          f"{len(res['manual'])} group(s) left for a human")
    return 0



# ---- ZAP plan ------------------------------------------------------------------

def _zap(args):
    r = _runner(_cfg())
    return r, _target(r, args.target, getattr(args, "tag", None))


def _zap_errors():
    from . import zap_ai, zap_report, zap_run, zapgen
    from . import evidence as evmod, targets as tmod
    return (zapgen.ZapError, zap_report.ZapReportError, zap_ai.ZapAiError, zap_run.ZapRunError,
            evmod.EvidenceError, tmod.TargetError)


def cmd_zap_session_check(args) -> int:
    """The session check of a 'session' plan alone: two GETs of the plan's login page, with and
    without the cookie. Exit 0 logged in, 1 logged out, 3 cannot tell."""
    from . import zap_run, zap_session
    r, t = _zap(args)
    cookie = ""
    if not args.cookie_from_capture:
        cookie = os.environ.get("ZAP_SESSION_COOKIE") or getpass.getpass("Cookie header (ZAP_SESSION_COOKIE): ")
    try:
        res = zap_run.check_session_now(r.cfg, r.db, r.cat, t, args.actor, cookie=cookie,
                                        cookie_from_capture=args.cookie_from_capture)
    except _zap_errors() as e:
        raise config.ConfigError(str(e)) from None
    print(f"{t.name} ({res['source']}): {zap_session.summary(res)}")
    return {"logged-in": 0, "logged-out": 1}.get(res["state"], 3)


def cmd_zap_run(args) -> int:
    """Queue (and with --run, run now) the approved ZAP plan of the selected tag in docker."""
    from . import zap_run
    r, t = _zap(args)
    user = password = cookie = ""
    try:
        ok = zap_run.check(r.cfg, r.db, t)
        kind = zap_run.credential_kind(ok["plan"])
        if kind == "login":
            user = os.environ.get("ZAP_USER") or input("Scan user (ZAP_USER): ").strip()
            password = os.environ.get("ZAP_PASS") or getpass.getpass("Password (ZAP_PASS): ")
        elif kind == "session" and args.cookie_from_capture:
            info = zap_run.capture_session(r.cfg, r.db, t, ok["plan"])[1]
            print(f"session cookie from har-browse v{info['version']} role {info['role']} ({info['cookies']} "
                  f"cookie(s), saved {info['saved_at']})" + (" - that capture logs out: the session is probably "
                                                             "dead" if info["logged_out"] else ""))
        elif kind == "session":
            cookie = os.environ.get("ZAP_SESSION_COOKIE") or getpass.getpass("Cookie header (ZAP_SESSION_COOKIE): ")
        job = zap_run.enqueue(r.cfg, r.db, r.cat, t, args.actor, agree=args.agree, user=user, password=password,
                              cookie=cookie, cookie_from_capture=args.cookie_from_capture,
                              session_check=not args.no_session_check, parts=args.parts, restart=args.restart)
    except _zap_errors() as e:
        raise config.ConfigError(str(e)) from None
    print(f"{t.name}: ZAP run queued as job {job} ({r.cfg.zap_image})")
    if not args.run:
        print("the worker starts it (`uv run wstg worker`); the Scanners tab > ZAP shows its log")
        return 0
    if r.claim(job) is None:
        print(f"job {job} was taken by the worker")
        return 0
    final = r.run_job(job)
    item = r.db.one("SELECT status, message, version FROM job_items WHERE job_id = ?", (job,))
    print(f"job {job}: {final}; {item['status']}" + (f" (zap-report v{item['version']})" if item["version"] else "")
          + (f": {item['message']}" if item["message"] else ""))
    return 0 if item["status"] == "complete" else 1


def cmd_zap_gen(args) -> int:
    from . import zapgen
    r, t = _zap(args)
    try:
        row = zapgen.generate(r.cfg, r.db, r.store, t, args.actor, auth_mode=args.auth)
    except _zap_errors() as e:
        raise config.ConfigError(str(e)) from None
    for w in row["plan"]["draft"]["auth"]["warnings"] + row["plan"]["draft"]["notes"]:
        print(f"  note: {w}")
    old, label = zapgen.baseline(r.cfg, r.db, t)
    if label and not args.full:              # replacing an approved plan: show what changes
        for _, line in zapgen.diff(old, row["yaml"], label, f"proposal #{row['id']}"):
            print(line)
    else:
        print(row["yaml"], end="")
    print(f"{t.name}: proposal #{row['id']} saved (sha256 {row['sha256'][:12]}); approve it with "
          f"`wstg zap-approve {t.name} {row['id']} {row['sha256'][:12]}` or on the Tools tab")
    return 0


def cmd_zap_approve(args) -> int:
    from . import zapgen
    r, t = _zap(args)
    prop = zapgen.current(r.db, t, "proposed")
    if not prop or prop["id"] != args.id or not prop["sha256"].startswith(args.sha or "-"):
        raise config.ConfigError("give the id and the sha256 (or its first 12 characters) of the current proposal "
                                 "(shown by `wstg zap-gen`)")
    try:
        zapgen.approve(r.db, t, prop["id"], prop["sha256"], args.actor)
    except zapgen.ZapError as e:
        raise config.ConfigError(str(e)) from None
    print(f"{t.name}: plan #{prop['id']} approved")
    return 0


def cmd_zap_yaml(args) -> int:
    from . import zapgen
    r, t = _zap(args)
    try:
        text, row = zapgen.approved_yaml(r.db, t)
    except zapgen.ZapError as e:
        raise config.ConfigError(str(e)) from None
    if args.out:
        Path(args.out).write_text(text)
        print(f"approved plan #{row['id']} written to {args.out}")
    else:
        sys.stdout.write(text)
    return 0


def cmd_zap_prompts(args) -> int:
    from . import zap_ai
    r, t = _zap(args)
    try:
        for p in zap_ai.write_prompts(r.cfg, r.db, r.store, t):
            print(p)
    except _zap_errors() as e:
        raise config.ConfigError(str(e)) from None
    return 0


def cmd_zap_ai_import(args) -> int:
    from . import zap_ai
    r, t = _zap(args)
    text = Path(args.file).read_text(errors="replace")
    try:
        if args.kind == "plan":
            ans = zap_ai.save_plan_answer(r.cfg, r.db, r.store, t, text, args.actor)
            print(f"plan answer saved: {len(ans['exclude_urls'])} URL(s), {len(ans['technology'])} technology "
                  "decision(s); run `wstg zap-gen` to see the diff")
        else:
            ans = zap_ai.save_alert_answer(r.db, t, text, args.actor)
            print(f"{ans['drafted']} draft verdict(s) saved (draft only: no verdict or filter is set)")
    except _zap_errors() as e:
        raise config.ConfigError(str(e)) from None
    for x in ans["rejected"]:
        print(f"  rejected: {x}")
    return 0


def cmd_zap_import_report(args) -> int:
    from . import zap_report
    r, t = _zap(args)
    p = Path(args.file)
    try:
        rep = zap_report.import_report(r.db, r.store, r.cat, t, p.read_bytes(), p.name, args.actor)
    except _zap_errors() as e:
        raise config.ConfigError(str(e)) from None
    print(f"{t.name}: report #{rep['id']} imported, {rep['instances']} alert instance(s), "
          f"zap-report v{rep['evidence_ver']}")
    for w in rep["warnings"]:
        print(f"  WARNING: {w}")
    from . import runner as rmod
    again, _ = rmod.stale_plan(r.cat, r.store, r.cfg, t, "full", from_ids=("zap-report",), agreed=True)
    if again:
        print(f"  {len(again)} active probe(s) can use the requests ZAP found: " + ", ".join(e.id for e in again))
        print(f"    uv run wstg collect {t.name} --stale --from zap-report --agree --run")
    return 0

def cmd_zap_scrub(args) -> int:
    from . import zap_report
    r, t = _zap(args)
    found = zap_report.scrub_stored(r.cfg, r.db, t, args.actor, dry_run=args.dry_run)
    for path, n in found.items():
        print(f"  {path}: {n}")
    verb = "would remove" if args.dry_run else "removed"
    print(f"{t.name}: {verb} {sum(found.values())} session header(s) from {len(found)} file(s)")
    return 0

# ---- Nuclei ---------------------------------------------------------------------

def _nuclei_errors():
    from . import nuclei, nuclei_run, scanplan
    from . import evidence as evmod, targets as tmod
    return (nuclei.NucleiError, nuclei_run.NucleiRunError, scanplan.PlanError, evmod.EvidenceError, tmod.TargetError)


def cmd_nuclei_gen(args) -> int:
    from . import nuclei, scanplan, zapgen
    r, t = _zap(args)
    try:
        row = nuclei.generate(r.cfg, r.db, t, args.actor, severities=args.severity.split(","), rate_limit=args.rate)
    except _nuclei_errors() as e:
        raise config.ConfigError(str(e)) from None
    for w in row["plan"]["draft"]["warnings"]:
        print(f"  note: {w}")
    old, label = scanplan.baseline(r.db, t, nuclei.SCANNER)
    if label and not args.full:
        for _, line in zapgen.diff(old, row["text"], label, f"proposal #{row['id']}"):
            print(line)
    else:
        print(row["text"], end="")
    print(f"{t.name}: proposal #{row['id']} saved (sha256 {row['sha256'][:12]}); approve it with "
          f"`wstg nuclei-approve {t.name} {row['id']} {row['sha256'][:12]}` or on Scanners > Nuclei")
    return 0


def cmd_nuclei_approve(args) -> int:
    from . import nuclei, scanplan
    r, t = _zap(args)
    prop = scanplan.current(r.db, t, nuclei.SCANNER, "proposed")
    if not prop or prop["id"] != args.id or not prop["sha256"].startswith(args.sha or "-"):
        raise config.ConfigError("give the id and the sha256 (or its first 12 characters) of the current proposal "
                                 "(shown by `wstg nuclei-gen`)")
    try:
        scanplan.approve(r.db, t, nuclei.SCANNER, prop["id"], prop["sha256"], args.actor)
    except scanplan.PlanError as e:
        raise config.ConfigError(str(e)) from None
    print(f"{t.name}: Nuclei plan #{prop['id']} approved")
    return 0


def cmd_nuclei_run(args) -> int:
    """Queue (and with --run, run now) the approved Nuclei plan of the selected tag in docker."""
    from . import nuclei_run
    r, t = _zap(args)
    try:
        job = nuclei_run.enqueue(r.cfg, r.db, r.cat, t, args.actor, agree=args.agree)
    except _nuclei_errors() as e:
        raise config.ConfigError(str(e)) from None
    print(f"{t.name}: Nuclei run queued as job {job} ({r.cfg.nuclei_image})")
    if not args.run:
        print("the worker starts it (`uv run wstg worker`); the Scanners tab > Nuclei shows its log")
        return 0
    if r.claim(job) is None:
        print(f"job {job} was taken by the worker")
        return 0
    final = r.run_job(job)
    item = r.db.one("SELECT status, message, version FROM job_items WHERE job_id = ?", (job,))
    print(f"job {job}: {final}; {item['status']}" + (f" (nuclei-report v{item['version']})" if item["version"] else "")
          + (f": {item['message']}" if item["message"] else ""))
    return 0 if item["status"] == "complete" else 1


def cmd_nuclei_import(args) -> int:
    from . import nuclei
    r, t = _zap(args)
    p = Path(args.file)
    try:
        rep = nuclei.import_report(r.db, r.store, r.cat, t, p.read_bytes(), p.name, args.actor)
    except _nuclei_errors() as e:
        raise config.ConfigError(str(e)) from None
    print(f"{t.name}: results #{rep['id']} imported, {rep['hits']} hit(s), nuclei-report v{rep['evidence_ver']}")
    for w in rep["warnings"]:
        print(f"  WARNING: {w}")
    return 0



def cmd_ai_anonymize(args) -> int:
    from . import ai_files
    r = _runner(_cfg())
    t = _target(r, args.target, args.tag)
    res = ai_files.anonymized_zip(r.cfg, r.db, r.cat, r.store, t,
                                  extra=args.extra or [], evidence=args.evidence,
                                  existing="overwrite")
    if not res["tests"]:
        print("no AI prompts to anonymize; run `wstg ai-prompts` first")
        return 1
    out = Path(args.out).expanduser() if args.out else ai_files.folder(r.cfg, t) / f"{t.name}-ai-anon.zip"
    out.write_bytes(res["zip"])
    print(f"  anonymized {len(res['tests'])} prompt(s), {res['entries']} replacement(s)")
    print(f"  zip  {out}  (hand this to the AI; it has no real identifiers)")
    print(f"  map  {res['map_path']}  (stays here; restores real values - never share it)")
    return 0


def cmd_strix_brief(args) -> int:
    from . import strixbrief
    r = _runner(_cfg())
    t = _target(r, args.target, args.tag)
    res = strixbrief.write_brief(r.cfg, r.db, r.cat, r.store, t, mode=args.mode,
                                 anonymize=args.anonymize, scrub=args.scrub,
                                 extra=args.extra or [])
    st = res["stats"]
    print(f"  Strix briefing for {t.name} ({st['mode']}, tag {st['tag'] or 'none'}):"
          f" {st['surface']} surface request(s), {st['findings']} finding(s), {st['fails']} fail test(s)")
    for p in res["files"]:
        print(f"  wrote {p}")
    if res.get("map_path"):
        print(f"  map   {res['map_path']}  (stays here; restores real values - never share it)")
    print(f"  run: strix --target <base URL> --instruction-file {res['dir'] / strixbrief.INSTRUCTION_FILE}"
          f" --workspace-file {res['dir'] / strixbrief.SURFACE_FILE}")
    return 0


def cmd_ai_bundle(args) -> int:
    from . import ai_files
    r = _runner(_cfg())
    t = _target(r, args.target, args.tag)
    if not ai_files.bundle_tests(r.cfg, r.db, r.cat, r.store, t, args.evidence):
        print("no AI prompts to bundle; collect evidence first, or use --evidence all")
        return 1
    kind = "ai-anon-bundle" if args.anonymize else "ai-bundle"
    out = Path(args.out).expanduser() if args.out else ai_files.folder(r.cfg, t) / f"{t.name}-{kind}.zip"
    res = ai_files.write_bundle(r.cfg, r.db, r.cat, r.store, t, out,
                                evidence=args.evidence, scrub=args.scrub,
                                anonymize=args.anonymize, extra=args.extra or [],
                                batch=max(0, args.batch))
    mb = out.stat().st_size / 1e6
    print(f"  bundled {len(res['tests'])} prompt(s) with {res['evidence_count']} evidence file(s)"
          f"{' (secrets scrubbed)' if args.scrub else ''}")
    if args.anonymize:
        print(f"  zip  {out}  ({mb:.1f} MB; identifiers replaced, {res['entries']} replacement(s))")
        print(f"  map  {res['map_path']}  (stays here; restores real values - never share it)")
    else:
        print(f"  zip  {out}  ({mb:.1f} MB; REAL identifiers - only for a sanctioned AI)")
    for s in res["skipped"]:
        print(f"  skipped evidence file: {s}")
    return 0


def _vertex_cost_line(d: dict) -> str:
    if d["cost"] is None:
        return ""
    return f"  estimated cost: {d['cost']:.4f} {d['currency']} (set WSTG_VERTEX_*_PRICE to tune)"


def cmd_ai_run(args) -> int:
    from dataclasses import replace
    from . import ai_files, ai_vertex
    r = _runner(_cfg())
    t = _target(r, args.target, args.tag)
    if args.model:
        r.cfg = replace(r.cfg, vertex_model=args.model)
    if not ai_files.bundle_tests(r.cfg, r.db, r.cat, r.store, t, args.evidence):
        print("no tests to review; collect evidence first, or use --evidence all")
        return 1

    # The estimate is local (no API call, no large upload, no credentials needed).
    est = ai_vertex.estimate(r.cfg, r.db, r.cat, r.store, t,
                             evidence=args.evidence, scrub=args.scrub, limit=args.limit)
    print(f"  model {est['model']}: {len(est['tests'])} test(s), ~{est['in_tokens']} input token(s)"
          f" (approx){' (secrets scrubbed)' if args.scrub else ''}")
    if args.verbose:
        for row in est["tests"]:
            sk = f"  ({len(row['skipped'])} evidence file(s) too big, skipped)" if row["skipped"] else ""
            ch = f"  (~{row['cached_tokens']} cached)" if row["cached_tokens"] else ""
            print(f"    {row['test']:<16} ~{row['in_tokens']:>8} tok{ch}  {len(row['evidence'])} evidence{sk}")
    if est["caches"]:
        print(f"  context cache: {est['caches']} cache(s) of shared evidence, "
              f"~{est['cache_create_tokens']} token(s) uploaded once; "
              f"~{est['cached_tokens']} of the input token(s) are read from a cache")
    cost = _vertex_cost_line(est)
    if cost:
        print(cost + " (approx, input only; output adds to it)")
        if est["caches"]:
            print(f"  without the context cache: {est['cost_no_cache']:.4f} {est['currency']}")
    if args.estimate:
        return 0
    if not args.yes:
        reply = input(f"Send {len(est['tests'])} request(s) to Vertex AI model {est['model']}? [y/N] ")
        if reply.strip().lower() not in ("y", "yes"):
            print("aborted")
            return 0

    try:
        client = ai_vertex.VertexClient(r.cfg)
    except ai_vertex.VertexError as e:
        raise config.ConfigError(str(e))
    res = ai_vertex.run(r.cfg, r.db, r.cat, r.store, t, client, args.actor,
                        evidence=args.evidence, scrub=args.scrub, limit=args.limit,
                        overwrite=args.overwrite, progress=lambda tid: print(f"  ... {tid}", flush=True))
    for x in res["results"]:
        print(f"  {x['status']:<8} {x['test']:<16} {x['message']}")
    print(f"{res['written']} written, {res['errors']} error(s); "
          f"{res['in_tokens']} in / {res['out_tokens']} out token(s)")
    if res["caches"]:
        print(f"  context cache: {res['caches']} cache(s) created ({res['cache_create_tokens']} "
              f"token(s)), {res['cached_tokens']} input token(s) read from a cache")
    final = _vertex_cost_line(res)
    if final:
        print(final)
    print(f"now review and apply them: `wstg ai-import {t.name}` (add --findings to create findings)")
    return 1 if res["errors"] else 0


def cmd_ai_deanonymize(args) -> int:
    from . import ai_files
    r = _runner(_cfg())
    t = _target(r, args.target, args.tag)
    try:
        res = ai_files.deanonymize_answers(r.cfg, t)
    except FileNotFoundError as e:
        raise config.ConfigError(str(e))
    for f in res["restored"]:
        print(f"  restored   {f}")
    for f in res["unchanged"]:
        print(f"  unchanged  {f} (no placeholder found)")
    print(f"{len(res['restored'])} restored, {len(res['unchanged'])} unchanged; now `wstg ai-import {t.name}`")
    return 0


def cmd_backup(args) -> int:
    """Consistent copy of the database (SQLite online backup), keeping the newest N.
    Evidence folders are append-only versions: copy them with rsync."""
    from datetime import datetime, timezone
    cfg = _cfg()
    dest = Path(args.dest).expanduser() if args.dest else cfg.db_path.parent.parent / "backup"
    root = config.repo_root()
    if root and config.is_inside(dest, root):
        raise config.ConfigError(f"backup folder {dest} is inside the repository")
    dest.mkdir(mode=0o700, parents=True, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    out = dbmod.backup(_db(cfg), dest / f"{cfg.db_path.stem}-{stamp}.sqlite3")
    out.chmod(0o600)
    old = sorted(dest.glob(f"{cfg.db_path.stem}-*.sqlite3"))[:-args.keep] if args.keep > 0 else []
    for p in old:
        p.unlink()
    print(f"database backup: {out}" + (f" (removed {len(old)} old)" if old else ""))
    print(f"evidence: rsync -a {cfg.evidence_root}/ <backup host or disk>/  (versions are never changed)")
    return 0


def cmd_serve(args) -> int:
    from .web import create_app

    cfg = _cfg()
    app = create_app(cfg)
    if args.dev:
        app.run(host="127.0.0.1", port=cfg.app_port, debug=False)
        return 0
    from waitress import serve

    # Loopback only: nginx is the single way in from the network. The app
    # (ProxyFix) reads the client address from nginx's X-Forwarded-For.
    # waitress would otherwise drop X-Forwarded-For as untrusted, and every
    # client would look like 127.0.0.1.
    serve(app, host="127.0.0.1", port=cfg.app_port, threads=8, clear_untrusted_proxy_headers=False)
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="wstg", description="OWASP WSTG test runner")
    sub = p.add_subparsers(dest="command", required=True)

    sub.add_parser("check-config", help="show settings; fail if data paths are inside the repository"
                   ).set_defaults(func=cmd_check_config)
    sub.add_parser("migrate", help="create data directories and apply database migrations"
                   ).set_defaults(func=cmd_migrate)

    s = sub.add_parser("user-add", help="add a user (password from WSTG_NEW_USER_PASSWORD or prompt)")
    s.add_argument("username")
    s.add_argument("--role", choices=users.ROLES, default="guest")
    s.set_defaults(func=cmd_user_add)

    s = sub.add_parser("user-passwd", help="change a user's password")
    s.add_argument("username")
    s.set_defaults(func=cmd_user_passwd)

    s = sub.add_parser("user-disable", help="disable (or with --enable, re-enable) a user")
    s.add_argument("username")
    s.add_argument("--enable", action="store_true")
    s.set_defaults(func=cmd_user_disable)

    sub.add_parser("user-list", help="list users").set_defaults(func=cmd_user_list)

    s = sub.add_parser("catalog-check", help="load and validate the WSTG catalog (catalog/)")
    s.add_argument("-v", "--verbose", action="store_true", help="list tests without a scenario")
    s.set_defaults(func=cmd_catalog_check)

    s = sub.add_parser("evidence-classify",
                       help="list evidence split into read-only recon and may-change-the-target; needs no config")
    s.add_argument("-v", "--verbose", action="store_true", help="also list the read-only recon evidence")
    s.set_defaults(func=cmd_evidence_classify)

    s = sub.add_parser("tools-check", help="show which tools of catalog/tools.yaml are installed; needs no config")
    s.add_argument("--packages", choices=catalog.TOOL_INSTALLS[:2],
                   help="only print the package names installed with apt or npm (for setup-kali.sh)")
    s.add_argument("--strict", action="store_true", help="exit 1 when a tool is missing")
    s.add_argument("--remote", action="store_true",
                   help="check the jump host of WSTG_DIRECT_SSH instead (needs the config)")
    s.set_defaults(func=cmd_tools_check)

    s = sub.add_parser("worker", help="run queued automatic evidence jobs (one at a time)")
    s.add_argument("--once", action="store_true", help="run what is queued, then exit")
    s.add_argument("--busy", action="store_true",
                   help="exit 0 and list them when jobs are running, 1 when none (runs nothing)")
    s.set_defaults(func=cmd_worker)

    s = sub.add_parser("collect", help="queue automatic evidence collection for a target")
    s.add_argument("target")
    s.add_argument("--mode", choices=("light", "full", "active"), default=None,
                   help="light (default) or full read-only recon, or active = the Active probes tier "
                        "(self-driving active probes, needs --agree); with --stale the default is full")
    s.add_argument("--run", action="store_true", help="run it now in this process (no worker needed)")
    s.add_argument("--evidence", help="collect only this evidence ID")
    s.add_argument("--stale", action="store_true",
                   help="collect again the evidence whose input (har-browse, katana-crawl, ...) has a newer version "
                        "than the one it read, and what depends on it; up-to-date evidence is skipped")
    s.add_argument("--from", dest="from_ids", action="append", metavar="ID",
                   help="with --stale: only what depends on this evidence (repeatable), e.g. --from har-browse")
    s.add_argument("--force", action="store_true", help="with --evidence: collect again even if collected")
    s.add_argument("--agree", action="store_true",
                   help="confirm the owner's agreement; required for a mutating evidence (may change the target)")
    s.add_argument("--tag", help="select this tag of the target first: the run collects what has no version with "
                                 "the tag, and the new versions get it")
    s.add_argument("--inputs-from", dest="inputs_from", metavar="TAG",
                   help="Active probes run: read the recon evidence (katana-crawl, har-browse, ...) of this tag "
                        "instead of the selected tag's - the 'known attack surface' run after a WAF/CDN is added")
    s.set_defaults(func=cmd_collect)

    s = sub.add_parser("compare", help="compare one web server under two conditions "
                       "(evidence, WAF/CDN blocks, origin exposure, verdicts, AI reviews, findings)")
    s.add_argument("target", help="the reference target")
    s.add_argument("a", help="the reference tag, e.g. cf-off ('-' = no tag)")
    s.add_argument("b", help="the tag compared with it, e.g. cf-on ('-' = no tag)")
    s.add_argument("--with", dest="with_target", metavar="TARGET",
                   help="put the compared side on this target instead (a second host name for the same web "
                        "server); its condition is the b tag")
    s.add_argument("--format", choices=("md", "json"), default="md")
    s.add_argument("--out", help="write to this file instead of the terminal")
    s.set_defaults(func=cmd_compare)

    s = sub.add_parser("tag-list", help="list the tags of a target (* = selected)")
    s.add_argument("target")
    s.set_defaults(func=cmd_tag_list)

    s = sub.add_parser("tag-add", help="add a tag (the condition evidence is collected under, e.g. cf-off)")
    s.add_argument("target")
    s.add_argument("name")
    s.add_argument("--note", default="", help="what the condition is")
    s.add_argument("--latest", action="store_true",
                   help="put it on the current latest version of every evidence (label what is already collected)")
    s.add_argument("--select", action="store_true", help="select it now")
    s.set_defaults(func=cmd_tag_add)

    s = sub.add_parser("tag-select", help="select the tag new evidence gets and collected evidence is read from")
    s.add_argument("target")
    s.add_argument("name", nargs="?")
    s.add_argument("--none", action="store_true", help="select no tag (the newest version of every evidence is used)")
    s.set_defaults(func=cmd_tag_select)

    s = sub.add_parser("tag-conditions", help="set a tag's run conditions (source address, proxy, WAF/CDN settings)")
    s.add_argument("target")
    s.add_argument("name")
    s.add_argument("text", help="the conditions text ('' to clear)")
    s.set_defaults(func=cmd_tag_conditions)

    s = sub.add_parser("tag-origin", help="set a tag's origin-direct IP: its runs connect to this IP "
                       "(around the WAF/CDN), host name and TLS SNI unchanged; the IP must be in the scope's origin IPs")
    s.add_argument("target")
    s.add_argument("name")
    s.add_argument("origin", nargs="?", help="origin IP, or ip:port (e.g. 203.0.113.9 or 203.0.113.9:8443)")
    s.add_argument("--clear", action="store_true", help="clear the origin (normal DNS)")
    s.set_defaults(func=cmd_tag_origin)

    s = sub.add_parser("tag-set", help="put a tag on evidence versions, or take it off")
    s.add_argument("target")
    s.add_argument("name")
    s.add_argument("--evidence", help="evidence ID")
    s.add_argument("--version", type=int, help="version number (default: the current latest version)")
    s.add_argument("--remove", action="store_true", help="take the tag off (the version is kept)")
    s.add_argument("--latest", action="store_true", help="put it on the current latest version of every evidence")
    s.set_defaults(func=cmd_tag_set)

    s = sub.add_parser("capture", help="record a browsing session as a HAR with a headful browser (M9)")
    s.add_argument("target")
    s.add_argument("--role", default="", help="a label for this session (for example anon, user, admin)")
    s.add_argument("--url", default=None, help="start URL (default: the scope base URL)")
    s.add_argument("--headless", action="store_true", help="run the browser headless (for automation/testing)")
    s.add_argument("--cdp", default="",
                   help="attach to a Chrome the tester started with --remote-debugging-port instead of "
                        "launching one (so bot checks see an ordinary browser), e.g. http://127.0.0.1:9222")
    s.add_argument("--launch-chrome", action="store_true",
                   help="the default: launch an ordinary Chrome (not through Playwright, so no automation "
                        "flags) with a debugging port and a per-target+role persistent profile, then attach "
                        "to it; gets past reCAPTCHA (WSTG_CHROME, WSTG_CHROME_PROFILE). Kept for compatibility")
    s.add_argument("--no-launch-chrome", action="store_true",
                   help="use Playwright's built-in automated browser instead of a real Chrome (a clean, "
                        "isolated browser; strict bot checks such as reCAPTCHA may refuse the login)")
    s.add_argument("--warm-up", action="store_true",
                   help="just open the per-target+role Chrome profile so the tester can sign in and build the "
                        "history/cookies reCAPTCHA wants, then close it; no recording. Later captures reuse it warm")
    s.add_argument("--no-warm-up", action="store_true",
                   help="skip the automatic warm-up of a brand-new profile before recording")
    s.add_argument("--rewarm", action="store_true",
                   help="warm the profile up again before recording, even when it was warmed before: it opens "
                        "with no recording or debugging port - sign in there (to the target too, when reCAPTCHA "
                        "refuses the login in the recorded browser), then close it; recording starts logged in")
    s.add_argument("--stop-file", default=None,
                   help="finish when this file appears (instead of Enter); content 'discard' stores nothing")
    s.add_argument("--actor", default="", help=argparse.SUPPRESS)
    s.set_defaults(func=cmd_capture)

    s = sub.add_parser("ai-prompts", help="save AI prompts to <evidence>/<target>/_ai/prompts for an AI agent")
    s.add_argument("target")
    s.add_argument("--test", action="append", help="only this test (repeatable); default: every test with a scenario")
    s.add_argument("--evidence", choices=("complete", "any", "all"), default="complete",
                   help="complete: only tests whose evidence is all collected (default); any: at least one; all: every test")
    s.add_argument("--existing", choices=("skip", "overwrite"), default="skip",
                   help="what to do when a prompt file exists (default: skip)")
    s.add_argument("--tag", help="select this tag of the target first (its evidence, verdicts and _ai folder)")
    s.set_defaults(func=cmd_ai_prompts)

    s = sub.add_parser("ai-import", help="import AI answers from <evidence>/<target>/_ai/answers/WSTG-*.json")
    s.add_argument("target")
    s.add_argument("--overwrite", action="store_true", help="also replace verdicts a tester set")
    s.add_argument("--findings", action="store_true", help="create the findings the AI proposes")
    s.add_argument("--actor", default="cli", help="recorded as ai:<actor> (default: cli)")
    s.add_argument("--tag", help="select this tag of the target first (its evidence, verdicts and _ai folder)")
    s.set_defaults(func=cmd_ai_import)

    s = sub.add_parser("finding-dups", help="list findings that share a title, and optionally delete "
                       "the kind-less copies (one issue created twice, e.g. proposed under two WSTG tests)")
    s.add_argument("target")
    s.add_argument("--remove", action="store_true", help="delete the kind-less copies, keeping one per "
                   "title; never deletes a finding that has a kind")
    s.add_argument("--dry-run", action="store_true", help="with --remove, show what would be deleted "
                   "without changing anything")
    s.add_argument("--actor", default="cli")
    s.set_defaults(func=cmd_finding_dups)

    s = sub.add_parser("zap-gen", help="build a ZAP Automation Framework plan from the evidence (a proposal: "
                       "printed whole, or as the change from the approved plan; approved before it can be used)")
    s.add_argument("target")
    s.add_argument("--tag", help="select this tag of the target first")
    s.add_argument("--actor", default="cli")
    s.add_argument("--full", action="store_true", help="print the whole plan even when an approved one exists")
    s.add_argument("--auth", choices=("auto", "session", "none"), default="auto",
                   help="login method: auto (from the captured login; a CAPTCHA or MFA -> session), session (a "
                        "person's session cookie given at run time), none (scan without logging in)")
    s.set_defaults(func=cmd_zap_gen)

    s = sub.add_parser("zap-approve", help="approve the current ZAP plan proposal (id and sha256 from zap-gen)")
    s.add_argument("target")
    s.add_argument("id", type=int)
    s.add_argument("sha", help="sha256 of the proposal, or its first 12 characters")
    s.add_argument("--tag", help="select this tag of the target first")
    s.add_argument("--actor", default="cli")
    s.set_defaults(func=cmd_zap_approve)

    s = sub.add_parser("zap-yaml", help="print or save the approved ZAP plan (refused until one is approved)")
    s.add_argument("target")
    s.add_argument("--out", help="file to write (default: stdout)")
    s.add_argument("--tag", help="select this tag of the target first")
    s.set_defaults(func=cmd_zap_yaml)

    s = sub.add_parser("zap-prompts", help="write the ZAP AI prompts to _ai/zap/ (plan decisions; alert drafts "
                       "when a report is imported)")
    s.add_argument("target")
    s.add_argument("--tag", help="select this tag of the target first")
    s.set_defaults(func=cmd_zap_prompts)

    s = sub.add_parser("zap-ai-import", help="import an AI answer for the ZAP plan or the ZAP alerts (validated JSON)")
    s.add_argument("target")
    s.add_argument("kind", choices=("plan", "alerts"))
    s.add_argument("file", help="the AI's answer (text containing the JSON block)")
    s.add_argument("--tag", help="select this tag of the target first")
    s.add_argument("--actor", default="cli")
    s.set_defaults(func=cmd_zap_ai_import)

    s = sub.add_parser("zap-run", help="run the approved ZAP plan in docker as a worker job (needs --agree; the "
                       "credentials are asked for, or taken from ZAP_USER/ZAP_PASS, and never stored)")
    s.add_argument("target")
    s.add_argument("--agree", action="store_true", help="confirm the owner agreed to this active scan")
    s.add_argument("--run", action="store_true", help="run it now in this process instead of the worker")
    s.add_argument("--cookie-from-capture", action="store_true",
                   help="login method 'session': take the session cookie from the latest browser capture "
                        "(otherwise ZAP_SESSION_COOKIE or a prompt)")
    g = s.add_mutually_exclusive_group()
    g.add_argument("--parts", dest="parts", action="store_true", default=None,
                   help="run in parts, resumable (default for a plan with a person's session)")
    g.add_argument("--no-parts", dest="parts", action="store_false", help="run in one container")
    s.add_argument("--restart", action="store_true", help="a run in parts: start the campaign over")
    s.add_argument("--no-session-check", action="store_true",
                   help="login method 'session': start ZAP even when the check before it says the cookie is "
                        "logged out")
    s.add_argument("--tag", help="select this tag of the target first")
    s.add_argument("--actor", default="cli")
    s.set_defaults(func=cmd_zap_run)

    s = sub.add_parser("zap-session-check", help="login method 'session': check the session cookie alone (the "
                       "plan's login page fetched with and without it); exit 0 logged in, 1 logged out, 3 unknown")
    s.add_argument("target")
    s.add_argument("--cookie-from-capture", action="store_true",
                   help="take the cookie from the latest browser capture (otherwise ZAP_SESSION_COOKIE or a prompt)")
    s.add_argument("--tag", help="select this tag of the target first")
    s.add_argument("--actor", default="cli")
    s.set_defaults(func=cmd_zap_session_check)

    s = sub.add_parser("zap-import-report", help="import a ZAP JSON report (traditional-json-plus) into zap-report")
    s.add_argument("target")
    s.add_argument("file")
    s.add_argument("--tag", help="select this tag of the target first")
    s.add_argument("--actor", default="cli")
    s.set_defaults(func=cmd_zap_import_report)

    s = sub.add_parser("zap-scrub", help="remove Cookie / Authorization request headers from the ZAP reports "
                       "already stored (zap-report versions, open campaigns)")
    s.add_argument("target")
    s.add_argument("--dry-run", action="store_true", help="only count what would be removed")
    s.add_argument("--actor", default="cli")
    s.set_defaults(func=cmd_zap_scrub)

    s = sub.add_parser("nuclei-gen", help="build a Nuclei plan (a -config file) from the scope record: a proposal, "
                       "approved before it can run")
    s.add_argument("target")
    s.add_argument("--severity", default="low,medium,high,critical",
                   help="comma-separated: info,low,medium,high,critical (default: low..critical)")
    s.add_argument("--rate", type=int, default=None, help="requests per second (default 20, at most 150)")
    s.add_argument("--full", action="store_true", help="print the whole plan even when an approved one exists")
    s.add_argument("--tag", help="select this tag of the target first")
    s.add_argument("--actor", default="cli")
    s.set_defaults(func=cmd_nuclei_gen)

    s = sub.add_parser("nuclei-approve", help="approve the current Nuclei plan proposal (id and sha256 from nuclei-gen)")
    s.add_argument("target")
    s.add_argument("id", type=int)
    s.add_argument("sha", help="sha256 of the proposal, or its first 12 characters")
    s.add_argument("--tag", help="select this tag of the target first")
    s.add_argument("--actor", default="cli")
    s.set_defaults(func=cmd_nuclei_approve)

    s = sub.add_parser("nuclei-run", help="run the approved Nuclei plan in docker as a worker job (needs --agree)")
    s.add_argument("target")
    s.add_argument("--agree", action="store_true", help="confirm the owner agreed to this scan")
    s.add_argument("--run", action="store_true", help="run it now in this process instead of the worker")
    s.add_argument("--tag", help="select this tag of the target first")
    s.add_argument("--actor", default="cli")
    s.set_defaults(func=cmd_nuclei_run)

    s = sub.add_parser("nuclei-import", help="import the JSONL export of a Nuclei run (-jle FILE) into nuclei-report")
    s.add_argument("target")
    s.add_argument("file")
    s.add_argument("--tag", help="select this tag of the target first")
    s.add_argument("--actor", default="cli")
    s.set_defaults(func=cmd_nuclei_import)

    s = sub.add_parser("ai-anonymize",
                       help="make a zip of anonymized AI prompts (identifiers replaced) to hand to a cloud AI")
    s.add_argument("target")
    s.add_argument("--extra", action="append",
                   help="an extra term to redact (repeatable); added to _ai/anon-extra.txt terms")
    s.add_argument("--evidence", choices=("complete", "any", "all"), default="complete",
                   help="which tests to include, like ai-prompts (default: complete)")
    s.add_argument("--out", help="write the zip here (default: <evidence>/<target>/_ai/<target>-ai-anon.zip)")
    s.add_argument("--tag", help="select this tag of the target first (its evidence, verdicts and _ai folder)")
    s.set_defaults(func=cmd_ai_anonymize)

    s = sub.add_parser("strix-brief",
                       help="build a Strix pentest briefing (instruction-file) and the mapped attack surface "
                            "(workspace-file) from the collected reconnaissance, so an autonomous Strix run "
                            "tests the surface already found and knows what was judged")
    s.add_argument("target")
    s.add_argument("--mode", choices=("blackbox", "greybox"), default="blackbox",
                   help="blackbox (default) or greybox (adds a credentials section for the operator to fill in; "
                        "no live cookies are embedded either way)")
    s.add_argument("--scrub", action="store_true",
                   help="redact secret-looking values from the briefing and surface before writing")
    s.add_argument("--anonymize", action="store_true",
                   help="replace the target domain, organization name, IP addresses and e-mail domains in both "
                        "files; the map stays in _ai/anon-map.json (never share it)")
    s.add_argument("--extra", action="append",
                   help="with --anonymize: an extra term to redact (repeatable); added to _ai/anon-extra.txt terms")
    s.add_argument("--tag", help="select this tag of the target first (its evidence, verdicts and _ai folder)")
    s.set_defaults(func=cmd_strix_brief)

    s = sub.add_parser("ai-bundle",
                       help="make a zip of raw AI prompts plus the evidence folders they reference, for a "
                            "file-reading AI the organization has cleared for the target's data (no anonymization)")
    s.add_argument("target")
    s.add_argument("--evidence", choices=("complete", "any", "all"), default="complete",
                   help="which tests to include, like ai-prompts (default: complete)")
    s.add_argument("--scrub", action="store_true",
                   help="redact cookie/token/e-mail values from text evidence (off by default: the "
                        "session and integrity tests are judged on those values)")
    s.add_argument("--batch", type=int, default=5, metavar="N",
                   help="tests the instruction sheet tells the AI to do before it waits for 'next' "
                        "(default: 5, for a chat AI with a file sandbox); 0 = all tests in one run, "
                        "for an AI agent")
    s.add_argument("--anonymize", action="store_true",
                   help="replace the target domain, brand label, organization name, IP addresses and "
                        "e-mail domains in the prompts and the evidence files (binary files are left "
                        "out); the map stays in _ai/anon-map.json for ai-deanonymize")
    s.add_argument("--extra", action="append",
                   help="with --anonymize: an extra term to redact (repeatable); added to "
                        "_ai/anon-extra.txt terms")
    s.add_argument("--out", help="write the zip here (default: <evidence>/<target>/_ai/<target>-ai-bundle.zip, "
                                 "or -ai-anon-bundle.zip with --anonymize)")
    s.add_argument("--tag", help="select this tag of the target first (its evidence, verdicts and _ai folder)")
    s.set_defaults(func=cmd_ai_bundle)

    s = sub.add_parser("ai-run",
                       help="review each test through Vertex AI (Gemini): send the prompt plus the full "
                            "evidence it references, write _ai/answers/WSTG-*.json automatically")
    s.add_argument("target")
    s.add_argument("--evidence", choices=("complete", "any", "all"), default="complete",
                   help="which tests to send, like ai-prompts (default: complete)")
    s.add_argument("--model", help="Gemini model id (default: WSTG_VERTEX_MODEL, a low-cost tier)")
    s.add_argument("--limit", type=int, help="send at most this many tests (for a cheap trial)")
    s.add_argument("--estimate", action="store_true",
                   help="only count input tokens and show the cost estimate; send nothing")
    s.add_argument("--scrub", action="store_true",
                   help="redact cookie/token/e-mail values from evidence (off by default: the session "
                        "and integrity tests are judged on those values)")
    s.add_argument("--overwrite", action="store_true", help="redo tests whose answer file already exists")
    s.add_argument("-y", "--yes", action="store_true", help="skip the confirmation prompt")
    s.add_argument("-v", "--verbose", action="store_true", help="show input tokens per test")
    s.add_argument("--actor", default="cli", help="recorded as ai:<actor> on import (default: cli)")
    s.add_argument("--tag", help="select this tag of the target first (its evidence, verdicts and _ai folder)")
    s.set_defaults(func=cmd_ai_run)

    s = sub.add_parser("ai-deanonymize",
                       help="restore real values in _ai/answers/WSTG-*.json from _ai/anon-map.json before import")
    s.add_argument("target")
    s.add_argument("--tag", help="select this tag of the target first (its evidence, verdicts and _ai folder)")
    s.set_defaults(func=cmd_ai_deanonymize)

    s = sub.add_parser("backup", help="copy the database to a backup folder (keeps the newest N)")
    s.add_argument("--dest", help="backup folder (default: <data dir>/backup)")
    s.add_argument("--keep", type=int, default=14)
    s.set_defaults(func=cmd_backup)

    s = sub.add_parser("serve", help="run the web app on 127.0.0.1:WSTG_APP_PORT (behind nginx)")
    s.add_argument("--dev", action="store_true", help="use the Flask development server")
    s.set_defaults(func=cmd_serve)
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return args.func(args)
    except (config.ConfigError, users.UserError, catalog.CatalogError) as e:
        print(f"error: {e}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
