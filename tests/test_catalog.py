import textwrap

import pytest

from wstg import catalog


def test_repository_catalog_is_valid():
    c = catalog.load()
    assert c.wstg_version == "4.2"
    assert len(c.tests) == 97
    assert c.tests["WSTG-INFO-09"].merged_into == "WSTG-INFO-08"
    assert c.tests["WSTG-INFO-01"].owasp_url.startswith(catalog.OWASP_BASE + "01-Information_Gathering/01-")


def test_every_scenario_evidence_is_light_or_marked():
    c = catalog.load()
    for e in c.evidence.values():
        if e.heavy:
            assert e.level in ("full", "active") and e.load_note      # never light


def test_evidence_shared_between_tests_is_listed_once():
    c = catalog.load()
    ids = [e.id for e in c.evidence_for("WSTG-INFO-01")]
    assert ids.count("search-dorks") == 1
    assert "WSTG-INFO-01" in c.tests_using("search-dorks")


INDEX = """\
wstg_version: "4.2"
tests:
  - id: WSTG-INFO-01
    category: INFO
    category_name: Information Gathering
    title: Search
    summary: s
    target_types: [domain]
    owasp_path: 01-Information_Gathering/01-Search
  - id: WSTG-INFO-02
    category: INFO
    category_name: Information Gathering
    title: Fingerprint
    summary: s
    target_types: [fqdn]
    owasp_path: 01-Information_Gathering/02-Fingerprint
"""


TOOLS = "tools:\n" + "".join(f"  - {{name: {n}}}\n" for n in ("whois", "dig", "curl", "nikto"))


def make(tmp_path, evidence: str, scenarios: dict[str, str], tools: str = TOOLS):
    (tmp_path / "tools.yaml").write_text(tools)
    (tmp_path / "finding_kinds.yaml").write_text(
        "kinds:\n  - {id: version-disclosure, title: Version disclosed, subject: the product}\n")
    (tmp_path / "evidence").mkdir()
    (tmp_path / "wstg").mkdir()
    (tmp_path / "wstg_index.yaml").write_text(INDEX)
    (tmp_path / "evidence" / "e.yaml").write_text(textwrap.dedent(evidence))
    for name, body in scenarios.items():
        (tmp_path / "wstg" / f"{name}.yaml").write_text(textwrap.dedent(body))
    return tmp_path


GOOD_EVIDENCE = """\
evidence:
  - id: dns-whois
    title: WHOIS
    target_type: domain
    kind: auto
    level: light
    passive: true
    argv: [whois, "{domain}"]
  - id: http-root
    title: root
    target_type: fqdn
    kind: auto
    level: light
    argv: [curl, -o, "{out}/b", -w, "%{http_code}", "{base_url}/"]
"""


def test_minimal_catalog_loads(tmp_path):
    root = make(tmp_path, GOOD_EVIDENCE, {"WSTG-INFO-02": """\
        id: WSTG-INFO-02
        overview: o
        pass: p
        fail: f
        finding_kinds: [version-disclosure]
        steps:
          - summary: headers
            evidence: [http-root, dns-whois]
            command: grep -i server {ev:http-root}/stdout.txt
        """})
    c = catalog.load(root)
    assert [e.id for e in c.evidence_for("WSTG-INFO-02")] == ["http-root", "dns-whois"]
    assert c.scenarios["WSTG-INFO-02"].finding_kinds == ("version-disclosure",)
    assert c.finding_kinds["version-disclosure"].subject == "the product"


def test_unknown_finding_kind_is_refused(tmp_path):
    p = problems_for(tmp_path, GOOD_EVIDENCE, {"WSTG-INFO-02": """\
        id: WSTG-INFO-02
        overview: o
        pass: p
        fail: f
        finding_kinds: [no-such-kind]
        steps:
          - summary: headers
            evidence: [http-root]
        """})
    assert "unknown finding kind 'no-such-kind'" in p


def problems_for(tmp_path, evidence, scenarios=None):
    with pytest.raises(catalog.CatalogError) as ei:
        catalog.load(make(tmp_path, evidence, scenarios or {}))
    return "\n".join(ei.value.problems)


def test_domain_evidence_must_be_passive(tmp_path):
    p = problems_for(tmp_path, """\
        evidence:
          - id: dns-zone
            title: z
            target_type: domain
            kind: auto
            level: light
            argv: [dig, axfr, "{domain}"]
        """)
    assert "passive" in p


def test_heavy_evidence_must_be_full_with_note(tmp_path):
    p = problems_for(tmp_path, """\
        evidence:
          - id: nikto
            title: n
            target_type: fqdn
            kind: auto
            level: light
            heavy: true
            argv: [nikto, -h, "{base_url}"]
        """)
    assert "must be level full" in p and "load_note" in p


def test_est_longer_than_timeout_is_refused(tmp_path):
    p = problems_for(tmp_path, """\
        evidence:
          - id: slow-scan
            title: s
            target_type: fqdn
            kind: auto
            level: full
            heavy: true
            est: 36000
            timeout: 14400
            argv: [nikto, -h, "{base_url}"]
            load_note: n
        """)
    assert "est (36000 s) is longer than timeout" in p


def test_requests_without_pause_args_is_refused(tmp_path):
    p = problems_for(tmp_path, """\
        evidence:
          - id: slow-scan
            title: s
            target_type: fqdn
            kind: auto
            level: full
            heavy: true
            requests: 100
            argv: [nikto, -h, "{base_url}"]
            load_note: n
        """)
    assert "requests only changes the timeout" in p


def test_paused_timeout_grows_with_requests():
    ev = catalog.Evidence(id="x", title="x", target_type="fqdn", kind="auto", timeout=36000,
                          requests=33250, pause_args=("-p", "{pause}"))
    assert catalog.paused_timeout(ev, 0) == 36000          # no pause: the catalog timeout
    assert catalog.paused_timeout(ev, 1) == 66500          # 33250 x (1 + 1)
    assert catalog.paused_timeout(ev, 60) == catalog.MAX_PAUSED_TIMEOUT
    small = catalog.Evidence(id="y", title="y", target_type="fqdn", kind="auto", timeout=14400,
                             requests=4750, pause_args=("-p", "{pause}"))
    assert catalog.paused_timeout(small, 1) == 14400       # the catalog timeout already fits


def test_injection_packs_declare_requests_so_the_timeout_scales_with_pause():
    # a wstg-inject --pack probe sends up to MAX_PARAMS candidates x several payloads each
    # one request at a time under WSTG_PAUSE; without a `requests` count its fixed timeout is
    # too short (sqli-tests timed out at 900 s under --pause 1). Every inject pack must declare
    # requests so paused_timeout extends the window.
    cat = catalog.load()
    inject = [e for e in cat.evidence.values()
              if e.kind == "auto" and list(e.argv[:2]) == ["wstg-inject", "--pack"]]
    assert inject, "expected wstg-inject pack evidence"
    for e in inject:
        assert e.requests > 0, f"{e.id} needs a requests count for paused_timeout"
    # the heavy packs (many payloads) must get a longer window under a pause
    sqli = cat.evidence["sqli-tests"]
    assert catalog.paused_timeout(sqli, 1) >= 1800     # was a fixed 900 s; now ~requests x 2
    assert catalog.paused_timeout(sqli, 1) > sqli.timeout


def test_placeholders_are_checked(tmp_path):
    p = problems_for(tmp_path, """\
        evidence:
          - id: dns-a
            title: a
            target_type: domain
            kind: auto
            level: light
            passive: true
            argv: [dig, "{fqdn}", "{nope}"]
        """)
    assert "{fqdn}" in p and "{nope}" in p


def test_manual_evidence_has_no_command(tmp_path):
    p = problems_for(tmp_path, """\
        evidence:
          - id: shots
            title: s
            target_type: fqdn
            kind: manual
            argv: [true]
        """)
    assert "must not set argv" in p and "description" in p


def test_scenario_references_are_checked(tmp_path):
    p = problems_for(tmp_path, GOOD_EVIDENCE, {
        "WSTG-INFO-01": """\
            id: WSTG-INFO-01
            overview: o
            pass: p
            fail: f
            steps:
              - summary: uses fqdn evidence on a domain-only test
                evidence: [http-root, missing-one]
              - summary: nothing to do
              - summary: ref not listed
                evidence: [dns-whois]
                command: cat {ev:http-root}/stdout.txt {out}/x
            """,
        "WSTG-ZZZZ-99": """\
            id: WSTG-INFO-02
            overview: o
            pass: p
            fail: f
            steps: []
            """,
    })
    assert "is for FQDN targets" in p
    assert "unknown evidence 'missing-one'" in p
    assert "needs a command, an operation, evidence, or an AI task" in p
    assert "{ev:http-root} must also be listed" in p
    assert "{out} is not available" in p
    assert "does not match the file name" in p
    assert "no steps" in p


def test_unknown_keys_and_duplicates(tmp_path):
    p = problems_for(tmp_path, GOOD_EVIDENCE + """\
  - id: dns-whois
    title: again
    target_type: domain
    kind: manual
    description: d
    colour: red
""")
    assert "unknown key 'colour'" in p and "defined in both" in p


def test_auto_evidence_tools_must_be_listed(tmp_path):
    with pytest.raises(catalog.CatalogError) as ei:
        catalog.load(make(tmp_path, GOOD_EVIDENCE, {}, tools="tools:\n  - {name: whois}\n  - {name: x, install: brew}\n"))
    p = "\n".join(ei.value.problems)
    assert "tool 'curl' is not listed in tools.yaml" in p and "install must be one of" in p


def test_repository_tools_cover_every_command():
    c = catalog.load()
    assert {e.argv[0] for e in c.evidence.values() if e.kind == "auto"} <= set(c.tools)
    assert c.tools["testssl"].package == "testssl.sh"


def test_proxy_args_are_checked(tmp_path):
    p = problems_for(tmp_path, """\
        evidence:
          - id: a-root
            title: a
            target_type: fqdn
            kind: auto
            level: light
            argv: [curl, "{base_url}/"]
            proxy_args: [-x, "{proxy_url}"]
          - id: b-root
            title: b
            target_type: fqdn
            kind: auto
            level: light
            argv: [curl, "{proxy_args}", "{base_url}/"]
          - id: c-root
            title: c
            target_type: fqdn
            kind: auto
            level: light
            direct: true
            argv: [curl, "{proxy_args}", "{base_url}/"]
            proxy_args: [-x, "{fqdn}"]
        """)
    assert 'a-root: proxy_args needs exactly one "{proxy_args}"' in p
    assert 'b-root: argv has "{proxy_args}" but no proxy_args' in p
    assert "c-root: direct and proxy_args exclude each other" in p
    assert "not {fqdn}" in p


def test_repository_catalog_marks_the_only_mutating_auto():
    c = catalog.load()
    # Auto evidence that may change the target but is not an Active probe: http-methods-write
    # is the only one left outside the active tier.
    auto_mut_non_active = [e.id for e in c.evidence.values()
                           if e.kind == "auto" and e.mutating and e.level != "active"]
    assert auto_mut_non_active == ["http-methods-write"]
    # The self-driving active probes moved from manual to auto, level active (one agreement
    # runs them together). A sample is now auto + active; mutating where it changes state.
    for eid in ("sqli-tests", "command-injection-tests", "xml-injection-tests", "ssrf-tests",
                "html-injection-tests", "css-injection-tests", "logic-validation-tests"):
        assert c.evidence[eid].kind == "auto" and c.evidence[eid].level == "active", eid
        assert c.evidence[eid].mutating, eid
    # Browser probes that drive GET-only payloads are active but not mutating.
    for eid in ("cors-tests", "client-redirect-tests", "raw-request-tests", "dom-xss-tests",
                "resource-manipulation-tests", "clickjacking-tests", "websocket-tests",
                "xss-reflected-tests"):
        assert c.evidence[eid].kind == "auto" and c.evidence[eid].level == "active", eid
        assert not c.evidence[eid].mutating, eid
    # a good sample of manual change-tests are still flagged mutating
    for eid in ("xss-stored-tests", "upload-malicious-tests", "lockout-tests"):
        assert c.evidence[eid].kind == "manual" and c.evidence[eid].mutating, eid
    # pure recon/inspection manual evidence is not flagged
    for eid in ("page-source-review", "crypto-review", "har-browse"):
        assert not c.evidence[eid].mutating, eid


def test_active_probes_are_self_driving_auto_with_an_agreement_note():
    c = catalog.load()
    active = [e for e in c.evidence.values() if e.level == "active"]
    assert active, "the Active probes tier should not be empty"
    for e in active:
        # Each runs itself (an argv the worker executes) and warns that it needs agreement.
        assert e.kind == "auto" and not e.passive and not e.after_capture, e.id
        assert e.argv and e.load_note, e.id
        # It drives itself from a crawl / capture it reads as input.
        assert e.inputs, e.id


def test_email_auth_is_collected_and_judged():
    c = catalog.load()
    # dns-records queries the _dmarc subdomain so DMARC is collected, not only SPF (domain TXT).
    dns = c.evidence["dns-records"]
    assert any("_dmarc.{domain}" in a for a in dns.argv), dns.argv
    # INFO-01 has an automatic SPF/DMARC step and can report the email-auth-weak finding.
    info01 = c.scenarios["WSTG-INFO-01"]
    assert "email-auth-weak" in info01.finding_kinds
    assert "email-auth-weak" in c.finding_kinds
    step = next((s for s in info01.steps if "SPF" in s.summary and "DMARC" in s.summary), None)
    assert step and step.auto_run and "dns-records" in step.evidence


def test_defence_in_depth_headers_are_checked():
    c = catalog.load()
    conf07 = c.scenarios["WSTG-CONF-07"]
    assert "security-headers-missing" in conf07.finding_kinds
    assert "security-headers-missing" in c.finding_kinds
    step = next((s for s in conf07.steps if "defence-in-depth" in s.summary), None)
    assert step and step.auto_run and "http-root-https" in step.evidence
    for h in ("content-security-policy", "referrer-policy", "permissions-policy"):
        assert h in step.command


def test_logout_storage_clearing_is_checked():
    c = catalog.load()
    clnt12 = c.scenarios["WSTG-CLNT-12"]
    step = next((s for s in clnt12.steps if "logout clears browser storage" in s.summary), None)
    assert step and step.auto_run and "har-logout" in step.evidence
    assert "wstg-har storage" in step.command


def test_mutating_auto_needs_note_and_not_passive(tmp_path):
    p = problems_for(tmp_path, """\
        evidence:
          - id: put-test
            title: put
            target_type: fqdn
            kind: auto
            level: full
            passive: true
            mutating: true
            argv: [curl, -X, PUT, "{base_url}/x"]
        """)
    assert "mutating and passive are contradictory" in p
    assert "mutating evidence needs a load_note" in p


def test_active_level_evidence_needs_note_and_not_passive(tmp_path):
    p = problems_for(tmp_path, """\
        evidence:
          - id: probe
            title: probe
            target_type: fqdn
            kind: auto
            level: active
            passive: true
            argv: [curl, "{base_url}/x"]
        """)
    assert "an active-level probe sends traffic, so it cannot be passive" in p
    assert "an active-level probe needs a load_note" in p


def test_owner_questions_are_manual_and_marked():
    c = catalog.load()
    asked = sorted(e.id for e in c.evidence.values() if e.ask_owner)
    assert asked == sorted(["firewall-rules", "file-permissions", "crypto-review", "role-definitions",
                            "provisioning-process", "architecture-map", "test-accounts", "frontend-config",
                            "monitoring-answer", "admin-interface-protection", "cloud-storage-ownership"])
    assert all(c.evidence[e].kind == "manual" and c.tests_using(e) for e in asked)


def test_ask_owner_refused_on_auto(tmp_path):
    p = problems_for(tmp_path, """\
        evidence:
          - id: x-auto
            title: x
            target_type: fqdn
            kind: auto
            level: light
            ask_owner: what?
            argv: [curl, "{base_url}/"]
        """)
    assert "ask_owner is for manual evidence" in p


def test_public_curl_collections_retry_and_fail_on_transient_errors():
    """ct-crtsh and wayback-urls hit shared public services that answer 502/503. They must
    --retry a transient error and --fail a persistent one, so an error page is never stored as
    a complete result (see test_runner.test_curl_fail_retry_records_a_5xx_as_failed)."""
    c = catalog.load()
    for eid in ("ct-crtsh", "wayback-urls"):
        argv = c.evidence[eid].argv
        assert "--fail" in argv and "--retry" in argv and "--retry-all-errors" in argv, eid


def test_auth_pages_collects_a_soft_404_baseline():
    """A site that answers 200 for unknown paths makes every probed login/registration path
    look like a hit; the baseline of a path that cannot exist lets a step tell a real page apart."""
    argv = catalog.load().evidence["auth-pages"].argv
    assert "{out}/pages/_soft404-baseline.html" in argv
    i = argv.index("{out}/pages/_soft404-baseline.html")
    assert "soft404" in argv[i + 1] and argv[i + 1].startswith("{base_url}/")
