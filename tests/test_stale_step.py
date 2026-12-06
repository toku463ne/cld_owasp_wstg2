"""A WSTG step whose evidence was made from an older input says so, with a button."""

from wstg import evidence as evmod
from wstg import targets as tm


def _version(store, t, eid, files, inputs=None):
    tmp = store.begin(t, eid)
    items = []
    for name, text in files.items():
        (tmp / name).write_text(text)
        items.append(evmod.Item("file", name, "", 0))
    return store.commit(t, eid, tmp, source="auto", actor="test", summary="x", items=items,
                        extra_meta={"inputs": inputs} if inputs else None)


def test_stale_evidence_is_flagged_on_the_step(admin_client, cfg, db):
    t = tm.create(db, cfg, "example.com", "domain")
    store = evmod.Store(cfg, db)
    _version(store, t, "ct-crtsh", {"crtsh.json": "<html>502</html>"})
    _version(store, t, "subdomain-cnames", {"cname-check.txt": "# ct-crtsh UNAVAILABLE\n"},
             inputs={"ct-crtsh": {"owner": "example.com", "version": 1}})
    page = admin_client.get("/t/example.com/wstg/WSTG-CONF-10").get_data(as_text=True)
    assert "Collect subdomain-cnames again" not in page
    _version(store, t, "ct-crtsh", {"crtsh.json": "[]"})               # crt.sh collected again
    page = admin_client.get("/t/example.com/wstg/WSTG-CONF-10").get_data(as_text=True)
    assert "Collect subdomain-cnames again" in page and 'name="from" value="ct-crtsh"' in page


def test_paste_ai_answer_button_opens_the_import_form(admin_client, guest_client, cfg, db):
    tm.create(db, cfg, "example.com", "domain")
    page = admin_client.get("/t/example.com/wstg/WSTG-CONF-10").get_data(as_text=True)
    assert 'data-open="#ai-import"' in page and 'id="ai-import"' in page
    assert 'data-open="#ai-import"' not in guest_client.get("/t/example.com/wstg/WSTG-CONF-10").get_data(as_text=True)
