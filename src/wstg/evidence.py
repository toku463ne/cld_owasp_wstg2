"""Evidence store: versioned folders per target and evidence ID.

    <evidence root>/<target>/<evidence id>/
        v0001/  meta.json, items/...     one complete version
        v0002/  ...                      every change makes a new version
        latest -> v0002                  newest complete version (of the selected tag)

A version is a full snapshot: adding, editing, or removing an item writes a
new version with the whole item set. Earlier versions are never changed;
unchanged files are hard-linked from the previous version. A version is
written to a temporary folder and renamed into place only when complete, so a
partial write is never mistaken for evidence.

Item types: image (PNG/JPEG, with a caption), file (any upload), text.

Tags (tags.py): while the target has a selected tag, a new version gets that
tag and `latest` points to the newest complete version carrying it; an evidence
with no such version has no `latest` link, so it counts as not collected under
that tag. Everything that reads "the latest version" follows the selected tag.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import secrets
import shutil
from dataclasses import dataclass, field
from pathlib import Path

from . import db as dbmod
from . import edge
from . import tags as tagmod
from . import targets as tmod
from .config import Config

META = "meta.json"
MAX_IMAGE_BYTES = 10 * 1024 * 1024
MAX_FILE_BYTES = 45 * 1024 * 1024
MAX_TEXT_BYTES = 1024 * 1024
MAX_IMAGES_PER_ADD = 20
IMAGE_TYPES = {b"\x89PNG\r\n\x1a\n": (".png", "image/png"), b"\xff\xd8\xff": (".jpg", "image/jpeg")}
_VERSION_RE = re.compile(r"v(\d{4,})")
_SAFE_NAME_RE = re.compile(r"[^A-Za-z0-9._-]+")


class EvidenceError(Exception):
    pass


@dataclass
class Item:
    type: str                  # image | file | text
    file: str                  # path inside the version folder
    sha256: str
    size: int
    caption: str = ""          # image caption, or a title for files and text
    name: str = ""             # original file name (uploads)
    mime: str = ""
    inputs: dict | None = None  # evidence versions a Tools-tab probe read ({id: {owner, version}}, provenance.py)

    def to_dict(self) -> dict:
        return {k: v for k, v in self.__dict__.items() if v not in ("", None, {})}


@dataclass
class Version:
    target: str
    evidence_id: str
    version: int
    path: Path
    meta: dict
    items: list[Item] = field(default_factory=list)

    @property
    def created_at(self) -> str:
        return self.meta.get("created_at", "")


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _fsync(path: Path) -> None:
    fd = os.open(path, os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def image_type(data: bytes) -> tuple[str, str]:
    for magic, t in IMAGE_TYPES.items():
        if data.startswith(magic):
            return t
    raise EvidenceError("only PNG and JPEG images are accepted")


def safe_name(name: str) -> str:
    name = _SAFE_NAME_RE.sub("_", os.path.basename(name or "")).strip("._") or "file"
    return name[:100]


class Store:
    def __init__(self, cfg: Config, db: dbmod.Database):
        self.cfg, self.db = cfg, db

    # ---- reading ------------------------------------------------------------

    def folder(self, target: str, evidence_id: str) -> Path:
        return tmod.evidence_dir(self.cfg, target) / evidence_id

    def load(self, target: str, evidence_id: str, version: int | None = None) -> Version | None:
        """A complete version (the latest when version is None)."""
        base = self.folder(target, evidence_id)
        if version is None:
            link = base / "latest"
            if not link.is_symlink():
                return None
            m = _VERSION_RE.fullmatch(os.readlink(link))
            if not m:
                return None
            version = int(m.group(1))
        path = base / f"v{version:04d}"
        meta_path = path / META
        if not meta_path.is_file():
            return None
        meta = json.loads(meta_path.read_text())
        items = [Item(**i) for i in meta.get("items", [])]
        return Version(target, evidence_id, version, path, meta, items)

    def history(self, target: tmod.Target, evidence_id: str) -> list[dict]:
        """Every version of one evidence, newest first, each with its `tags` (names)."""
        rows = self.db.query(
            "SELECT * FROM evidence_versions WHERE target_id = ? AND evidence_id = ? ORDER BY version DESC",
            (target.id, evidence_id))
        tags = tagmod.of_versions(self.db, target, evidence_id)
        for r in rows:
            r["tags"] = tags.get(r["version"], [])
        return rows

    def _rows(self, target: tmod.Target, status: str | None, evidence_id: str | None = None) -> list[dict]:
        """Version rows of the target's selected tag (of all versions when no tag is
        selected), oldest first."""
        sel = tagmod.selected(self.db, target)
        sql, args = "SELECT v.* FROM evidence_versions v", []
        if sel:
            sql += " JOIN evidence_version_tags x ON x.version_id = v.id AND x.tag_id = ?"
            args.append(sel["id"])
        sql += " WHERE v.target_id = ?"
        args.append(target.id)
        if status:
            sql += " AND v.status = ?"
            args.append(status)
        if evidence_id:
            sql += " AND v.evidence_id = ?"
            args.append(evidence_id)
        return self.db.query(sql + " ORDER BY v.version", args)

    def latest_rows(self, target: tmod.Target) -> dict[str, dict]:
        """{evidence_id: newest complete version row} for one target, in its selected tag."""
        return {r["evidence_id"]: r for r in self._rows(target, "complete")}

    def failed_rows(self, target: tmod.Target) -> dict[str, dict]:
        """{evidence_id: newest failed version row} for one target, in its selected tag."""
        return {r["evidence_id"]: r for r in self._rows(target, "failed")}

    def newest_row(self, target: tmod.Target, evidence_id: str) -> dict | None:
        """The newest version row (complete or failed) of one evidence, in the selected tag."""
        rows = self._rows(target, None, evidence_id)
        return rows[-1] if rows else None

    def tag_latest_dir(self, target: tmod.Target, evidence_id: str, tag_name: str) -> Path | None:
        """Path of the newest complete version of `evidence_id` carrying tag `tag_name`,
        regardless of the selected tag (used by --inputs-from: run a probe on the recon
        evidence collected under another condition). None when there is none."""
        tag = tagmod.get(self.db, target, tag_name)
        if not tag:
            return None
        row = self.db.one(
            "SELECT MAX(v.version) AS v FROM evidence_versions v JOIN evidence_version_tags x"
            " ON x.version_id = v.id WHERE v.target_id = ? AND v.evidence_id = ? AND v.status = 'complete'"
            " AND x.tag_id = ?", (target.id, evidence_id, tag["id"]))
        if not row or row["v"] is None:
            return None
        d = self.folder(target.name, evidence_id) / f"v{row['v']:04d}"
        return d if d.is_dir() else None

    def file_path(self, version: Version, rel: str) -> Path:
        """Path of a file listed in the version's items (nothing else is served)."""
        if rel not in {i.file for i in version.items} and rel not in version.meta.get("files", {}):
            raise EvidenceError("no such file in this version")
        p = (version.path / rel).resolve()
        if version.path.resolve() not in p.parents:
            raise EvidenceError("bad path")
        return p

    # ---- writing ------------------------------------------------------------

    def begin(self, target: tmod.Target, evidence_id: str) -> Path:
        """A new, empty temp folder inside the evidence folder (same file system)."""
        base = self.folder(target.name, evidence_id)
        base.mkdir(mode=0o700, parents=True, exist_ok=True)
        # The writer's pid is in the name, so the worker's clean-up of interrupted collections
        # (Runner.recover) leaves a folder alone while its writer lives - a big capture can take
        # minutes between writing its files and the rename.
        tmp = base / f".tmp-{os.getpid()}-{secrets.token_hex(6)}"
        tmp.mkdir(mode=0o700)
        return tmp

    def commit(self, target: tmod.Target, evidence_id: str, tmp: Path, *, source: str, actor: str,
               summary: str, items: list[Item], status: str = "complete", based_on: int | None = None,
               extra_meta: dict | None = None) -> Version:
        """Turn a filled temp folder into the next version: hash the items, write
        meta.json, fsync, rename under the DB write lock, index, then move
        `latest` (complete versions only). The temp folder is gone afterwards,
        also on failure."""
        base = tmp.parent
        try:
            for it in items:
                path = tmp / it.file
                if not path.is_file():
                    raise EvidenceError(f"missing item file {it.file}")
                _fsync(path)
                it.sha256, it.size = _sha256(path), path.stat().st_size
            now = dbmod.utcnow()
            # The tag selected now is put on the new version (inside the transaction
            # below). meta.json keeps its name as a record of the condition the version
            # was made under; the tags a version carries later are in the database.
            tag = tagmod.selected(self.db, target)
            meta = {
                "schema_version": 1, "target": target.name, "evidence_id": evidence_id,
                "source": source, "status": status, "created_at": now, "created_by": actor,
                "summary": summary, "based_on": based_on,
                "items": [i.to_dict() for i in items], **(extra_meta or {}),
            }
            if tag:
                meta["tag"] = tag["name"]
            # Requests answered by a WAF/CDN instead of the target (edge.py): recorded with
            # the version, apart from complete/failed. Blocked evidence is never a pass.
            found = edge.scan_files(tmp)
            blocked_note = edge.note(found)
            if found:
                meta["edge"] = dict(found, note=blocked_note)
            (tmp / META).write_text(json.dumps(meta, indent=2, ensure_ascii=False) + "\n")
            _fsync(tmp / META)
            _fsync(tmp)
            with self.db.tx() as conn:
                row = conn.execute(
                    "SELECT COALESCE(MAX(version), 0) + 1 FROM evidence_versions WHERE target_id=? AND evidence_id=?",
                    (target.id, evidence_id)).fetchone()
                version = row[0]
                final = base / f"v{version:04d}"
                if final.exists():
                    raise EvidenceError(f"{final} already exists; the index and the folder disagree")
                os.rename(tmp, final)
                try:
                    cur = conn.execute(
                        "INSERT INTO evidence_versions (target_id, evidence_id, version, source, status,"
                        " created_at, created_by, summary, item_count, blocked, blocked_note)"
                        " VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                        (target.id, evidence_id, version, source, status, now, actor, summary, len(items),
                         int(bool(found)), blocked_note))
                    if tag:
                        conn.execute("INSERT INTO evidence_version_tags (version_id, tag_id, created_at, created_by)"
                                     " VALUES (?,?,?,?)", (cur.lastrowid, tag["id"], now, actor))
                    self.db.audit(conn, actor, f"evidence.{source}", target=target.name, evidence=evidence_id,
                                  version=version, status=status, summary=summary, blocked=blocked_note or None)
                except BaseException:
                    os.rename(final, tmp)   # not indexed: back to temp, removed below
                    raise
            _fsync(base)
            # The new version carries the selected tag, so relink finds it (or, if the tag
            # was switched meanwhile, the right version of the tag selected now).
            if status == "complete":
                self.relink(target, evidence_id)
            return self.load(target.name, evidence_id, version)
        finally:
            if tmp.exists():
                shutil.rmtree(tmp, ignore_errors=True)

    # ---- tags ---------------------------------------------------------------

    def relink(self, target: tmod.Target, evidence_id: str) -> int | None:
        """Point `latest` of one evidence folder to the newest complete version of the
        selected tag (of all versions when no tag is selected); remove the link when
        there is none. Returns that version number."""
        base = self.folder(target.name, evidence_id)
        if not base.is_dir():
            return None
        rows = self._rows(target, "complete", evidence_id)
        link = base / "latest"
        if not rows or not (base / f"v{rows[-1]['version']:04d}").is_dir():
            if link.is_symlink():
                link.unlink()
            return None
        name = f"v{rows[-1]['version']:04d}"
        if not (link.is_symlink() and os.readlink(link) == name):
            link_tmp = base / f".latest-{secrets.token_hex(4)}"
            os.symlink(name, link_tmp)
            os.replace(link_tmp, link)
        return rows[-1]["version"]

    def relink_all(self, target: tmod.Target) -> None:
        for r in self.db.query("SELECT DISTINCT evidence_id FROM evidence_versions WHERE target_id = ?",
                               (target.id,)):
            self.relink(target, r["evidence_id"])

    def select_tag(self, target: tmod.Target, name: str, actor: str) -> dict | None:
        """Select a tag of the target ('' = none) and move every `latest` link to it.
        Refused while a collection job of the target is queued or running, so one job
        never mixes two tags. Partial output kept for resuming an interrupted
        collection (`.resume`) belongs to the tag it was started under and is removed."""
        tag = tagmod.need(self.db, target, name) if name else None
        with self.db.tx() as conn:
            busy = conn.execute("SELECT id FROM jobs WHERE target_id = ? AND status IN"
                                " ('queued', 'running', 'cancelling')", (target.id,)).fetchone()
            if busy:
                raise tagmod.TagError(f"job {busy[0]} for {target.name} is still active; "
                                      "switch the tag when it has finished")
            old = conn.execute("SELECT tag_id FROM selected_tags WHERE target_id = ?", (target.id,)).fetchone()
            if (old[0] if old else None) == (tag["id"] if tag else None):
                return tag
            conn.execute("DELETE FROM selected_tags WHERE target_id = ?", (target.id,))
            if tag:
                conn.execute("INSERT INTO selected_tags (target_id, tag_id) VALUES (?,?)", (target.id, tag["id"]))
            self.db.audit(conn, actor, "tag.select", target=target.name, tag=tag["name"] if tag else None)
        self.relink_all(target)
        root = tmod.evidence_dir(self.cfg, target.name)
        if root.is_dir():
            for resume in root.glob("*/.resume"):
                shutil.rmtree(resume, ignore_errors=True)
        self._point_ai(target, tag["name"] if tag else "")
        return tag

    # AI prompts, answers and bundles (<target>/_ai) are kept per tag like `latest`: the
    # real folders are <target>/_ai-tags/<tag>/ (`_none` for no tag) and `_ai` is a link
    # to the selected one, so everything that reads or writes `_ai` follows the tag.
    AI_FOLDER, AI_TAGS, AI_NONE = "_ai", "_ai-tags", "_none"

    def _ai_folder(self, target: tmod.Target, name: str) -> Path:
        return tmod.evidence_dir(self.cfg, target.name) / self.AI_TAGS / (name or self.AI_NONE)

    def _point_ai(self, target: tmod.Target, name: str) -> None:
        root = tmod.evidence_dir(self.cfg, target.name)
        if not root.is_dir():
            return
        link = root / self.AI_FOLDER
        dest = self._ai_folder(target, name)
        (root / self.AI_TAGS).mkdir(mode=0o700, exist_ok=True)
        if link.is_dir() and not link.is_symlink():
            # The folder from before tags: it becomes the no-tag folder.
            none = self._ai_folder(target, "")
            if none.exists():
                raise EvidenceError(f"both {link} and {none} exist; move one away")
            os.rename(link, none)
        dest.mkdir(mode=0o700, exist_ok=True)
        tmp = root / f".ai-{secrets.token_hex(4)}"
        os.symlink(f"{self.AI_TAGS}/{dest.name}", tmp)
        os.replace(tmp, link)

    def adopt_ai(self, target: tmod.Target) -> bool:
        """A target that got tags before `_ai` was kept per tag still has one real `_ai`
        folder, shared by all its tags: give every tag a copy and turn `_ai` into the link
        of the selected tag. True when something was changed. Run by `wstg migrate`."""
        link = tmod.evidence_dir(self.cfg, target.name) / self.AI_FOLDER
        names = [g["name"] for g in tagmod.list_all(self.db, target)]
        if not names or not link.is_dir() or link.is_symlink():
            return False
        for name in names:
            self._copy_ai(target, "", name)
        self._point_ai(target, tagmod.selected_name(self.db, target))
        return True

    def _copy_ai(self, target: tmod.Target, src: str, dst: str) -> None:
        """Copy the saved prompts and answers of tag `src` ('' = none) to tag `dst` when
        `dst` has none yet (a new tag that labels what is already collected)."""
        link = tmod.evidence_dir(self.cfg, target.name) / self.AI_FOLDER
        a = link if link.is_dir() and not link.is_symlink() and not src else self._ai_folder(target, src)
        b = self._ai_folder(target, dst)
        if not a.is_dir() or (b.is_dir() and any(b.iterdir())):
            return
        b.parent.mkdir(mode=0o700, exist_ok=True)
        shutil.copytree(a, b, symlinks=True, dirs_exist_ok=True,
                        ignore=shutil.ignore_patterns(".bundle", "*.zip"))

    def _version_id(self, conn, target: tmod.Target, evidence_id: str, version: int) -> int:
        row = conn.execute("SELECT id FROM evidence_versions WHERE target_id = ? AND evidence_id = ? AND version = ?",
                           (target.id, evidence_id, version)).fetchone()
        if not row:
            raise EvidenceError(f"{evidence_id} has no version {version}")
        return row[0]

    def tag_version(self, target: tmod.Target, evidence_id: str, version: int, name: str, actor: str) -> bool:
        """Put a tag on one version. False when it already carries it."""
        tag = tagmod.need(self.db, target, name)
        with self.db.tx() as conn:
            vid = self._version_id(conn, target, evidence_id, version)
            cur = conn.execute("INSERT OR IGNORE INTO evidence_version_tags (version_id, tag_id, created_at,"
                               " created_by) VALUES (?,?,?,?)", (vid, tag["id"], dbmod.utcnow(), actor))
            if cur.rowcount:
                self.db.audit(conn, actor, "tag.add", target=target.name, tag=tag["name"],
                              evidence=evidence_id, version=version)
        self.relink(target, evidence_id)
        return bool(cur.rowcount)

    def untag_version(self, target: tmod.Target, evidence_id: str, version: int, name: str, actor: str) -> bool:
        """Take a tag off one version (the version itself is kept). False when it did not carry it."""
        tag = tagmod.need(self.db, target, name)
        with self.db.tx() as conn:
            vid = self._version_id(conn, target, evidence_id, version)
            cur = conn.execute("DELETE FROM evidence_version_tags WHERE version_id = ? AND tag_id = ?",
                               (vid, tag["id"]))
            if cur.rowcount:
                self.db.audit(conn, actor, "tag.remove", target=target.name, tag=tag["name"],
                              evidence=evidence_id, version=version)
        self.relink(target, evidence_id)
        return bool(cur.rowcount)

    def tag_latest(self, target: tmod.Target, name: str, actor: str) -> int:
        """Put a tag on the current latest version of every evidence of the target (the
        newest complete version of the selected tag, or of all when none is selected), and
        copy the judgement state shown now (step verdicts, tester reviews, evidence
        comments, AI reviews, saved AI prompts and answers) to the tag where it has none.
        Returns how many versions got the tag."""
        tag = tagmod.need(self.db, target, name)
        rows = self.latest_rows(target)
        src = tagmod.selected(self.db, target)
        now, n = dbmod.utcnow(), 0
        with self.db.tx() as conn:
            for r in rows.values():
                n += conn.execute("INSERT OR IGNORE INTO evidence_version_tags (version_id, tag_id, created_at,"
                                  " created_by) VALUES (?,?,?,?)", (r["id"], tag["id"], now, actor)).rowcount
            # The judgements made on that evidence go with it: verdicts, tester reviews,
            # evidence comments and AI reviews are copied where the tag has none.
            state = tagmod.copy_state(conn, target, src["id"] if src else 0, tag["id"])
            self.db.audit(conn, actor, "tag.add-latest", target=target.name, tag=tag["name"], versions=n,
                          evidence=sorted(rows), state=state)
        self._copy_ai(target, src["name"] if src else "", tag["name"])
        self.relink_all(target)
        return n

    def _write_version(self, target: tmod.Target, evidence_id: str, *, source: str, actor: str,
                       summary: str, items: list[Item], prev: Version | None,
                       new_files: dict[str, bytes]) -> Version:
        """A manual change: items are hard-linked from prev unless their file is in new_files."""
        tmp = self.begin(target, evidence_id)
        try:
            for it in items:
                dest = tmp / it.file
                dest.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
                if it.file in new_files:
                    dest.write_bytes(new_files[it.file])
                else:
                    if prev is None:
                        raise EvidenceError(f"no source for {it.file}")
                    try:
                        os.link(prev.path / it.file, dest)
                    except OSError:
                        shutil.copy2(prev.path / it.file, dest)
        except BaseException:
            shutil.rmtree(tmp, ignore_errors=True)
            raise
        return self.commit(target, evidence_id, tmp, source=source, actor=actor, summary=summary,
                           items=items, based_on=prev.version if prev else None)

    def _next_name(self, items: list[Item], ext: str) -> str:
        n = 1 + max((int(m.group(1)) for i in items if (m := re.match(r"items/(\d+)", i.file))), default=0)
        return f"items/{n:03d}{ext}"

    def _base(self, target: tmod.Target, evidence_id: str) -> tuple[Version | None, list[Item]]:
        prev = self.load(target.name, evidence_id)
        return prev, [Item(**i.to_dict()) for i in prev.items] if prev else []

    def add_images(self, target: tmod.Target, evidence_id: str, images: list[tuple[bytes, str]],
                   actor: str, *, inputs: dict | None = None) -> Version:
        images = [(d, c) for d, c in images if d]
        if not images:
            raise EvidenceError("no image")
        if len(images) > MAX_IMAGES_PER_ADD:
            raise EvidenceError(f"at most {MAX_IMAGES_PER_ADD} images at a time")
        prev, items = self._base(target, evidence_id)
        new = {}
        for i, (data, caption) in enumerate(images, 1):
            if len(data) > MAX_IMAGE_BYTES:
                raise EvidenceError(f"image {i} is larger than 10 MB")
            try:
                ext, mime = image_type(data)
            except EvidenceError as e:
                raise EvidenceError(f"image {i}: {e}") from None
            name = self._next_name(items, ext)
            items.append(Item("image", name, "", 0, caption=caption.strip()[:300], mime=mime, inputs=inputs or None))
            new[name] = data
        return self._write_version(target, evidence_id, source="manual", actor=actor,
                                   summary=f"added {len(images)} image(s)", items=items, prev=prev, new_files=new)

    def add_file(self, target: tmod.Target, evidence_id: str, data: bytes, filename: str, caption: str,
                 actor: str) -> Version:
        if not data:
            raise EvidenceError("the file is empty")
        if len(data) > MAX_FILE_BYTES:
            raise EvidenceError("the file is larger than 45 MB")
        prev, items = self._base(target, evidence_id)
        name = safe_name(filename)
        rel = self._next_name(items, "") + "-" + name
        items.append(Item("file", rel, "", 0, caption=caption.strip()[:300], name=name))
        return self._write_version(target, evidence_id, source="manual", actor=actor,
                                   summary=f"added file {name}", items=items, prev=prev, new_files={rel: data})

    def add_text(self, target: tmod.Target, evidence_id: str, text: str, caption: str, actor: str, *,
                 inputs: dict | None = None) -> Version:
        """Add a text item. `inputs`: the evidence versions it was made from (a Tools-tab probe)."""
        data = text.replace("\r\n", "\n").encode()
        if not data.strip():
            raise EvidenceError("the text is empty")
        if len(data) > MAX_TEXT_BYTES:
            raise EvidenceError("the text is larger than 1 MB")
        prev, items = self._base(target, evidence_id)
        rel = self._next_name(items, ".txt")
        items.append(Item("text", rel, "", 0, caption=caption.strip()[:300], mime="text/plain",
                          inputs=inputs or None))
        return self._write_version(target, evidence_id, source="manual", actor=actor,
                                   summary="added text", items=items, prev=prev, new_files={rel: data})

    def edit_item(self, target: tmod.Target, evidence_id: str, index: int, *, caption: str | None = None,
                  text: str | None = None, actor: str) -> Version:
        """Change an item's caption, or a text item's content (as a new version)."""
        prev, items = self._base(target, evidence_id)
        if not prev or not 0 <= index < len(items):
            raise EvidenceError("no such item")
        it = items[index]
        new, what = {}, []
        if caption is not None and caption.strip() != it.caption:
            it.caption = caption.strip()[:300]
            what.append("caption")
        if text is not None:
            if it.type != "text":
                raise EvidenceError("only text items have editable content")
            data = text.replace("\r\n", "\n").encode()
            if not data.strip():
                raise EvidenceError("the text is empty")
            if len(data) > MAX_TEXT_BYTES:
                raise EvidenceError("the text is larger than 1 MB")
            if data != (prev.path / it.file).read_bytes():
                # Same file name in the new version folder (written, not linked),
                # so references such as {ev:ID}/stdout.txt stay valid.
                new[it.file] = data
                what.append("text")
        if not what:
            return prev
        return self._write_version(target, evidence_id, source="edit", actor=actor,
                                   summary=f"edited item {index + 1} ({', '.join(what)})",
                                   items=items, prev=prev, new_files=new)

    def remove_item(self, target: tmod.Target, evidence_id: str, index: int, actor: str) -> Version:
        prev, items = self._base(target, evidence_id)
        if not prev or not 0 <= index < len(items):
            raise EvidenceError("no such item")
        gone = items.pop(index)
        return self._write_version(target, evidence_id, source="edit", actor=actor,
                                   summary=f"removed item {index + 1} ({gone.type} {gone.caption or gone.name})",
                                   items=items, prev=prev, new_files={})
