"""governance-audit: verify, export, checkpoint and migrate the governance audit trail.

    governance-audit verify [--db PATH] [--checkpoint FILE]... [--export FILE] [--json]
    governance-audit export (--session ID | --build ID) [--format jsonl|md] [--out FILE]
                            [--payloads FILE] [--no-checkpoint] [--db PATH]
    governance-audit checkpoint [--db PATH] [--out FILE]
    governance-audit migrate [--db PATH]
    governance-audit init-token [--replace]

verify   walks the whole hash chain and every checkpoint and names the first broken link.
         --checkpoint adds checkpoint lines kept outside the database (the anchors that
         catch a full rewrite); --export checks a JSONL export offline instead of a DB.
         Exit 0 intact, 1 broken, 2 usage or unreadable input.
export   writes one session's or one build's rows. jsonl is bp-chain v1: every row 1..n
         in order, rows of other sessions elided to {seq, prev_hash, hash, elided}, then
         the checkpoint lines, so the file verifies on its own (``verify --export``) and
         reads in bp-audit. md is a report for people. A checkpoint is written first
         unless --no-checkpoint. Exit 1 (file still written) when the chain is broken.
checkpoint  commits to the current chain (RFC 6962 root in a C2SP checkpoint note) and
         prints the line; --out also appends it to a file kept somewhere else.
migrate  brings an existing audit DB to bp-chain v1 in place. Safe to repeat.
init-token  sets up the write gate (GOVERNANCE_AUDIT_REQUIRE_TOKEN): creates
         <data dir>/audit.token (0600) if there is none and pins its SHA-256 in the
         database the hooks use. --replace makes a new key, for one that was lost or
         seen. Never prints the key. Run it yourself, in your own terminal.

The database is GOVERNANCE_AUDIT_DB, else <data dir>/audit.db (GOVERNANCE_DATA_DIR,
CLAUDE_PLUGIN_DATA, ...; see governance/lib/paths.py). Standard library only.
"""

from __future__ import annotations

import argparse
import html
import json
import os
import secrets
import sqlite3
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional

from governance.lib import audit_chain

EXIT_OK, EXIT_BROKEN, EXIT_USAGE = 0, 1, 2
MD_CLIP = 200


def default_db() -> Path:
    override = os.environ.get("GOVERNANCE_AUDIT_DB")
    if override:
        return Path(override)
    from governance.lib import paths
    return paths.data_dir() / "audit.db"


def _open(db: Path, readonly: bool) -> sqlite3.Connection:
    if not db.is_file():
        raise FileNotFoundError("no audit database at %s" % db)
    if readonly:
        try:
            conn = sqlite3.connect("file:%s?mode=ro" % db.as_posix(), uri=True, timeout=10)
            conn.execute("SELECT 1 FROM sqlite_master LIMIT 1")
            return conn
        except sqlite3.Error:
            pass  # a WAL database needs its -shm; fall back to a normal open (still no writes)
    old = os.umask(0o077)
    try:
        return sqlite3.connect(str(db), timeout=10)
    finally:
        os.umask(old)


def _read_checkpoint_file(path: Path) -> List[Dict[str, Any]]:
    out = []
    for n, line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
        if not line.strip():
            continue
        obj = json.loads(line)
        if not isinstance(obj, dict) or obj.get("kind") != "chain":
            raise ValueError("%s line %d is not a checkpoint line" % (path, n))
        out.append(obj)
    return out


def _print_verify(result: Dict[str, Any], db: Path) -> None:
    status = "OK" if result["ok"] else "BROKEN"
    print("governance audit chain %s: %s" % (status, db))
    print("  rows: %d   head: %s" % (result["size"], result["head"]))
    print("  checkpoints: %d   anchored rows: %d   unanchored rows: %d"
          % (result["checkpoints"], result["anchored"], result["unanchored"]))
    fb = result.get("first_break")
    if fb:
        print("  FIRST BROKEN LINK: seq=%s id=%s event_id=%s" % (fb.get("seq"), fb.get("id"),
                                                               fb.get("event_id")))
        print("    %s" % fb.get("reason"))
    for w in result.get("warnings", []):
        print("  warning: %s" % w)


def cmd_verify(args) -> int:
    if args.export:
        try:
            with open(args.export, encoding="utf-8") as fh:
                res = audit_chain.verify_export(fh)
        except OSError as exc:
            print("governance-audit: %s" % exc, file=sys.stderr)
            return EXIT_USAGE
        if args.json:
            print(json.dumps(res, sort_keys=True))
        elif res["ok"]:
            print("export OK: %s (%d rows, %d with content, %d checkpoints, head %s)"
                  % (args.export, res["rows"], res["full_rows"], res["checkpoints"], res["head"]))
        else:
            print("export BROKEN: %s: %s" % (args.export, res["reason"]))
        return EXIT_OK if res["ok"] else EXIT_BROKEN
    db = Path(args.db) if args.db else default_db()
    extra: List[Dict[str, Any]] = []
    try:
        for f in args.checkpoint or []:
            extra.extend(_read_checkpoint_file(Path(f)))
        conn = _open(db, readonly=True)
    except (OSError, ValueError) as exc:
        print("governance-audit: %s" % exc, file=sys.stderr)
        return EXIT_USAGE
    try:
        result = audit_chain.verify(conn, extra)
    except sqlite3.Error as exc:
        print("governance-audit: cannot read %s: %s" % (db, exc), file=sys.stderr)
        return EXIT_USAGE
    finally:
        conn.close()
    if args.json:
        print(json.dumps(result, sort_keys=True))
    else:
        _print_verify(result, db)
    return EXIT_OK if result["ok"] else EXIT_BROKEN


def _ensure(db: Path) -> sqlite3.Connection:
    conn = _open(db, readonly=False)
    audit_chain.ensure_chain(conn)
    return conn


def cmd_migrate(args) -> int:
    db = Path(args.db) if args.db else default_db()
    try:
        conn = _open(db, readonly=False)
    except OSError as exc:
        print("governance-audit: %s" % exc, file=sys.stderr)
        return EXIT_USAGE
    try:
        report = audit_chain.ensure_chain(conn)
        size, head = audit_chain.head(conn)
    except (sqlite3.Error, audit_chain.ChainError) as exc:
        print("governance-audit: migrate failed: %s" % exc, file=sys.stderr)
        return EXIT_USAGE
    finally:
        conn.close()
    if report["migrated"]:
        print("migrated %s to bp-chain v1: %d existing row(s) hashed; head %s"
              % (db, report["legacy_rows"], head))
    else:
        print("%s is already on bp-chain v1 (%d rows); nothing to do" % (db, size))
    return EXIT_OK


def cmd_checkpoint(args) -> int:
    db = Path(args.db) if args.db else default_db()
    try:
        conn = _ensure(db)
    except (OSError, sqlite3.Error, audit_chain.ChainError) as exc:
        print("governance-audit: %s" % exc, file=sys.stderr)
        return EXIT_USAGE
    try:
        line = audit_chain.write_checkpoint(conn)
    finally:
        conn.close()
    text = audit_chain.jsonl_line(line)
    if args.out:
        with open(args.out, "a", encoding="utf-8") as fh:
            fh.write(text)
    sys.stdout.write(text)
    return EXIT_OK


def _md_escape(value: Any) -> str:
    s = "" if value is None else str(value)
    s = html.escape(s, quote=False)
    s = s.replace("|", "\\|").replace("\r", " ").replace("\n", " ").replace("`", "\\`")
    return s


def _clip(s: Optional[str], n: int = MD_CLIP) -> str:
    if not s:
        return ""
    return s if len(s) <= n else s[: n - 1] + "…"


def _render_md(scope: str, value: str, db: Path, result: Dict[str, Any],
               rows: List[Dict[str, Any]], payloads: Dict[str, str], cp_count: int) -> str:
    out = ["# Governance audit export: %s %s" % (scope, _md_escape(value)), ""]
    out.append("- Database: `%s`" % _md_escape(db))
    out.append("- Exported: %s" % audit_chain.utc_now())
    out.append("- Chain: **%s**, %d rows, head `%s`" % ("intact" if result["ok"] else "BROKEN",
                                                       result["size"], result["head"]))
    out.append("- Checkpoints: %d (rows anchored: %d, unanchored: %d)"
               % (cp_count, result["anchored"], result["unanchored"]))
    if result.get("first_break"):
        fb = result["first_break"]
        out.append("- **First broken link:** seq %s: %s" % (fb.get("seq"), _md_escape(fb.get("reason"))))
    for w in result.get("warnings", []):
        out.append("- Warning: %s" % _md_escape(w))
    out.append("- Rows in this %s: %d" % (scope, len(rows)))
    out.append("")
    out.append("| seq | time (UTC) | kind | type | tool | tool_use_id | outcome | content / detail |")
    out.append("|---:|---|---|---|---|---|---|---|")
    for rec in rows:
        attrs = rec.get("attrs") or {}
        text = payloads.get(attrs.get("payload_sha256") or "")
        if text is None:
            text = attrs.get("detail") or ""
        out.append("| %s | %s | %s | %s | %s | %s | %s | %s |" % (
            rec["seq"], _md_escape(rec.get("ts")), _md_escape(rec.get("kind")),
            _md_escape(rec.get("type")), _md_escape(attrs.get("tool_name")),
            _md_escape(rec.get("tool_use_id")), _md_escape(rec.get("outcome")),
            _md_escape(_clip(text))))
    out.append("")
    out.append("Verify the JSONL export of the same scope offline with "
               "`governance-audit verify --export FILE`.")
    return "\n".join(out) + "\n"


def cmd_export(args) -> int:
    db = Path(args.db) if args.db else default_db()
    if bool(args.session) == bool(args.build):
        print("governance-audit: export needs exactly one of --session or --build",
              file=sys.stderr)
        return EXIT_USAGE
    scope, value = ("session", args.session) if args.session else ("build", args.build)
    match = {"audit_session_id": value} if args.session else {"build_id": value}
    try:
        conn = _open(db, readonly=args.no_checkpoint)
        if not args.no_checkpoint:
            audit_chain.ensure_chain(conn)
            audit_chain.write_checkpoint(conn)
    except (OSError, sqlite3.Error, audit_chain.ChainError) as exc:
        print("governance-audit: %s" % exc, file=sys.stderr)
        return EXIT_USAGE
    try:
        result = audit_chain.verify(conn)
        if not audit_chain.is_chained(conn):
            print("governance-audit: %s has no hash chain yet (run: governance-audit migrate)"
                  % db, file=sys.stderr)
            return EXIT_USAGE
        lines: List[str] = []
        matched: List[Dict[str, Any]] = []
        payloads: Dict[str, str] = {}
        for rec, hit, _raw in audit_chain.chain_records(conn, match):
            if hit:
                matched.append(rec)
                sha = rec["attrs"].get("payload_sha256")
                if sha and sha not in payloads:
                    text = audit_chain.payload_for(conn, sha)
                    if text is not None:
                        payloads[sha] = text
                lines.append(audit_chain.jsonl_line(rec))
            else:
                lines.append(audit_chain.jsonl_line(audit_chain.elided(rec)))
        cps = audit_chain.checkpoints(conn)
        for cp in cps:
            lines.append(audit_chain.jsonl_line(cp))
    finally:
        conn.close()

    if args.format == "md":
        body = _render_md(scope, value, db, result, matched, payloads, len(cps))
    else:
        body = "".join(lines)
    if args.out:
        Path(args.out).parent.mkdir(parents=True, exist_ok=True)
        with open(args.out, "w", encoding="utf-8") as fh:
            fh.write(body)
    else:
        sys.stdout.write(body)
    if args.payloads:
        with open(args.payloads, "w", encoding="utf-8") as fh:
            for sha in sorted(payloads):
                fh.write(audit_chain.jsonl_line({"sha256": sha, "content": payloads[sha]}))
    print("exported %d row(s) of %s %s (%d in the chain, %d checkpoint(s))%s"
          % (len(matched), scope, value, result["size"], len(cps),
             (" to %s" % args.out) if args.out else ""), file=sys.stderr)
    if not matched:
        print("governance-audit: no rows matched %s %s" % (scope, value), file=sys.stderr)
    if not result["ok"]:
        fb = result.get("first_break") or {}
        print("governance-audit: WARNING: the chain is broken at seq %s: %s"
              % (fb.get("seq"), fb.get("reason")), file=sys.stderr)
        return EXIT_BROKEN
    return EXIT_OK


def _write_new_key(path: Path, token: str) -> Path:
    """The token in a new file beside ``path``: random name, 0600, never an existing file or
    a link."""
    tmp = path.with_name(".%s.%s.new" % (path.name, secrets.token_hex(16)))
    fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        with os.fdopen(fd, "w") as fh:
            fh.write(token)
            fh.flush()
            os.fsync(fh.fileno())
    except BaseException:
        tmp.unlink()
        raise
    return tmp


def _pin_is(conn, token: str) -> bool:
    """Whether the store, as committed, has this token's pin."""
    try:
        if conn.in_transaction:
            conn.rollback()
        return audit_chain.writer_key_pin(conn) == audit_chain.writer_key_sha256(token)
    except sqlite3.Error:
        return False


def _set_up_key(conn, path: Path, db: Path, replace: bool) -> str:
    """Make file and pin match, both under the store's write lock, so that set-ups run one
    after the other. On an error the old file is put back and the old pin still counts.
    Returns what to say about the file."""
    from governance.lib.audit_bus import read_service_token
    token, tmp, old, moved = None, None, None, False
    try:
        with audit_chain.write_tx(conn):
            pin = audit_chain.writer_key_pin(conn)
            if not replace:
                try:
                    have = read_service_token(path)
                except FileNotFoundError:
                    have = None
                except (OSError, ValueError) as exc:
                    raise ValueError("%s cannot be used: %s" % (path, exc))
                if pin is not None:
                    if have is None or audit_chain.writer_key_sha256(have) != pin:
                        raise ValueError(
                            "%s is missing or does not hold the key pinned in %s; restore it, "
                            "or make a new one with --replace" % (path, db))
                    return ""
                if have is not None:
                    audit_chain.pin_writer_key(conn, have)
                    return ("The key file was already there and is now pinned. If neither you "
                            "nor a service of yours made it, run init-token --replace.")
            if path.is_dir() and not path.is_symlink():
                raise ValueError("%s is a directory" % path)
            token = secrets.token_hex(32)
            tmp = _write_new_key(path, token)
            audit_chain.pin_writer_key(conn, token)
            if os.path.lexists(str(path)):
                old = path.with_name(".%s.%s.old" % (path.name, secrets.token_hex(16)))
                os.rename(str(path), str(old))
            moved = True
            os.replace(str(tmp), str(path))
            tmp = None
    except BaseException:
        # A COMMIT that reported an error may still have been made: the store says.
        if moved and not _pin_is(conn, token):
            if old is not None:
                keep, old = old, None   # never removed below, also when this fails
                os.replace(str(keep), str(path))
            elif tmp is None:
                path.unlink()
        raise
    finally:
        for left in (tmp, old):
            if left is not None:
                left.unlink()
    return ""


def cmd_init_token(args) -> int:
    from governance.lib import paths
    from governance.lib.audit_bus import TOKEN_FILE, AuditBus
    try:
        path = paths.ensure_data_dir() / TOKEN_FILE
        db = paths.audit_db_path()
        # Creates the store when there is none. enforce_token without a key: no replay here.
        bus = AuditBus(db_path=db, buffer_path=paths.audit_buffer_path(), enforce_token=True)
        problem = bus._schema_error or bus.chain_error
        if problem:
            raise ValueError("the audit store cannot be used: %s" % problem)
        conn = _open(db, readonly=False)
        try:
            note = _set_up_key(conn, path, db, args.replace)
        finally:
            conn.close()
    except (OSError, ValueError, sqlite3.Error, audit_chain.ChainError) as exc:
        print("governance-audit: init-token failed: %s" % exc, file=sys.stderr)
        return EXIT_USAGE
    print("audit key ready: %s (its SHA-256 is pinned in %s)" % (path, db))
    if note:
        print(note)
    print("Set GOVERNANCE_AUDIT_REQUIRE_TOKEN=1 for the hooks, and restart services that "
          "were already running.")
    return EXIT_OK


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="governance-audit",
                                description="Verify and export the governance audit trail "
                                            "(bp-chain v1).")
    sub = p.add_subparsers(dest="cmd")
    v = sub.add_parser("verify", help="check the hash chain and checkpoints")
    v.add_argument("--db")
    v.add_argument("--checkpoint", action="append", metavar="FILE",
                   help="checkpoint lines kept outside the database (repeatable)")
    v.add_argument("--export", metavar="FILE", help="verify a JSONL export instead of a DB")
    v.add_argument("--json", action="store_true")
    v.set_defaults(func=cmd_verify)
    e = sub.add_parser("export", help="export one session or build")
    e.add_argument("--session")
    e.add_argument("--build")
    e.add_argument("--format", choices=("jsonl", "md"), default="jsonl")
    e.add_argument("--out")
    e.add_argument("--payloads", metavar="FILE",
                   help="also write the matching rows' stored content (JSONL: sha256, content)")
    e.add_argument("--no-checkpoint", action="store_true",
                   help="do not write a checkpoint first (opens the DB read-only)")
    e.add_argument("--db")
    e.set_defaults(func=cmd_export)
    c = sub.add_parser("checkpoint", help="checkpoint the chain now")
    c.add_argument("--db")
    c.add_argument("--out", help="also append the checkpoint line to this file")
    c.set_defaults(func=cmd_checkpoint)
    m = sub.add_parser("migrate", help="bring an audit DB to bp-chain v1 in place")
    m.add_argument("--db")
    m.set_defaults(func=cmd_migrate)
    t = sub.add_parser("init-token", help="create and pin the audit write gate's key")
    t.add_argument("--replace", action="store_true", help="make and pin a new key")
    t.set_defaults(func=cmd_init_token)
    return p


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if not getattr(args, "func", None):
        parser.print_help(sys.stderr)
        return EXIT_USAGE
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
