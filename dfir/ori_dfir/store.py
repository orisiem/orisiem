# ori_dfir/store.py
"""Persistencia do ORI DFIR em SQLite: casos, vinculos, evidencias, custodia, eventos, achados, relatorios."""
from __future__ import annotations

import hashlib
import json
import sqlite3
from pathlib import Path

from .errors import IntegrityError, NotFound, PermissionDenied, ValidationError
from .rbac import role_allows
from .timeutil import utc_now

SCHEMA = """
CREATE TABLE IF NOT EXISTS cases (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  tenant_id TEXT NOT NULL,
  code TEXT NOT NULL,
  title TEXT NOT NULL,
  description TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'open',
  legal_hold INTEGER NOT NULL DEFAULT 0,
  legal_hold_reason TEXT NOT NULL DEFAULT '',
  legal_hold_at_utc TEXT,
  created_at_utc TEXT NOT NULL,
  created_by TEXT NOT NULL,
  UNIQUE (tenant_id, code)
);
CREATE TABLE IF NOT EXISTS case_members (
  case_id INTEGER NOT NULL REFERENCES cases(id),
  user_name TEXT NOT NULL,
  role TEXT NOT NULL,
  added_at_utc TEXT NOT NULL,
  added_by TEXT NOT NULL,
  PRIMARY KEY (case_id, user_name)
);
CREATE TABLE IF NOT EXISTS evidence (
  id TEXT PRIMARY KEY,
  case_id INTEGER NOT NULL REFERENCES cases(id),
  label TEXT NOT NULL,
  source_type TEXT NOT NULL,
  origin TEXT NOT NULL,
  collector TEXT NOT NULL,
  collected_at_utc TEXT NOT NULL,
  size_bytes INTEGER NOT NULL,
  sha256 TEXT NOT NULL,
  storage_path TEXT NOT NULL,
  is_working_copy INTEGER NOT NULL DEFAULT 0,
  parent_evidence_id TEXT,
  notes TEXT NOT NULL DEFAULT '',
  registered_at_utc TEXT NOT NULL,
  registered_by TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS custody (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  evidence_id TEXT NOT NULL REFERENCES evidence(id),
  seq INTEGER NOT NULL,
  action TEXT NOT NULL,
  actor TEXT NOT NULL,
  at_utc TEXT NOT NULL,
  reason TEXT NOT NULL DEFAULT '',
  location TEXT NOT NULL DEFAULT '',
  note TEXT NOT NULL DEFAULT '',
  hash_observed TEXT NOT NULL DEFAULT '',
  prev_hash TEXT NOT NULL,
  entry_hash TEXT NOT NULL,
  UNIQUE (evidence_id, seq)
);
CREATE TABLE IF NOT EXISTS artifacts (
  id TEXT PRIMARY KEY,
  case_id INTEGER NOT NULL,
  evidence_id TEXT NOT NULL,
  parser TEXT NOT NULL,
  source_name TEXT NOT NULL,
  lines_processed INTEGER NOT NULL DEFAULT 0,
  event_count INTEGER NOT NULL DEFAULT 0,
  duplicate_count INTEGER NOT NULL DEFAULT 0,
  error_count INTEGER NOT NULL DEFAULT 0,
  meta_json TEXT NOT NULL DEFAULT '{}',
  parsed_at_utc TEXT NOT NULL,
  parsed_by TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS events (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  case_id INTEGER NOT NULL,
  evidence_id TEXT NOT NULL,
  artifact_id TEXT NOT NULL,
  timestamp_utc TEXT NOT NULL,
  timestamp_raw TEXT NOT NULL,
  tz_offset_minutes INTEGER NOT NULL,
  source_type TEXT NOT NULL,
  entity TEXT NOT NULL DEFAULT '',
  action TEXT NOT NULL DEFAULT '',
  description TEXT NOT NULL DEFAULT '',
  raw_ref TEXT NOT NULL DEFAULT '',
  dedupe_key TEXT NOT NULL,
  UNIQUE (case_id, dedupe_key)
);
CREATE INDEX IF NOT EXISTS idx_events_case_ts ON events(case_id, timestamp_utc);
CREATE TABLE IF NOT EXISTS iocs (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  case_id INTEGER NOT NULL,
  evidence_id TEXT NOT NULL,
  event_id INTEGER,
  ioc_type TEXT NOT NULL,
  value TEXT NOT NULL,
  first_seen_utc TEXT NOT NULL DEFAULT '',
  context TEXT NOT NULL DEFAULT '',
  confidence TEXT NOT NULL DEFAULT 'medium',
  exported_at_utc TEXT,
  UNIQUE (case_id, ioc_type, value)
);
CREATE TABLE IF NOT EXISTS findings (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  case_id INTEGER NOT NULL,
  title TEXT NOT NULL,
  severity TEXT NOT NULL,
  description TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'draft',
  created_by TEXT NOT NULL,
  created_at_utc TEXT NOT NULL,
  reviewed_by TEXT,
  reviewed_at_utc TEXT
);
CREATE TABLE IF NOT EXISTS finding_citations (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  finding_id INTEGER NOT NULL REFERENCES findings(id),
  evidence_id TEXT NOT NULL,
  artifact_id TEXT NOT NULL DEFAULT '',
  event_id INTEGER,
  timestamp_utc TEXT NOT NULL DEFAULT '',
  note TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS annotations (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  case_id INTEGER NOT NULL,
  evidence_id TEXT NOT NULL DEFAULT '',
  event_id INTEGER,
  author TEXT NOT NULL,
  at_utc TEXT NOT NULL,
  text NOT NULL
);
CREATE TABLE IF NOT EXISTS acquisition_plans (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  case_id INTEGER NOT NULL,
  source_type TEXT NOT NULL,
  method TEXT NOT NULL,
  checklist_json TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'open',
  created_by TEXT NOT NULL,
  created_at_utc TEXT NOT NULL,
  updated_at_utc TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS audit_log (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  tenant_id TEXT NOT NULL,
  case_id INTEGER,
  actor TEXT NOT NULL,
  action TEXT NOT NULL,
  object_type TEXT NOT NULL,
  object_id TEXT NOT NULL DEFAULT '',
  at_utc TEXT NOT NULL,
  detail_json TEXT NOT NULL DEFAULT '{}',
  prev_hash TEXT NOT NULL,
  entry_hash TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS reports (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  case_id INTEGER NOT NULL,
  version INTEGER NOT NULL,
  status TEXT NOT NULL,
  html TEXT NOT NULL,
  content_sha256 TEXT NOT NULL,
  generated_by TEXT NOT NULL,
  generated_at_utc TEXT NOT NULL,
  approved_by TEXT,
  approved_at_utc TEXT,
  issued_at_utc TEXT,
  notes TEXT NOT NULL DEFAULT '',
  UNIQUE (case_id, version)
);
CREATE TRIGGER IF NOT EXISTS custody_no_update BEFORE UPDATE ON custody
BEGIN SELECT RAISE(ABORT, 'custodia e append-only: UPDATE proibido'); END;
CREATE TRIGGER IF NOT EXISTS custody_no_delete BEFORE DELETE ON custody
BEGIN SELECT RAISE(ABORT, 'custodia e append-only: DELETE proibido'); END;
CREATE TRIGGER IF NOT EXISTS audit_no_update BEFORE UPDATE ON audit_log
BEGIN SELECT RAISE(ABORT, 'auditoria e append-only: UPDATE proibido'); END;
CREATE TRIGGER IF NOT EXISTS audit_no_delete BEFORE DELETE ON audit_log
BEGIN SELECT RAISE(ABORT, 'auditoria e append-only: DELETE proibido'); END;
"""


def _sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


class Store:
    """Repositorio unico do modulo. Uma instancia = um arquivo SQLite."""

    def __init__(self, db_path: str | Path):
        self.db_path = str(db_path)
        self.conn = sqlite3.connect(self.db_path)
        self.conn.row_factory = sqlite3.Row
        self.conn.execute("PRAGMA foreign_keys = ON")
        self.conn.executescript(SCHEMA)

    # ------------------------- infraestrutura -------------------------
    def close(self):
        self.conn.close()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()

    def authorize(self, case_id: int, actor: str, permission: str) -> str:
        row = self.conn.execute(
            "SELECT role FROM case_members WHERE case_id=? AND user_name=?", (case_id, actor)
        ).fetchone()
        if row is None:
            raise PermissionDenied(f"usuario '{actor}' nao possui vinculo com o caso {case_id}")
        if not role_allows(row["role"], permission):
            raise PermissionDenied(f"papel '{row['role']}' nao permite a acao '{permission}'")
        return row["role"]

    # ------------------------- auditoria encadeada -------------------------
    def record_audit(self, tenant_id, case_id, actor, action, object_type, object_id="", detail=None):
        last = self.conn.execute("SELECT entry_hash FROM audit_log ORDER BY id DESC LIMIT 1").fetchone()
        prev = last["entry_hash"] if last else "GENESIS"
        at = utc_now()
        detail_json = json.dumps(detail or {}, ensure_ascii=False, sort_keys=True)
        payload = "|".join([
            str(tenant_id), str(case_id or ""), str(actor), str(action), str(object_type),
            str(object_id), at, detail_json,
        ])
        entry_hash = _sha256_text(prev + "|" + payload)
        cur = self.conn.execute(
            "INSERT INTO audit_log(tenant_id, case_id, actor, action, object_type, object_id,"
            " at_utc, detail_json, prev_hash, entry_hash) VALUES (?,?,?,?,?,?,?,?,?,?)",
            (tenant_id, case_id, actor, action, object_type, str(object_id), at, detail_json, prev, entry_hash),
        )
        self.conn.commit()
        return cur.lastrowid

    def verify_audit_chain(self) -> tuple[bool, int | None]:
        prev = "GENESIS"
        rows = self.conn.execute("SELECT * FROM audit_log ORDER BY id").fetchall()
        for r in rows:
            payload = "|".join([
                str(r["tenant_id"]), str(r["case_id"] or ""), str(r["actor"]), str(r["action"]),
                str(r["object_type"]), str(r["object_id"]), r["at_utc"], r["detail_json"],
            ])
            expected = _sha256_text(prev + "|" + payload)
            if expected != r["entry_hash"]:
                return False, r["id"]
            prev = r["entry_hash"]
        return True, None

    # ------------------------- casos e vinculos -------------------------
    def create_case(self, tenant_id, code, title, description, created_by):
        at = utc_now()
        try:
            cur = self.conn.execute(
                "INSERT INTO cases(tenant_id, code, title, description, created_at_utc, created_by)"
                " VALUES (?,?,?,?,?,?)",
                (tenant_id, code, title, description or "", at, created_by),
            )
        except sqlite3.IntegrityError as exc:
            raise ValidationError(f"codigo de caso ja existente no tenant: {code}") from exc
        case_id = cur.lastrowid
        self.conn.execute(
            "INSERT INTO case_members(case_id, user_name, role, added_at_utc, added_by) VALUES (?,?,?,?,?)",
            (case_id, created_by, "lead_examiner", at, created_by),
        )
        self.conn.commit()
        self.record_audit(tenant_id, case_id, created_by, "case.create", "case", case_id, {"code": code})
        return self.get_case(tenant_id, case_id)

    def get_case(self, tenant_id, case_id) -> dict:
        row = self.conn.execute(
            "SELECT * FROM cases WHERE id=? AND tenant_id=?", (case_id, tenant_id)
        ).fetchone()
        if row is None:
            raise NotFound(f"caso {case_id} nao encontrado no tenant {tenant_id}")
        return dict(row)

    def find_case(self, tenant_id, ref) -> dict:
        ref = str(ref)
        if ref.isdigit():
            return self.get_case(tenant_id, int(ref))
        row = self.conn.execute(
            "SELECT id FROM cases WHERE tenant_id=? AND code=?", (tenant_id, ref)
        ).fetchone()
        if row is None:
            raise NotFound(f"caso '{ref}' nao encontrado no tenant {tenant_id}")
        return self.get_case(tenant_id, row["id"])

    def add_member(self, tenant_id, case_id, actor, user_name, role):
        self.authorize(case_id, actor, "case.member_add")
        case = self.get_case(tenant_id, case_id)
        if role not in ("lead_examiner", "analyst", "reviewer", "readonly"):
            raise ValidationError(f"papel invalido: {role}")
        self.conn.execute(
            "INSERT INTO case_members(case_id, user_name, role, added_at_utc, added_by) VALUES (?,?,?,?,?)"
            " ON CONFLICT(case_id, user_name) DO UPDATE SET role=excluded.role, added_at_utc=excluded.added_at_utc,"
            " added_by=excluded.added_by",
            (case_id, user_name, role, utc_now(), actor),
        )
        self.conn.commit()
        self.record_audit(tenant_id, case_id, actor, "case.member_set", "member", user_name, {"role": role})
        return dict(self.conn.execute(
            "SELECT * FROM case_members WHERE case_id=? AND user_name=?", (case_id, user_name)
        ).fetchone())

    def members(self, case_id):
        rows = self.conn.execute(
            "SELECT * FROM case_members WHERE case_id=? ORDER BY user_name", (case_id,)
        ).fetchall()
        return [dict(r) for r in rows]

    def set_legal_hold(self, tenant_id, case_id, actor, active: bool, reason: str):
        self.authorize(case_id, actor, "case.legal_hold")
        self.get_case(tenant_id, case_id)
        at = utc_now()
        self.conn.execute(
            "UPDATE cases SET legal_hold=?, legal_hold_reason=?, legal_hold_at_utc=? WHERE id=?",
            (1 if active else 0, reason or "", at if active else None, case_id),
        )
        self.conn.commit()
        self.record_audit(
            tenant_id, case_id, actor,
            "case.legal_hold_set" if active else "case.legal_hold_released",
            "case", case_id, {"reason": reason or ""},
        )
        return self.get_case(tenant_id, case_id)

    # ------------------------- evidencias -------------------------
    def next_evidence_id(self, case_id) -> str:
        row = self.conn.execute("SELECT code FROM cases WHERE id=?", (case_id,)).fetchone()
        seq = self.conn.execute("SELECT COUNT(*) AS c FROM evidence WHERE case_id=?", (case_id,)).fetchone()["c"]
        return f"EV-{row['code']}-{seq + 1:04d}"

    def insert_evidence(self, **kw) -> dict:
        self.conn.execute(
            "INSERT INTO evidence(id, case_id, label, source_type, origin, collector, collected_at_utc,"
            " size_bytes, sha256, storage_path, is_working_copy, parent_evidence_id, notes,"
            " registered_at_utc, registered_by) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (
                kw["evidence_id"], kw["case_id"], kw["label"], kw["source_type"], kw["origin"],
                kw["collector"], kw["collected_at_utc"], kw["size_bytes"], kw["sha256"],
                kw["storage_path"], 1 if kw.get("is_working_copy") else 0,
                kw.get("parent_evidence_id"), kw.get("notes", ""), utc_now(), kw["actor"],
            ),
        )
        self.conn.commit()
        return self.get_evidence(kw["case_id"], kw["evidence_id"])

    def get_evidence(self, case_id, evidence_id) -> dict:
        row = self.conn.execute(
            "SELECT * FROM evidence WHERE case_id=? AND id=?", (case_id, evidence_id)
        ).fetchone()
        if row is None:
            raise NotFound(f"evidencia '{evidence_id}' nao encontrada no caso {case_id}")
        return dict(row)

    def list_evidence(self, case_id):
        rows = self.conn.execute(
            "SELECT * FROM evidence WHERE case_id=? ORDER BY id", (case_id,)
        ).fetchall()
        return [dict(r) for r in rows]

    # ------------------------- custodia encadeada -------------------------
    def append_custody(self, evidence_id, action, actor, reason="", location="", note="", hash_observed=""):
        last = self.conn.execute(
            "SELECT seq, entry_hash FROM custody WHERE evidence_id=? ORDER BY seq DESC LIMIT 1", (evidence_id,)
        ).fetchone()
        seq = last["seq"] + 1 if last else 1
        prev = last["entry_hash"] if last else "GENESIS"
        at = utc_now()
        payload = "|".join([
            str(evidence_id), str(seq), str(action), str(actor), at,
            str(reason or ""), str(location or ""), str(note or ""),
        ])
        entry_hash = _sha256_text(prev + "|" + payload)
        cur = self.conn.execute(
            "INSERT INTO custody(evidence_id, seq, action, actor, at_utc, reason, location, note,"
            " hash_observed, prev_hash, entry_hash) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
            (evidence_id, seq, action, actor, at, reason or "", location or "", note or "",
             hash_observed or "", prev, entry_hash),
        )
        self.conn.commit()
        return cur.lastrowid

    def custody_trail(self, evidence_id):
        rows = self.conn.execute(
            "SELECT * FROM custody WHERE evidence_id=? ORDER BY seq", (evidence_id,)
        ).fetchall()
        return [dict(r) for r in rows]

    def verify_custody_chain(self, evidence_id) -> tuple[bool, int | None]:
        prev = "GENESIS"
        for r in self.custody_trail(evidence_id):
            payload = "|".join([
                str(r["evidence_id"]), str(r["seq"]), r["action"], r["actor"], r["at_utc"],
                r["reason"] or "", r["location"] or "", r["note"] or "",
            ])
            expected = _sha256_text(prev + "|" + payload)
            if expected != r["entry_hash"]:
                return False, r["seq"]
            prev = r["entry_hash"]
        return True, None

    # ------------------------- artefatos e eventos -------------------------
    def next_artifact_id(self, case_id) -> str:
        seq = self.conn.execute(
            "SELECT COUNT(*) AS c FROM artifacts WHERE case_id=?", (case_id,)
        ).fetchone()["c"]
        return f"ART-{seq + 1:04d}"

    def insert_artifact(self, **kw):
        self.conn.execute(
            "INSERT INTO artifacts(id, case_id, evidence_id, parser, source_name, lines_processed,"
            " event_count, duplicate_count, error_count, meta_json, parsed_at_utc, parsed_by)"
            " VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
            (
                kw["artifact_id"], kw["case_id"], kw["evidence_id"], kw["parser"], kw["source_name"],
                kw.get("lines_processed", 0), kw.get("event_count", 0), kw.get("duplicate_count", 0),
                kw.get("error_count", 0), json.dumps(kw.get("meta", {}), ensure_ascii=False),
                utc_now(), kw["actor"],
            ),
        )
        self.conn.commit()

    def insert_events(self, case_id, evidence_id, artifact_id, events, dedupe=True) -> tuple[int, int]:
        inserted = duplicated = 0
        for ev in events:
            core = "|".join([
                ev.timestamp_utc, ev.source_type, ev.entity or "", ev.action or "", ev.description or "",
            ])
            key = _sha256_text(core)
            if not dedupe:
                key = _sha256_text(f"{key}|{evidence_id}|{artifact_id}")
            cur = self.conn.execute(
                "INSERT OR IGNORE INTO events(case_id, evidence_id, artifact_id, timestamp_utc,"
                " timestamp_raw, tz_offset_minutes, source_type, entity, action, description,"
                " raw_ref, dedupe_key) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
                (
                    case_id, evidence_id, artifact_id, ev.timestamp_utc, ev.timestamp_raw,
                    ev.tz_offset_minutes, ev.source_type, ev.entity or "", ev.action or "",
                    ev.description or "", ev.raw_ref or "", key,
                ),
            )
            if cur.rowcount:
                inserted += 1
            else:
                duplicated += 1
        self.conn.commit()
        return inserted, duplicated

    def list_events(self, case_id, limit: int | None = None):
        sql = "SELECT * FROM events WHERE case_id=? ORDER BY timestamp_utc, id"
        params: list = [case_id]
        if limit:
            sql += " LIMIT ?"
            params.append(int(limit))
        return [dict(r) for r in self.conn.execute(sql, params).fetchall()]

    def get_event(self, case_id, event_id) -> dict:
        row = self.conn.execute(
            "SELECT * FROM events WHERE case_id=? AND id=?", (case_id, event_id)
        ).fetchone()
        if row is None:
            raise NotFound(f"evento {event_id} nao encontrado no caso {case_id}")
        return dict(row)

    # ------------------------- IOCs -------------------------
    def upsert_ioc(self, case_id, evidence_id, event_id, ioc_type, value, first_seen_utc="",
                   context="", confidence="medium") -> bool:
        cur = self.conn.execute(
            "INSERT OR IGNORE INTO iocs(case_id, evidence_id, event_id, ioc_type, value,"
            " first_seen_utc, context, confidence) VALUES (?,?,?,?,?,?,?,?)",
            (case_id, evidence_id, event_id, ioc_type, value, first_seen_utc or "", context or "", confidence),
        )
        self.conn.commit()
        return bool(cur.rowcount)

    def list_iocs(self, case_id):
        rows = self.conn.execute(
            "SELECT * FROM iocs WHERE case_id=? ORDER BY ioc_type, value", (case_id,)
        ).fetchall()
        return [dict(r) for r in rows]

    def mark_iocs_exported(self, case_id, at_utc):
        self.conn.execute("UPDATE iocs SET exported_at_utc=? WHERE case_id=?", (at_utc, case_id))
        self.conn.commit()

    # ------------------------- achados, citacoes, anotacoes -------------------------
    def insert_finding(self, case_id, title, severity, description, actor) -> int:
        cur = self.conn.execute(
            "INSERT INTO findings(case_id, title, severity, description, created_by, created_at_utc)"
            " VALUES (?,?,?,?,?,?)",
            (case_id, title, severity, description, actor, utc_now()),
        )
        self.conn.commit()
        return cur.lastrowid

    def insert_citation(self, finding_id, evidence_id, artifact_id="", event_id=None,
                        timestamp_utc="", note=""):
        self.conn.execute(
            "INSERT INTO finding_citations(finding_id, evidence_id, artifact_id, event_id, timestamp_utc, note)"
            " VALUES (?,?,?,?,?,?)",
            (finding_id, evidence_id, artifact_id or "", event_id, timestamp_utc or "", note or ""),
        )
        self.conn.commit()

    def get_finding(self, case_id, finding_id) -> dict:
        row = self.conn.execute(
            "SELECT * FROM findings WHERE case_id=? AND id=?", (case_id, finding_id)
        ).fetchone()
        if row is None:
            raise NotFound(f"achado {finding_id} nao encontrado no caso {case_id}")
        finding = dict(row)
        finding["citations"] = [dict(r) for r in self.conn.execute(
            "SELECT * FROM finding_citations WHERE finding_id=? ORDER BY id", (finding_id,)
        ).fetchall()]
        return finding

    def list_findings(self, case_id):
        rows = self.conn.execute(
            "SELECT id FROM findings WHERE case_id=? ORDER BY id", (case_id,)
        ).fetchall()
        return [self.get_finding(case_id, r["id"]) for r in rows]

    def set_finding_review(self, finding_id, decision, actor, at_utc):
        self.conn.execute(
            "UPDATE findings SET status=?, reviewed_by=?, reviewed_at_utc=? WHERE id=?",
            (decision, actor, at_utc, finding_id),
        )
        self.conn.commit()

    def insert_annotation(self, case_id, author, text, evidence_id="", event_id=None) -> int:
        cur = self.conn.execute(
            "INSERT INTO annotations(case_id, evidence_id, event_id, author, at_utc, text)"
            " VALUES (?,?,?,?,?,?)",
            (case_id, evidence_id or "", event_id, author, utc_now(), text),
        )
        self.conn.commit()
        return cur.lastrowid

    def list_annotations(self, case_id):
        rows = self.conn.execute(
            "SELECT * FROM annotations WHERE case_id=? ORDER BY id", (case_id,)
        ).fetchall()
        return [dict(r) for r in rows]

    # ------------------------- planos de aquisicao -------------------------
    def insert_plan(self, case_id, source_type, method, checklist, actor) -> int:
        at = utc_now()
        cur = self.conn.execute(
            "INSERT INTO acquisition_plans(case_id, source_type, method, checklist_json,"
            " created_by, created_at_utc, updated_at_utc) VALUES (?,?,?,?,?,?,?)",
            (case_id, source_type, method, json.dumps(checklist, ensure_ascii=False), actor, at, at),
        )
        self.conn.commit()
        return cur.lastrowid

    def get_plan(self, case_id, plan_id) -> dict:
        row = self.conn.execute(
            "SELECT * FROM acquisition_plans WHERE case_id=? AND id=?", (case_id, plan_id)
        ).fetchone()
        if row is None:
            raise NotFound(f"plano {plan_id} nao encontrado no caso {case_id}")
        plan = dict(row)
        plan["checklist"] = json.loads(plan["checklist_json"])
        return plan

    def list_plans(self, case_id):
        rows = self.conn.execute(
            "SELECT id FROM acquisition_plans WHERE case_id=? ORDER BY id", (case_id,)
        ).fetchall()
        return [self.get_plan(case_id, r["id"]) for r in rows]

    def update_plan(self, case_id, plan_id, checklist):
        status = "done" if checklist and all(i.get("done") for i in checklist) else "open"
        self.conn.execute(
            "UPDATE acquisition_plans SET checklist_json=?, status=?, updated_at_utc=? WHERE case_id=? AND id=?",
            (json.dumps(checklist, ensure_ascii=False), status, utc_now(), case_id, plan_id),
        )
        self.conn.commit()
        return self.get_plan(case_id, plan_id)

    # ------------------------- relatorios -------------------------
    def next_report_version(self, case_id) -> int:
        row = self.conn.execute(
            "SELECT COALESCE(MAX(version), 0) AS v FROM reports WHERE case_id=?", (case_id,)
        ).fetchone()
        return int(row["v"]) + 1

    def insert_report(self, case_id, version, html_doc, content_sha256, actor, notes="") -> int:
        cur = self.conn.execute(
            "INSERT INTO reports(case_id, version, status, html, content_sha256, generated_by,"
            " generated_at_utc, notes) VALUES (?,?,?,?,?,?,?,?)",
            (case_id, version, "draft", html_doc, content_sha256, actor, utc_now(), notes or ""),
        )
        self.conn.commit()
        return cur.lastrowid

    def get_report(self, case_id, report_id) -> dict:
        row = self.conn.execute(
            "SELECT * FROM reports WHERE case_id=? AND id=?", (case_id, report_id)
        ).fetchone()
        if row is None:
            raise NotFound(f"relatorio {report_id} nao encontrado no caso {case_id}")
        return dict(row)

    def list_reports(self, case_id):
        rows = self.conn.execute(
            "SELECT id, case_id, version, status, content_sha256, generated_by, generated_at_utc,"
            " approved_by, approved_at_utc, issued_at_utc, notes FROM reports WHERE case_id=?"
            " ORDER BY version", (case_id,)
        ).fetchall()
        return [dict(r) for r in rows]