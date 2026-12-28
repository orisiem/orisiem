"""grc/db.py — conexão, transações por savepoint, bootstrap de tenant e utilidades de data."""
import datetime
import sqlite3
import uuid
from contextlib import contextmanager
from pathlib import Path

from .errors import NotFound, ValidationError

SCHEMA_FILE = Path(__file__).with_name("schema.sql")
_TX_DEPTH = {}


def utc_now():
    return datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0).isoformat()


def new_id(prefix):
    return "{}_{}".format(prefix, uuid.uuid4().hex[:12])


def to_date(value):
    """Normaliza date, datetime, string ISO (AAAA-MM-DD...) ou None para datetime.date."""
    if value is None:
        return datetime.date.today()
    if isinstance(value, datetime.datetime):
        return value.date()
    if isinstance(value, datetime.date):
        return value
    if isinstance(value, str):
        text = value.strip()
        if not text:
            return datetime.date.today()
        try:
            return datetime.date.fromisoformat(text[:10])
        except ValueError:
            raise ValidationError("Data inválida '{}': use o formato AAAA-MM-DD.".format(value))
    raise ValidationError("Tipo de data não suportado: {}.".format(type(value).__name__))


def iso_date(value):
    """Sempre devolve string AAAA-MM-DD, aceitando date, datetime, string ou None."""
    return to_date(value).isoformat()


def connect(db_path=":memory:"):
    if db_path != ":memory:":
        Path(db_path).expanduser().resolve().parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(db_path, isolation_level=None, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


def init_db(conn):
    conn.executescript(SCHEMA_FILE.read_text(encoding="utf-8"))
    return conn


@contextmanager
def tx(conn):
    """Transação reentrante por savepoint (compatível com chamadas aninhadas)."""
    key = id(conn)
    depth = _TX_DEPTH.get(key, 0)
    name = "sp_{}".format(depth)
    conn.execute("SAVEPOINT " + name)
    _TX_DEPTH[key] = depth + 1
    try:
        yield conn
    except Exception:
        conn.execute("ROLLBACK TO " + name)
        conn.execute("RELEASE " + name)
        raise
    else:
        conn.execute("RELEASE " + name)
    finally:
        _TX_DEPTH[key] = depth


def create_tenant(conn, tenant_id, name):
    with tx(conn):
        conn.execute("INSERT INTO tenants (id, name, created_at) VALUES (?,?,?)",
                     (tenant_id, name, utc_now()))
    return tenant_id


def require_tenant(conn, tenant_id):
    row = conn.execute("SELECT id FROM tenants WHERE id=?", (tenant_id,)).fetchone()
    if not row:
        raise NotFound("Tenant '{}' não existe.".format(tenant_id))
    return tenant_id