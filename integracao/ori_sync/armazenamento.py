"""Camada de persistencia SQLite: conexao, transacoes aninhadas e esquema."""
import contextlib
import datetime
import sqlite3


def agora():
    return datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0).isoformat()


def agora_dt():
    return datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0)


def para_dt(texto):
    try:
        return datetime.datetime.fromisoformat(texto)
    except Exception:
        return None


ESQUEMA_SQL = """
CREATE TABLE IF NOT EXISTS auditoria (
  seq INTEGER PRIMARY KEY AUTOINCREMENT,
  ts TEXT NOT NULL,
  tenant_id TEXT,
  ator TEXT,
  acao TEXT NOT NULL,
  alvo TEXT,
  resultado TEXT NOT NULL,
  detalhe TEXT,
  hash_anterior TEXT NOT NULL,
  hash TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS outbox (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  tenant_id TEXT NOT NULL,
  topico TEXT NOT NULL,
  chave_dedup TEXT NOT NULL,
  esquema TEXT NOT NULL,
  esquema_versao INTEGER NOT NULL,
  payload TEXT NOT NULL,
  modulo_origem TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'pendente',
  tentativas INTEGER NOT NULL DEFAULT 0,
  criado_em TEXT NOT NULL,
  UNIQUE (tenant_id, topico, chave_dedup)
);
CREATE TABLE IF NOT EXISTS dedup (
  tenant_id TEXT NOT NULL,
  chave TEXT NOT NULL,
  primeira_em TEXT NOT NULL,
  PRIMARY KEY (tenant_id, chave)
);
CREATE TABLE IF NOT EXISTS dlq (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  tenant_id TEXT NOT NULL,
  outbox_id INTEGER NOT NULL,
  topico TEXT NOT NULL,
  payload TEXT NOT NULL,
  motivo TEXT,
  tentativas INTEGER NOT NULL,
  criado_em TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS quarentena (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  tenant_id TEXT,
  esquema TEXT,
  motivo TEXT NOT NULL,
  payload TEXT,
  criado_em TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS registros (
  tenant_id TEXT NOT NULL,
  objeto TEXT NOT NULL,
  objeto_id TEXT NOT NULL,
  versao INTEGER NOT NULL,
  vetor TEXT NOT NULL,
  modulo_origem TEXT NOT NULL,
  relogio INTEGER NOT NULL,
  payload TEXT NOT NULL,
  atualizado_em TEXT NOT NULL,
  PRIMARY KEY (tenant_id, objeto, objeto_id)
);
CREATE TABLE IF NOT EXISTS conflitos (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  tenant_id TEXT NOT NULL,
  objeto TEXT NOT NULL,
  objeto_id TEXT NOT NULL,
  vencedor_modulo TEXT,
  vencedor_relogio INTEGER,
  perdedor_modulo TEXT,
  perdedor_relogio INTEGER,
  decidido_em TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS relogio_logico (
  tenant_id TEXT PRIMARY KEY,
  valor INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS entidades (
  tenant_id TEXT NOT NULL,
  tipo TEXT NOT NULL,
  entidade_id TEXT NOT NULL,
  nome TEXT NOT NULL,
  atributos TEXT NOT NULL,
  risco REAL NOT NULL DEFAULT 0,
  versao INTEGER NOT NULL DEFAULT 1,
  atualizado_em TEXT NOT NULL,
  PRIMARY KEY (tenant_id, tipo, entidade_id)
);
CREATE TABLE IF NOT EXISTS relacoes (
  tenant_id TEXT NOT NULL,
  origem_tipo TEXT NOT NULL,
  origem_id TEXT NOT NULL,
  destino_tipo TEXT NOT NULL,
  destino_id TEXT NOT NULL,
  relacao TEXT NOT NULL,
  criado_em TEXT NOT NULL,
  PRIMARY KEY (tenant_id, origem_tipo, origem_id, destino_tipo, destino_id, relacao)
);
CREATE TABLE IF NOT EXISTS cursores (
  tenant_id TEXT NOT NULL,
  modulo TEXT NOT NULL,
  topico TEXT NOT NULL,
  ultimo_id INTEGER NOT NULL DEFAULT 0,
  atualizado_em TEXT NOT NULL,
  PRIMARY KEY (tenant_id, modulo, topico)
);
CREATE TABLE IF NOT EXISTS cache (
  tenant_id TEXT NOT NULL,
  chave TEXT NOT NULL,
  valor TEXT NOT NULL,
  criado_em TEXT NOT NULL,
  PRIMARY KEY (tenant_id, chave)
);
"""


class Banco:
    """Conexao SQLite com transacoes explicitas e savepoints aninhados."""

    def __init__(self, caminho=":memory:"):
        self.caminho = caminho
        self.con = sqlite3.connect(caminho, isolation_level=None)
        self.con.row_factory = sqlite3.Row
        self.con.execute("PRAGMA journal_mode=WAL")
        self.con.execute("PRAGMA foreign_keys=ON")
        self._profundidade = 0
        self.criar_esquema()

    def criar_esquema(self):
        self.con.executescript(ESQUEMA_SQL)

    @contextlib.contextmanager
    def transacao(self):
        if self._profundidade:
            self._profundidade += 1
            nome = f"sp_{self._profundidade}"
            self.con.execute(f"SAVEPOINT {nome}")
            try:
                yield self
            except BaseException:
                self.con.execute(f"ROLLBACK TO {nome}")
                self.con.execute(f"RELEASE {nome}")
                raise
            else:
                self.con.execute(f"RELEASE {nome}")
            finally:
                self._profundidade -= 1
        else:
            self.con.execute("BEGIN IMMEDIATE")
            self._profundidade = 1
            try:
                yield self
            except BaseException:
                self.con.execute("ROLLBACK")
                raise
            else:
                self.con.execute("COMMIT")
            finally:
                self._profundidade = 0

    def executar(self, sql, params=()):
        return self.con.execute(sql, params)

    def consultar(self, sql, params=()):
        return [dict(linha) for linha in self.con.execute(sql, params).fetchall()]

    def um(self, sql, params=()):
        linha = self.con.execute(sql, params).fetchone()
        return dict(linha) if linha else None