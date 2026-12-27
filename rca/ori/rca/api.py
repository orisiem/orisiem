"""API HTTP stdlib do painel de RCA (sem dependências externas)."""
from __future__ import annotations

import argparse
import json
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse

from .actions import ActionGate
from .store import CaseStore

UI_FILE = Path(__file__).parent / "ui" / "rca_panel.html"


class RCAServer(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, addr, store: CaseStore, token: str | None = None, ui_file: Path = UI_FILE):
        self.store = store
        self.gate = ActionGate(store)
        self.token = token
        self.ui_file = Path(ui_file)
        super().__init__(addr, RCAHandler)


class RCAHandler(BaseHTTPRequestHandler):
    server_version = "ORI-RCA/1.0"

    def log_message(self, fmt, *args):  # silencia log padrão
        return

    # -- helpers ---------------------------------------------------------
    def _json(self, code: int, payload: dict) -> None:
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def _authorized(self) -> bool:
        token = self.server.token
        return True if not token else self.headers.get("X-ORI-Token", "") == token

    def _body(self) -> dict:
        length = int(self.headers.get("Content-Length") or 0)
        if not length:
            return {}
        try:
            return json.loads(self.rfile.read(length).decode("utf-8") or "{}")
        except json.JSONDecodeError:
            return {}

    # -- rotas -----------------------------------------------------------
    def do_GET(self) -> None:
        path = urlparse(self.path).path
        if path in ("/", "/panel"):
            html = self.server.ui_file.read_text(encoding="utf-8").encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(html)))
            self.end_headers()
            self.wfile.write(html)
            return

        if not self._authorized():
            return self._json(401, {"error": "token ausente ou inválido"})

        parts = [p for p in path.split("/") if p]
        if parts == ["api", "rca", "cases"]:
            return self._json(200, {"cases": self.server.store.list_cases()})

        if len(parts) >= 4 and parts[:3] == ["api", "rca", "case"]:
            case_id = parts[3]
            if len(parts) == 4:
                rca = self.server.store.load_rca(case_id)
                if rca is None:
                    return self._json(404, {"error": "caso sem RCA registrado"})
                rca["actions"] = self.server.store.load_actions(case_id)
                return self._json(200, rca)
            if len(parts) == 5 and parts[4] == "audit":
                return self._json(200, {
                    "entries": self.server.store.read_audit(case_id),
                    "verified": self.server.store.verify_audit(case_id),
                })
        return self._json(404, {"error": "rota não encontrada"})

    def do_POST(self) -> None:
        if not self._authorized():
            return self._json(401, {"error": "token ausente ou inválido"})

        parts = [p for p in urlparse(self.path).path.split("/") if p]
        # /api/rca/case/<id>/actions/<pid>/<verbo>
        if len(parts) == 7 and parts[:3] == ["api", "rca", "case"] and parts[4] == "actions":
            case_id, pid, verb = parts[3], parts[5], parts[6]
            body = self._body()
            gate = self.server.gate
            try:
                if verb == "approve":
                    return self._json(200, gate.approve(case_id, pid, body.get("approver", ""), body.get("note", "")))
                if verb == "reject":
                    return self._json(200, gate.reject(case_id, pid, body.get("approver", ""), body.get("note", "")))
                if verb == "execute":
                    return self._json(200, gate.execute(
                        case_id, pid, body.get("approver", "analista"),
                        dry_run=bool(body.get("dry_run", True))))
            except PermissionError as exc:
                return self._json(403, {"error": str(exc)})
            except (KeyError, ValueError) as exc:
                return self._json(409, {"error": str(exc)})
        return self._json(404, {"error": "rota não encontrada"})


def main(argv=None) -> None:
    parser = argparse.ArgumentParser(description="ORI SIEM · API do painel de RCA")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8787)
    parser.add_argument("--data", default=os.environ.get("ORI_RCA_DATA_DIR", ".ori_rca"))
    args = parser.parse_args(argv)

    store = CaseStore(args.data)
    token = os.environ.get("ORI_RCA_TOKEN") or None
    server = RCAServer((args.host, args.port), store, token)
    print(f"ORI RCA ouvindo em http://{args.host}:{args.port}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        server.shutdown()


if __name__ == "__main__":
    main()
