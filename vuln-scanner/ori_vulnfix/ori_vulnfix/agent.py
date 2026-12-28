"""Contrato do adaptador de execucao (ORI AGENT) e agente falso para testes.

IMPORTANTE — este pacote NAO executa comandos reais e NAO duplica motor de
execucao. A implementacao de producao REUTILIZA o ORI AGENT / rotina de
atualizacao ja existente no ORI: o adaptador apenas traduz cada passo do
plano em uma chamada ao agente, que devolve o resultado.

Convencao de retorno dos metodos: dict com
  {"ok": bool, "exit_code": int, "output": str, ...}
Chaves extras por metodo:
  snapshot -> "snapshot_id"
  verificar_versao -> "versao"
  verificar_config -> "valor"

`FakeOriAgent` simula os alvos em memoria (sem socket, sem subprocesso) e e
usado nos testes e no dry-run.
"""
from __future__ import annotations

import copy


class AgentError(Exception):
    pass


class OriAgentAdapter:
    """Interface do adaptador de execucao.

    A implementacao real vive no ORI AGENT (integracao). Aqui ficam apenas
    as assinaturas e a documentacao do contrato.
    """

    name = "ori-agent-adapter"

    def bind_host(self, host: str, host_doc: dict) -> None:
        """Associa contexto do host (inventario) antes dos passos. Opcional."""
        return None

    def snapshot(self, host: str) -> dict:
        """Cria ponto de restauracao do host e devolve `snapshot_id`."""
        raise NotImplementedError

    def aplicar_pacote(self, host: str, pacote: str, versao_alvo: str) -> dict:
        """Atualiza um pacote para a versao alvo (minima corrigida)."""
        raise NotImplementedError

    def aplicar_atualizacao_so(self, host: str, versao_alvo: str | None = None) -> dict:
        """Aplica atualizacao da familia do sistema operacional."""
        raise NotImplementedError

    def aplicar_config(self, host: str, ajuste: dict) -> dict:
        """Aplica ajuste de configuracao: {'chave', 'valor', ...}."""
        raise NotImplementedError

    def verificar_versao(self, host: str, pacote: str) -> dict:
        """Le a versao instalada do pacote no host: {'ok', 'versao'}."""
        raise NotImplementedError

    def verificar_config(self, host: str, ajuste: dict) -> dict:
        """Le o valor atual da configuracao: {'ok', 'valor'} (extensao)."""
        raise NotImplementedError

    def restaurar_snapshot(self, host: str, snapshot_id: str) -> dict:
        """Restaura o host para o snapshot informado."""
        raise NotImplementedError

    def reverter_pacote(self, host: str, pacote: str, versao_anterior: str) -> dict:
        """Reverte o pacote para a versao anterior."""
        raise NotImplementedError

    def restaurar_config(self, host: str, ajuste: dict) -> dict:
        """Restaura configuracao: {'chave', 'valor_anterior'}."""
        raise NotImplementedError


class FakeOriAgent(OriAgentAdapter):
    """Agente falso em memoria — nunca executa comando real.

    Parametros:
      hosts: {host: {"os": str, "packages": {pkg: ver}, "config": {chave: valor}}}
      fail_actions: colecao de (host, acao) ou "host:acao" que devem falhar
      verify_mismatch: hosts cuja verificacao deve retornar valor divergente
    """

    name = "fake-ori-agent"

    def __init__(self, hosts=None, fail_actions=None, verify_mismatch=None):
        self.state: dict = {}
        self.bound: dict = {}
        self.fail_actions = set(fail_actions or [])
        self.verify_mismatch = set(verify_mismatch or [])
        self.calls: list = []
        self._seq = 0
        for host, data in (hosts or {}).items():
            self._ensure(host, data)

    # ------------------------------------------------------------ interno
    def _ensure(self, host: str, data: dict | None = None) -> dict:
        if host not in self.state:
            data = dict(data or {})
            self.state[host] = {
                "os": str(data.get("os", "")),
                "packages": dict(data.get("packages") or {}),
                "config": dict(data.get("config") or {}),
                "snapshots": {},
            }
        return self.state[host]

    def _should_fail(self, host: str, action: str) -> bool:
        return (host, action) in self.fail_actions or \
            f"{host}:{action}" in self.fail_actions

    def _fail(self, host: str, action: str, msg: str = "falha simulada") -> dict:
        self.calls.append({"host": host, "action": action, "ok": False})
        return {"ok": False, "exit_code": 1,
                "output": f"{msg} em {action} para {host}"}

    def _ok(self, host: str, action: str, output: str, **extra) -> dict:
        self.calls.append({"host": host, "action": action, "ok": True})
        result = {"ok": True, "exit_code": 0, "output": output}
        result.update(extra)
        return result

    # ------------------------------------------------------------- contrato
    def bind_host(self, host, host_doc):
        self.bound[host] = dict(host_doc or {})
        self._ensure(host)

    def snapshot(self, host):
        state = self._ensure(host)
        if self._should_fail(host, "snapshot"):
            return self._fail(host, "snapshot")
        self._seq += 1
        snap_id = f"snap_{self._seq:04d}"
        state["snapshots"][snap_id] = copy.deepcopy(state)
        return self._ok(host, "snapshot", f"snapshot {snap_id} criado",
                        snapshot_id=snap_id)

    def aplicar_pacote(self, host, pacote, versao_alvo):
        state = self._ensure(host)
        if self._should_fail(host, "aplicar_pacote"):
            return self._fail(host, "aplicar_pacote")
        state["packages"][pacote] = str(versao_alvo)
        return self._ok(host, "aplicar_pacote",
                        f"pacote {pacote} atualizado para {versao_alvo}")

    def aplicar_atualizacao_so(self, host, versao_alvo=None):
        state = self._ensure(host)
        if self._should_fail(host, "aplicar_atualizacao_so"):
            return self._fail(host, "aplicar_atualizacao_so")
        if versao_alvo:
            state["os"] = str(versao_alvo)
        return self._ok(host, "aplicar_atualizacao_so",
                        f"sistema operacional atualizado para {versao_alvo or 'atual'}")

    def aplicar_config(self, host, ajuste):
        state = self._ensure(host)
        if self._should_fail(host, "aplicar_config"):
            return self._fail(host, "aplicar_config")
        chave = str((ajuste or {}).get("chave") or "")
        valor = str((ajuste or {}).get("valor") or "")
        if not chave:
            return self._fail(host, "aplicar_config", "ajuste sem chave")
        state["config"][chave] = valor
        return self._ok(host, "aplicar_config",
                        f"configuracao {chave}={valor} aplicada")

    def verificar_versao(self, host, pacote):
        state = self._ensure(host)
        if self._should_fail(host, "verificar_versao"):
            return self._fail(host, "verificar_versao")
        versao = state["packages"].get(pacote, "")
        if not versao and str(pacote).endswith("-release"):
            versao = state["os"]
        if host in self.verify_mismatch:
            versao = "0.0.0"
        return self._ok(host, "verificar_versao",
                        f"versao de {pacote}: {versao or 'desconhecida'}",
                        versao=versao)

    def verificar_config(self, host, ajuste):
        state = self._ensure(host)
        chave = str((ajuste or {}).get("chave") or "")
        valor = state["config"].get(chave, "")
        if host in self.verify_mismatch:
            valor = ""
        return self._ok(host, "verificar_config",
                        f"valor de {chave}: {valor or 'ausente'}", valor=valor)

    def restaurar_snapshot(self, host, snapshot_id):
        state = self._ensure(host)
        if self._should_fail(host, "restaurar_snapshot"):
            return self._fail(host, "restaurar_snapshot")
        snap = state["snapshots"].get(snapshot_id)
        if snap is None:
            return self._fail(host, "restaurar_snapshot",
                              f"snapshot {snapshot_id} inexistente")
        snapshots = state["snapshots"]
        restored = copy.deepcopy(snap)
        state.clear()
        state.update(restored)
        state["snapshots"] = snapshots
        return self._ok(host, "restaurar_snapshot",
                        f"snapshot {snapshot_id} restaurado")

    def reverter_pacote(self, host, pacote, versao_anterior):
        state = self._ensure(host)
        if self._should_fail(host, "reverter_pacote"):
            return self._fail(host, "reverter_pacote")
        state["packages"][pacote] = str(versao_anterior)
        return self._ok(host, "reverter_pacote",
                        f"pacote {pacote} revertido para {versao_anterior}")

    def restaurar_config(self, host, ajuste):
        state = self._ensure(host)
        if self._should_fail(host, "restaurar_config"):
            return self._fail(host, "restaurar_config")
        chave = str((ajuste or {}).get("chave") or "")
        valor = str((ajuste or {}).get("valor_anterior") or
                    (ajuste or {}).get("valor") or "")
        if chave:
            state["config"][chave] = valor
        return self._ok(host, "restaurar_config",
                        f"configuracao {chave} restaurada para {valor}")