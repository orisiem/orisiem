#!/usr/bin/env python3
"""MVP original SIEM+SOAR: ingestao, normalizacao, correlacao, alerta, playbook."""
import argparse, json, re
from collections import defaultdict, deque
from datetime import datetime, timezone

def normalize(raw):
    """Normaliza registro (JSON em texto ou dict) para o evento mínimo: usuário, ação, categoria e IP de origem."""
    if isinstance(raw,str):
        try: raw=json.loads(raw)
        except Exception: raw={"message":raw}
    if not isinstance(raw,dict):  # JSON lista/escalar/null vira mensagem
        raw={"message":raw if isinstance(raw,str) else json.dumps(raw,ensure_ascii=False,default=str)}
    msg=str(raw.get("message") or "")
    user=raw.get("user") or (re.search(r"user[= ]([\w.-]+)",msg).group(1) if re.search(r"user[= ]([\w.-]+)",msg) else "unknown")
    action=str(raw.get("action") or ("auth_failure" if "failed" in msg.lower() or "failure" in msg.lower() else "event"))
    return {"timestamp":raw.get("timestamp") or datetime.now(timezone.utc).isoformat(),
      "category":"authentication" if "auth" in action else "system","activity":action,
      "actor":{"user":{"name":user}},"src_endpoint":{"ip":raw.get("src_ip","0.0.0.0")},
      "message":msg,"raw":raw}

class Correlator:
    """Correlacionador mínimo: alerta após N falhas de autenticação do mesmo usuário/IP."""
    def __init__(self,threshold=3):
        """Define o limiar de falhas e os buffers por (usuário, IP)."""
        self.threshold=threshold; self.events=defaultdict(deque)
    def ingest(self,event):
        """Ingere um evento; ao atingir o limiar, devolve alerta e playbook simulado e limpa o buffer."""
        e=normalize(event); key=(e["actor"]["user"]["name"],e["src_endpoint"]["ip"])
        if e["activity"]=="auth_failure":
            self.events[key].append(e)
            if len(self.events[key])>=self.threshold:
                alert={"severity":"high","title":"Multiplas falhas de autenticacao","user":key[0],"src_ip":key[1],"count":len(self.events[key]),"mitre":"T1110 Brute Force"}
                self.events[key].clear(); return {"event":e,"alert":alert,"playbook":run_playbook(alert)}
        return {"event":e,"alert":None,"playbook":None}

def run_playbook(alert):
    """Devolve o playbook simulado de resposta a força bruta para o alerta."""
    return {"playbook":"auth-bruteforce-response","steps":["criar caso","notificar SOC","exigir MFA/reset senha","bloquear IP temporariamente (aprovacao humana)"],"status":"simulated","alert":alert}

def demo():
    """Imprime a demo: três falhas de login gerando alerta na terceira."""
    c=Correlator()
    for i in range(3):
        print(json.dumps(c.ingest({"message":"login failed","user":"alice","src_ip":"203.0.113.10"}),ensure_ascii=False))
if __name__=="__main__":
    p=argparse.ArgumentParser(); p.add_argument("--demo",action="store_true"); a=p.parse_args()
    demo() if a.demo else print("use --demo")
