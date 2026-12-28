"""Especificação dos botões/menus de exportação por tela + snippet para app.js.

Contrato de API (backend):
  POST /api/export                  body: {context, format, filters, title?, options?}
                                    -> 200 sync  {export_id, mode:"sync", filename, mime, content_b64, ...}
                                    -> 202 async {export_id, mode:"async", job_id, download_token, ...}
  GET  /api/export/jobs/{job_id}    -> {job_id, status, rows_total, rows_done, expires_at, ...}
  GET  /api/export/jobs/{job_id}/download?token=...  -> application/octet-stream
  GET  /api/export/audit            -> lista de eventos de auditoria (contexto "audit")
"""
from __future__ import annotations

from typing import Any, Dict

from .models import EXTENSIONS
from .profiles import PROFILES

FORMAT_LABELS: Dict[str, str] = {
    "csv": ("CSV", "Planilha simples (UTF-8, proveniência em comentário)"),
    "json": ("JSON", "Objeto com proveniência, colunas e linhas"),
    "jsonl": ("JSONL", "Uma linha por registro; pronta para ingestão"),
    "txt": ("TXT", "Tabela em texto alinhado"),
    "html": ("HTML / PDF", "Documento pronto para impressão"),
    "svg": ("SVG", "Gráfico/tabela vetorial"),
    "png": ("PNG", "Imagem do gráfico/tabela"),
    "xlsx": ("XLSX", "Planilha Excel com aba de proveniência"),
}

PLACEMENT: Dict[str, Dict[str, str]] = {
    "search": {"where": "toolbar direita do cabeçalho de resultados",
               "button_label": "Exportar", "icon": "download",
               "aria": "Exportar resultados da busca"},
    "dashboard": {"where": "cabeçalho do painel, ao lado do seletor de período",
                  "button_label": "Exportar painel", "icon": "download",
                  "aria": "Exportar o painel completo"},
    "widget": {"where": "menu de contexto (⋮) do widget",
               "button_label": "Exportar widget", "icon": "download",
               "aria": "Exportar este widget"},
    "alerts": {"where": "toolbar da fila de alertas, ao lado dos filtros",
               "button_label": "Exportar fila", "icon": "download",
               "aria": "Exportar a fila de alertas filtrada"},
    "cases": {"where": "cabeçalho do caso, ao lado de 'Editar'",
              "button_label": "Exportar caso", "icon": "download",
              "aria": "Exportar o caso e a linha do tempo"},
    "audit": {"where": "toolbar da trilha de auditoria (papel auditor)",
              "button_label": "Exportar trilha", "icon": "download",
              "aria": "Exportar a trilha de auditoria"},
    "assets": {"where": "toolbar do inventário de ativos",
               "button_label": "Exportar inventário", "icon": "download",
               "aria": "Exportar o inventário de ativos"},
    "report": {"where": "cabeçalho do relatório, ao lado de 'Agendar'",
               "button_label": "Exportar relatório", "icon": "download",
               "aria": "Exportar o relatório"},
}

ASYNC_HINT = ("Acima do limite síncrono o botão muda para 'Exportar em segundo plano' e o "
              "arquivo fica disponível em Exportações (download com token, expira em 1 hora).")


def screen_spec(context: str) -> Dict[str, Any]:
    profile = PROFILES[context]
    placement = PLACEMENT[context]
    return {
        "screen": profile.label,
        "context": context,
        "placement": placement["where"],
        "button": {
            "label": placement["button_label"],
            "icon": placement["icon"],
            "aria_label": placement["aria"],
        },
        "menu": [
            {
                "format": fmt,
                "label": f"{FORMAT_LABELS[fmt][0]} (.{EXTENSIONS[fmt]})",
                "hint": FORMAT_LABELS[fmt][1],
                "default": fmt == profile.default_format,
            }
            for fmt in profile.formats
        ],
        "columns": [col.label for col in profile.columns],
        "sync_rows": profile.sync_rows,
        "async_hint": ASYNC_HINT,
        "menu_item_extra": {"Proveniência": "sempre incluída no arquivo"},
    }


def spec() -> Dict[str, Any]:
    return {context: screen_spec(context) for context in PROFILES}


APP_JS = r"""
// ori-export-menu.js — componente único de exportação para o app.js do ORI SIEM.
// Injetado por ori_export.console (Python) em window.ORI_EXPORT_SPEC.
(function () {
  const SPEC = window.ORI_EXPORT_SPEC || {};

  function menuHtml(screen) {
    const s = SPEC[screen];
    if (!s) return "";
    const items = s.menu.map(function (item) {
      return '<button class="ori-export-item" role="menuitem" data-format="' + item.format + '" ' +
             'title="' + item.hint + '">' + item.label + (item.default ? " ★" : "") + "</button>";
    }).join("");
    return '<div class="ori-export-menu" data-context="' + screen + '" role="menu">' + items + "</div>";
  }

  async function requestExport(screen, format, filters) {
    const response = await fetch("/api/export", {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-Requested-With": "ori-console" },
      credentials: "same-origin",
      body: JSON.stringify({ context: screen, format: format, filters: filters || {} })
    });
    if (!response.ok) {
      const detail = await response.json().catch(function () { return {}; });
      throw new Error((detail.error && detail.error.code) || ("HTTP " + response.status));
    }
    return response.json();
  }

  async function downloadJob(jobId, token) {
    const url = "/api/export/jobs/" + encodeURIComponent(jobId) + "/download?token=" + encodeURIComponent(token);
    const response = await fetch(url, { credentials: "same-origin" });
    if (!response.ok) throw new Error("download_failed");
    const blob = await response.blob();
    const link = document.createElement("a");
    link.href = URL.createObjectURL(blob);
    link.download = (response.headers.get("X-Ori-Filename") || "ori-export.bin");
    document.body.appendChild(link);
    link.click();
    link.remove();
  }

  async function waitJob(jobId, token, tries) {
    for (let i = 0; i < (tries || 40); i += 1) {
      const response = await fetch("/api/export/jobs/" + encodeURIComponent(jobId), { credentials: "same-origin" });
      const job = await response.json();
      if (job.status === "done") return downloadJob(jobId, token);
      if (job.status === "failed") throw new Error(job.error || "job_failed");
      await new Promise(function (resolve) { setTimeout(resolve, 1500); });
    }
    throw new Error("job_timeout");
  }

  async function handleClick(event) {
    const item = event.target.closest(".ori-export-item");
    if (!item) return;
    const screen = item.closest(".ori-export-menu").dataset.context;
    const result = await requestExport(screen, item.dataset.format, window.ORI_CURRENT_FILTERS || {});
    if (result.mode === "async") {
      await waitJob(result.job_id, result.download_token);
    } else {
      const blob = new Blob([Uint8Array.from(atob(result.content_b64), function (c) { return c.charCodeAt(0); })],
        { type: result.mime });
      const link = document.createElement("a");
      link.href = URL.createObjectURL(blob);
      link.download = result.filename;
      link.click();
      link.remove();
    }
  }

  document.addEventListener("click", function (event) {
    if (event.target.closest(".ori-export-item")) handleClick(event);
  });

  window.ORI_EXPORT = { spec: SPEC, menuHtml: menuHtml, requestExport: requestExport, downloadJob: downloadJob };
})();
"""