"""Acessibilidade/responsivo/pt-BR do dashboard (WCAG 2.2 AA viável, estático).

Sem rede e sem navegador: lê index.html/styles.css/app.js e verifica
regressões concretas — combobox APG, foco visível, contraste calculado dos
tokens, tabelas semânticas, live regions sem spam, sidebar mobile com
inert/retorno de foco, reduced motion e alvos de toque.
Render real (leitor de tela/zoom) continua sendo verificação manual.
"""
from __future__ import annotations

import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DASH = ROOT / "frontend" / "dashboard"
HTML = (DASH / "index.html").read_text(encoding="utf-8")
CSS = (DASH / "styles.css").read_text(encoding="utf-8")
JS = (DASH / "app.js").read_text(encoding="utf-8")


def _lum(hex_color: str) -> float:
    h = hex_color.lstrip("#")
    chans = [int(h[i:i + 2], 16) / 255 for i in (0, 2, 4)]
    lin = [c / 12.92 if c <= 0.03928 else ((c + 0.055) / 1.055) ** 2.4 for c in chans]
    return 0.2126 * lin[0] + 0.7152 * lin[1] + 0.0722 * lin[2]


def contrast(a: str, b: str) -> float:
    la, lb = _lum(a), _lum(b)
    return (max(la, lb) + 0.05) / (min(la, lb) + 0.05)


def token(name: str) -> str:
    m = re.search(rf"--{re.escape(name)}:(#[0-9a-fA-F]{{6}})", CSS)
    assert m, f"token --{name} não encontrado"
    return m.group(1)


class TestContraste(unittest.TestCase):
    def test_texto_pequeno_aa(self):
        # 1.4.3: texto normal >= 4.5:1 nos fundos reais de uso
        for fg, bgs in [
            ("muted", ["#ffffff", token("bg"), token("surface-2")]),
            ("faint", ["#ffffff", token("bg")]),
            ("warn", ["#ffffff", "#eef8fd"]),
            ("cyan-dark", ["#ffffff", token("cyan-soft")]),
            ("ok", ["#ffffff"]),
            ("high", ["#ffffff"]),
            ("crit", ["#ffffff"]),
        ]:
            for bg in bgs:
                self.assertGreaterEqual(
                    contrast(token(fg), bg), 4.5, f"--{fg} sobre {bg}")

    def test_branco_sobre_acao_primaria(self):
        # gradiente do botão primário/avatar começa em --cyan-dark (não #00a8d8)
        self.assertIn("linear-gradient(135deg,var(--cyan-dark),var(--navy-700))", CSS)
        self.assertGreaterEqual(contrast("#ffffff", token("cyan-dark")), 4.5)

    def test_bordas_de_controle_e_foco_nao_texto(self):
        # 1.4.11: limites de controles e indicador de foco >= 3:1
        self.assertGreaterEqual(contrast(token("control-border"), "#ffffff"), 3.0)
        self.assertGreaterEqual(contrast("#005f86", "#ffffff"), 3.0)  # outline foco claro
        self.assertGreaterEqual(contrast(token("cyan"), token("navy-950")), 3.0)  # foco no escuro


class TestEstrutura(unittest.TestCase):
    def test_pt_br_e_skip_link(self):
        self.assertIn('<html lang="pt-BR">', HTML)
        self.assertIn('class="skip-link" href="#main"', HTML)
        self.assertIn("Operações de Segurança", HTML)
        self.assertNotIn("Security Operations", HTML)

    def test_combobox_apg(self):
        for trecho in ('role="combobox"', 'aria-autocomplete="list"',
                       'aria-controls="searchResults"', 'id="searchStatus"',
                       'role="listbox"'):
            self.assertIn(trecho, HTML)
        for trecho in ('role="option" id="search-opt-', "aria-activedescendant",
                       "setSearchActive", "selectSearchHit"):
            self.assertIn(trecho, JS)
        # opção não pode ser botão (interativo dentro de listbox)
        self.assertNotIn('<button type="button" role="option"', JS)

    def test_live_regions_sem_spam(self):
        # EPS atualiza a cada 5s: status-pills NÃO pode ser live region
        self.assertNotIn('class="status-pills" role="status"', HTML)
        self.assertIn('id="filterStatus" role="status"', HTML)
        self.assertIn("filterStatusTimer", JS)  # anúncio com debounce
        self.assertIn('kind === "alert"', JS)  # negação assertiva

    def test_tabelas_semanticas(self):
        # linha não vira botão: ação é <button> real na célula
        self.assertNotIn('role="button" data-action="row"', JS)
        self.assertNotIn("tabindex=\"0\" role=\"button\"", JS)
        self.assertIn('class="mini-btn" data-action="row"', JS)
        self.assertIn('<th scope="col">', JS)
        self.assertIn("<caption>", JS)
        # região rolável focável e rotulada pela caption
        self.assertIn('"Tabela rolável: "', JS)
        self.assertIn('wrap.setAttribute("role", "region")', JS)

    def test_nomes_acessiveis(self):
        # trilho de ícones (<=1020px) esconde o rótulo: nome vem do aria-label
        self.assertIn("aria-label=\"' + esc(sec.title)", JS)
        self.assertIn("Abrir fila de alertas críticos, ", JS)  # sino com contagem
        self.assertIn("Score de prioridade ", JS)

    def test_dialogos_e_sidebar(self):
        for trecho in ("syncInert", ".inert = dialogOpen", "restoreFocus",
                       "openShortcuts", "closeShortcuts", "trapTab"):
            self.assertIn(trecho, JS)
        self.assertIn('aria-modal="true"', HTML)
        self.assertIn('id="menuBtn" aria-label="Abrir menu" aria-controls="sidebar" aria-expanded="false"', HTML)

    def test_formulario_aprovacao(self):
        self.assertIn('aria-describedby="approvalReasonHint approvalError"', HTML)
        self.assertIn('id="approvalError" role="alert"', HTML)
        self.assertIn('setAttribute("aria-invalid"', JS)

    def test_foco_movimento_e_alvos(self):
        self.assertIn(":focus-visible{outline:3px solid #005f86", CSS)
        self.assertIn("scroll-padding-top", CSS)  # foco não fica sob a topbar fixa
        self.assertIn("@media (prefers-reduced-motion:reduce)", CSS)
        self.assertIn("reducedMotion()", JS)  # scrollIntoView respeita a preferência
        self.assertIn("@media (forced-colors:active)", CSS)
        # alvos: nav 44, chips/mini 40, checkbox 24 (WCAG 2.5.8 pede >= 24)
        self.assertRegex(CSS, r"\.nav-list button\{[^}]*min-height:44px")
        self.assertRegex(CSS, r"\.alert-check\{width:24px;height:24px")
        # mobile estreito não esconde pills de status (perda de conteúdo)
        self.assertNotIn("status-pill:nth-child(n+4){display:none}", CSS)


if __name__ == "__main__":
    unittest.main()
