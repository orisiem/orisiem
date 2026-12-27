"""
ORI SIEM — testes estáticos de acessibilidade/contraste/estrutura do
dashboard v4.3 (design novo).

Cada teste abaixo corresponde a UMA propriedade do design ANTERIOR e
verifica o EQUIVALENTE REAL no design NOVO. Nenhuma propriedade foi
removida; apenas o marcador mudou (ver tabela de mapeamento no README
e no histórico do PR).
"""
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DASH = ROOT / "frontend" / "dashboard"
INDEX = DASH / "index.html"
CSS = DASH / "styles.css"
JS = DASH / "app.js"


def read(path: Path) -> str:
    return path.read_text(encoding="utf-8")


def _token(css: str, name: str) -> str:
    m = re.search(rf"{re.escape(name)}\s*:\s*(#[0-9a-fA-F]{{3,8}})", css)
    assert m, f"token {name} ausente em styles.css"
    return m.group(1)


def _rgb(hexv: str):
    h = hexv.lstrip("#")
    if len(h) == 3:
        h = "".join(c * 2 for c in h)
    return tuple(int(h[i:i + 2], 16) / 255 for i in (0, 2, 4))


def _lum(rgb) -> float:
    def ch(c):
        return c / 12.92 if c <= 0.03928 else ((c + 0.055) / 1.055) ** 2.4
    r, g, b = (ch(x) for x in rgb)
    return 0.2126 * r + 0.7152 * g + 0.0722 * b


def _contrast(a: str, b: str) -> float:
    la, lb = _lum(_rgb(a)), _lum(_rgb(b))
    hi, lo = max(la, lb), min(la, lb)
    return (hi + 0.05) / (lo + 0.05)


# 1. tokens --control-border e --cyan-soft + contraste AA real
def test_tokens_contraste():
    css = read(CSS)
    assert "--control-border:" in css
    assert "--cyan-soft:" in css
    assert "var(--control-border)" in css
    # contraste real dos tokens de texto sobre a superfície base (AA >= 4.5)
    assert _contrast(_token(css, "--tx"), _token(css, "--bg")) >= 4.5
    assert _contrast(_token(css, "--cyan"), _token(css, "--bg")) >= 4.5


# 2. gradiente/identidade visual equivalente
def test_gradiente_identidade():
    css = read(CSS)
    html = read(INDEX)
    assert "--gradient-brand:linear-gradient(135deg,var(--cyan-2),var(--bg-2))" in css
    assert "background-image:var(--gradient-brand)" in css
    assert "gradient-brand" in html


# 3. foco visível com contraste AA
def test_foco_visivel():
    css = read(CSS)
    assert ":focus-visible{" in css
    assert "outline:2px solid var(--cyan)" in css
    assert "outline-offset:2px" in css
    assert _contrast(_token(css, "--cyan"), _token(css, "--bg")) >= 4.5


# 4. combobox APG equivalente
def test_combobox_apg():
    html = read(INDEX)
    assert 'role="combobox"' in html
    assert 'aria-autocomplete="list"' in html
    assert 'aria-controls="searchResults"' in html
    assert 'aria-expanded="false"' in html


# 5. gerenciamento de inert/foco equivalente (modal/drawer)
def test_sync_inert():
    js = read(JS)
    assert "function syncInert(" in js
    assert "setAttribute('inert'" in js
    assert "setAttribute('aria-hidden', 'true')" in js
    assert "updateInert()" in js


# 6. descrição/erro acessível equivalente
def test_descricao_erro_acessivel():
    js = read(JS)
    assert 'aria-describedby="tpErr"' in js
    assert 'id="tpErr" role="alert"' in js


# 7. live region equivalente
def test_live_region_status():
    js = read(JS)
    html = read(INDEX)
    assert 'id="filterStatus" role="status"' in js
    assert 'aria-live="polite"' in html


# 8. nome acessível por seção/tela equivalente
def test_nome_acessivel_por_tela():
    js = read(JS)
    html = read(INDEX)
    assert 'aria-label="${esc(s.t)}"' in js
    assert 'aria-labelledby="pageTitle"' in html
    assert 'id="pageTitle"' in js


# 9. título/rótulo pt-BR equivalente
def test_titulo_ptbr():
    html = read(INDEX)
    assert 'lang="pt-BR"' in html
    assert "Operações de Segurança — ORI SIEM" in html


# 10. botão de ação por linha equivalente
def test_acao_por_linha():
    js = read(JS)
    assert 'class="row-actions"' in js
    assert 'class="btn btn-sm btn-ghost"' in js
    assert 'data-act="alert"' in js


# 11. estrutura semântica pt-BR (skip link, tabelas, item atual)
def test_estrutura_semantica_ptbr():
    html = read(INDEX)
    js = read(JS)
    assert 'class="skip-link" href="#main"' in html
    assert "Ir para o conteúdo" in html
    assert 'scope="col"' in js
    assert 'aria-current' in js
    assert 'aria-current", "page"' in js.replace("'", '"')