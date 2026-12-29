/* ORI SIEM — proteção de dados na console (blindagem do dono).
   Regra: somente contas do dono apagam/exportam dados. Demais contas
   inserem e operam normalmente, mas com cópia desencorajada e rastreada:
   - botões de excluir/exportar ocultos para quem não é dono.
   A barreira real é o backend (src/siem_soar/data_protection.py);
   esta camada é dissuasão + rastreabilidade visual. */
(function () {
  "use strict";
  var OWNERS = ["jcl.teixeira@gmail.com", "emerssao@gmail.com"];
  var params = new URLSearchParams(location.search);
  var email = (params.get("u") || "").trim().toLowerCase();
  if (params.has("u")) {
    params.delete("u");
    var qs = params.toString();
    history.replaceState(null, "", location.pathname + (qs ? "?" + qs : "") + location.hash);
  }
  if (!email || OWNERS.indexOf(email) !== -1) return; // dono: sem restrições

  // Menus e cópia seguem habilitados (pedido do dono, 2026-12-28);
  // a proteção é a regra do backend: não-dono não apaga nem exporta.
  // Na console, isso aparece como a ausência dos botões de excluir/exportar.

  // Oculta ações de excluir/exportar para quem não é dono
  function hideDangerous() {
    document.querySelectorAll('[data-action="delete"],[data-action="export"],.btn-delete,.btn-export')
      .forEach(function (el) { el.style.display = "none"; });
  }
  hideDangerous();
  new MutationObserver(hideDangerous).observe(document.body, { childList: true, subtree: true });
})();
