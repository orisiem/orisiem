(function (global) {
  "use strict";

  var DEFAULTS = {
    statusUrl: "/update-status.json",
    storagePrefix: "ori-update-dismissed-",
    modalRootId: "ori-update-modal-root",
    bannerRootId: "ori-update-banner-root"
  };

  function parseSemver(value) {
    var m = /^v?(\d+)\.(\d+)\.(\d+)/.exec(String(value || "").trim());
    if (!m) { return null; }
    return [parseInt(m[1], 10), parseInt(m[2], 10), parseInt(m[3], 10)];
  }

  function compareSemver(a, b) {
    var pa = parseSemver(a);
    var pb = parseSemver(b);
    if (!pa || !pb) { return 0; }
    for (var i = 0; i < 3; i++) {
      if (pa[i] > pb[i]) { return 1; }
      if (pa[i] < pb[i]) { return -1; }
    }
    return 0;
  }

  function isDismissed(cfg, version) {
    try {
      return global.localStorage.getItem(cfg.storagePrefix + version) === "1";
    } catch (e) {
      return false;
    }
  }

  function dismiss(cfg, version) {
    try {
      global.localStorage.setItem(cfg.storagePrefix + version, "1");
    } catch (e) { /* armazenamento indisponivel: apenas oculta */ }
  }

  function shouldShow(cfg, status) {
    if (!status || status.update_available !== true) { return false; }
    var available = status.available_version;
    if (!available) { return false; }
    if (compareSemver(available, status.current_version) <= 0) { return false; }
    if (isDismissed(cfg, available)) { return false; }
    return true;
  }

  function bannerMessage(status) {
    if (status.banner && status.banner.message) { return status.banner.message; }
    var counts = status.counts || {};
    var total = typeof counts.total === "number" ? counts.total : (status.items || []).length;
    var critical = counts.critical || 0;
    return "Nova versao " + status.available_version + " disponivel — " +
      total + " correcoes (" + critical + " criticas)";
  }

  function el(tag, className, text) {
    var node = document.createElement(tag);
    if (className) { node.className = className; }
    if (text !== undefined && text !== null) { node.textContent = String(text); }
    return node;
  }

  function severityLabel(severity) {
    var map = {
      critical: "Critica",
      high: "Alta",
      medium: "Media",
      low: "Baixa",
      info: "Informativa"
    };
    return map[String(severity || "").toLowerCase()] || "Baixa";
  }

  function renderBanner(cfg, status) {
    var root = document.getElementById(cfg.bannerRootId);
    if (!root) {
      root = document.createElement("div");
      root.id = cfg.bannerRootId;
      document.body.insertBefore(root, document.body.firstChild);
    }
    root.innerHTML = "";

    var banner = el("div", "ori-update-banner");
    banner.setAttribute("role", "status");

    var text = el("span", "ori-update-banner__text", bannerMessage(status));
    var actions = el("div", "ori-update-banner__actions");

    var btnDetails = el("button", "ori-update-btn", "Ver detalhes");
    btnDetails.type = "button";
    btnDetails.addEventListener("click", function () { openModal(cfg, status); });

    var btnDismiss = el("button", "ori-update-btn ori-update-btn--ghost", "Dispensar");
    btnDismiss.type = "button";
    btnDismiss.addEventListener("click", function () {
      dismiss(cfg, status.available_version);
      root.innerHTML = "";
    });

    actions.appendChild(btnDetails);
    actions.appendChild(btnDismiss);

    banner.appendChild(text);
    banner.appendChild(actions);
    root.appendChild(banner);
  }

  function closeModal(cfg) {
    var modal = document.getElementById(cfg.modalRootId);
    if (modal) { modal.parentNode.removeChild(modal); }
  }

  function openModal(cfg, status) {
    closeModal(cfg);
    var overlay = el("div", "ori-update-modal");
    overlay.id = cfg.modalRootId;
    overlay.addEventListener("click", function (event) {
      if (event.target === overlay) { closeModal(cfg); }
    });

    var panel = el("div", "ori-update-modal__panel");
    var header = el("div", "ori-update-modal__header");
    header.appendChild(el("h2", "ori-update-modal__title",
      "Atualizacao " + status.available_version));

    var closeBtn = el("button", "ori-update-btn ori-update-btn--ghost", "Fechar");
    closeBtn.type = "button";
    closeBtn.addEventListener("click", function () { closeModal(cfg); });
    header.appendChild(closeBtn);
    panel.appendChild(header);

    var meta = el("p", "ori-update-modal__meta",
      "Versao atual " + status.current_version + " — verificacao em " +
      (status.generated_at || status.last_check || ""));
    panel.appendChild(meta);

    var list = el("ul", "ori-update-modal__list");
    var items = status.items || [];
    if (items.length === 0) {
      list.appendChild(el("li", "ori-update-modal__item",
        "Nenhum item pendente registrado nesta verificacao."));
    }
    items.forEach(function (item) {
      var li = el("li", "ori-update-modal__item");
      li.appendChild(el("span",
        "ori-update-tag ori-update-tag--" + String(item.severity || "low").toLowerCase(),
        severityLabel(item.severity)));
      li.appendChild(el("strong", "ori-update-modal__component",
        item.component || "sistema"));
      li.appendChild(el("span", "ori-update-modal__desc",
        item.description || ""));
      if (item.fix_available) {
        li.appendChild(el("span", "ori-update-modal__fix", "correcao disponivel"));
      }
      list.appendChild(li);
    });
    panel.appendChild(list);

    if (status.changelog_url) {
      var link = el("a", "ori-update-modal__changelog", "Ver changelog completo");
      link.href = status.changelog_url;
      link.target = "_blank";
      link.rel = "noopener";
      panel.appendChild(link);
    }

    overlay.appendChild(panel);
    document.body.appendChild(overlay);
  }

  function init(options) {
    var cfg = Object.assign({}, DEFAULTS, options || {});
    if (typeof global.fetch !== "function") { return; }
    global.fetch(cfg.statusUrl, { credentials: "same-origin", cache: "no-store" })
      .then(function (response) {
        if (!response.ok) { throw new Error("status " + response.status); }
        return response.json();
      })
      .then(function (status) {
        if (!shouldShow(cfg, status)) { return; }
        renderBanner(cfg, status);
      })
      .catch(function () { /* falha silenciosa: console segue sem banner */ });
  }

  global.OriUpdateBanner = {
    init: init,
    shouldShow: shouldShow,
    compareSemver: compareSemver
  };
})(window);