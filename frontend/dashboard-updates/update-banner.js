/* ==========================================================================
   ORI SIEM — Banner global de nova versão (update-banner.js)
   Aparece somente quando versao_disponivel > versao_atual.
   Ações: "Ver detalhes" e "Dispensar" (dispensa por sessão, sem rede).
   ========================================================================== */
(function (global) {
  'use strict';

  var CHAVE_DISPENSA = 'ori.siem.banner.versao.dispensada';

  function versoes(v) {
    return String(v || '0.0.0').split('.').map(function (n) { return parseInt(n, 10) || 0; });
  }

  function comparar(a, b) {
    var x = versoes(a);
    var y = versoes(b);
    for (var i = 0; i < 3; i++) {
      if ((x[i] || 0) !== (y[i] || 0)) { return (x[i] || 0) > (y[i] || 0) ? 1 : -1; }
    }
    return 0;
  }

  function haVersaoNova(dados) {
    if (!dados) { return false; }
    return comparar(dados.versao_disponivel, dados.versao_atual) > 0;
  }

  function estaDispensada(versao) {
    try { return global.sessionStorage.getItem(CHAVE_DISPENSA) === versao; }
    catch (e) { return false; }
  }

  function dispensar(versao) {
    try { global.sessionStorage.setItem(CHAVE_DISPENSA, versao); }
    catch (e) { /* ambiente sem armazenamento de sessão */ }
  }

  function criar(tag, classe, texto) {
    var n = document.createElement(tag);
    if (classe) { n.className = classe; }
    if (texto !== undefined && texto !== null) { n.textContent = String(texto); }
    return n;
  }

  function montar(dados, opcoes) {
    opcoes = opcoes || {};
    var host = document.getElementById(opcoes.hostId || 'update-banner-host');
    if (!host || !dados) { return false; }

    while (host.firstChild) { host.removeChild(host.firstChild); }

    if (!haVersaoNova(dados) || estaDispensada(dados.versao_disponivel)) {
      host.hidden = true;
      return false;
    }

    host.hidden = false;

    var banner = criar('div', 'banner-update');
    banner.setAttribute('role', 'status');
    banner.setAttribute('aria-live', 'polite');
    banner.dataset.versao = dados.versao_disponivel;

    var texto = criar('div', 'banner-update__texto');
    texto.appendChild(criar('span', 'banner-update__ponto'));
    texto.appendChild(criar('strong', null, 'Nova versão ' + dados.versao_disponivel + ' disponível'));
    texto.appendChild(criar('span', 'tag', 'versão instalada ' + dados.versao_atual +
      ' · ' + (dados.itens ? dados.itens.length : 0) + ' item(ns) pendente(s)'));
    banner.appendChild(texto);

    var acoes = criar('div', 'banner-update__acoes');

    var btnDetalhes = criar('button', 'btn btn--primario', 'Ver detalhes');
    btnDetalhes.type = 'button';
    btnDetalhes.setAttribute('aria-label', 'Ver detalhes da nova versão ' + dados.versao_disponivel);
    btnDetalhes.addEventListener('click', function () {
      if (typeof opcoes.aoVerDetalhes === 'function') {
        opcoes.aoVerDetalhes();
        return;
      }
      var alvo = document.getElementById('nova-versao');
      if (alvo) {
        alvo.setAttribute('tabindex', '-1');
        alvo.scrollIntoView({ behavior: 'smooth', block: 'start' });
        alvo.focus({ preventScroll: true });
      }
    });

    var btnDispensar = criar('button', 'btn btn--secundario', 'Dispensar');
    btnDispensar.type = 'button';
    btnDispensar.setAttribute('aria-label', 'Dispensar aviso da nova versão ' + dados.versao_disponivel);
    btnDispensar.addEventListener('click', function () {
      dispensar(dados.versao_disponivel);
      host.hidden = true;
      while (host.firstChild) { host.removeChild(host.firstChild); }
    });

    acoes.appendChild(btnDetalhes);
    acoes.appendChild(btnDispensar);
    banner.appendChild(acoes);

    host.appendChild(banner);
    return true;
  }

  global.ORIUpdateBanner = {
    montar: montar,
    compararVersoes: comparar,
    haVersaoNova: haVersaoNova
  };

  document.addEventListener('DOMContentLoaded', function () {
    var dados = global.ORI_UPDATE_STATUS;
    var host = document.getElementById('update-banner-host');
    if (dados && host && host.childElementCount === 0) {
      montar(dados, { hostId: 'update-banner-host' });
    }
  });
})(window);