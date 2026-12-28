/* PWA: registro do service worker + instalação do app */
(function () {
  'use strict';

  if ('serviceWorker' in navigator) {
    window.addEventListener('load', function () {
      navigator.serviceWorker.register('sw.js').catch(function () {});
    });
  }

  var btn = document.getElementById('pwaInstall');
  var hint = document.getElementById('pwaIosHint');
  if (!btn) return;

  var ua = navigator.userAgent || '';
  var iOS = /iPad|iPhone|iPod/.test(ua) || (navigator.platform === 'MacIntel' && navigator.maxTouchPoints > 1);
  var standalone = (window.matchMedia && window.matchMedia('(display-mode: standalone)').matches) || window.navigator.standalone === true;
  var deferred = null;

  if (standalone) btn.hidden = true;
  else if (iOS) btn.hidden = false;

  window.addEventListener('beforeinstallprompt', function (e) {
    e.preventDefault();
    deferred = e;
    if (!standalone) btn.hidden = false;
  });

  window.addEventListener('appinstalled', function () {
    btn.hidden = true;
    deferred = null;
    if (hint) hint.hidden = true;
  });

  btn.addEventListener('click', function () {
    if (deferred) {
      deferred.prompt();
      var p = deferred.userChoice;
      deferred = null;
      if (p && p.then) {
        p.then(function (choice) {
          if (choice && choice.outcome === 'accepted') btn.hidden = true;
        }).catch(function () {});
      }
      return;
    }
    if (iOS && hint) hint.hidden = !hint.hidden;
  });

  document.addEventListener('click', function (e) {
    if (hint && !hint.hidden && !e.target.closest('#pwaIosHint') && !e.target.closest('#pwaInstall')) {
      hint.hidden = true;
    }
  });

  document.addEventListener('keydown', function (e) {
    if (e.key === 'Escape' && hint) hint.hidden = true;
  });
})();
