'use strict';
/* ============================================================
   ORI SIEM · Testes de renderização das 16 telas (design v4.3)
   Executar: node frontend/dashboard/dashboard-test.js
   Sem dependências externas.
   ============================================================ */
const fs = require('fs');
const path = require('path');
const vm = require('vm');
const assert = require('assert');

const APP = path.join(__dirname, 'app.js');
if (!fs.existsSync(APP)) {
  console.error('app.js não encontrado em ' + APP);
  process.exit(1);
}
const code = fs.readFileSync(APP, 'utf8');

const noop = () => {};
const fakeClassList = { add: noop, remove: noop, contains: () => false };
const fakeEl = () => ({
  textContent: '', innerHTML: '', hidden: false, value: '',
  setAttribute: noop, getAttribute: () => null, removeAttribute: noop,
  addEventListener: noop, focus: noop, append: noop, remove: noop,
  querySelector: () => null, querySelectorAll: () => [],
  classList: fakeClassList, dataset: {}, closest: () => null
});

const documentStub = {
  querySelector: () => null,
  querySelectorAll: () => [],
  getElementById: () => null,
  addEventListener: noop,
  createElement: fakeEl,
  body: fakeEl(),
  title: ''
};

const sandbox = {
  document: documentStub,
  window: { addEventListener: noop, scrollTo: noop },
  location: { hash: '#/overview', search: '' },
  console, Intl, Date, Math, JSON,
  String, Number, Array, Object, Set, Map,
  isNaN, parseInt, parseFloat, setTimeout, clearTimeout,
  URLSearchParams,
  navigator: { userAgent: 'node' }
};
sandbox.globalThis = sandbox;
vm.createContext(sandbox);

const probe = `
;globalThis.__ORI_TEST__ = {
  SCREENS,
  state,
  buildData,
  refreshRange,
  resolveTenantId,
  render(route) {
    state.route = route;
    const s = SCREENS.find(x => x.id === route);
    return s ? s.r() : '';
  }
};
`;
vm.runInContext(code + probe, sandbox, { filename: 'app.js' });

const api = sandbox.__ORI_TEST__;
assert.ok(api, 'API de teste não exposta');
assert.strictEqual(api.SCREENS.length, 16, 'devem existir 16 telas');

api.buildData();
api.refreshRange();

const TITLES = {
  overview: 'Visão geral',
  alerts: 'Alertas',
  investigation: 'Investigação',
  cases: 'Casos',
  rules: 'Regras de detecção',
  correlation: 'Correlação',
  intel: 'Threat intel',
  playbooks: 'Playbooks',
  sources: 'Fontes de log',
  ingestion: 'Ingestão',
  assets: 'Ativos',
  canonical: 'Modelo canônico',
  retention: 'Retenção e índices',
  users: 'Usuários e papéis',
  audit: 'Auditoria',
  system: 'Sistema'
};

let failed = 0;
for (const s of api.SCREENS) {
  try {
    const html = api.render(s.id);
    assert.ok(typeof html === 'string' && html.length > 200, `${s.id}: HTML vazio ou curto`);
    const title = TITLES[s.id] || s.t;
    assert.ok(html.includes(title), `${s.id}: título "${title}" ausente`);
    assert.ok(html.includes('id="pageTitle"'), `${s.id}: h1 sem id="pageTitle"`);
    console.log('ok   ' + s.id);
  } catch (e) {
    failed++;
    console.error('FAIL ' + s.id + ': ' + e.message);
  }
}

try {
  const bad = api.resolveTenantId('inexistente');
  assert.strictEqual(bad.ok, false, 'tenant desconhecido deve falhar fechado');
  assert.strictEqual(bad.reason, 'Fail-closed: id desconhecido');
  const good = api.resolveTenantId('norte');
  assert.strictEqual(good.ok, true, 'tenant conhecido deve ser aceito');
  console.log('ok   tenant fail-closed');
} catch (e) {
  failed++;
  console.error('FAIL tenant fail-closed: ' + e.message);
}

if (failed) {
  console.error(failed + ' verificação(ões) falharam');
  process.exit(1);
}
console.log('16 telas + fail-closed renderizados com sucesso');