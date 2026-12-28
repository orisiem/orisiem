
import sys, pathlib
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))

import time
from datetime import datetime, timedelta, timezone

import pytest

import oriql
import synth

UTC = timezone.utc


@pytest.fixture(scope="module")
def events():
    return synth.generate_events(count=2000, seed=11)


def test_parse_basico():
    q = oriql.parse_query("user = alice AND outcome = failure")
    assert isinstance(q.search, oriql.And)
    assert q.stages == []


def test_precedencia_and_antes_de_or():
    q = oriql.parse_query("a = 1 OR b = 2 AND c = 3", strict=False)
    assert isinstance(q.search, oriql.Or)
    assert isinstance(q.search.right, oriql.And)


def test_not_inclui_ausentes():
    evs = [{"tenant_id": "t", "user": "alice"}, {"tenant_id": "t"}]
    res = oriql.run_query("NOT user = alice", evs, tenant_id="t")
    assert len(res.rows) == 1 and "user" not in res.rows[0]


def test_wildcard_e_in():
    evs = [{"tenant_id": "t", "host": "web-01"}, {"tenant_id": "t", "host": "db-01"}]
    assert len(oriql.run_query("host = web-*", evs, tenant_id="t").rows) == 1
    assert len(oriql.run_query("host in (web-01, db-01)", evs, tenant_id="t").rows) == 2


def test_contains_startswith():
    evs = [{"tenant_id": "t", "url": "/admin/panel"}, {"tenant_id": "t", "url": "/login"}]
    assert len(oriql.run_query("url contains admin", evs, tenant_id="t").rows) == 1
    assert len(oriql.run_query("url startswith /log", evs, tenant_id="t").rows) == 1


def test_regex():
    evs = [{"tenant_id": "t", "user": "alice"}, {"tenant_id": "t", "user": "bob"}]
    assert len(oriql.run_query('user ~ "^a.*e$"', evs, tenant_id="t").rows) == 1


def test_exists_e_is_null():
    evs = [{"tenant_id": "t", "src_ip": "1.1.1.1"}, {"tenant_id": "t", "src_ip": ""}, {"tenant_id": "t"}]
    assert len(oriql.run_query("src_ip exists", evs, tenant_id="t").rows) == 1
    assert len(oriql.run_query("src_ip is null", evs, tenant_id="t").rows) == 2


def test_campo_desconhecido_com_sugestao():
    with pytest.raises(oriql.OriQLError) as e:
        oriql.parse_query("usr = alice")
    assert e.value.code == "E_FIELD"
    assert "user" in (e.value.hint or "")


def test_erro_de_sintaxe_com_linha_coluna():
    with pytest.raises(oriql.OriQLError) as e:
        oriql.parse_query("user = alice\n| stats")
    assert e.value.line == 2
    assert e.value.column is not None


def test_stats_count_by_sort_head(events):
    res = oriql.run_query(
        'event_type = auth | stats count() as n by user | sort -n | head 3',
        events, tenant_id="t-alpha")
    assert len(res.rows) <= 3
    ns = [r["n"] for r in res.rows]
    assert ns == sorted(ns, reverse=True)


def test_top(events):
    res = oriql.run_query("* | top 3 user", events, tenant_id="t-alpha")
    assert len(res.rows) == 3
    assert res.rows[0]["count"] >= res.rows[1]["count"]


def test_timechart_por_severidade_preenche_buckets(events):
    res = oriql.run_query("* | timechart span=1h count by severity",
                          events, tenant_id="t-alpha")
    buckets = {r["_bucket"] for r in res.rows}
    assert len(buckets) >= 23
    assert all("severity" in r for r in res.rows)


def test_dc_e_percentis(events):
    res = oriql.run_query("event_type = http | stats dc(user), p50(bytes), p95(bytes), p99(bytes)",
                          events, tenant_id="t-alpha")
    row = res.rows[0]
    assert row["dc_user"] >= 1
    assert row["p50_bytes"] <= row["p95_bytes"] <= row["p99_bytes"]


def test_eval_lower_concat():
    evs = [{"tenant_id": "t", "user": "ALICE", "host": "web"}]
    res = oriql.run_query('* | eval u = lower(user) | eval s = concat(host, "-", u)',
                          evs, tenant_id="t")
    assert res.rows[0]["u"] == "alice"
    assert res.rows[0]["s"] == "web-alice"


def test_texto_livre_e_campo():
    evs = [{"tenant_id": "t", "message": "failed password", "host": "web-01"},
           {"tenant_id": "t", "message": "failed password", "host": "db-01"}]
    res = oriql.run_query('"failed password" AND host = web-*', evs, tenant_id="t")
    assert len(res.rows) == 1


def test_isolamento_de_tenant(events):
    res = oriql.run_query("*", events, tenant_id="t-alpha")
    assert res.rows and all(r["tenant_id"] == "t-alpha" for r in res.rows)


def test_query_nao_consegue_trocar_tenant(events):
    res = oriql.run_query('tenant_id = "t-beta"', events, tenant_id="t-alpha")
    assert len(res.rows) == 0


def test_limites_utc_com_offset():
    evs = [{"tenant_id": "t", "@timestamp": "2025-01-01T02:59:59Z"},
           {"tenant_id": "t", "@timestamp": "2025-01-01T03:00:00Z"}]
    tf = "2025-01-01T00:00:00-03:00"
    tt = "2025-01-01T01:00:00-03:00"
    res = oriql.run_query("*", evs, tenant_id="t", time_from=tf, time_to=tt)
    assert len(res.rows) == 1
    # Ajuste da Cyber em 2026-12-27: a assercao original esperava o evento
    # 02:59:59Z, que esta FORA da janela convertida (00:00-03:00 = 03:00Z;
    # janela [03:00Z, 04:00Z)). O evento dentro da janela e o das 03:00:00Z,
    # na borda inicial (intervalo semiaberto). A propriedade verificada —
    # conversao do offset para UTC — fica preservada.
    assert res.rows[0]["@timestamp"] == "2025-01-01T03:00:00Z"


def test_intervalo_semiaberto():
    evs = [{"tenant_id": "t", "@timestamp": "2025-01-01T01:00:00Z"}]
    res = oriql.run_query("*", evs, tenant_id="t",
                          time_from="2025-01-01T00:00:00Z", time_to="2025-01-01T01:00:00Z")
    assert res.rows == []


def test_campos_nulos_tratados():
    evs = [{"tenant_id": "t", "user": None}]
    assert len(oriql.run_query("user = alice", evs, tenant_id="t").rows) == 0
    assert len(oriql.run_query("user is null", evs, tenant_id="t").rows) == 1


def test_desempenho_200000_eventos():
    big = synth.generate_events(count=200000, seed=3)
    t0 = time.perf_counter()
    oriql.run_query("event_type = auth AND outcome = failure | stats count() by user",
                    big, tenant_id="t-alpha")
    assert time.perf_counter() - t0 < 10
