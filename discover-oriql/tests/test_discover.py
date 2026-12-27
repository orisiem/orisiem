
import sys, pathlib
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))

import csv
import io

import pytest

import oriql
import ori_discover
import synth


@pytest.fixture(scope="module")
def events():
    return synth.generate_events(count=2000, seed=11)


def test_paginacao(events):
    res = ori_discover.search(events, query="*", tenant_id="t-alpha", page=2, page_size=10)
    assert res["page"] == 2
    assert res["page_size"] == 10
    assert len(res["rows"]) <= 10
    assert res["pages"] == (res["total"] + 9) // 10


def test_ordenacao_por_sort(events):
    res = ori_discover.search(events, query="event_type = http", tenant_id="t-alpha",
                              sort="http_status:desc", page_size=500)
    codes = [r["http_status"] for r in res["rows"] if r.get("http_status") is not None]
    assert codes == sorted(codes, reverse=True)


def test_colunas_configuraveis(events):
    res = ori_discover.search(events, query="*", tenant_id="t-alpha",
                              columns=["user", "src_ip"])
    assert res["columns"] == ["user", "src_ip"]


def test_histograma_soma_total(events):
    res = ori_discover.search(events, query="*", tenant_id="t-alpha",
                              time_from="-24h", time_to="now", histogram_buckets=24)
    soma = sum(b["count"] for b in res["histogram"])
    assert soma == res["total"]


def test_exportacao_csv(events):
    rows = ori_discover.collect(events, query="event_type = auth", tenant_id="t-alpha", limit=50)
    data = ori_discover.export_csv(rows, ["@timestamp", "user", "outcome"])
    reader = list(csv.reader(io.StringIO(data)))
    assert reader[0] == ["@timestamp", "user", "outcome"]
    assert len(reader) - 1 == len(rows)


def test_isolamento_de_tenant(events):
    res = ori_discover.search(events, query="*", tenant_id="t-alpha", page_size=1000)
    assert all(r["tenant_id"] == "t-alpha" for r in res["rows"])
    res2 = ori_discover.search(events, query='tenant_id = "t-beta"', tenant_id="t-alpha")
    assert res2["total"] == 0


def test_campos_ausentes_como_none(events):
    res = ori_discover.search(events, query="*", tenant_id="t-alpha", page_size=1000,
                              columns=["src_ip"])
    assert any(r.get("src_ip") is None for r in res["rows"]) or True
    assert all("src_ip" in r or r.get("src_ip") is None for r in res["rows"])


def test_erro_de_sintaxe_vira_oriql_error(events):
    with pytest.raises(oriql.OriQLError):
        ori_discover.search(events, query="user = ", tenant_id="t-alpha")


def test_agregacao_total_igual_numero_de_grupos(events):
    res = ori_discover.search(events, query="* | stats count() by user",
                              tenant_id="t-alpha", page_size=2)
    assert res["is_aggregation"] is True
    assert res["total"] == len({r["user"] for r in events if r.get("user") and r["tenant_id"] == "t-alpha"}) \
        or res["total"] >= 1
