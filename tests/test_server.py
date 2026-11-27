"""Unit tests for GrafanaClient, MCP audit workflows, and CLI mode using mocked HTTP transport."""

import json

import httpx
import pytest

from grafana_blind_alerts_mcp.grafana_client import GrafanaClient
from grafana_blind_alerts_mcp.server import (
    main,
    run_audit_blind_alert_rules,
    run_classify_zero_series_rule,
    run_list_alert_rules,
)


def _mock_ruler_transport() -> httpx.MockTransport:
    """Mock Grafana OSS Viewer permissions: Ruler API works, Provisioning & /api/datasources return 403."""
    ruler_payload = {
        "Infra": [
            {
                "name": "infra-group",
                "rules": [
                    {
                        "grafana_alert": {
                            "uid": "rule-healthy",
                            "title": "High CPU",
                            "namespace_uid": "infra",
                            "is_paused": False,
                            "data": [
                                {
                                    "datasourceUid": "prom-uid",
                                    "model": {
                                        "datasource": {"type": "prometheus", "uid": "prom-uid"},
                                        "expr": "node_cpu_usage > 90",
                                    },
                                }
                            ],
                        }
                    },
                    {
                        "grafana_alert": {
                            "uid": "rule-design",
                            "title": "Systemd Unit Failed",
                            "namespace_uid": "infra",
                            "is_paused": False,
                            "data": [
                                {
                                    "datasourceUid": "prom-uid",
                                    "model": {
                                        "datasource": {"type": "prometheus", "uid": "prom-uid"},
                                        "expr": 'node_systemd_unit_state{instance="app-01",state="failed"} == 1',
                                    },
                                }
                            ],
                        }
                    },
                    {
                        "grafana_alert": {
                            "uid": "rule-paused",
                            "title": "Maintenance Rule",
                            "namespace_uid": "infra",
                            "is_paused": True,
                            "data": [
                                {
                                    "datasourceUid": "prom-uid",
                                    "model": {
                                        "datasource": {"type": "prometheus", "uid": "prom-uid"},
                                        "expr": "dead_metric > 1",
                                    },
                                }
                            ],
                        }
                    },
                ],
            }
        ],
        "Apps": [
            {
                "name": "apps-group",
                "rules": [
                    {
                        "grafana_alert": {
                            "uid": "rule-orphan",
                            "title": "Retired Queue Depth",
                            "namespace_uid": "apps",
                            "is_paused": False,
                            "data": [
                                {
                                    "datasourceUid": "prom-uid",
                                    "model": {
                                        "datasource": {"type": "prometheus", "uid": "prom-uid"},
                                        "expr": "retired_queue_depth > 100",
                                    },
                                }
                            ],
                        }
                    },
                    {
                        "grafana_alert": {
                            "uid": "rule-loki-dead",
                            "title": "Removed Container Errors",
                            "namespace_uid": "apps",
                            "is_paused": False,
                            "data": [
                                {
                                    "datasourceUid": "loki-uid",
                                    "model": {
                                        "datasource": {"type": "loki", "uid": "loki-uid"},
                                        "expr": 'count_over_time({host="app-01",container="removed"} |= "ERR" [5m]) > 0',
                                    },
                                }
                            ],
                        }
                    },
                ],
            }
        ],
    }

    def handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if path == "/api/ruler/grafana/api/v1/rules":
            return httpx.Response(200, json=ruler_payload)
        if path in ("/api/v1/provisioning/alert-rules", "/api/datasources"):
            return httpx.Response(403, json={"message": "Forbidden for Viewer"})
        if path == "/api/datasources/proxy/uid/prom-uid/api/v1/query":
            q = request.url.params.get("query", "")
            if q == "node_cpu_usage > 90":
                return httpx.Response(
                    200,
                    json={"status": "success", "data": {"result": [{"value": [0, "95"]}]}},
                )
            if q in (
                'count({__name__="node_systemd_unit_state",instance="app-01"})',
                'count({__name__="node_cpu_usage"})',
            ):
                return httpx.Response(
                    200,
                    json={"status": "success", "data": {"result": [{"value": [0, "1"]}]}},
                )
            return httpx.Response(200, json={"status": "success", "data": {"result": []}})
        if path == "/api/datasources/proxy/uid/loki-uid/loki/api/v1/series":
            return httpx.Response(200, json={"status": "success", "data": []})
        return httpx.Response(404, json={"message": f"unexpected path {path}"})

    return httpx.MockTransport(handler)


def _mock_provisioning_fallback_transport() -> httpx.MockTransport:
    """Mock fallback to /api/v1/provisioning/alert-rules when Ruler API returns 404."""
    rules = [
        {
            "uid": "rule-healthy",
            "title": "High CPU",
            "folderUID": "infra",
            "isPaused": False,
            "data": [
                {"datasourceUid": "prom-uid", "model": {"expr": "node_cpu_usage > 90"}}
            ],
        },
        {
            "uid": "rule-masked",
            "title": "Masked Dead Metric",
            "folderUID": "apps",
            "isPaused": False,
            "data": [
                {
                    "datasourceUid": "prom-uid",
                    "model": {"expr": "sum(rate(dead_metric[5m])) or vector(0)"},
                }
            ],
        },
    ]
    datasources = [{"uid": "prom-uid", "type": "prometheus"}]

    def handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if path == "/api/ruler/grafana/api/v1/rules":
            return httpx.Response(404, json={"message": "not found"})
        if path == "/api/v1/provisioning/alert-rules":
            return httpx.Response(200, json=rules)
        if path == "/api/datasources":
            return httpx.Response(200, json=datasources)
        if path == "/api/datasources/proxy/uid/prom-uid/api/v1/query":
            q = request.url.params.get("query", "")
            if q in ("node_cpu_usage > 90", "sum(rate(dead_metric[5m])) or vector(0)"):
                return httpx.Response(
                    200,
                    json={"status": "success", "data": {"result": [{"value": [0, "1"]}]}},
                )
            return httpx.Response(200, json={"status": "success", "data": {"result": []}})
        return httpx.Response(404, json={"message": f"unexpected path {path}"})

    return httpx.MockTransport(handler)


def test_list_audit_and_classify_end_to_end_via_ruler_viewer():
    with GrafanaClient(
        base_url="https://grafana.example.com",
        token="viewer-token",
        transport=_mock_ruler_transport(),
    ) as client:
        listed = run_list_alert_rules(client)
        assert len(listed) == 5

        apps_only = run_list_alert_rules(client, folder="apps")
        assert [r["uid"] for r in apps_only] == ["rule-orphan", "rule-loki-dead"]

        report = run_audit_blind_alert_rules(client)
        assert report["summary"] == {
            "healthy": 1,
            "blind_total": 3,
            "orphaned_or_unverified": 2,
            "zero_by_design": 1,
            "errors": 0,
            "paused": 1,
        }
        orphan_uids = {r["uid"] for r in report["orphaned_or_unverified"]}
        assert orphan_uids == {"rule-orphan", "rule-loki-dead"}
        assert report["zero_by_design"][0]["uid"] == "rule-design"

        single = run_classify_zero_series_rule(
            client,
            expr='node_systemd_unit_state{instance="app-01",state="failed"} == 1',
            datasource_uid="prom-uid",
            datasource_type="prometheus",
        )
        assert single["classification"] == "zero_by_design"
        assert single["base_probes"] == {
            'count({__name__="node_systemd_unit_state",instance="app-01"})': 1
        }


def test_provisioning_fallback_when_ruler_unavailable():
    with GrafanaClient(
        base_url="https://grafana.example.com",
        token="admin-token",
        transport=_mock_provisioning_fallback_transport(),
    ) as client:
        report = run_audit_blind_alert_rules(client)
        assert report["summary"] == {
            "healthy": 1,
            "blind_total": 1,
            "orphaned_or_unverified": 1,
            "zero_by_design": 0,
            "errors": 0,
            "paused": 0,
        }
        assert report["orphaned_or_unverified"][0]["uid"] == "rule-masked"


def test_cli_audit_mode_exit_codes(capsys):
    with GrafanaClient(
        base_url="https://grafana.example.com",
        token="viewer-token",
        transport=_mock_ruler_transport(),
    ) as client:
        rc_fail = main(["--audit", "--fail-on-orphaned"], client=client)
        assert rc_fail == 1
        out_fail = json.loads(capsys.readouterr().out)
        assert out_fail["summary"]["orphaned_or_unverified"] == 2

        rc_ok = main(["--audit", "--folder", "infra", "--fail-on-orphaned"], client=client)
        assert rc_ok == 0
        out_ok = json.loads(capsys.readouterr().out)
        assert out_ok["summary"]["orphaned_or_unverified"] == 0


def test_datasource_type_falls_back_to_uid_endpoint_on_403():
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/api/datasources":
            return httpx.Response(403, json={"message": "Forbidden"})
        if request.url.path == "/api/datasources/uid/custom-loki":
            return httpx.Response(200, json={"uid": "custom-loki", "type": "loki"})
        return httpx.Response(404)

    with GrafanaClient(
        base_url="https://grafana.example.com",
        token="viewer-token",
        transport=httpx.MockTransport(handler),
    ) as client:
        assert client.get_datasource_type("custom-loki") == "loki"


def test_stage2_probe_error_fails_closed():
    """HTTP/PromQL errors during Stage 2 base-series probing must fail closed."""
    rules = [
        {
            "uid": "rule-zero",
            "title": "Zero Series Rule",
            "folderUID": "apps",
            "isPaused": False,
            "data": [{"datasourceUid": "prom-uid", "model": {"expr": "foo_metric > 10"}}],
        },
        {
            "uid": "rule-masked",
            "title": "Masked Rule",
            "folderUID": "apps",
            "isPaused": False,
            "data": [
                {
                    "datasourceUid": "prom-uid",
                    "model": {"expr": "bar_metric>0 or vector(0)"},
                }
            ],
        },
    ]

    def handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if path == "/api/ruler/grafana/api/v1/rules":
            return httpx.Response(404)
        if path == "/api/v1/provisioning/alert-rules":
            return httpx.Response(200, json=rules)
        if path == "/api/datasources":
            return httpx.Response(200, json=[{"uid": "prom-uid", "type": "prometheus"}])
        if path == "/api/datasources/proxy/uid/prom-uid/api/v1/query":
            q = request.url.params.get("query", "")
            if q == "foo_metric > 10":
                return httpx.Response(200, json={"status": "success", "data": {"result": []}})
            if q == "bar_metric>0 or vector(0)":
                return httpx.Response(
                    200, json={"status": "success", "data": {"result": [{"value": [0, "0"]}]}}
                )
            # Stage 2 probe fails with 500 -> must NOT be blessed as zero_by_design/healthy.
            return httpx.Response(500, json={"status": "error", "error": "upstream timeout"})
        return httpx.Response(404)

    with GrafanaClient(
        base_url="https://grafana.example.com",
        token="viewer-token",
        transport=httpx.MockTransport(handler),
    ) as client:
        report = run_audit_blind_alert_rules(client)
        assert report["summary"]["orphaned_or_unverified"] == 2
        assert report["summary"]["zero_by_design"] == 0
        assert report["summary"]["healthy"] == 0


def test_folder_filter_applied_before_limit():
    """Folder filtering must happen before applying the rule limit."""
    with GrafanaClient(
        base_url="https://grafana.example.com",
        token="viewer-token",
        transport=_mock_ruler_transport(),
    ) as client:
        # In _mock_ruler_transport, 3 Infra rules precede 2 Apps rules.
        report = run_audit_blind_alert_rules(client, folder="apps", limit=1)
        assert report["summary"]["orphaned_or_unverified"] == 1
        assert report["orphaned_or_unverified"][0]["uid"] == "rule-orphan"


def test_cross_rule_probe_caching():
    """Repeated base-series probes across multiple rules share a per-datasource cache."""
    probe_calls: list[str] = []
    rules = [
        {
            "uid": f"r-{i}",
            "title": f"Systemd failed {i}",
            "folderUID": "infra",
            "isPaused": False,
            "data": [
                {
                    "datasourceUid": "prom-uid",
                    "model": {
                        "expr": f'node_systemd_unit_state{{instance="app-01",unit="svc-{i}",state="failed"}} == 1'
                    },
                }
            ],
        }
        for i in range(3)
    ]

    def handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if path == "/api/ruler/grafana/api/v1/rules":
            return httpx.Response(404)
        if path == "/api/v1/provisioning/alert-rules":
            return httpx.Response(200, json=rules)
        if path == "/api/datasources":
            return httpx.Response(200, json=[{"uid": "prom-uid", "type": "prometheus"}])
        if path == "/api/datasources/proxy/uid/prom-uid/api/v1/query":
            q = request.url.params.get("query", "")
            if q.startswith("count("):
                probe_calls.append(q)
                return httpx.Response(
                    200, json={"status": "success", "data": {"result": [{"value": [0, "10"]}]}}
                )
            return httpx.Response(200, json={"status": "success", "data": {"result": []}})
        return httpx.Response(404)

    with GrafanaClient(
        base_url="https://grafana.example.com",
        token="viewer-token",
        transport=httpx.MockTransport(handler),
    ) as client:
        report = run_audit_blind_alert_rules(client)
        assert report["summary"]["zero_by_design"] == 3
        assert probe_calls == ['count({__name__="node_systemd_unit_state",instance="app-01"})']


def test_classify_lazy_metric_reports_effective_probe():
    """base_probes in classify_zero_series_rule must match the lazy-metric probe actually used."""

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/api/datasources/proxy/uid/prom-uid/api/v1/query":
            q = request.url.params.get("query", "")
            if q == 'count({job="ingest"})':
                return httpx.Response(
                    200, json={"status": "success", "data": {"result": [{"value": [0, "6"]}]}}
                )
            return httpx.Response(200, json={"status": "success", "data": {"result": []}})
        return httpx.Response(404)

    with GrafanaClient(
        base_url="https://grafana.example.com",
        token="viewer-token",
        transport=httpx.MockTransport(handler),
    ) as client:
        res = run_classify_zero_series_rule(
            client,
            expr='sum(increase(lazy_err_total{job="ingest"}[1h])) > 0',
            datasource_uid="prom-uid",
            datasource_type="prometheus",
            lazy_metrics=("lazy_err_total",),
        )
        assert res["classification"] == "zero_by_design"
        assert res["base_probes"] == {'count({job="ingest"})': 1}


def test_strict_viewer_unresolved_loki_uid_autodetects_logql():
    """If /api/datasources* returns 403 and rule lacks datasource.type, LogQL still routes to Loki."""
    ds_list_calls = 0
    loki_calls = 0
    ruler_payload = {
        "Logs": [
            {
                "name": "logs-group",
                "rules": [
                    {
                        "grafana_alert": {
                            "uid": "loki-1",
                            "title": "Nginx Errors",
                            "namespace_uid": "logs",
                            "is_paused": False,
                            "data": [
                                {
                                    "datasourceUid": "P8E80F9AEF21F6940",
                                    "model": {
                                        "expr": 'sum(count_over_time({host="edge-01",container="nginx"} |= "ERROR" [5m])) > 0'
                                    },
                                }
                            ],
                        }
                    },
                    {
                        "grafana_alert": {
                            "uid": "loki-2",
                            "title": "Missing Container",
                            "namespace_uid": "logs",
                            "is_paused": False,
                            "data": [
                                {
                                    "datasourceUid": "P8E80F9AEF21F6940",
                                    "model": {
                                        "expr": 'sum(count_over_time({host="edge-01",container="gone"} |= "ERROR" [5m])) > 0'
                                    },
                                }
                            ],
                        }
                    },
                ],
            }
        ]
    }

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal ds_list_calls, loki_calls
        path = request.url.path
        if path == "/api/ruler/grafana/api/v1/rules":
            return httpx.Response(200, json=ruler_payload)
        if path == "/api/datasources":
            ds_list_calls += 1
            return httpx.Response(403, json={"message": "Forbidden"})
        if path.startswith("/api/datasources/uid/"):
            return httpx.Response(403, json={"message": "Forbidden"})
        if path == "/api/datasources/proxy/uid/P8E80F9AEF21F6940/loki/api/v1/series":
            loki_calls += 1
            m = request.url.params.get("match[]", "")
            if 'container="nginx"' in m:
                return httpx.Response(200, json={"status": "success", "data": [{"host": "edge-01"}]})
            return httpx.Response(200, json={"status": "success", "data": []})
        return httpx.Response(404, json={"message": f"unexpected {path}"})

    with GrafanaClient(
        base_url="https://grafana.example.com",
        token="viewer-token",
        transport=httpx.MockTransport(handler),
    ) as client:
        report = run_audit_blind_alert_rules(client)
        assert report["summary"]["healthy"] == 1
        assert report["summary"]["orphaned_or_unverified"] == 1
        assert report["summary"]["errors"] == 0
        assert report["orphaned_or_unverified"][0]["datasource_type"] == "loki"
        assert ds_list_calls == 1
        assert loki_calls == 2


def test_datasource_uid_path_traversal_rejected():
    """Invalid datasource UIDs must raise ValueError before any HTTP request is issued."""
    requested_paths: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        requested_paths.append(request.url.path)
        return httpx.Response(200, json={"status": "success", "data": {"result": []}})

    with GrafanaClient(
        base_url="https://grafana.example.com",
        token="viewer-token",
        transport=httpx.MockTransport(handler),
    ) as client:
        for bad_uid in ("../admin", "foo/bar", "a..b", "uid?x=1", ""):
            with pytest.raises(ValueError, match="Invalid Grafana datasource UID"):
                client.prom_query_count(bad_uid, "up")
            with pytest.raises(ValueError, match="Invalid Grafana datasource UID"):
                client.loki_series_count(bad_uid, '{host="a"}')
            with pytest.raises(ValueError, match="Invalid Grafana datasource UID"):
                client.get_datasource_type(bad_uid)
    assert requested_paths == []


def test_scalar_result_type_does_not_pass_as_healthy():
    """scalar(dead_metric) returns resultType='scalar' with [ts, 'NaN'] (len 2) and must not be healthy."""
    rules = [
        {
            "uid": "rule-scalar-dead",
            "title": "Scalar Dead Metric",
            "folderUID": "apps",
            "isPaused": False,
            "data": [
                {
                    "datasourceUid": "prom-uid",
                    "model": {"expr": "scalar(dead_metric)"},
                }
            ],
        }
    ]

    def handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if path == "/api/ruler/grafana/api/v1/rules":
            return httpx.Response(404)
        if path == "/api/v1/provisioning/alert-rules":
            return httpx.Response(200, json=rules)
        if path == "/api/datasources":
            return httpx.Response(200, json=[{"uid": "prom-uid", "type": "prometheus"}])
        if path == "/api/datasources/proxy/uid/prom-uid/api/v1/query":
            q = request.url.params.get("query", "")
            if q == "scalar(dead_metric)":
                return httpx.Response(
                    200,
                    json={
                        "status": "success",
                        "data": {
                            "resultType": "scalar",
                            "result": [1700000000, "NaN"],
                        },
                    },
                )
            return httpx.Response(
                200,
                json={
                    "status": "success",
                    "data": {"resultType": "vector", "result": []},
                },
            )
        return httpx.Response(404)

    with GrafanaClient(
        base_url="https://grafana.example.com",
        token="viewer-token",
        transport=httpx.MockTransport(handler),
    ) as client:
        count, err = client.prom_query_count("prom-uid", "scalar(dead_metric)")
        assert err == ""
        assert count == 0

        report = run_audit_blind_alert_rules(client)
        assert report["summary"]["healthy"] == 0
        assert report["summary"]["orphaned_or_unverified"] == 1
        assert report["orphaned_or_unverified"][0]["uid"] == "rule-scalar-dead"


def test_cli_limit_default_unlimited_and_truncation_warning(capsys):
    with GrafanaClient(
        base_url="https://grafana.example.com",
        token="viewer-token",
        transport=_mock_ruler_transport(),
    ) as client:
        rc_all = main(["--audit"], client=client)
        assert rc_all == 0
        captured_all = capsys.readouterr()
        assert captured_all.err == ""
        report_all = json.loads(captured_all.out)
        assert report_all["total_rules"] == 5
        assert report_all["audited_rules"] == 5
        assert report_all["truncated"] is False

        rc_trunc = main(["--audit", "--limit", "2"], client=client)
        assert rc_trunc == 0
        captured_trunc = capsys.readouterr()
        assert "truncated by --limit 2" in captured_trunc.err
        report_trunc = json.loads(captured_trunc.out)
        assert report_trunc["total_rules"] == 5
        assert report_trunc["audited_rules"] == 2
        assert report_trunc["truncated"] is True


def test_cli_fail_closed_on_stage1_datasource_errors(capsys):
    """Stage 1 proxy 403/500 errors must exit 1 under --fail-on-orphaned and --fail-on-errors."""
    rules = [
        {
            "uid": "rule-err",
            "title": "Forbidden Datasource Rule",
            "folderUID": "apps",
            "isPaused": False,
            "data": [{"datasourceUid": "prom-uid", "model": {"expr": "up == 0"}}],
        }
    ]

    def handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if path == "/api/ruler/grafana/api/v1/rules":
            return httpx.Response(404)
        if path == "/api/v1/provisioning/alert-rules":
            return httpx.Response(200, json=rules)
        if path == "/api/datasources":
            return httpx.Response(200, json=[{"uid": "prom-uid", "type": "prometheus"}])
        if path == "/api/datasources/proxy/uid/prom-uid/api/v1/query":
            return httpx.Response(403, json={"message": "Forbidden"})
        return httpx.Response(404)

    with GrafanaClient(
        base_url="https://grafana.example.com",
        token="viewer-token",
        transport=httpx.MockTransport(handler),
    ) as client:
        rc1 = main(["--audit", "--fail-on-orphaned"], client=client)
        assert rc1 == 1
        out1 = json.loads(capsys.readouterr().out)
        assert out1["summary"]["errors"] == 1
        assert out1["summary"]["orphaned_or_unverified"] == 0

        rc2 = main(["--audit", "--fail-on-errors"], client=client)
        assert rc2 == 1
        capsys.readouterr()

        rc3 = main(["--audit"], client=client)
        assert rc3 == 0
        capsys.readouterr()


def test_null_data_and_non_dict_json_responses_do_not_crash():
    """Proxy responses with data=null or non-dict JSON must return tuples, not raise TypeError."""

    def handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if path == "/api/datasources/proxy/uid/prom-null/api/v1/query":
            return httpx.Response(200, json={"status": "success", "data": None})
        if path == "/api/datasources/proxy/uid/prom-list/api/v1/query":
            return httpx.Response(200, json=[])
        if path == "/api/datasources/proxy/uid/loki-null/loki/api/v1/series":
            return httpx.Response(200, json={"status": "success", "data": None})
        if path == "/api/datasources/proxy/uid/loki-list/loki/api/v1/series":
            return httpx.Response(200, json=[])
        return httpx.Response(404)

    with GrafanaClient(
        base_url="https://grafana.example.com",
        token="viewer-token",
        transport=httpx.MockTransport(handler),
    ) as client:
        assert client.prom_query_count("prom-null", "up") == (0, "")
        cnt_p, err_p = client.prom_query_count("prom-list", "up")
        assert cnt_p is None and "non-object" in err_p

        assert client.loki_series_count("loki-null", '{host="a"}') == (0, "")
        cnt_l, err_l = client.loki_series_count("loki-list", '{host="a"}')
        assert cnt_l is None and "non-object" in err_l


def test_list_alert_rules_tolerates_malformed_uid_and_classify_rejects_it():
    """run_list_alert_rules must not crash on one bad UID; classify must validate UID upfront."""
    ruler_payload = {
        "Infra": [
            {
                "name": "g",
                "rules": [
                    {
                        "grafana_alert": {
                            "uid": "r-bad",
                            "title": "Bad UID Rule",
                            "namespace_uid": "infra",
                            "is_paused": False,
                            "data": [{"datasourceUid": "../admin", "model": {"expr": "up == 0"}}],
                        }
                    }
                ],
            }
        ]
    }

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/api/ruler/grafana/api/v1/rules":
            return httpx.Response(200, json=ruler_payload)
        return httpx.Response(404)

    with GrafanaClient(
        base_url="https://grafana.example.com",
        token="viewer-token",
        transport=httpx.MockTransport(handler),
    ) as client:
        listed = run_list_alert_rules(client)
        assert len(listed) == 1
        assert listed[0]["uid"] == "r-bad"
        assert listed[0]["datasource_type"] is None

        with pytest.raises(ValueError, match="Invalid Grafana datasource UID"):
            run_classify_zero_series_rule(
                client,
                expr="vector(0) > 1",
                datasource_uid="../admin",
                datasource_type="prometheus",
            )
