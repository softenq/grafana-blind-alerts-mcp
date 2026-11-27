"""Unit tests for GrafanaClient, MCP audit workflows, and CLI mode using mocked HTTP transport."""

import json
import httpx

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
