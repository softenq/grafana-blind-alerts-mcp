"""Unit tests for GrafanaClient and MCP audit workflows using mocked HTTP transport."""

import json
import httpx

from grafana_blind_alerts_mcp.grafana_client import GrafanaClient
from grafana_blind_alerts_mcp.server import (
    run_audit_blind_alert_rules,
    run_classify_zero_series_rule,
    run_list_alert_rules,
)


def _mock_transport() -> httpx.MockTransport:
    rules = [
        {
            "uid": "rule-healthy",
            "title": "High CPU",
            "folderUID": "infra",
            "isPaused": False,
            "data": [
                {
                    "datasourceUid": "prom-uid",
                    "model": {"expr": "node_cpu_usage > 90"},
                }
            ],
        },
        {
            "uid": "rule-orphan",
            "title": "Retired Queue Depth",
            "folderUID": "apps",
            "isPaused": False,
            "data": [
                {
                    "datasourceUid": "prom-uid",
                    "model": {"expr": "retired_queue_depth > 100"},
                }
            ],
        },
        {
            "uid": "rule-design",
            "title": "Systemd Unit Failed",
            "folderUID": "infra",
            "isPaused": False,
            "data": [
                {
                    "datasourceUid": "prom-uid",
                    "model": {
                        "expr": 'node_systemd_unit_state{instance="app-01",state="failed"} == 1'
                    },
                }
            ],
        },
        {
            "uid": "rule-paused",
            "title": "Maintenance Rule",
            "folderUID": "infra",
            "isPaused": True,
            "data": [
                {"datasourceUid": "prom-uid", "model": {"expr": "dead_metric > 1"}}
            ],
        },
        {
            "uid": "rule-loki-dead",
            "title": "Removed Container Errors",
            "folderUID": "apps",
            "isPaused": False,
            "data": [
                {
                    "datasourceUid": "loki-uid",
                    "model": {
                        "expr": 'count_over_time({host="app-01",container="removed"} |= "ERR" [5m]) > 0'
                    },
                }
            ],
        },
    ]
    datasources = [
        {"uid": "prom-uid", "type": "prometheus"},
        {"uid": "loki-uid", "type": "loki"},
    ]

    def handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if path == "/api/v1/provisioning/alert-rules":
            return httpx.Response(200, json=rules)
        if path == "/api/datasources":
            return httpx.Response(200, json=datasources)
        if path == "/api/datasources/proxy/uid/prom-uid/api/v1/query":
            q = request.url.params.get("query", "")
            if q == "node_cpu_usage > 90":
                return httpx.Response(
                    200, json={"status": "success", "data": {"result": [{"value": [0, "95"]}]}}
                )
            if q in (
                'count({__name__="node_systemd_unit_state",instance="app-01"})',
                'count({__name__="node_cpu_usage"})',
            ):
                return httpx.Response(
                    200, json={"status": "success", "data": {"result": [{"value": [0, "1"]}]}}
                )
            return httpx.Response(200, json={"status": "success", "data": {"result": []}})
        if path == "/api/datasources/proxy/uid/loki-uid/loki/api/v1/series":
            return httpx.Response(200, json={"status": "success", "data": []})
        return httpx.Response(404, json={"message": f"unexpected path {path}"})

    return httpx.MockTransport(handler)


def test_list_audit_and_classify_end_to_end():
    with GrafanaClient(
        base_url="https://grafana.example.com",
        token="viewer-token",
        transport=_mock_transport(),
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
        )
        assert single["classification"] == "zero_by_design"
        assert single["base_probes"] == {
            'count({__name__="node_systemd_unit_state",instance="app-01"})': 1
        }
