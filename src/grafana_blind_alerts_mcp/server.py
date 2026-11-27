"""FastMCP server exposing read-only Grafana blind alert auditing tools."""

from __future__ import annotations

import json
import os
from typing import Any

from mcp.server.fastmcp import FastMCP

from .classifier import (
    classify_blind_expression,
    extract_base_selectors,
    extract_loki_selectors,
    is_loki_expr,
    is_rule_blind,
)
from .grafana_client import GrafanaClient

mcp = FastMCP("grafana-blind-alerts")


def _parse_lazy_metrics() -> tuple[str, ...]:
    raw = os.environ.get("LAZY_METRICS", "")
    if not raw.strip():
        return ()
    return tuple(m.strip() for m in raw.split(",") if m.strip())


def _extract_primary_query(rule: dict[str, Any]) -> tuple[str | None, str | None]:
    for item in rule.get("data", []):
        ds_uid = str(item.get("datasourceUid", ""))
        model = item.get("model", {})
        expr = model.get("expr")
        if expr and ds_uid not in ("__expr__", "-100", ""):
            return str(expr), ds_uid
    return None, None


def _make_probes(client: GrafanaClient, datasource_uid: str):
    prom_cache: dict[str, int] = {}
    loki_cache: dict[str, int] = {}

    def prom_probe(query: str) -> int:
        if query not in prom_cache:
            count, err = client.prom_query_count(datasource_uid, query)
            prom_cache[query] = 1 if err else int(count or 0)
        return prom_cache[query]

    def loki_probe(selector: str) -> int:
        if selector not in loki_cache:
            count, err = client.loki_series_count(datasource_uid, selector)
            loki_cache[selector] = 1 if err else int(count or 0)
        return loki_cache[selector]

    return prom_probe, loki_probe


def run_list_alert_rules(
    client: GrafanaClient, folder: str | None = None
) -> list[dict[str, Any]]:
    """Return summarized provisioned Grafana alert rules."""
    rules = client.list_alert_rules()
    out: list[dict[str, Any]] = []
    for rule in rules:
        folder_uid = str(rule.get("folderUID", ""))
        if folder and folder.lower() not in folder_uid.lower():
            continue
        expr, ds_uid = _extract_primary_query(rule)
        ds_type = client.get_datasource_type(ds_uid) if ds_uid else None
        out.append(
            {
                "uid": rule.get("uid"),
                "title": rule.get("title"),
                "folder_uid": folder_uid,
                "paused": bool(rule.get("isPaused", False)),
                "datasource_uid": ds_uid,
                "datasource_type": ds_type,
                "expr": expr,
            }
        )
    return out


def run_audit_blind_alert_rules(
    client: GrafanaClient,
    folder: str | None = None,
    limit: int = 200,
    lazy_metrics: tuple[str, ...] = (),
) -> dict[str, Any]:
    """Audit provisioned Grafana alert rules for silent zero-series blindness."""
    rules = client.list_alert_rules()
    orphaned: list[dict[str, Any]] = []
    zero_by_design: list[dict[str, Any]] = []
    errors: list[dict[str, Any]] = []
    paused: list[str] = []
    healthy = 0

    for rule in rules[:limit]:
        title = str(rule.get("title", ""))
        folder_uid = str(rule.get("folderUID", ""))
        if folder and folder.lower() not in folder_uid.lower():
            continue
        if rule.get("isPaused"):
            paused.append(title)
            continue

        expr, ds_uid = _extract_primary_query(rule)
        if not expr or not ds_uid:
            continue

        ds_type = client.get_datasource_type(ds_uid)
        prom_probe, loki_probe = _make_probes(client, ds_uid)

        if is_loki_expr(expr, ds_type):
            selectors = extract_loki_selectors(expr, datasource_type="loki")
            if not selectors:
                count, err = 0, ""
            else:
                counts: list[int] = []
                err = ""
                for sel in sorted(selectors):
                    c, e = client.loki_series_count(ds_uid, sel)
                    if e:
                        err = e
                        break
                    counts.append(int(c or 0))
                count = min(counts) if counts and not err else None
        else:
            count, err = client.prom_query_count(ds_uid, expr)

        if err or count is None:
            errors.append(
                {
                    "uid": rule.get("uid"),
                    "title": title,
                    "datasource_uid": ds_uid,
                    "error": err or "empty response",
                    "expr": expr,
                }
            )
            continue

        if is_rule_blind(
            expr,
            count,
            prom_probe,
            loki_probe=loki_probe,
            datasource_type=ds_type,
            lazy_metrics=lazy_metrics,
        ):
            classification = classify_blind_expression(
                expr,
                prom_probe,
                loki_probe=loki_probe,
                datasource_type=ds_type,
                lazy_metrics=lazy_metrics,
            )
            entry = {
                "uid": rule.get("uid"),
                "title": title,
                "datasource_uid": ds_uid,
                "datasource_type": ds_type,
                "series_count": count,
                "classification": classification,
                "expr": expr,
            }
            if classification == "zero_by_design":
                zero_by_design.append(entry)
            else:
                orphaned.append(entry)
        else:
            healthy += 1

    return {
        "summary": {
            "healthy": healthy,
            "blind_total": len(orphaned) + len(zero_by_design),
            "orphaned_or_unverified": len(orphaned),
            "zero_by_design": len(zero_by_design),
            "errors": len(errors),
            "paused": len(paused),
        },
        "orphaned_or_unverified": orphaned,
        "zero_by_design": zero_by_design,
        "errors": errors,
        "paused_titles": paused,
    }


def run_classify_zero_series_rule(
    client: GrafanaClient,
    expr: str,
    datasource_uid: str,
    datasource_type: str | None = None,
    lazy_metrics: tuple[str, ...] = (),
) -> dict[str, Any]:
    """Classify a single PromQL/LogQL expression by probing underlying series."""
    ds_type = datasource_type or client.get_datasource_type(datasource_uid)
    prom_probe, loki_probe = _make_probes(client, datasource_uid)

    classification = classify_blind_expression(
        expr,
        prom_probe,
        loki_probe=loki_probe,
        datasource_type=ds_type,
        lazy_metrics=lazy_metrics,
    )

    if is_loki_expr(expr, ds_type):
        selectors = sorted(extract_loki_selectors(expr, datasource_type="loki"))
        probes = {sel: loki_probe(sel) for sel in selectors}
    else:
        base = sorted(
            extract_base_selectors(expr, datasource_type=ds_type),
            key=lambda b: (b.metric, b.address_matchers),
        )
        probes = {b.to_probe_query(): prom_probe(b.to_probe_query()) for b in base}

    return {
        "expr": expr,
        "datasource_uid": datasource_uid,
        "datasource_type": ds_type,
        "classification": classification,
        "base_probes": probes,
    }


@mcp.tool()
def list_grafana_alert_rules(folder: str | None = None) -> str:
    """List Grafana-managed alert rules with datasource UIDs and primary queries.

    Args:
        folder: Optional case-insensitive substring to filter by folderUID.
    """
    with GrafanaClient() as client:
        rules = run_list_alert_rules(client, folder=folder)
    return json.dumps({"count": len(rules), "rules": rules}, indent=2)


@mcp.tool()
def audit_blind_alert_rules(folder: str | None = None, limit: int = 200) -> str:
    """Audit Grafana alert rules to find broken zero-series (blind) rules.

    Separates rules that are intentionally silent (`zero_by_design`, e.g.
    `absent()` guards or live threshold filters) from broken rules whose
    underlying metric or target no longer exists (`orphaned_or_unverified`).

    Args:
        folder: Optional case-insensitive substring to filter by folderUID.
        limit: Maximum number of rules to inspect (default 200).
    """
    with GrafanaClient() as client:
        report = run_audit_blind_alert_rules(
            client, folder=folder, limit=limit, lazy_metrics=_parse_lazy_metrics()
        )
    return json.dumps(report, indent=2)


@mcp.tool()
def classify_zero_series_rule(
    expr: str, datasource_uid: str, datasource_type: str = "prometheus"
) -> str:
    """Classify a single PromQL or LogQL alert expression without threshold filters.

    Args:
        expr: Full PromQL or LogQL expression returning zero series.
        datasource_uid: Grafana datasource UID bound to the rule.
        datasource_type: Either 'prometheus' or 'loki'.
    """
    with GrafanaClient() as client:
        result = run_classify_zero_series_rule(
            client,
            expr=expr,
            datasource_uid=datasource_uid,
            datasource_type=datasource_type,
            lazy_metrics=_parse_lazy_metrics(),
        )
    return json.dumps(result, indent=2)


def main() -> None:
    """Run the stdio MCP server."""
    mcp.run(transport="stdio")


if __name__ == "__main__":
    main()
