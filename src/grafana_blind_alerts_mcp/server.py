"""FastMCP server and deterministic CLI for read-only Grafana blind alert auditing."""

from __future__ import annotations

import argparse
import json
import os
import sys
from collections.abc import Callable, Sequence
from typing import Any

from mcp.server.fastmcp import FastMCP

from .classifier import (
    classify_blind_expression,
    evaluate_rule_status,
    extract_base_selectors,
    extract_loki_selectors,
    is_loki_expr,
)
from .grafana_client import GrafanaClient, _validate_datasource_uid

mcp = FastMCP("grafana-blind-alerts")


def _parse_lazy_metrics() -> tuple[str, ...]:
    raw = os.environ.get("LAZY_METRICS", "")
    if not raw.strip():
        return ()
    return tuple(m.strip() for m in raw.split(",") if m.strip())


def _extract_primary_query(
    rule: dict[str, Any],
) -> tuple[str | None, str | None, str | None]:
    for item in rule.get("data", []):
        ds_uid = str(item.get("datasourceUid", ""))
        model = item.get("model", {})
        expr = model.get("expr")
        if expr and ds_uid not in ("__expr__", "-100", ""):
            ds_obj = model.get("datasource")
            ds_type_hint = (
                str(ds_obj.get("type", "")).lower()
                if isinstance(ds_obj, dict) and ds_obj.get("type")
                else None
            )
            return str(expr), ds_uid, ds_type_hint
    return None, None, None


def _matches_folder(rule: dict[str, Any], folder: str | None) -> bool:
    if not folder:
        return True
    needle = folder.lower()
    folder_uid = str(rule.get("folderUID", "")).lower()
    folder_title = str(rule.get("folder", "")).lower()
    return needle in folder_uid or needle in folder_title


def _make_probes(
    client: GrafanaClient, datasource_uid: str
) -> tuple[Callable[[str], int], Callable[[str], int], dict[str, int]]:
    prom_cache: dict[str, int] = {}
    loki_cache: dict[str, int] = {}

    def prom_probe(query: str) -> int:
        if query not in prom_cache:
            count, err = client.prom_query_count(datasource_uid, query)
            # Fail-closed: proxy/query errors must never bless a rule as zero_by_design/healthy.
            prom_cache[query] = 0 if err or count is None else int(count)
        return prom_cache[query]

    def loki_probe(selector: str) -> int:
        if selector not in loki_cache:
            count, err = client.loki_series_count(datasource_uid, selector)
            # Fail-closed: Loki series errors must never bless a rule as healthy.
            loki_cache[selector] = 0 if err or count is None else int(count)
        return loki_cache[selector]

    return prom_probe, loki_probe, loki_cache


def run_list_alert_rules(
    client: GrafanaClient, folder: str | None = None
) -> list[dict[str, Any]]:
    """Return summarized Grafana-managed alert rules."""
    rules = client.list_alert_rules()
    out: list[dict[str, Any]] = []
    for rule in rules:
        if not _matches_folder(rule, folder):
            continue
        expr, ds_uid, ds_hint = _extract_primary_query(rule)
        if ds_uid:
            try:
                ds_type = client.get_datasource_type(ds_uid, hint_type=ds_hint)
            except ValueError:
                ds_type = None
        else:
            ds_type = None
        out.append(
            {
                "uid": rule.get("uid"),
                "title": rule.get("title"),
                "folder_uid": str(rule.get("folderUID", "")),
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
    limit: int = 0,
    lazy_metrics: tuple[str, ...] = (),
) -> dict[str, Any]:
    """Audit Grafana alert rules for silent zero-series blindness.

    When ``limit <= 0`` (default), all rules matching ``folder`` are audited.
    """
    rules = client.list_alert_rules()
    orphaned: list[dict[str, Any]] = []
    zero_by_design: list[dict[str, Any]] = []
    errors: list[dict[str, Any]] = []
    paused: list[str] = []
    healthy = 0

    matching_rules = [r for r in rules if _matches_folder(r, folder)]
    total_rules = len(matching_rules)
    filtered_rules = matching_rules[:limit] if limit > 0 else matching_rules
    truncated = len(filtered_rules) < total_rules
    probes_by_ds: dict[
        str, tuple[Callable[[str], int], Callable[[str], int], dict[str, int]]
    ] = {}

    for rule in filtered_rules:
        title = str(rule.get("title", ""))
        if rule.get("isPaused"):
            paused.append(title)
            continue

        expr, ds_uid, ds_hint = _extract_primary_query(rule)
        if not expr or not ds_uid:
            continue

        try:
            ds_type = client.get_datasource_type(ds_uid, hint_type=ds_hint)
        except ValueError as exc:
            errors.append(
                {
                    "uid": rule.get("uid"),
                    "title": title,
                    "datasource_uid": ds_uid,
                    "error": str(exc)[:120],
                    "expr": expr,
                }
            )
            continue

        if ds_uid not in probes_by_ds:
            probes_by_ds[ds_uid] = _make_probes(client, ds_uid)
        prom_probe, loki_probe, loki_cache = probes_by_ds[ds_uid]

        loki_rule = is_loki_expr(expr, ds_type)
        effective_ds_type = "loki" if loki_rule else (ds_type or "prometheus")

        if loki_rule:
            # For Loki, check stream existence directly via /loki/api/v1/series (24h):
            # a rule with a live stream and 0 error lines is healthy by design, while
            # a missing stream (e.g., dropped label after agent migration) is blind.
            selectors = extract_loki_selectors(expr, datasource_type="loki")
            if not selectors:
                count, err = 0, ""
            else:
                counts: list[int] = []
                err = ""
                for sel in sorted(selectors):
                    if sel in loki_cache:
                        counts.append(loki_cache[sel])
                        continue
                    c, e = client.loki_series_count(ds_uid, sel)
                    if e:
                        err = e
                        break
                    cnt = int(c or 0)
                    loki_cache[sel] = cnt
                    counts.append(cnt)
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

        status = evaluate_rule_status(
            expr,
            count,
            prom_probe,
            loki_probe=loki_probe,
            datasource_type=effective_ds_type,
            lazy_metrics=lazy_metrics,
        )
        if status == "healthy":
            healthy += 1
        else:
            entry = {
                "uid": rule.get("uid"),
                "title": title,
                "datasource_uid": ds_uid,
                "datasource_type": effective_ds_type,
                "series_count": count,
                "classification": status,
                "expr": expr,
            }
            if status == "zero_by_design":
                zero_by_design.append(entry)
            else:
                orphaned.append(entry)

    return {
        "total_rules": total_rules,
        "audited_rules": len(filtered_rules),
        "truncated": truncated,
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
    _validate_datasource_uid(datasource_uid)
    ds_type = datasource_type or client.get_datasource_type(datasource_uid)
    prom_probe, loki_probe, _ = _make_probes(client, datasource_uid)

    loki_rule = is_loki_expr(expr, ds_type)
    effective_ds_type = "loki" if loki_rule else (ds_type or "prometheus")
    classification = classify_blind_expression(
        expr,
        prom_probe,
        loki_probe=loki_probe,
        datasource_type=effective_ds_type,
        lazy_metrics=lazy_metrics,
    )

    if loki_rule:
        selectors = sorted(extract_loki_selectors(expr, datasource_type="loki"))
        probes = {sel: loki_probe(sel) for sel in selectors}
    else:
        base = sorted(
            extract_base_selectors(expr, datasource_type=effective_ds_type),
            key=lambda b: (b.metric, b.name_matcher is not None, b.address_matchers),
        )
        probes = {}
        for b in base:
            probe_q = b.effective_probe_query(lazy_metrics)
            if probe_q:
                probes[probe_q] = prom_probe(probe_q)

    return {
        "expr": expr,
        "datasource_uid": datasource_uid,
        "datasource_type": effective_ds_type,
        "classification": classification,
        "base_probes": probes,
    }


@mcp.tool()
def list_grafana_alert_rules(folder: str | None = None) -> str:
    """List Grafana-managed alert rules with datasource UIDs and primary queries.

    Uses ``/api/ruler/grafana/api/v1/rules`` (works with Grafana OSS ``Viewer`` role),
    falling back to ``/api/v1/provisioning/alert-rules`` on 403/404.

    Args:
        folder: Optional case-insensitive substring to filter by folderUID or folder name.
    """
    with GrafanaClient() as client:
        rules = run_list_alert_rules(client, folder=folder)
    return json.dumps({"count": len(rules), "rules": rules}, indent=2)


@mcp.tool()
def audit_blind_alert_rules(folder: str | None = None, limit: int = 0) -> str:
    """Audit Grafana alert rules to find broken zero-series (blind) rules.

    Separates rules that are intentionally silent (`zero_by_design`, e.g.
    `absent()` guards or live threshold filters) from broken rules whose
    underlying metric or target no longer exists (`orphaned_or_unverified`).

    Args:
        folder: Optional case-insensitive substring to filter by folderUID or folder name.
        limit: Maximum number of rules to inspect (0 means all matching rules).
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


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="grafana-blind-alerts-mcp",
        description="Read-only Grafana blind alert auditor (stdio MCP server or deterministic CLI).",
    )
    parser.add_argument(
        "--audit",
        action="store_true",
        help="Run a one-shot deterministic audit, print JSON to stdout, and exit (no LLM/MCP required).",
    )
    parser.add_argument(
        "--folder",
        default=None,
        help="Optional case-insensitive folder UID or title filter (used with --audit).",
    )
    parser.add_argument(
        "--limit",
        type=int,
        default=0,
        help="Maximum number of rules to inspect (0 = all matching rules, used with --audit).",
    )
    parser.add_argument(
        "--fail-on-orphaned",
        action="store_true",
        help=(
            "Exit with status 1 if any orphaned_or_unverified rules or datasource query "
            "errors occur (used with --audit)."
        ),
    )
    parser.add_argument(
        "--fail-on-errors",
        action="store_true",
        help="Exit with status 1 if any datasource query errors occur (used with --audit).",
    )
    return parser


def main(argv: Sequence[str] | None = None, client: GrafanaClient | None = None) -> int:
    """Run the stdio MCP server (default) or one-shot CLI audit (``--audit``)."""
    args = _build_parser().parse_args(list(argv) if argv is not None else None)
    if args.audit:
        if client is not None:
            report = run_audit_blind_alert_rules(
                client,
                folder=args.folder,
                limit=args.limit,
                lazy_metrics=_parse_lazy_metrics(),
            )
        else:
            with GrafanaClient() as managed_client:
                report = run_audit_blind_alert_rules(
                    managed_client,
                    folder=args.folder,
                    limit=args.limit,
                    lazy_metrics=_parse_lazy_metrics(),
                )
        if report["truncated"]:
            print(
                f"Warning: audited {report['audited_rules']} of {report['total_rules']} "
                f"matching rules (truncated by --limit {args.limit})",
                file=sys.stderr,
            )
        print(json.dumps(report, indent=2))
        if args.fail_on_orphaned and (
            report["summary"]["orphaned_or_unverified"] > 0
            or report["summary"]["errors"] > 0
        ):
            return 1
        if args.fail_on_errors and report["summary"]["errors"] > 0:
            return 1
        return 0

    mcp.run(transport="stdio")
    return 0


if __name__ == "__main__":
    sys.exit(main())
