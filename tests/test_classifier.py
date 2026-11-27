"""Offline unit tests for the PromQL/LogQL blind-alert classifier."""

from grafana_blind_alerts_mcp.classifier import (
    classify_blind_expression,
    extract_base_selectors,
    extract_loki_selectors,
    is_rule_blind,
    strip_absent_calls,
)

LIVE_SERIES = {
    'count({__name__="up"})': 3,
    'count({__name__="up",job="prometheus"})': 1,
    'count({__name__="node_hwmon_temp_celsius"})': 4,
    'count({__name__="podcast_last_transcript_seconds"})': 1,
    'count({__name__="litellm_proxy_total_requests_metric_total"})': 2,
    'count({__name__="smartctl_temperature_celsius"})': 5,
    'count({__name__="node_systemd_unit_state",instance="app-01"})': 10,
    'count({__name__="pipeline_processed_events",job="ingest"})': 6,
    'count({job="ingest"})': 6,
    'count({__name__="upload_success",job="ingest"})': 1,
}

LOKI_LIVE_STREAMS = {
    '{host="edge-01",container="nginx"}': 3,
    '{host="worker-01",service_name="api"}': 2,
}


def fake_prom(query: str) -> int:
    return LIVE_SERIES.get(query, 0)


def fake_loki(selector: str) -> int:
    return LOKI_LIVE_STREAMS.get(selector, 0)


def test_orphaned_metric_detected():
    assert (
        classify_blind_expression("legacy_queue_depth > 0", fake_prom)
        == "orphaned_or_unverified"
    )
    assert (
        classify_blind_expression(
            "sum(rate(nonexistent_metric_xyz[5m]))", fake_prom
        )
        == "orphaned_or_unverified"
    )


def test_fail_closed_when_no_metric_extracted():
    assert (
        classify_blind_expression("42 > 1", fake_prom) == "orphaned_or_unverified"
    )


def test_threshold_and_absent_on_live_metrics_are_zero_by_design():
    assert (
        classify_blind_expression(
            'node_hwmon_temp_celsius{chip=~"x"} > 80', fake_prom
        )
        == "zero_by_design"
    )
    assert (
        classify_blind_expression(
            "absent(podcast_last_transcript_seconds)", fake_prom
        )
        == "zero_by_design"
    )


def test_by_clause_label_not_mistaken_for_metric():
    expr = "sum by (integration) (increase(grafana_alerting_notifications_failed_total[30m]))"
    assert (
        classify_blind_expression(
            expr,
            fake_prom,
            lazy_metrics=("grafana_alerting_notifications_failed_total",),
        )
        == "zero_by_design"
    )
    assert (
        classify_blind_expression(expr, fake_prom, lazy_metrics=())
        == "orphaned_or_unverified"
    )


def test_name_regex_expansion_catches_dead_metrics():
    expr = 'sum(increase({job="x",__name__=~"^(dead_one|dead_two)$"}[2h])) > 0'
    assert classify_blind_expression(expr, fake_prom) == "orphaned_or_unverified"


def test_binary_expression_does_not_mask_dead_metric():
    expr = "max_over_time(up[6h]) + max_over_time(dead_metric_abc[6h])"
    assert classify_blind_expression(expr, fake_prom) == "orphaned_or_unverified"


def test_label_replace_strings_ignored():
    expr = 'label_replace(up{job="prometheus"}, "node", "$1", "instance", "([a-z]+ )")'
    names = {b.metric for b in extract_base_selectors(expr)}
    assert names == {"up"}
    assert classify_blind_expression(expr, fake_prom) == "zero_by_design"


def test_address_labels_preserved_while_state_filter_stripped():
    # Live host + state filter => zero_by_design
    assert (
        classify_blind_expression(
            'node_systemd_unit_state{instance="app-01",state="failed"} == 1',
            fake_prom,
        )
        == "zero_by_design"
    )
    # Dead host + state filter => orphaned_or_unverified
    assert (
        classify_blind_expression(
            'node_systemd_unit_state{instance="retired-09",state="failed"} == 1',
            fake_prom,
        )
        == "orphaned_or_unverified"
    )
    # Dead job + live metric => orphaned_or_unverified
    assert (
        classify_blind_expression('up{job="no_such_job"} == 0', fake_prom)
        == "orphaned_or_unverified"
    )


def test_lazy_counter_with_dead_job_is_caught():
    assert (
        classify_blind_expression(
            'sum(increase(lazy_err_total{job="missing_job"}[1h])) > 0',
            fake_prom,
            lazy_metrics=("lazy_err_total",),
        )
        == "orphaned_or_unverified"
    )
    assert (
        classify_blind_expression(
            'sum(increase(lazy_err_total{job="ingest"}[1h])) > 0',
            fake_prom,
            lazy_metrics=("lazy_err_total",),
        )
        == "zero_by_design"
    )


def test_composite_rule_with_or_vector_zero_or_unless():
    # Even when Prometheus returns series_count > 0 due to `or vector(0)`, dead branch must be flagged
    expr_or = "sum(rate(dead_worker_errors[5m])) or vector(0)"
    assert (
        is_rule_blind(expr_or, 1, fake_prom, datasource_type="prometheus") is True
    )

    expr_unless = 'up{job="prometheus"} unless missing_heartbeat_metric'
    assert (
        is_rule_blind(expr_unless, 1, fake_prom, datasource_type="prometheus")
        is True
    )

    # Firing absent() on live target isn't treated as blind when absent() fired
    assert strip_absent_calls("absent(up{job='missing'}) or vector(1)").strip() == "or vector(1)"


def test_loki_selectors_and_classification():
    live_logql = 'sum(count_over_time({host="edge-01",container="nginx"} |= "ERROR" [5m])) > 0'
    dead_logql = 'sum(count_over_time({host="edge-01",container="deleted_app"} |= "ERROR" [5m])) > 0'
    assert extract_loki_selectors(live_logql, datasource_type="loki") == {
        '{host="edge-01",container="nginx"}'
    }
    assert (
        classify_blind_expression(
            live_logql, fake_prom, loki_probe=fake_loki, datasource_type="loki"
        )
        == "zero_by_design"
    )
    assert (
        classify_blind_expression(
            dead_logql, fake_prom, loki_probe=fake_loki, datasource_type="loki"
        )
        == "orphaned_or_unverified"
    )
