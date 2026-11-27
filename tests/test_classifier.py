"""Offline unit tests for the PromQL/LogQL blind-alert classifier."""

import time

from grafana_blind_alerts_mcp.classifier import (
    LabelMatcher,
    classify_blind_expression,
    evaluate_rule_status,
    extract_base_selectors,
    extract_loki_selectors,
    is_rule_blind,
    strip_absent_calls,
    strip_comments,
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
    'count({job="a!=b"})': 2,
    'count({__name__="upload_success",job="ingest"})': 1,
    'count({__name__=~"node_hwmon_temp_.*",instance="app-01"})': 4,
    'count({__name__="vector_events_total",job="ingest"})': 5,
    'count({__name__="app_req",instance="a\\"b"})': 2,
    'count({__name__="app_req",host=~"web\\\\d+"})': 2,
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
        classify_blind_expression("vector(0) > 1", fake_prom)
        == "orphaned_or_unverified"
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
    assert (
        classify_blind_expression(
            'node_systemd_unit_state{instance="app-01",state="failed"} == 1',
            fake_prom,
        )
        == "zero_by_design"
    )
    assert (
        classify_blind_expression(
            'node_systemd_unit_state{instance="retired-09",state="failed"} == 1',
            fake_prom,
        )
        == "orphaned_or_unverified"
    )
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
    expr_or = "sum(rate(dead_worker_errors[5m])) or vector(0)"
    assert (
        is_rule_blind(expr_or, 1, fake_prom, datasource_type="prometheus") is True
    )

    expr_unless = 'up{job="prometheus"} unless missing_heartbeat_metric'
    assert (
        is_rule_blind(expr_unless, 1, fake_prom, datasource_type="prometheus")
        is True
    )

    assert (
        strip_absent_calls("absent(up{job='missing'}) or vector(1)").strip()
        == "or vector(1)"
    )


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


def test_strip_absent_calls_skips_string_literals():
    expr = 'up{msg="absent(foo)"} > 0'
    assert strip_absent_calls(expr) == expr

    expr_nested = 'absent(up{msg="a)b"}) or vector(0)'
    assert strip_absent_calls(expr_nested).strip() == "or vector(0)"


def test_vector_metric_name_and_string_literal_not_mistaken_for_vector_call():
    calls: list[str] = []

    def tracking_prom(query: str) -> int:
        calls.append(query)
        return fake_prom(query)

    # Metric name contains substring "vector", and string literal contains "vector(0)".
    status_name = evaluate_rule_status(
        'vector_events_total{job="ingest"} > 0',
        1,
        tracking_prom,
        datasource_type="prometheus",
    )
    status_lit = evaluate_rule_status(
        'up{msg="vector(0)"} > 0',
        1,
        tracking_prom,
        datasource_type="prometheus",
    )
    assert status_name == "healthy"
    assert status_lit == "healthy"
    assert calls == []


def test_matcher_value_with_neg_chars_and_escaping():
    # Positive matcher whose value contains "!=" must still be treated as positive.
    assert (
        classify_blind_expression(
            'lazy_err_total{job="a!=b"} > 0',
            fake_prom,
            lazy_metrics=("lazy_err_total",),
        )
        == "zero_by_design"
    )

    # Escaped double quotes and raw backtick regexes round-trip into valid PromQL.
    assert (
        classify_blind_expression(
            'app_req{instance="a\\"b",state="failed"} > 0',
            fake_prom,
        )
        == "zero_by_design"
    )
    assert (
        classify_blind_expression(
            r'app_req{host=~`web\d+`,status="err"} > 0',
            fake_prom,
        )
        == "zero_by_design"
    )


def test_wildcard_name_matcher_uses_structured_field():
    selectors = extract_base_selectors(
        '{__name__=~"node_hwmon_temp_.*", instance="app-01"} > 80'
    )
    assert len(selectors) == 1
    sel = next(iter(selectors))
    assert sel.metric == ""
    assert sel.name_matcher == LabelMatcher("__name__", "=~", "node_hwmon_temp_.*")
    assert sel.to_probe_query() == 'count({__name__=~"node_hwmon_temp_.*",instance="app-01"})'
    assert (
        classify_blind_expression(
            '{__name__=~"node_hwmon_temp_.*", instance="app-01"} > 80',
            fake_prom,
        )
        == "zero_by_design"
    )


def test_evaluate_rule_status_and_is_rule_blind_consistent_contract():
    # Healthy zero_by_design rule at n == 0 is NOT blind.
    assert (
        evaluate_rule_status(
            'node_hwmon_temp_celsius{chip=~"x"} > 80',
            0,
            fake_prom,
            datasource_type="prometheus",
        )
        == "zero_by_design"
    )
    assert (
        is_rule_blind(
            'node_hwmon_temp_celsius{chip=~"x"} > 80',
            0,
            fake_prom,
            datasource_type="prometheus",
        )
        is False
    )

    # Dead metric at n == 0 IS blind.
    assert (
        evaluate_rule_status(
            "legacy_queue_depth > 0",
            0,
            fake_prom,
            datasource_type="prometheus",
        )
        == "orphaned_or_unverified"
    )
    assert (
        is_rule_blind(
            "legacy_queue_depth > 0",
            0,
            fake_prom,
            datasource_type="prometheus",
        )
        is True
    )

    # Firing absent() guard at n == 1 is healthy, while dead branch next to absent() is blind.
    assert (
        evaluate_rule_status(
            "absent(dead_a) or absent(dead_b)",
            1,
            fake_prom,
            datasource_type="prometheus",
        )
        == "healthy"
    )
    assert (
        evaluate_rule_status(
            'absent(up{job="prometheus"}) or (up{job="no_such_job"} == 0)',
            1,
            fake_prom,
            datasource_type="prometheus",
        )
        == "orphaned_or_unverified"
    )


def test_bare_metrics_adjacent_to_operators_commas_and_keywords():
    # Compact PromQL without spaces around operators or commas must still extract metrics.
    assert {b.metric for b in extract_base_selectors("foo/bar")} == {"foo", "bar"}
    assert {b.metric for b in extract_base_selectors("foo>0")} == {"foo"}
    assert {b.metric for b in extract_base_selectors("foo==0")} == {"foo"}
    assert {b.metric for b in extract_base_selectors("clamp_min(foo,0)")} == {"foo"}
    assert {
        b.metric for b in extract_base_selectors('label_replace(foo,"a","$1","b","(.*)")')
    } == {"foo"}
    assert {b.metric for b in extract_base_selectors("job:http_requests:rate5m>0")} == {
        "job:http_requests:rate5m"
    }
    # PromQL keywords/aggregators/constants must not become fake metric names.
    assert {
        b.metric
        for b in extract_base_selectors('group (up{job="prometheus"}) OR foo == Inf')
    } == {"up", "foo"}
    # Crucially, compact dead_metric>0 or vector(0) at n=1 must NOT silently pass as healthy.
    assert (
        evaluate_rule_status(
            "dead_metric>0 or vector(0)",
            1,
            fake_prom,
            datasource_type="prometheus",
        )
        == "orphaned_or_unverified"
    )
    assert (
        is_rule_blind(
            "dead_metric>0 or vector(0)",
            1,
            fake_prom,
            datasource_type="prometheus",
        )
        is True
    )


def test_redos_pathological_inputs_complete_in_linear_time():
    """Crafted unclosed selectors and backslash strings must not backtrack exponentially."""
    n = 30
    unclosed_matchers = "m{" + ",".join(f'k{i}="v{i}"' for i in range(n))
    unclosed_bare = "{" + ",".join(f'k{i}="v{i}"' for i in range(n))
    unclosed_dq = 'm{k="' + ("\\" * n) + "x"
    unclosed_sq = "m{k='" + ("\\" * n) + "x"
    unclosed_spaces = "m{" + (" " * 500)

    start = time.perf_counter()
    for expr in (
        unclosed_matchers,
        unclosed_bare,
        unclosed_dq,
        unclosed_sq,
        unclosed_spaces,
    ):
        extract_base_selectors(expr)
        extract_loki_selectors(expr, datasource_type="loki")
    elapsed = time.perf_counter() - start
    assert elapsed < 0.2, f"Potential ReDoS regression: took {elapsed:.3f}s"


def test_lazy_metrics_generator_not_exhausted_across_multiple_selectors():
    lazy_gen = (m for m in ("lazy_a", "lazy_b"))
    assert (
        evaluate_rule_status(
            "lazy_a + lazy_b > 0",
            0,
            fake_prom,
            datasource_type="prometheus",
            lazy_metrics=lazy_gen,
        )
        == "zero_by_design"
    )
    lazy_gen2 = (m for m in ("lazy_a", "lazy_b"))
    assert (
        classify_blind_expression(
            "lazy_a + lazy_b > 0",
            fake_prom,
            datasource_type="prometheus",
            lazy_metrics=lazy_gen2,
        )
        == "zero_by_design"
    )


def test_loki_evaluate_rule_status_direct_and_fail_closed():
    live_logql = (
        'sum(count_over_time({host="edge-01",container="nginx"} |= "ERROR" [5m])) > 0'
    )
    dead_logql = (
        'sum(count_over_time({host="edge-01",container="gone"} |= "ERROR" [5m])) > 0'
    )
    # Direct stream existence check: live stream -> healthy regardless of series_count.
    assert (
        evaluate_rule_status(
            live_logql, 0, fake_prom, loki_probe=fake_loki, datasource_type="loki"
        )
        == "healthy"
    )
    assert (
        evaluate_rule_status(
            live_logql, 1, fake_prom, loki_probe=fake_loki, datasource_type="loki"
        )
        == "healthy"
    )
    # Dead stream masked by or vector(0) (series_count=1) must fail closed.
    assert (
        evaluate_rule_status(
            dead_logql + " or vector(0)",
            1,
            fake_prom,
            loki_probe=fake_loki,
            datasource_type="loki",
        )
        == "orphaned_or_unverified"
    )
    # Unparseable LogQL with series_count > 0 must NOT fail open.
    assert (
        evaluate_rule_status(
            "vector(1)", 1, fake_prom, loki_probe=fake_loki, datasource_type="loki"
        )
        == "orphaned_or_unverified"
    )
    assert (
        evaluate_rule_status(
            live_logql, 1, fake_prom, loki_probe=None, datasource_type="loki"
        )
        == "orphaned_or_unverified"
    )


def test_promql_comments_stripped_outside_strings():
    expr = (
        "# legacy_dead_metric replaced in Q3\n"
        'up{job="prometheus",msg="keep #hash"} == 0 # another_fake_metric\n'
    )
    assert "# legacy_dead_metric" not in strip_comments(expr)
    assert 'msg="keep #hash"' in strip_comments(expr)
    names = {b.metric for b in extract_base_selectors(expr)}
    assert names == {"up"}
    assert classify_blind_expression(expr, fake_prom) == "zero_by_design"


def test_case_insensitive_grouping_clauses_do_not_extract_labels_as_metrics():
    expr1 = 'SUM BY (instance, job) (up{job="prometheus"}) == 0'
    assert {b.metric for b in extract_base_selectors(expr1)} == {"up"}
    assert classify_blind_expression(expr1, fake_prom) == "zero_by_design"

    expr2 = (
        'node_hwmon_temp_celsius / ON(instance) GROUP_LEFT(role) up{job="prometheus"} > 80'
    )
    assert {b.metric for b in extract_base_selectors(expr2)} == {
        "node_hwmon_temp_celsius",
        "up",
    }
    assert classify_blind_expression(expr2, fake_prom) == "zero_by_design"


def test_invalid_empty_matching_probes_are_guarded_without_firing_400():
    calls: list[str] = []

    def tracking_prom(query: str) -> int:
        calls.append(query)
        return fake_prom(query)

    # Bare negative/wildcard-only selectors cannot form valid Prometheus probes -> fail-closed, 0 queries.
    assert (
        classify_blind_expression('{job!="bar"} > 0', tracking_prom)
        == "orphaned_or_unverified"
    )
    assert (
        classify_blind_expression('{job=~".*"} > 0', tracking_prom)
        == "orphaned_or_unverified"
    )
    assert (
        classify_blind_expression('{__name__=~".*"} > 0', tracking_prom)
        == "orphaned_or_unverified"
    )
    assert calls == []

    # Lazy metric with only wildcard/negative address matcher must not emit count({job=~".*"}).
    assert (
        classify_blind_expression(
            'lazy_err_total{job=~".*"} > 0',
            tracking_prom,
            lazy_metrics=("lazy_err_total",),
        )
        == "zero_by_design"
    )
    assert (
        classify_blind_expression(
            'lazy_err_total{job!="bar"} > 0',
            tracking_prom,
            lazy_metrics=("lazy_err_total",),
        )
        == "zero_by_design"
    )
    assert calls == []


def test_partial_anchor_name_regex_preserved_as_name_matcher():
    # ^foo|bar$ has top-level '|' with partial anchors -> keep verbatim in name_matcher.
    selectors = extract_base_selectors('{__name__=~"^foo|bar$",job="ingest"} > 0')
    assert len(selectors) == 1
    sel = next(iter(selectors))
    assert sel.metric == ""
    assert sel.name_matcher == LabelMatcher("__name__", "=~", "^foo|bar$")

    # Properly grouped alternation still expands into exact metric names.
    grouped = extract_base_selectors('{__name__=~"^(?:up|node_hwmon_temp_celsius)$"} > 0')
    assert {s.metric for s in grouped} == {"up", "node_hwmon_temp_celsius"}
    assert all(s.name_matcher is None for s in grouped)


def test_multiple_name_matchers_positive_and_negative_not_false_blind():
    # Positive + negative __name__ matchers must not emit a standalone invalid !~ probe.
    expr = '{__name__=~"node_hwmon_temp_.*", __name__!~"node_hwmon_temp_bad", instance="app-01"} > 80'
    selectors = extract_base_selectors(expr)
    assert len(selectors) == 1
    sel = next(iter(selectors))
    assert sel.name_matcher == LabelMatcher("__name__", "=~", "node_hwmon_temp_.*")
    assert classify_blind_expression(expr, fake_prom) == "zero_by_design"


def test_strip_absent_calls_skips_comments_with_parens():
    expr = "absent(\n  # comment with closing )\n  dead_metric\n) or live_metric"
    stripped = strip_absent_calls(expr)
    assert "dead_metric" not in stripped
    assert stripped.strip() == "or live_metric"


def test_uppercase_atan2_operator_not_extracted_as_metric():
    expr = 'up{job="prometheus"} ATAN2 1 > 0'
    assert {b.metric for b in extract_base_selectors(expr)} == {"up"}
    assert classify_blind_expression(expr, fake_prom) == "zero_by_design"
