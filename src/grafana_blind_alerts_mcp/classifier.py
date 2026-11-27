"""Two-stage PromQL/LogQL classifier for blind Grafana alert rules.

Distinguishes rules that return 0 series because of healthy thresholds,
``absent()`` guards, or lazy error counters (``zero_by_design``) from rules
whose underlying metric or Loki stream does not exist (``orphaned_or_unverified``).
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Callable, Iterable

PROMQL_KEYWORDS = frozenset(
    {
        "sum",
        "rate",
        "increase",
        "count",
        "avg",
        "min",
        "max",
        "by",
        "without",
        "on",
        "ignoring",
        "group_left",
        "group_right",
        "absent",
        "absent_over_time",
        "delta",
        "deriv",
        "clamp_min",
        "clamp_max",
        "time",
        "vector",
        "scalar",
        "changes",
        "and",
        "or",
        "unless",
        "bool",
        "offset",
        "topk",
        "bottomk",
        "quantile",
        "histogram_quantile",
        "label_replace",
        "label_join",
        "predict_linear",
        "stddev",
        "stdvar",
        "abs",
        "ceil",
        "floor",
        "round",
        "sort",
        "sort_desc",
        "sgn",
        "timestamp",
        "irate",
        "resets",
        "avg_over_time",
        "min_over_time",
        "max_over_time",
        "sum_over_time",
        "count_over_time",
        "quantile_over_time",
        "stddev_over_time",
        "last_over_time",
        "present_over_time",
        "bytes_over_time",
        "bytes_rate",
        "day_of_week",
        "day_of_month",
        "day_of_year",
        "days_in_month",
        "hour",
        "minute",
        "month",
        "year",
    }
)

ADDRESS_LABELS = frozenset(
    {"job", "instance", "host", "node", "cluster", "namespace", "service", "pod"}
)
STATE_FILTER_LABELS = frozenset(
    {"state", "status", "phase", "level", "severity", "reason", "code", "result"}
)
LOKI_STREAM_LABELS = frozenset(
    {
        "host",
        "container",
        "filename",
        "stream",
        "unit",
        "compose_service",
        "service_name",
    }
)

_METRIC_NAME_RE = re.compile(r"[a-zA-Z_:][a-zA-Z0-9_:]*")
_BARE_NAME_RE = re.compile(
    r"(?<![a-zA-Z0-9_:])([a-zA-Z_:][a-zA-Z0-9_:]*)\s*(?:\{|\[|\s|$|\))"
)
_STRING_LITERAL_PATTERN = r'(?:"(?:\\.|[^"])*"|\'(?:\\.|[^\'])*\'|`[^`]*`)'
_SINGLE_MATCHER_PATTERN = (
    r"[a-zA-Z_][a-zA-Z0-9_]*\s*(?:=~|!~|!=|=)\s*" + _STRING_LITERAL_PATTERN
)
_MATCHER_RE = re.compile(
    r'([a-zA-Z_][a-zA-Z0-9_]*)\s*(=~|!~|!=|=)\s*(?:"((?:\\.|[^"])*)"|\'((?:\\.|[^\'])*)\'|`([^`]*)`)'
)
_EXPRESSION_TOKEN_RE = re.compile(
    r"(?P<str>" + _STRING_LITERAL_PATTERN + r")"
    r"|(?P<msel>(?<![a-zA-Z0-9_:\"'`])(?P<mname>[a-zA-Z_:][a-zA-Z0-9_:]*)\s*"
    r"(?P<sel1>\{\s*(?:" + _SINGLE_MATCHER_PATTERN + r"\s*,?\s*)*\}))"
    r"|(?P<bsel>\{\s*(?:" + _SINGLE_MATCHER_PATTERN + r"\s*,?\s*)+\})"
)
_GROUPING_CLAUSE_RE = re.compile(
    r"\b(?:by|without|on|ignoring|group_left|group_right)\s*\([^)]*\)"
)
_STRING_LITERAL_RE = re.compile(_STRING_LITERAL_PATTERN)
_LOGQL_TAIL_RE = re.compile(
    r"^\s*(?:\[\s*[0-9]+|(?:\|=|!=|\|~|!~)\s*"
    + _STRING_LITERAL_PATTERN
    + r"|\|\s*(?:json|logfmt|regexp|pattern|unwrap|line_format|label_format|decolorize|drop|keep)\b)"
)
_ABSENT_CALL_RE = re.compile(r"\babsent(?:_over_time)?\s*\(")


@dataclass(frozen=True)
class BaseSelector:
    """Base PromQL selector after stripping state filters."""

    metric: str
    address_matchers: tuple[str, ...]

    def to_probe_query(self) -> str:
        """Build a PromQL count query probing base metric/target existence."""
        if not self.metric:
            return "count({%s})" % ",".join(self.address_matchers)
        if self.metric.startswith("__name__"):
            tail = ("," + ",".join(self.address_matchers)) if self.address_matchers else ""
            return "count({%s%s})" % (self.metric, tail)
        if self.address_matchers:
            return 'count({__name__="%s",%s})' % (
                self.metric,
                ",".join(self.address_matchers),
            )
        return 'count({__name__="%s"})' % self.metric


def parse_matchers(selector: str) -> list[tuple[str, str, str]]:
    """Extract (label, operator, value) triples from a brace selector."""
    return [
        (k, op, v1 or v2 or v3)
        for k, op, v1, v2, v3 in _MATCHER_RE.findall(selector)
    ]


def extract_address_matchers(selector: str) -> tuple[str, ...]:
    """Return sorted target/address matchers excluding state filters."""
    pairs = []
    for key, op, val in parse_matchers(selector):
        if key in ADDRESS_LABELS and key not in STATE_FILTER_LABELS:
            pairs.append(f'{key}{op}"{val}"')
    return tuple(sorted(set(pairs)))


def extract_loki_selectors(
    expr: str, datasource_type: str | None = None
) -> set[str]:
    """Extract base LogQL stream selectors `{...}` excluding state filters."""
    if datasource_type is not None and datasource_type != "loki":
        return set()
    selectors: set[str] = set()
    for match in _EXPRESSION_TOKEN_RE.finditer(expr):
        if match.lastgroup == "str":
            continue
        if match.lastgroup == "msel":
            if match.group("mname") not in PROMQL_KEYWORDS:
                continue
            sel = match.group("sel1")
        else:
            sel = match.group("bsel")
        all_matchers = parse_matchers(sel)
        if not all_matchers or any(k == "__name__" for k, _, _ in all_matchers):
            continue
        tail = expr[match.end() :]
        keys = {k for k, _, _ in all_matchers}
        if (
            datasource_type != "loki"
            and not _LOGQL_TAIL_RE.search(tail)
            and not (keys & LOKI_STREAM_LABELS)
        ):
            continue
        base = [
            (k, op, v) for k, op, v in all_matchers if k not in STATE_FILTER_LABELS
        ] or all_matchers
        selectors.add("{%s}" % ",".join(f'{k}{op}"{v}"' for k, op, v in base))
    return selectors


def is_loki_expr(expr: str, datasource_type: str | None = None) -> bool:
    """Return True when the query targets Loki / LogQL."""
    if datasource_type is not None:
        return datasource_type == "loki"
    return bool(extract_loki_selectors(expr))


def extract_base_selectors(
    expr: str, datasource_type: str | None = None
) -> set[BaseSelector]:
    """Extract base PromQL metric+address selectors from an expression."""
    if is_loki_expr(expr, datasource_type):
        return set()
    results: set[BaseSelector] = set()
    non_selector_parts: list[str] = []
    prev = 0

    for match in _EXPRESSION_TOKEN_RE.finditer(expr):
        non_selector_parts.append(expr[prev : match.start()])
        prev = match.end()
        if match.lastgroup == "str":
            non_selector_parts.append(" ")
            continue
        if match.lastgroup == "msel":
            name = match.group("mname")
            sel = match.group("sel1")
            if name in PROMQL_KEYWORDS:
                non_selector_parts.append(name + " ")
            else:
                non_selector_parts.append(" ")
        else:
            name = ""
            sel = match.group("bsel")
            non_selector_parts.append(" ")

        all_matchers = parse_matchers(sel)
        addr = extract_address_matchers(sel)
        name_matchers = [(op, v) for k, op, v in all_matchers if k == "__name__"]

        if name_matchers:
            for op, pattern in name_matchers:
                parts = [
                    re.sub(r"\(\?:", "(", part).strip("^$() ")
                    for part in pattern.split("|")
                ]
                valid = [
                    part
                    for part in parts
                    if _METRIC_NAME_RE.fullmatch(part)
                    and part not in PROMQL_KEYWORDS
                    and not part.isdigit()
                ]
                if valid and len(valid) == len(parts):
                    for part in valid:
                        results.add(BaseSelector(metric=part, address_matchers=addr))
                elif pattern:
                    results.add(
                        BaseSelector(
                            metric=f'__name__{op}"{pattern}"', address_matchers=addr
                        )
                    )
        elif name and name not in PROMQL_KEYWORDS and not name.isdigit():
            results.add(BaseSelector(metric=name, address_matchers=addr))
        elif not name and addr:
            results.add(BaseSelector(metric="", address_matchers=addr))

    non_selector_parts.append(expr[prev:])
    cleaned = _STRING_LITERAL_RE.sub(
        " ", _GROUPING_CLAUSE_RE.sub(" ", "".join(non_selector_parts))
    )
    for name in _BARE_NAME_RE.findall(cleaned):
        if name not in PROMQL_KEYWORDS and not name.isdigit():
            results.add(BaseSelector(metric=name, address_matchers=()))
    return results


def strip_absent_calls(expr: str) -> str:
    """Remove `absent(...)` and `absent_over_time(...)` subexpressions safely."""
    parts: list[str] = []
    pos = 0
    while True:
        match = _ABSENT_CALL_RE.search(expr, pos)
        if not match:
            parts.append(expr[pos:])
            break
        parts.append(expr[pos : match.start()])
        parts.append(" ")
        depth = 1
        idx = match.end()
        while idx < len(expr) and depth > 0:
            str_match = _STRING_LITERAL_RE.match(expr, idx)
            if str_match:
                idx = str_match.end()
                continue
            if expr[idx] == "(":
                depth += 1
            elif expr[idx] == ")":
                depth -= 1
            idx += 1
        pos = idx
    return "".join(parts)


def selector_has_series(
    selector: BaseSelector,
    prom_probe: Callable[[str], int],
    lazy_metrics: Iterable[str] = (),
) -> bool:
    """Check whether a base selector or target host exists in Prometheus."""
    lazy_set = set(lazy_metrics)
    if selector.metric in lazy_set:
        pos_addr = [
            m for m in selector.address_matchers if "!=" not in m and "!~" not in m
        ]
        if not pos_addr:
            return True
        return prom_probe("count({%s})" % ",".join(pos_addr)) > 0
    if not selector.metric and not selector.address_matchers:
        return False
    return prom_probe(selector.to_probe_query()) > 0


def classify_blind_expression(
    expr: str,
    prom_probe: Callable[[str], int],
    loki_probe: Callable[[str], int] | None = None,
    datasource_type: str | None = None,
    lazy_metrics: Iterable[str] = (),
) -> str:
    """Classify a zero-series expression as ``zero_by_design`` or ``orphaned_or_unverified``.

    Fail-closed: unparseable queries or expressions containing no identifiable
    metric/selector classify as ``orphaned_or_unverified``.
    Every referenced base selector/stream must have live series (`all`, not `any`).
    """
    if is_loki_expr(expr, datasource_type):
        if loki_probe is None:
            return "orphaned_or_unverified"
        selectors = extract_loki_selectors(expr, datasource_type="loki")
        if not selectors:
            return "orphaned_or_unverified"
        return (
            "zero_by_design"
            if all(loki_probe(sel) > 0 for sel in selectors)
            else "orphaned_or_unverified"
        )

    selectors = extract_base_selectors(expr, datasource_type=datasource_type)
    if not selectors:
        return "orphaned_or_unverified"
    return (
        "zero_by_design"
        if all(selector_has_series(sel, prom_probe, lazy_metrics) for sel in selectors)
        else "orphaned_or_unverified"
    )


def is_rule_blind(
    expr: str,
    series_count: int,
    prom_probe: Callable[[str], int],
    loki_probe: Callable[[str], int] | None = None,
    datasource_type: str | None = None,
    lazy_metrics: Iterable[str] = (),
) -> bool:
    """Determine if a rule is blind given its full-expression series count.

    Handles composite expressions (`A unless B`, `A or vector(0)`) where the outer
    expression returns `series_count > 0` even though a constituent branch is dead.
    """
    if series_count == 0:
        return True
    if is_loki_expr(expr, datasource_type):
        selectors = extract_loki_selectors(expr, datasource_type="loki")
        if len(selectors) > 1 or ("vector" in expr and selectors):
            return (
                classify_blind_expression(
                    expr, prom_probe, loki_probe, datasource_type, lazy_metrics
                )
                == "orphaned_or_unverified"
            )
        return False

    remainder = strip_absent_calls(expr)
    rem_selectors = extract_base_selectors(remainder, datasource_type=datasource_type)
    if not rem_selectors:
        return False
    all_selectors = extract_base_selectors(expr, datasource_type=datasource_type)
    if len(all_selectors) > 1 or "vector" in remainder:
        return not all(
            selector_has_series(sel, prom_probe, lazy_metrics)
            for sel in rem_selectors
        )
    return False
