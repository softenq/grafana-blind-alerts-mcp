"""Two-stage PromQL/LogQL classifier for blind Grafana alert rules.

Distinguishes active healthy rules (``healthy``), rules that return 0 series
because of healthy thresholds, ``absent()`` guards, or lazy error counters
(``zero_by_design``), and broken rules whose underlying metric, target label,
or Loki stream does not exist (``orphaned_or_unverified``).
"""

from __future__ import annotations

import re
from collections.abc import Callable, Collection, Iterable
from dataclasses import dataclass
from typing import Literal

RuleStatus = Literal["healthy", "zero_by_design", "orphaned_or_unverified"]
BlindClassification = Literal["zero_by_design", "orphaned_or_unverified"]

PROMQL_KEYWORDS = frozenset(
    {
        "sum",
        "rate",
        "increase",
        "count",
        "count_values",
        "avg",
        "min",
        "max",
        "group",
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
        "clamp",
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
        "limitk",
        "limit_ratio",
        "quantile",
        "histogram_quantile",
        "label_replace",
        "label_join",
        "predict_linear",
        "double_exponential_smoothing",
        "holt_winters",
        "stddev",
        "stdvar",
        "abs",
        "ceil",
        "floor",
        "round",
        "sort",
        "sort_desc",
        "sort_by_label",
        "sort_by_label_desc",
        "sgn",
        "sqrt",
        "exp",
        "ln",
        "log2",
        "log10",
        "atan2",
        "acos",
        "acosh",
        "asin",
        "asinh",
        "atan",
        "atanh",
        "cos",
        "cosh",
        "sin",
        "sinh",
        "tan",
        "tanh",
        "deg",
        "rad",
        "pi",
        "inf",
        "nan",
        "info",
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
        "stdvar_over_time",
        "last_over_time",
        "present_over_time",
        "mad_over_time",
        "ts_over_time",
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

_CASE_INSENSITIVE_KEYWORDS = frozenset(
    {
        "and",
        "or",
        "unless",
        "atan2",
        "by",
        "without",
        "on",
        "ignoring",
        "group_left",
        "group_right",
        "bool",
        "offset",
        "inf",
        "nan",
        "sum",
        "avg",
        "count",
        "count_values",
        "min",
        "max",
        "group",
        "stddev",
        "stdvar",
        "topk",
        "bottomk",
        "limitk",
        "limit_ratio",
        "quantile",
    }
)


def _is_promql_keyword(token: str) -> bool:
    return token in PROMQL_KEYWORDS or token.lower() in _CASE_INSENSITIVE_KEYWORDS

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
    r"(?<![a-zA-Z0-9_:])([a-zA-Z_:][a-zA-Z0-9_:]*)(?![a-zA-Z0-9_:])(?!\s*\()"
)
_STRING_LITERAL_PATTERN = r'(?:"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\'|`[^`]*`)'
_SINGLE_MATCHER_PATTERN = (
    r"[a-zA-Z_][a-zA-Z0-9_]*\s*(?:=~|!~|!=|=)\s*" + _STRING_LITERAL_PATTERN
)
_NONEMPTY_MATCHERS_PATTERN = (
    _SINGLE_MATCHER_PATTERN
    + r"(?:\s*,\s*"
    + _SINGLE_MATCHER_PATTERN
    + r")*(?:\s*,)?"
)
_MATCHER_RE = re.compile(
    r'([a-zA-Z_][a-zA-Z0-9_]*)\s*(=~|!~|!=|=)\s*'
    r'(?:"((?:\\.|[^"\\])*)"|\'((?:\\.|[^\'\\])*)\'|`([^`]*)`)'
)
_EXPRESSION_TOKEN_RE = re.compile(
    r"(?P<str>" + _STRING_LITERAL_PATTERN + r")"
    r"|(?P<msel>(?<![a-zA-Z0-9_:\"'`])(?P<mname>[a-zA-Z_:][a-zA-Z0-9_:]*)\s*"
    r"(?P<sel1>\{\s*(?:" + _NONEMPTY_MATCHERS_PATTERN + r"\s*)?\}))"
    r"|(?P<bsel>\{\s*" + _NONEMPTY_MATCHERS_PATTERN + r"\s*\})"
)
_GROUPING_CLAUSE_RE = re.compile(
    r"\b(?:by|without|on|ignoring|group_left|group_right)\s*\([^)]*\)",
    re.IGNORECASE,
)
_STRING_LITERAL_RE = re.compile(_STRING_LITERAL_PATTERN)
_COMMENT_OR_STRING_RE = re.compile(
    r"(?P<str>" + _STRING_LITERAL_PATTERN + r")|(?P<comment>#[^\n]*)"
)
_LOGQL_TAIL_RE = re.compile(
    r"^\s*(?:\[\s*[0-9]+|(?:\|=|!=|\|~|!~)\s*"
    + _STRING_LITERAL_PATTERN
    + r"|\|\s*(?:json|logfmt|regexp|pattern|unwrap|line_format|label_format|decolorize|drop|keep)\b)"
)
_ABSENT_OR_STRING_RE = re.compile(
    r"(?P<str>"
    + _STRING_LITERAL_PATTERN
    + r")|(?P<comment>#[^\n]*)|(?P<absent>\babsent(?:_over_time)?\s*\()"
)
_VECTOR_CALL_RE = re.compile(r"\bvector\s*\(")
_UNESCAPE_RE = re.compile(r"\\(.)")


def strip_comments(expr: str) -> str:
    """Strip PromQL/LogQL ``# ...`` line comments outside quoted strings."""
    return _COMMENT_OR_STRING_RE.sub(
        lambda m: m.group("str") if m.lastgroup == "str" else "",
        expr,
    )


def _matches_empty_string(matcher: LabelMatcher) -> bool:
    """Return True when a PromQL label matcher can match an empty label value."""
    if matcher.op == "=":
        return matcher.value == ""
    if matcher.op == "!=":
        return matcher.value != ""
    if matcher.op == "=~":
        try:
            return re.fullmatch(matcher.value, "") is not None
        except re.error:
            return False
    if matcher.op == "!~":
        try:
            return re.fullmatch(matcher.value, "") is None
        except re.error:
            return True
    return True


def _extract_exact_metric_names(nm: LabelMatcher) -> list[str] | None:
    """Extract exact metric names from ``__name__`` if exact or pure alternation.

    Returns ``None`` when ``nm`` uses regex operators, partial anchors (such as
    ``^foo|bar$``), or negation, so the matcher is preserved verbatim.
    """
    if nm.is_negative or not nm.value:
        return None
    if nm.op == "=":
        if (
            _METRIC_NAME_RE.fullmatch(nm.value)
            and not _is_promql_keyword(nm.value)
            and not nm.value.isdigit()
        ):
            return [nm.value]
        return None
    if nm.op != "=~":
        return None

    pattern = nm.value
    if pattern.startswith("^") and pattern.endswith("$"):
        inner = pattern[1:-1]
        depth = 0
        for ch in inner:
            if ch == "(":
                depth += 1
            elif ch == ")":
                depth -= 1
            elif ch == "|" and depth == 0:
                return None
        pattern = inner
    elif "^" in pattern or "$" in pattern:
        return None

    while pattern.startswith("(") and pattern.endswith(")"):
        depth = 0
        wraps_whole = True
        for idx, ch in enumerate(pattern):
            if ch == "(":
                depth += 1
            elif ch == ")":
                depth -= 1
                if depth == 0 and idx < len(pattern) - 1:
                    wraps_whole = False
                    break
        if not wraps_whole or depth != 0:
            break
        pattern = pattern[3:-1] if pattern.startswith("(?:") else pattern[1:-1]

    parts = pattern.split("|")
    if all(
        _METRIC_NAME_RE.fullmatch(part)
        and not _is_promql_keyword(part)
        and not part.isdigit()
        for part in parts
    ):
        return parts
    return None


def _unescape_quoted(raw: str, quote_char: str) -> str:
    """Unescape standard PromQL escapes in single- or double-quoted strings."""
    escape_map = {"n": "\n", "t": "\t", "r": "\r", "\\": "\\", quote_char: quote_char}

    def _replace(match: re.Match[str]) -> str:
        ch = match.group(1)
        return escape_map.get(ch, "\\" + ch)

    return _UNESCAPE_RE.sub(_replace, raw)


def _format_promql_string(value: str) -> str:
    """Format a logical string value as a PromQL double-quoted literal."""
    escaped = (
        value.replace("\\", "\\\\")
        .replace('"', '\\"')
        .replace("\n", "\\n")
        .replace("\r", "\\r")
        .replace("\t", "\\t")
    )
    return f'"{escaped}"'


@dataclass(frozen=True, order=True)
class LabelMatcher:
    """Structured PromQL/LogQL label matcher."""

    key: str
    op: str
    value: str

    @property
    def is_negative(self) -> bool:
        return self.op in ("!=", "!~")

    def format_promql(self) -> str:
        return f"{self.key}{self.op}{_format_promql_string(self.value)}"


@dataclass(frozen=True)
class BaseSelector:
    """Base PromQL selector after stripping state filters."""

    metric: str = ""
    address_matchers: tuple[LabelMatcher, ...] = ()
    name_matcher: LabelMatcher | None = None

    def to_probe_query(self) -> str:
        """Build a PromQL count query probing base metric/target existence."""
        parts: list[LabelMatcher] = []
        if self.name_matcher is not None:
            parts.append(self.name_matcher)
        elif self.metric:
            parts.append(LabelMatcher("__name__", "=", self.metric))
        parts.extend(self.address_matchers)
        inner = ",".join(m.format_promql() for m in parts)
        return f"count({{{inner}}})"

    def effective_probe_query(self, lazy_metrics: Collection[str] = ()) -> str | None:
        """Return the exact PromQL probe query used by ``selector_has_series``.

        Returns ``None`` when a lazy metric has no positive non-empty address
        matchers (exempt from probing), or ``""`` when the selector cannot form
        a valid Prometheus selector with at least one non-empty matcher
        (fail-closed without issuing a guaranteed HTTP 400).
        """
        if self.metric and self.metric in lazy_metrics:
            pos_addr = [m for m in self.address_matchers if not m.is_negative]
            if not pos_addr or not any(not _matches_empty_string(m) for m in pos_addr):
                return None
            inner = ",".join(m.format_promql() for m in pos_addr)
            return f"count({{{inner}}})"
        parts: list[LabelMatcher] = []
        if self.name_matcher is not None:
            parts.append(self.name_matcher)
        elif self.metric:
            parts.append(LabelMatcher("__name__", "=", self.metric))
        parts.extend(self.address_matchers)
        if not parts or not any(not _matches_empty_string(m) for m in parts):
            return ""
        inner = ",".join(m.format_promql() for m in parts)
        return f"count({{{inner}}})"


def parse_matchers(selector: str) -> list[LabelMatcher]:
    """Extract structured LabelMatcher objects from a brace selector."""
    matchers: list[LabelMatcher] = []
    for match in _MATCHER_RE.finditer(selector):
        key, op, dq, sq, bt = match.groups()
        if dq is not None:
            val = _unescape_quoted(dq, '"')
        elif sq is not None:
            val = _unescape_quoted(sq, "'")
        else:
            val = bt or ""
        matchers.append(LabelMatcher(key=key, op=op, value=val))
    return matchers


def extract_address_matchers(selector: str) -> tuple[LabelMatcher, ...]:
    """Return sorted target/address matchers excluding state filters."""
    selected = {
        m
        for m in parse_matchers(selector)
        if m.key in ADDRESS_LABELS and m.key not in STATE_FILTER_LABELS
    }
    return tuple(sorted(selected))


def extract_loki_selectors(
    expr: str, datasource_type: str | None = None
) -> set[str]:
    """Extract base LogQL stream selectors `{...}` excluding state filters."""
    if datasource_type is not None and datasource_type != "loki":
        return set()
    expr = strip_comments(expr)
    selectors: set[str] = set()
    for match in _EXPRESSION_TOKEN_RE.finditer(expr):
        if match.lastgroup == "str":
            continue
        if match.lastgroup == "msel":
            if not _is_promql_keyword(match.group("mname")):
                continue
            sel = match.group("sel1")
        else:
            sel = match.group("bsel")
        all_matchers = parse_matchers(sel)
        if not all_matchers or any(m.key == "__name__" for m in all_matchers):
            continue
        tail = expr[match.end() :]
        keys = {m.key for m in all_matchers}
        if (
            datasource_type != "loki"
            and not _LOGQL_TAIL_RE.search(tail)
            and not (keys & LOKI_STREAM_LABELS)
        ):
            continue
        base = [
            m for m in all_matchers if m.key not in STATE_FILTER_LABELS
        ] or all_matchers
        selectors.add("{" + ",".join(m.format_promql() for m in base) + "}")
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
    expr = strip_comments(expr)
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
            if _is_promql_keyword(name):
                non_selector_parts.append(name + " ")
            else:
                non_selector_parts.append(" ")
        else:
            name = ""
            sel = match.group("bsel")
            non_selector_parts.append(" ")

        all_matchers = parse_matchers(sel)
        addr = tuple(
            sorted(
                {
                    m
                    for m in all_matchers
                    if m.key in ADDRESS_LABELS and m.key not in STATE_FILTER_LABELS
                }
            )
        )
        name_matchers = [m for m in all_matchers if m.key == "__name__"]

        if name_matchers:
            pos_name_matchers = [m for m in name_matchers if not m.is_negative]
            active_name_matchers = pos_name_matchers or name_matchers
            for nm in active_name_matchers:
                exact_names = _extract_exact_metric_names(nm)
                if exact_names:
                    for part in exact_names:
                        results.add(BaseSelector(metric=part, address_matchers=addr))
                elif nm.value:
                    results.add(
                        BaseSelector(
                            metric="",
                            address_matchers=addr,
                            name_matcher=nm,
                        )
                    )
        elif name and not _is_promql_keyword(name) and not name.isdigit():
            results.add(BaseSelector(metric=name, address_matchers=addr))
        elif not name and addr:
            results.add(BaseSelector(metric="", address_matchers=addr))

    non_selector_parts.append(expr[prev:])
    cleaned = _STRING_LITERAL_RE.sub(
        " ", _GROUPING_CLAUSE_RE.sub(" ", "".join(non_selector_parts))
    )
    for name in _BARE_NAME_RE.findall(cleaned):
        if not _is_promql_keyword(name) and not name.isdigit():
            results.add(BaseSelector(metric=name, address_matchers=()))
    return results


def strip_absent_calls(expr: str) -> str:
    """Remove `absent(...)` and `absent_over_time(...)` calls while skipping strings and comments."""
    parts: list[str] = []
    pos = 0
    while match := _ABSENT_OR_STRING_RE.search(expr, pos):
        if match.lastgroup in ("str", "comment"):
            parts.append(expr[pos : match.end()])
            pos = match.end()
            continue
        parts.append(expr[pos : match.start()])
        parts.append(" ")
        depth = 1
        idx = match.end()
        while idx < len(expr) and depth > 0:
            str_match = _STRING_LITERAL_RE.match(expr, idx)
            if str_match:
                idx = str_match.end()
                continue
            if expr[idx] == "#":
                nl = expr.find("\n", idx)
                idx = len(expr) if nl == -1 else nl + 1
                continue
            if expr[idx] == "(":
                depth += 1
            elif expr[idx] == ")":
                depth -= 1
            idx += 1
        pos = idx
    parts.append(expr[pos:])
    return "".join(parts)


def selector_has_series(
    selector: BaseSelector,
    prom_probe: Callable[[str], int],
    lazy_metrics: Collection[str] = (),
) -> bool:
    """Check whether a base selector or target host exists in Prometheus."""
    query = selector.effective_probe_query(lazy_metrics)
    if query is None:
        return True
    if not query:
        return False
    return prom_probe(query) > 0


def classify_blind_expression(
    expr: str,
    prom_probe: Callable[[str], int],
    loki_probe: Callable[[str], int] | None = None,
    datasource_type: str | None = None,
    lazy_metrics: Iterable[str] = (),
) -> BlindClassification:
    """Classify a zero-series expression as ``zero_by_design`` or ``orphaned_or_unverified``.

    Fail-closed: unparseable queries or expressions containing no identifiable
    metric/selector classify as ``orphaned_or_unverified``.
    Every referenced base selector/stream must have live series (`all`, not `any`).
    """
    expr = strip_comments(expr)
    lazy_set = frozenset(lazy_metrics)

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
        if all(selector_has_series(sel, prom_probe, lazy_set) for sel in selectors)
        else "orphaned_or_unverified"
    )


def _has_vector_call(expr: str) -> bool:
    """Return True when expr invokes vector(...) outside string literals and comments."""
    return bool(_VECTOR_CALL_RE.search(_STRING_LITERAL_RE.sub(" ", strip_comments(expr))))


def evaluate_rule_status(
    expr: str,
    series_count: int,
    prom_probe: Callable[[str], int],
    loki_probe: Callable[[str], int] | None = None,
    datasource_type: str | None = None,
    lazy_metrics: Iterable[str] = (),
) -> RuleStatus:
    """Evaluate a rule in a single pass across both ``n == 0`` and ``n > 0``.

    Returns:
      - ``"healthy"``: rule returns live series and no composite/masked branch is dead.
      - ``"zero_by_design"``: rule returns 0 series because of a healthy threshold,
        ``absent()`` guard, or lazy counter while all underlying targets exist.
      - ``"orphaned_or_unverified"``: rule cannot fire because a referenced metric,
        address target, or Loki stream is missing, or the expression failed to parse.
    """
    expr = strip_comments(expr)
    lazy_set = frozenset(lazy_metrics)

    if is_loki_expr(expr, datasource_type):
        streams = extract_loki_selectors(expr, datasource_type="loki")
        if loki_probe is None or not streams:
            return "orphaned_or_unverified"
        return (
            "healthy"
            if all(loki_probe(sel) > 0 for sel in streams)
            else "orphaned_or_unverified"
        )

    if series_count == 0:
        selectors = extract_base_selectors(expr, datasource_type=datasource_type)
        if not selectors:
            return "orphaned_or_unverified"
        return (
            "zero_by_design"
            if all(selector_has_series(sel, prom_probe, lazy_set) for sel in selectors)
            else "orphaned_or_unverified"
        )

    remainder = strip_absent_calls(expr)
    rem_selectors = extract_base_selectors(remainder, datasource_type=datasource_type)
    if not rem_selectors:
        return "healthy"
    had_absent = remainder != expr
    if len(rem_selectors) > 1 or had_absent or _has_vector_call(remainder):
        return (
            "healthy"
            if all(selector_has_series(sel, prom_probe, lazy_set) for sel in rem_selectors)
            else "orphaned_or_unverified"
        )
    return "healthy"


def is_rule_blind(
    expr: str,
    series_count: int,
    prom_probe: Callable[[str], int],
    loki_probe: Callable[[str], int] | None = None,
    datasource_type: str | None = None,
    lazy_metrics: Iterable[str] = (),
) -> bool:
    """Return True if and only if the rule is broken/blind (``orphaned_or_unverified``).

    Consistent across ``series_count == 0`` and ``series_count > 0``: healthy
    ``zero_by_design`` rules return ``False``.
    """
    return (
        evaluate_rule_status(
            expr,
            series_count,
            prom_probe,
            loki_probe=loki_probe,
            datasource_type=datasource_type,
            lazy_metrics=lazy_metrics,
        )
        == "orphaned_or_unverified"
    )
