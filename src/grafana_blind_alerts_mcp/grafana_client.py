"""Read-only HTTP client for Grafana, Prometheus proxy, and Loki proxy APIs."""

from __future__ import annotations

import os
import re
import time
from typing import Any
from urllib.parse import quote

import httpx

_DATASOURCE_UID_RE = re.compile(r"^[A-Za-z0-9_-]+$")


def _validate_datasource_uid(uid: str) -> str:
    """Validate a Grafana datasource UID before embedding it into a URL path."""
    if not _DATASOURCE_UID_RE.fullmatch(uid):
        raise ValueError(f"Invalid Grafana datasource UID: {uid!r}")
    return uid


def _normalize_ruler_rules(payload: dict[str, Any]) -> list[dict[str, Any]]:
    """Flatten Grafana Ruler API response into uniform alert rule dictionaries."""
    rules: list[dict[str, Any]] = []
    for folder_title, groups in payload.items():
        if not isinstance(groups, list):
            continue
        for group in groups:
            if not isinstance(group, dict):
                continue
            for item in group.get("rules", []):
                if not isinstance(item, dict):
                    continue
                ga = item.get("grafana_alert")
                if not isinstance(ga, dict):
                    continue
                rules.append(
                    {
                        "uid": ga.get("uid"),
                        "title": ga.get("title", ""),
                        "folderUID": ga.get("namespace_uid") or folder_title,
                        "folder": folder_title,
                        "ruleGroup": group.get("name", ""),
                        "isPaused": bool(ga.get("is_paused", False)),
                        "data": ga.get("data", []),
                    }
                )
    return rules


class GrafanaClient:
    """Strictly read-only client for Grafana alerting and datasource proxy APIs."""

    def __init__(
        self,
        base_url: str | None = None,
        token: str | None = None,
        timeout: float = 20.0,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        raw_url = (base_url or os.environ.get("GRAFANA_URL", "")).strip().rstrip("/")
        raw_token = (token or os.environ.get("GRAFANA_TOKEN", "")).strip()
        if not raw_url:
            raise ValueError("GRAFANA_URL environment variable is required")
        if not raw_token:
            raise ValueError("GRAFANA_TOKEN environment variable is required")

        self.base_url = raw_url
        self._client = httpx.Client(
            base_url=raw_url,
            headers={
                "Authorization": f"Bearer {raw_token}",
                "Accept": "application/json",
            },
            timeout=timeout,
            transport=transport,
        )
        self._ds_types: dict[str, str | None] = {}
        self._datasources_loaded: bool = False

    def close(self) -> None:
        self._client.close()

    def __enter__(self) -> GrafanaClient:  # noqa: PYI034
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    def list_alert_rules(self) -> list[dict[str, Any]]:
        """Fetch Grafana-managed alert rules using read-only Ruler API first.

        ``GET /api/ruler/grafana/api/v1/rules`` works with the built-in Grafana OSS
        ``Viewer`` role (``alert.rules:read``) for folders where the token has
        ``folders:read``. Falls back to ``GET /api/v1/provisioning/alert-rules``
        (which may return 403 for ``Viewer`` depending on Grafana version and RBAC
        configuration) only when the Ruler API returns 403 or 404.
        """
        resp = self._client.get("/api/ruler/grafana/api/v1/rules")
        if resp.status_code == 200:
            payload = resp.json()
            if isinstance(payload, dict):
                return _normalize_ruler_rules(payload)
            return payload if isinstance(payload, list) else []

        if resp.status_code in (403, 404):
            fallback = self._client.get("/api/v1/provisioning/alert-rules")
            fallback.raise_for_status()
            data = fallback.json()
            return data if isinstance(data, list) else []

        resp.raise_for_status()
        return []

    def list_datasources(self) -> list[dict[str, Any]]:
        """Fetch configured datasources to resolve UID -> datasource type."""
        resp = self._client.get("/api/datasources")
        resp.raise_for_status()
        data = resp.json()
        return data if isinstance(data, list) else []

    def get_datasource_type(self, uid: str, hint_type: str | None = None) -> str | None:
        """Resolve a datasource UID to 'prometheus' or 'loki' (cached), or None if unknown.

        Returning ``None`` when metadata endpoints are forbidden under strict ``Viewer``
        RBAC lets the classifier fall back to LogQL syntax auto-detection instead of
        silently misrouting Loki rules to Prometheus.
        """
        _validate_datasource_uid(uid)
        if uid in self._ds_types:
            return self._ds_types[uid]
        if hint_type:
            normalized = hint_type.strip().lower()
            if normalized in ("loki", "prometheus"):
                self._ds_types[uid] = normalized
                return normalized
        if uid == "loki":
            self._ds_types[uid] = "loki"
            return "loki"
        if uid in ("prometheus", "prom"):
            self._ds_types[uid] = "prometheus"
            return "prometheus"

        if not self._datasources_loaded:
            self._datasources_loaded = True
            try:
                for ds in self.list_datasources():
                    ds_uid = str(ds.get("uid", ""))
                    ds_type = str(ds.get("type", "")).lower()
                    if ds_uid and ds_type:
                        self._ds_types[ds_uid] = ds_type
            except httpx.HTTPError:
                pass

        if uid not in self._ds_types:
            try:
                uid_enc = quote(uid, safe="")
                resp = self._client.get(f"/api/datasources/uid/{uid_enc}")
                if resp.status_code == 200:
                    payload = resp.json()
                    ds_type = (
                        str(payload.get("type", "")).lower()
                        if isinstance(payload, dict)
                        else ""
                    )
                    self._ds_types[uid] = ds_type or None
                else:
                    self._ds_types[uid] = None
            except (httpx.HTTPError, ValueError):
                self._ds_types[uid] = None

        return self._ds_types.get(uid)

    def prom_query_count(self, datasource_uid: str, expr: str) -> tuple[int | None, str]:
        """Execute an instant PromQL query through Grafana datasource proxy."""
        uid_enc = quote(_validate_datasource_uid(datasource_uid), safe="")
        try:
            resp = self._client.get(
                f"/api/datasources/proxy/uid/{uid_enc}/api/v1/query",
                params={"query": expr},
            )
            resp.raise_for_status()
            payload = resp.json()
        except (httpx.HTTPError, ValueError) as exc:
            return None, str(exc)[:120]

        if not isinstance(payload, dict):
            return None, "unexpected non-object JSON payload"
        if payload.get("status") != "success":
            return None, str(payload.get("error", "query failed"))[:120]
        data = payload.get("data")
        if not isinstance(data, dict):
            return 0, ""
        result_type = data.get("resultType")
        if result_type is not None and result_type != "vector":
            return 0, ""
        results = data.get("result")
        if not isinstance(results, list):
            return 0, ""
        if results and not isinstance(results[0], dict):
            return 0, ""
        return len(results), ""

    def loki_series_count(
        self, datasource_uid: str, selector: str, lookback_hours: int = 24
    ) -> tuple[int | None, str]:
        """Count matching LogQL stream series via Grafana Loki proxy."""
        uid_enc = quote(_validate_datasource_uid(datasource_uid), safe="")
        now_ns = int(time.time() * 1e9)
        start_ns = now_ns - int(lookback_hours * 3600 * 1e9)
        try:
            resp = self._client.get(
                f"/api/datasources/proxy/uid/{uid_enc}/loki/api/v1/series",
                params={
                    "match[]": selector,
                    "start": str(start_ns),
                    "end": str(now_ns),
                },
            )
            resp.raise_for_status()
            payload = resp.json()
        except (httpx.HTTPError, ValueError) as exc:
            return None, str(exc)[:120]

        if not isinstance(payload, dict):
            return None, "unexpected non-object JSON payload"
        if payload.get("status") != "success":
            return None, str(payload.get("error", "loki series failed"))[:120]
        data = payload.get("data")
        if not isinstance(data, list):
            return 0, ""
        return len(data), ""
