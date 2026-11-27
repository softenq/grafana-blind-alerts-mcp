"""Read-only HTTP client for Grafana, Prometheus proxy, and Loki proxy APIs."""

from __future__ import annotations

import os
import time
from typing import Any
from urllib.parse import quote

import httpx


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
        self._ds_types: dict[str, str] = {}

    def close(self) -> None:
        self._client.close()

    def __enter__(self) -> "GrafanaClient":
        return self

    def __exit__(self, *_: Any) -> None:
        self.close()

    def list_alert_rules(self) -> list[dict[str, Any]]:
        """Fetch Grafana-managed alert rules via read-only provisioning endpoint."""
        resp = self._client.get("/api/v1/provisioning/alert-rules")
        resp.raise_for_status()
        data = resp.json()
        return data if isinstance(data, list) else []

    def list_datasources(self) -> list[dict[str, Any]]:
        """Fetch configured datasources to resolve UID -> datasource type."""
        resp = self._client.get("/api/datasources")
        resp.raise_for_status()
        data = resp.json()
        return data if isinstance(data, list) else []

    def get_datasource_type(self, uid: str) -> str:
        """Resolve a datasource UID to 'prometheus' or 'loki' (cached)."""
        if uid in self._ds_types:
            return self._ds_types[uid]
        if uid == "loki":
            self._ds_types[uid] = "loki"
            return "loki"
        if uid in ("prometheus", "prom"):
            self._ds_types[uid] = "prometheus"
            return "prometheus"
        try:
            for ds in self.list_datasources():
                ds_uid = str(ds.get("uid", ""))
                ds_type = str(ds.get("type", "")).lower()
                if ds_uid:
                    self._ds_types[ds_uid] = ds_type
        except httpx.HTTPError:
            pass
        return self._ds_types.get(uid, "prometheus")

    def prom_query_count(self, datasource_uid: str, expr: str) -> tuple[int | None, str]:
        """Execute an instant PromQL query through Grafana datasource proxy."""
        uid_enc = quote(datasource_uid, safe="")
        try:
            resp = self._client.get(
                f"/api/datasources/proxy/uid/{uid_enc}/api/v1/query",
                params={"query": expr},
            )
            resp.raise_for_status()
            payload = resp.json()
        except (httpx.HTTPError, ValueError) as exc:
            return None, str(exc)[:120]

        if payload.get("status") != "success":
            return None, str(payload.get("error", "query failed"))[:120]
        results = payload.get("data", {}).get("result", [])
        return len(results), ""

    def loki_series_count(
        self, datasource_uid: str, selector: str, lookback_hours: int = 24
    ) -> tuple[int | None, str]:
        """Count matching LogQL stream series via Grafana Loki proxy."""
        uid_enc = quote(datasource_uid, safe="")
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

        if payload.get("status") != "success":
            return None, str(payload.get("error", "loki series failed"))[:120]
        return len(payload.get("data", [])), ""
