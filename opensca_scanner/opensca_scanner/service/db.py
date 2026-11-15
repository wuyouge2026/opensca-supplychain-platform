"""数据库适配器模块。

支持 PostgreSQL（生产环境）和 JSON 文件（开发环境）两种存储后端。
根据环境变量 DATABASE_URL 自动切换。

环境变量:
    DATABASE_URL: PostgreSQL 连接字符串（如 postgresql://user:pass@host:5432/db）
                  留空则使用 JSON 文件存储
"""

import json
import logging
import os
import threading
import uuid
from datetime import datetime
from typing import Any

from opensca_scanner.service import db_migrations

logger = logging.getLogger(__name__)

_DATABASE_URL = os.environ.get("DATABASE_URL", "")


# ─────────────────────────────────────────────
# 抽象存储接口
# ─────────────────────────────────────────────

class ScanStorage:
    """扫描结果存储接口。

    提供统一的 get/set/delete/list 操作，
    由 FileStorage 或 PostgresStorage 实现。
    """

    def get(self, scan_id: str) -> dict[str, Any] | None:
        raise NotImplementedError

    def set(self, scan_id: str, data: dict[str, Any]) -> None:
        raise NotImplementedError

    def update(self, scan_id: str, data: dict[str, Any]) -> None:
        raise NotImplementedError

    def list_all(self) -> dict[str, dict[str, Any]]:
        raise NotImplementedError

    def list_scan_results(self) -> list[dict[str, Any]]:
        results: list[dict[str, Any]] = []
        for scan_id, item in self.list_all().items():
            if str(scan_id).startswith("_") or not isinstance(item, dict):
                continue

            record = dict(item)
            record.setdefault("scan_id", scan_id)
            result_data = record.get("result_data")
            if not isinstance(result_data, dict):
                try:
                    result_data = self.get_result(str(scan_id)) or {}
                except Exception as exc:
                    logger.debug("加载扫描结果失败 scan_id=%s: %s", scan_id, exc)
                    result_data = {}

            if isinstance(result_data, dict):
                for key, value in result_data.items():
                    record.setdefault(key, value)
            results.append(record)
        return results

    def delete(self, scan_id: str) -> bool:
        raise NotImplementedError

    def set_result(self, scan_id: str, result_data: dict[str, Any]) -> None:
        raise NotImplementedError

    def get_result(self, scan_id: str) -> dict[str, Any] | None:
        raise NotImplementedError

    def upsert_assets(self, scan_id: str, assets: list[dict[str, Any]]) -> None:
        raise NotImplementedError

    def list_assets(self) -> list[dict[str, Any]]:
        raise NotImplementedError

    def set_findings(self, scan_id: str, findings: list[dict[str, Any]]) -> None:
        raise NotImplementedError

    def list_findings(self) -> list[dict[str, Any]]:
        raise NotImplementedError

    def update_finding_status(
        self,
        finding_id: str,
        status: str,
        comment: str = "",
    ) -> dict[str, Any] | None:
        raise NotImplementedError

    def add_audit_event(self, event: dict[str, Any]) -> None:
        raise NotImplementedError

    def list_audit_events(self) -> list[dict[str, Any]]:
        raise NotImplementedError

    def upsert_tenant(self, tenant: dict[str, Any]) -> dict[str, Any]:
        raise NotImplementedError

    def list_tenants(self) -> list[dict[str, Any]]:
        raise NotImplementedError

    def upsert_workspace(self, workspace: dict[str, Any]) -> dict[str, Any]:
        raise NotImplementedError

    def list_workspaces(self) -> list[dict[str, Any]]:
        raise NotImplementedError

    def upsert_project(self, project: dict[str, Any]) -> dict[str, Any]:
        raise NotImplementedError

    def list_projects(self) -> list[dict[str, Any]]:
        raise NotImplementedError

    def get_project(self, project_id: str) -> dict[str, Any] | None:
        raise NotImplementedError

    def delete_project(self, project_id: str) -> bool:
        raise NotImplementedError

    def set_project_member(
        self,
        project_id: str,
        member: dict[str, Any],
    ) -> dict[str, Any]:
        raise NotImplementedError

    def list_project_members(self, project_id: str = "") -> list[dict[str, Any]]:
        raise NotImplementedError

    def upsert_asset(self, asset: dict[str, Any]) -> dict[str, Any]:
        raise NotImplementedError

    def delete_asset(self, asset_id: str) -> bool:
        raise NotImplementedError

    def upsert_supplier(self, supplier: dict[str, Any]) -> dict[str, Any]:
        raise NotImplementedError

    def list_suppliers(self) -> list[dict[str, Any]]:
        raise NotImplementedError

    def delete_supplier(self, supplier_id: str) -> bool:
        raise NotImplementedError

    def set_sbom_record(self, record: dict[str, Any]) -> dict[str, Any]:
        raise NotImplementedError

    def list_sbom_records(self) -> list[dict[str, Any]]:
        raise NotImplementedError

    def add_finding_review(
        self,
        finding_id: str,
        review: dict[str, Any],
    ) -> dict[str, Any] | None:
        raise NotImplementedError

    def add_finding_retest(
        self,
        finding_id: str,
        retest: dict[str, Any],
    ) -> dict[str, Any] | None:
        raise NotImplementedError

    def get_config(self, key: str) -> dict[str, Any] | None:
        raise NotImplementedError

    def set_config(self, key: str, value: dict[str, Any]) -> dict[str, Any]:
        raise NotImplementedError


# ─────────────────────────────────────────────
# JSON 文件存储（开发/回退）
# ─────────────────────────────────────────────

class FileStorage(ScanStorage):
    """基于 JSON 文件的持久化存储。

    存储路径:
        <service_dir>/scan_results.json
    """

    def __init__(self, file_path: str = ""):
        if not file_path:
            file_path = os.environ.get("OPENSCA_SCAN_RESULTS_PATH", "")
        if not file_path:
            file_path = os.path.join(
                os.path.dirname(os.path.abspath(__file__)),
                "scan_results.json",
            )
        self._file_path = file_path
        self._lock = threading.Lock()
        self._cache: dict[str, dict[str, Any]] = {}
        self._load()

    def _load(self) -> None:
        if os.path.isfile(self._file_path):
            try:
                with open(self._file_path, encoding="utf-8") as f:
                    loaded = json.load(f)
                    if isinstance(loaded, dict):
                        self._cache = dict(list(loaded.items())[-200:])
            except (OSError, json.JSONDecodeError) as e:
                logger.warning(f"加载扫描结果文件失败: {e}")

    def _save(self) -> None:
        try:
            with self._lock:
                data = dict(list(self._cache.items())[-200:])
            with open(self._file_path, "w", encoding="utf-8") as f:
                json.dump(data, f, ensure_ascii=False, indent=2)
        except OSError as e:
            logger.warning(f"保存扫描结果文件失败: {e}")

    def get(self, scan_id: str) -> dict[str, Any] | None:
        return self._cache.get(scan_id)

    def set(self, scan_id: str, data: dict[str, Any]) -> None:
        with self._lock:
            self._cache[scan_id] = data
        self._save()

    def update(self, scan_id: str, data: dict[str, Any]) -> None:
        with self._lock:
            if scan_id in self._cache:
                self._cache[scan_id].update(data)
            else:
                self._cache[scan_id] = data
        self._save()

    def list_all(self) -> dict[str, dict[str, Any]]:
        return dict(self._cache)

    def delete(self, scan_id: str) -> bool:
        with self._lock:
            existed = scan_id in self._cache
            self._cache.pop(scan_id, None)
        if existed:
            self._save()
        return existed

    def set_result(self, scan_id: str, result_data: dict[str, Any]) -> None:
        self.update(scan_id, {"result_data": result_data})

    def get_result(self, scan_id: str) -> dict[str, Any] | None:
        item = self.get(scan_id)
        if not item:
            return None
        result = item.get("result_data")
        return result if isinstance(result, dict) else None

    def upsert_assets(self, scan_id: str, assets: list[dict[str, Any]]) -> None:
        item = self.get(scan_id) or {}
        tenant_id = item.get("tenant_id", "")
        workspace_id = item.get("workspace_id", "")
        project_id = item.get("project_id", "")
        normalized = []
        for asset in assets:
            data = dict(asset)
            data.setdefault("tenant_id", tenant_id)
            data.setdefault("workspace_id", workspace_id)
            data.setdefault("project_id", project_id)
            normalized.append(data)
        item["assets"] = normalized
        self.update(scan_id, item)

    def list_assets(self) -> list[dict[str, Any]]:
        merged: dict[str, dict[str, Any]] = {}
        for sid, item in self._cache.items():
            for asset in item.get("assets", []) or []:
                key = (
                    asset.get("tenant_id", ""),
                    asset.get("workspace_id", ""),
                    asset.get("name", ""),
                    asset.get("version", ""),
                    asset.get("ecosystem", ""),
                )
                if key not in merged:
                    merged[key] = dict(asset)
                    merged[key]["projects"] = 0
                    merged[key]["project_names"] = []
                    merged[key]["last_scan_id"] = sid
                current = merged[key]
                project_name = asset.get("project") or item.get("project_name", "")
                if project_name and project_name not in current["project_names"]:
                    current["project_names"].append(project_name)
                current["projects"] = max(
                    current.get("projects", 0),
                    len(current["project_names"]) or asset.get("projects", 0),
                )
                current["vulns"] = max(
                    current.get("vulns", 0),
                    asset.get("vulns", 0),
                )
                current["critical"] = max(
                    current.get("critical", 0),
                    asset.get("critical", 0),
                )
                current["score"] = max(
                    current.get("score", 0),
                    asset.get("score", 0),
                )
        manual_assets = self._cache.get("_manual_assets", {})
        for asset in manual_assets.values():
            if not isinstance(asset, dict):
                continue
            key = (
                asset.get("tenant_id", ""),
                asset.get("workspace_id", ""),
                asset.get("name", ""),
                asset.get("version", ""),
                asset.get("ecosystem", ""),
                asset.get("project", ""),
            )
            if key not in merged:
                merged[key] = dict(asset)
                merged[key].setdefault("projects", 1 if asset.get("project") else 0)
                merged[key].setdefault("project_names", [asset.get("project", "")])
        return list(merged.values())

    def set_findings(self, scan_id: str, findings: list[dict[str, Any]]) -> None:
        item = self.get(scan_id) or {}
        tenant_id = item.get("tenant_id", "")
        workspace_id = item.get("workspace_id", "")
        project_id = item.get("project_id", "")
        existing_statuses = {
            f.get("id"): {
                "status": f.get("status"),
                "status_history": f.get("status_history", []),
                "reviews": f.get("reviews", []),
                "retests": f.get("retests", []),
            }
            for f in item.get("findings", []) or []
        }
        merged = []
        for finding in findings:
            f = dict(finding)
            f.setdefault("tenant_id", tenant_id)
            f.setdefault("workspace_id", workspace_id)
            f.setdefault("project_id", project_id)
            status_meta = existing_statuses.get(f.get("id"), {})
            if status_meta.get("status"):
                f["status"] = status_meta["status"]
            if status_meta.get("status_history"):
                f["status_history"] = status_meta["status_history"]
            if status_meta.get("reviews"):
                f["reviews"] = status_meta["reviews"]
            if status_meta.get("retests"):
                f["retests"] = status_meta["retests"]
            merged.append(f)
        item["findings"] = merged
        self.update(scan_id, item)

    def list_findings(self) -> list[dict[str, Any]]:
        findings: list[dict[str, Any]] = []
        for item in self._cache.values():
            findings.extend(item.get("findings", []) or [])
        return findings

    def update_finding_status(
        self,
        finding_id: str,
        status: str,
        comment: str = "",
    ) -> dict[str, Any] | None:
        now = datetime.now().isoformat()
        for sid, item in list(self._cache.items()):
            findings = item.get("findings", []) or []
            for finding in findings:
                if str(finding.get("id")) != str(finding_id):
                    continue
                finding["status"] = status
                history = finding.setdefault("status_history", [])
                history.append(
                    {
                        "status": status,
                        "comment": comment,
                        "updated_at": now,
                    }
                )
                self.update(sid, {"findings": findings})
                return finding
        return None

    def add_audit_event(self, event: dict[str, Any]) -> None:
        audit_events = self._cache.setdefault("_audit_events", {})
        event_id = event.get("id") or f"audit_{len(audit_events) + 1}"
        audit_events[event_id] = {
            **event,
            "id": event_id,
            "created_at": event.get("created_at", datetime.now().isoformat()),
        }
        self._save()

    def list_audit_events(self) -> list[dict[str, Any]]:
        audit_events = self._cache.get("_audit_events", {})
        return [
            dict(item)
            for item in audit_events.values()
            if isinstance(item, dict)
        ]

    def upsert_tenant(self, tenant: dict[str, Any]) -> dict[str, Any]:
        now = datetime.now().isoformat()
        tenants = self._cache.setdefault("_tenants", {})
        tenant_id = tenant.get("tenant_id", "") or uuid.uuid4().hex[:12]
        existing = tenants.get(tenant_id, {})
        saved = {
            **existing,
            **tenant,
            "tenant_id": tenant_id,
            "created_at": existing.get("created_at", tenant.get("created_at", now)),
            "updated_at": now,
        }
        tenants[tenant_id] = saved
        self._save()
        return saved

    def list_tenants(self) -> list[dict[str, Any]]:
        tenants = self._cache.get("_tenants", {})
        return [
            dict(item)
            for item in tenants.values()
            if isinstance(item, dict)
        ]

    def upsert_workspace(self, workspace: dict[str, Any]) -> dict[str, Any]:
        now = datetime.now().isoformat()
        workspaces = self._cache.setdefault("_workspaces", {})
        workspace_id = workspace.get("workspace_id", "") or uuid.uuid4().hex[:12]
        existing = workspaces.get(workspace_id, {})
        saved = {
            **existing,
            **workspace,
            "workspace_id": workspace_id,
            "created_at": existing.get("created_at", workspace.get("created_at", now)),
            "updated_at": now,
        }
        workspaces[workspace_id] = saved
        self._save()
        return saved

    def list_workspaces(self) -> list[dict[str, Any]]:
        workspaces = self._cache.get("_workspaces", {})
        return [
            dict(item)
            for item in workspaces.values()
            if isinstance(item, dict)
        ]

    def upsert_project(self, project: dict[str, Any]) -> dict[str, Any]:
        now = datetime.now().isoformat()
        projects = self._cache.setdefault("_projects", {})
        project_id = project.get("project_id", "")
        if not project_id:
            for existing in projects.values():
                if existing.get("project_name") == project.get("project_name"):
                    project_id = existing.get("project_id", "")
                    break
        project_id = project_id or uuid.uuid4().hex[:12]
        existing = projects.get(project_id, {})
        saved = {
            **existing,
            **project,
            "project_id": project_id,
            "created_at": existing.get("created_at", project.get("created_at", now)),
            "updated_at": now,
        }
        projects[project_id] = saved
        self._save()
        return saved

    def list_projects(self) -> list[dict[str, Any]]:
        projects = self._cache.get("_projects", {})
        return [
            dict(item)
            for item in projects.values()
            if isinstance(item, dict)
        ]

    def get_project(self, project_id: str) -> dict[str, Any] | None:
        projects = self._cache.get("_projects", {})
        item = projects.get(project_id)
        if isinstance(item, dict):
            return dict(item)
        for candidate in projects.values():
            if (
                isinstance(candidate, dict)
                and candidate.get("project_name") == project_id
            ):
                return dict(candidate)
        return None

    def delete_project(self, project_id: str) -> bool:
        projects = self._cache.get("_projects", {})
        existed = project_id in projects
        if existed:
            projects.pop(project_id, None)
            self._save()
        return existed

    def set_project_member(
        self,
        project_id: str,
        member: dict[str, Any],
    ) -> dict[str, Any]:
        now = datetime.now().isoformat()
        members = self._cache.setdefault("_project_members", {})
        member_key = f"{project_id}:{member.get('username', '')}"
        existing = members.get(member_key, {})
        saved = {
            **existing,
            **member,
            "id": member_key,
            "project_id": project_id,
            "created_at": existing.get("created_at", member.get("created_at", now)),
            "updated_at": now,
        }
        members[member_key] = saved
        self._save()
        return saved

    def list_project_members(self, project_id: str = "") -> list[dict[str, Any]]:
        members = self._cache.get("_project_members", {})
        result = [
            dict(item)
            for item in members.values()
            if isinstance(item, dict)
        ]
        if project_id:
            result = [item for item in result if item.get("project_id") == project_id]
        return result

    def upsert_asset(self, asset: dict[str, Any]) -> dict[str, Any]:
        now = datetime.now().isoformat()
        assets = self._cache.setdefault("_manual_assets", {})
        asset_id = str(asset.get("id") or asset.get("asset_id") or uuid.uuid4().hex[:12])
        existing = assets.get(asset_id, {})
        saved = {
            **existing,
            **asset,
            "id": asset_id,
            "created_at": existing.get("created_at", asset.get("created_at", now)),
            "updated_at": now,
        }
        assets[asset_id] = saved
        self._save()
        return saved

    def delete_asset(self, asset_id: str) -> bool:
        assets = self._cache.get("_manual_assets", {})
        existed = asset_id in assets
        if existed:
            assets.pop(asset_id, None)
            self._save()
        return existed

    def upsert_supplier(self, supplier: dict[str, Any]) -> dict[str, Any]:
        now = datetime.now().isoformat()
        suppliers = self._cache.setdefault("_suppliers", {})
        supplier_id = supplier.get("supplier_id", "")
        if not supplier_id:
            for existing in suppliers.values():
                if existing.get("name") == supplier.get("name"):
                    supplier_id = existing.get("supplier_id", "")
                    break
        supplier_id = supplier_id or uuid.uuid4().hex[:12]
        existing = suppliers.get(supplier_id, {})
        saved = {
            **existing,
            **supplier,
            "supplier_id": supplier_id,
            "created_at": existing.get("created_at", supplier.get("created_at", now)),
            "updated_at": now,
        }
        suppliers[supplier_id] = saved
        self._save()
        return saved

    def list_suppliers(self) -> list[dict[str, Any]]:
        suppliers = self._cache.get("_suppliers", {})
        return [
            dict(item)
            for item in suppliers.values()
            if isinstance(item, dict)
        ]

    def delete_supplier(self, supplier_id: str) -> bool:
        suppliers = self._cache.get("_suppliers", {})
        existed = supplier_id in suppliers
        if existed:
            suppliers.pop(supplier_id, None)
            self._save()
        return existed

    def set_sbom_record(self, record: dict[str, Any]) -> dict[str, Any]:
        now = datetime.now().isoformat()
        records = self._cache.setdefault("_sbom_records", {})
        record_id = str(record.get("id") or uuid.uuid4().hex[:12])
        saved = {
            **record,
            "id": record_id,
            "created_at": record.get("created_at", now),
            "updated_at": now,
        }
        records[record_id] = saved
        self._save()
        return saved

    def list_sbom_records(self) -> list[dict[str, Any]]:
        records = self._cache.get("_sbom_records", {})
        return [
            dict(item)
            for item in records.values()
            if isinstance(item, dict)
        ]

    def add_finding_review(
        self,
        finding_id: str,
        review: dict[str, Any],
    ) -> dict[str, Any] | None:
        now = datetime.now().isoformat()
        for sid, item in list(self._cache.items()):
            findings = item.get("findings", []) or []
            for finding in findings:
                if str(finding.get("id")) != str(finding_id):
                    continue
                reviews = finding.setdefault("reviews", [])
                reviews.append({**review, "reviewed_at": review.get("reviewed_at", now)})
                if review.get("status"):
                    finding["status"] = review["status"]
                    history = finding.setdefault("status_history", [])
                    history.append(
                        {
                            "status": review["status"],
                            "comment": review.get("comment", ""),
                            "updated_at": now,
                        }
                    )
                self.update(sid, {"findings": findings})
                return finding
        return None

    def add_finding_retest(
        self,
        finding_id: str,
        retest: dict[str, Any],
    ) -> dict[str, Any] | None:
        now = datetime.now().isoformat()
        for sid, item in list(self._cache.items()):
            findings = item.get("findings", []) or []
            for finding in findings:
                if str(finding.get("id")) != str(finding_id):
                    continue
                retests = finding.setdefault("retests", [])
                tested_at = retest.get("tested_at", now)
                retests.append({**retest, "tested_at": tested_at})
                if retest.get("status"):
                    finding["status"] = retest["status"]
                    history = finding.setdefault("status_history", [])
                    history.append(
                        {
                            "status": retest["status"],
                            "comment": retest.get("comment", ""),
                            "updated_at": tested_at,
                        }
                    )
                self.update(sid, {"findings": findings})
                return finding
        return None

    def get_config(self, key: str) -> dict[str, Any] | None:
        configs = self._cache.get("_configs", {})
        value = configs.get(key)
        return dict(value) if isinstance(value, dict) else None

    def set_config(self, key: str, value: dict[str, Any]) -> dict[str, Any]:
        now = datetime.now().isoformat()
        configs = self._cache.setdefault("_configs", {})
        saved = {
            "key": key,
            "value": dict(value),
            "updated_at": now,
        }
        configs[key] = saved
        self._save()
        return dict(saved)


# ─────────────────────────────────────────────
# PostgreSQL 存储（生产环境）
# ─────────────────────────────────────────────

try:
    import psycopg2
    import psycopg2.extras
    HAS_PSYCOPG2 = True
except ImportError:
    HAS_PSYCOPG2 = False
    logger.debug("psycopg2 未安装，PostgreSQL 存储不可用")


def _get_pg_connection():
    """获取 PostgreSQL 连接。"""
    if not HAS_PSYCOPG2:
        raise RuntimeError("psycopg2 未安装，请执行: pip install psycopg2-binary")
    return psycopg2.connect(_DATABASE_URL)


# scan_tasks 表的可更新列白名单。
# 列名不能来自调用方输入，否则 f-string 拼接 UPDATE 语句即为 SQL 注入面；
# 这里显式枚举，新增字段时必须同步维护。
_SCAN_TASK_COLUMNS = frozenset(
    {
        "tenant_id",
        "workspace_id",
        "project_id",
        "project_name",
        "customer_name",
        "owner",
        "tags",
        "project_path",
        "status",
        "overall_score",
        "overall_level",
        "total_components",
        "total_findings",
        "report_paths",
        "request_data",
        "error",
        "created_at",
        "completed_at",
        "started_at",
        "queued_at",
        "retry_count",
        "parent_scan_id",
    }
)


class PostgresStorage(ScanStorage):
    """基于 PostgreSQL 的持久化存储。"""

    def __init__(self):
        self._init_db()

    def _init_db(self) -> None:
        """确保数据库表和列存在。"""
        conn = _get_pg_connection()
        try:
            with conn.cursor() as cur:
                cur.execute("""
                    CREATE TABLE IF NOT EXISTS tenants (
                        tenant_id VARCHAR(64) PRIMARY KEY,
                        name VARCHAR(256) NOT NULL,
                        description TEXT DEFAULT '',
                        status VARCHAR(32) DEFAULT 'active',
                        metadata JSONB DEFAULT '{}',
                        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                        updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                    )
                """)
                cur.execute("""
                    CREATE TABLE IF NOT EXISTS workspaces (
                        workspace_id VARCHAR(64) PRIMARY KEY,
                        tenant_id VARCHAR(64) DEFAULT '',
                        name VARCHAR(256) NOT NULL,
                        description TEXT DEFAULT '',
                        status VARCHAR(32) DEFAULT 'active',
                        metadata JSONB DEFAULT '{}',
                        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                        updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                    )
                """)
                cur.execute("""
                    CREATE TABLE IF NOT EXISTS projects (
                        project_id VARCHAR(64) PRIMARY KEY,
                        tenant_id VARCHAR(64) DEFAULT '',
                        workspace_id VARCHAR(64) DEFAULT '',
                        project_name VARCHAR(256) NOT NULL,
                        customer_name VARCHAR(256) DEFAULT '',
                        owner VARCHAR(128) DEFAULT '',
                        tags JSONB DEFAULT '[]',
                        description TEXT DEFAULT '',
                        status VARCHAR(32) DEFAULT 'active',
                        metadata JSONB DEFAULT '{}',
                        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                        updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                    )
                """)
                cur.execute("""
                    CREATE TABLE IF NOT EXISTS suppliers (
                        supplier_id VARCHAR(64) PRIMARY KEY,
                        tenant_id VARCHAR(64) DEFAULT '',
                        workspace_id VARCHAR(64) DEFAULT '',
                        name VARCHAR(256) NOT NULL,
                        contact VARCHAR(128) DEFAULT '',
                        email VARCHAR(256) DEFAULT '',
                        phone VARCHAR(64) DEFAULT '',
                        qualification_status VARCHAR(64) DEFAULT '未评估',
                        risk_level VARCHAR(32) DEFAULT 'unknown',
                        blacklist BOOLEAN DEFAULT FALSE,
                        components JSONB DEFAULT '[]',
                        metadata JSONB DEFAULT '{}',
                        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                        updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                    )
                """)
                # scan_tasks 表
                cur.execute("""
                    CREATE TABLE IF NOT EXISTS scan_tasks (
                        scan_id VARCHAR(32) PRIMARY KEY,
                        tenant_id VARCHAR(64) DEFAULT '',
                        workspace_id VARCHAR(64) DEFAULT '',
                        project_id VARCHAR(64) DEFAULT '',
                        project_name VARCHAR(256) NOT NULL DEFAULT '',
                        customer_name VARCHAR(256) DEFAULT '',
                        owner VARCHAR(128) DEFAULT '',
                        tags TEXT DEFAULT '[]',
                        project_path TEXT NOT NULL DEFAULT '',
                        status VARCHAR(16) NOT NULL DEFAULT 'pending',
                        overall_score REAL DEFAULT 0.0,
                        overall_level VARCHAR(16) DEFAULT '',
                        total_components INTEGER DEFAULT 0,
                        total_findings INTEGER DEFAULT 0,
                        report_paths TEXT DEFAULT '[]',
                        request_data JSONB DEFAULT '{}',
                        error TEXT DEFAULT '',
                        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                        completed_at TIMESTAMP,
                        started_at TIMESTAMP,
                        queued_at TIMESTAMP,
                        retry_count INTEGER DEFAULT 0,
                        parent_scan_id VARCHAR(32) DEFAULT ''
                    )
                """)
                # scan_results 表（存储完整 JSON 结果）
                cur.execute("""
                    CREATE TABLE IF NOT EXISTS scan_results (
                        scan_id VARCHAR(32) PRIMARY KEY REFERENCES scan_tasks(scan_id) ON DELETE CASCADE,
                        result_data JSONB NOT NULL DEFAULT '{}',
                        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                    )
                """)
                cur.execute("""
                    CREATE TABLE IF NOT EXISTS assets (
                        id SERIAL PRIMARY KEY,
                        tenant_id VARCHAR(64) DEFAULT '',
                        workspace_id VARCHAR(64) DEFAULT '',
                        project_id VARCHAR(64) DEFAULT '',
                        project_name VARCHAR(256) NOT NULL DEFAULT '',
                        supplier_id VARCHAR(64) DEFAULT '',
                        component_name VARCHAR(256) NOT NULL,
                        component_version VARCHAR(128) NOT NULL DEFAULT '',
                        ecosystem VARCHAR(64) DEFAULT '',
                        purl VARCHAR(512) DEFAULT '',
                        license_name VARCHAR(128) DEFAULT '',
                        license_spdx_id VARCHAR(64) DEFAULT '',
                        risk_score REAL DEFAULT 0.0,
                        risk_level VARCHAR(32) DEFAULT 'unknown',
                        findings_count INTEGER DEFAULT 0,
                        critical_count INTEGER DEFAULT 0,
                        last_scan_id VARCHAR(32) REFERENCES scan_tasks(scan_id) ON DELETE SET NULL,
                        metadata JSONB DEFAULT '{}',
                        first_seen_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                        last_seen_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                    )
                """)
                cur.execute("""
                    CREATE TABLE IF NOT EXISTS findings (
                        finding_id VARCHAR(128) PRIMARY KEY,
                        scan_id VARCHAR(32) REFERENCES scan_tasks(scan_id) ON DELETE CASCADE,
                        tenant_id VARCHAR(64) DEFAULT '',
                        workspace_id VARCHAR(64) DEFAULT '',
                        project_id VARCHAR(64) DEFAULT '',
                        project_name VARCHAR(256) DEFAULT '',
                        component_name VARCHAR(256) DEFAULT '',
                        component_version VARCHAR(128) DEFAULT '',
                        title TEXT DEFAULT '',
                        severity VARCHAR(32) DEFAULT '',
                        category VARCHAR(64) DEFAULT '',
                        status VARCHAR(32) DEFAULT '待确认',
                        data JSONB DEFAULT '{}',
                        status_history JSONB DEFAULT '[]',
                        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                        updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                    )
                """)
                cur.execute("""
                    CREATE TABLE IF NOT EXISTS audit_logs (
                        id SERIAL PRIMARY KEY,
                        scan_id VARCHAR(32),
                        tenant_id VARCHAR(64) DEFAULT '',
                        workspace_id VARCHAR(64) DEFAULT '',
                        project_id VARCHAR(64) DEFAULT '',
                        action VARCHAR(64) NOT NULL DEFAULT '',
                        project_name VARCHAR(256) DEFAULT '',
                        metadata JSONB DEFAULT '{}',
                        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                    )
                """)
                cur.execute("""
                    CREATE TABLE IF NOT EXISTS sbom_records (
                        id SERIAL PRIMARY KEY,
                        record_key VARCHAR(128) DEFAULT '',
                        tenant_id VARCHAR(64) DEFAULT '',
                        workspace_id VARCHAR(64) DEFAULT '',
                        project_id VARCHAR(64) DEFAULT '',
                        project_name VARCHAR(256) NOT NULL,
                        scan_id VARCHAR(32),
                        sbom_data JSONB NOT NULL DEFAULT '{}',
                        format VARCHAR(32) NOT NULL DEFAULT 'cyclonedx',
                        version VARCHAR(32) NOT NULL DEFAULT '1.5',
                        source VARCHAR(64) DEFAULT 'upload',
                        metadata JSONB DEFAULT '{}',
                        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                        updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                    )
                """)
                cur.execute("""
                    CREATE TABLE IF NOT EXISTS project_members (
                        id SERIAL PRIMARY KEY,
                        project_id VARCHAR(64) NOT NULL,
                        username VARCHAR(64) NOT NULL,
                        role VARCHAR(32) DEFAULT 'viewer',
                        permissions JSONB DEFAULT '[]',
                        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                        updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                        UNIQUE(project_id, username)
                    )
                """)
                cur.execute("""
                    CREATE TABLE IF NOT EXISTS finding_retests (
                        id SERIAL PRIMARY KEY,
                        finding_id VARCHAR(128) NOT NULL,
                        tester VARCHAR(128) DEFAULT '',
                        result VARCHAR(32) DEFAULT 'passed',
                        status VARCHAR(32) DEFAULT '已复测',
                        comment TEXT DEFAULT '',
                        evidence JSONB DEFAULT '{}',
                        tested_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                    )
                """)
                cur.execute("""
                    CREATE TABLE IF NOT EXISTS configs (
                        config_key VARCHAR(128) PRIMARY KEY,
                        config_value JSONB NOT NULL DEFAULT '{}',
                        updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                    )
                """)
                # 多租户/项目隔离列的幂等补列已登记为 schema 迁移 v2
                # （见 _schema_migrations / _apply_scope_columns_migration），
                # 不再内联执行——否则"加了列却没有版本记录"，回滚无从下手。
                cur.execute(
                    "CREATE INDEX IF NOT EXISTS idx_tenants_status ON tenants(status)"
                )
                cur.execute(
                    "CREATE INDEX IF NOT EXISTS idx_workspaces_tenant ON workspaces(tenant_id)"
                )
                cur.execute(
                    "CREATE INDEX IF NOT EXISTS idx_projects_name ON projects(project_name)"
                )
                cur.execute(
                    "CREATE INDEX IF NOT EXISTS idx_projects_scope ON projects(tenant_id, workspace_id)"
                )
                cur.execute(
                    "CREATE INDEX IF NOT EXISTS idx_suppliers_name ON suppliers(name)"
                )
                cur.execute(
                    "ALTER TABLE assets DROP CONSTRAINT IF EXISTS "
                    "assets_project_name_component_name_component_version_ecosystem_key"
                )
                cur.execute(
                    "CREATE UNIQUE INDEX IF NOT EXISTS idx_assets_scope_unique "
                    "ON assets(tenant_id, workspace_id, project_name, component_name, "
                    "component_version, ecosystem)"
                )
                cur.execute(
                    "CREATE INDEX IF NOT EXISTS idx_sbom_project_name ON sbom_records(project_name)"
                )
                cur.execute(
                    "CREATE UNIQUE INDEX IF NOT EXISTS idx_sbom_record_key "
                    "ON sbom_records(record_key) WHERE record_key <> ''"
                )
                cur.execute(
                    "CREATE INDEX IF NOT EXISTS idx_project_members_project "
                    "ON project_members(project_id)"
                )
                cur.execute(
                    "CREATE INDEX IF NOT EXISTS idx_finding_retests_finding "
                    "ON finding_retests(finding_id)"
                )
            conn.commit()
            # 版本化迁移（问题清单第 8 项）：基线已在上面幂等建好，这里登记版本并
            # 应用尚未执行的结构变更；失败会回滚事务并抛出，不静默降级。
            applied = db_migrations.run_migrations(conn, self._schema_migrations())
            if applied:
                logger.info("PostgreSQL schema 版本已推进: %s", applied)
        finally:
            conn.close()

    def _schema_migrations(self) -> list[db_migrations.Migration]:
        """本存储的 schema 迁移清单（按 version 升序执行）。

        Returns:
            迁移列表；新增结构变更必须登记在这里并写 rollback_sql。
        """
        return [
            db_migrations.Migration(
                version=1,
                name="baseline_idempotent_schema",
                description=(
                    "基线：_init_db 中的 CREATE TABLE/INDEX IF NOT EXISTS 全量幂等建表。"
                    "相当于空库的起点；不可自动回滚（回滚等于清库）。"
                ),
                apply=lambda cur: None,
            ),
            db_migrations.Migration(
                version=2,
                name="scope_columns_on_legacy_tables",
                description=(
                    "为 scan_tasks/assets/sbom_records/projects/suppliers/findings/"
                    "audit_logs 幂等补 tenant_id/workspace_id/project_id 等隔离列。"
                ),
                apply=self._apply_scope_columns_migration,
                rollback_sql=(
                    "ALTER TABLE scan_tasks DROP COLUMN IF EXISTS tenant_id;\n"
                    "ALTER TABLE scan_tasks DROP COLUMN IF EXISTS workspace_id;\n"
                    "ALTER TABLE scan_tasks DROP COLUMN IF EXISTS project_id;\n"
                    "ALTER TABLE assets DROP COLUMN IF EXISTS tenant_id;\n"
                    "ALTER TABLE assets DROP COLUMN IF EXISTS workspace_id;\n"
                    "ALTER TABLE assets DROP COLUMN IF EXISTS project_id;\n"
                    "ALTER TABLE sbom_records DROP COLUMN IF EXISTS tenant_id;\n"
                    "ALTER TABLE sbom_records DROP COLUMN IF EXISTS workspace_id;\n"
                    "ALTER TABLE sbom_records DROP COLUMN IF EXISTS project_id;\n"
                    "ALTER TABLE projects DROP COLUMN IF EXISTS tenant_id;\n"
                    "ALTER TABLE projects DROP COLUMN IF EXISTS workspace_id;\n"
                    "ALTER TABLE suppliers DROP COLUMN IF EXISTS tenant_id;\n"
                    "ALTER TABLE suppliers DROP COLUMN IF EXISTS workspace_id;\n"
                    "ALTER TABLE findings DROP COLUMN IF EXISTS tenant_id;\n"
                    "ALTER TABLE findings DROP COLUMN IF EXISTS workspace_id;\n"
                    "ALTER TABLE findings DROP COLUMN IF EXISTS project_id;\n"
                    "ALTER TABLE audit_logs DROP COLUMN IF EXISTS tenant_id;\n"
                    "ALTER TABLE audit_logs DROP COLUMN IF EXISTS workspace_id;\n"
                    "ALTER TABLE audit_logs DROP COLUMN IF EXISTS project_id"
                ),
                destructive=True,
            ),
        ]

    def _apply_scope_columns_migration(self, cur) -> None:
        """迁移 v2 的执行体：幂等补列（原 _init_db 内联逻辑搬到这里）。"""
        self._ensure_scan_task_columns(cur)
        self._ensure_asset_columns(cur)
        self._ensure_sbom_columns(cur)
        self._ensure_project_columns(cur)
        self._ensure_supplier_columns(cur)
        self._ensure_finding_columns(cur)
        self._ensure_audit_columns(cur)

    def schema_version(self) -> int:
        """当前 schema 版本（0=空库），供状态接口/排查使用。"""
        conn = _get_pg_connection()
        try:
            cur = conn.cursor()
            try:
                return db_migrations.current_version(cur)
            finally:
                cur.close()
        finally:
            conn.close()

    def _ensure_scan_task_columns(self, cur) -> None:
        columns = {
            "tenant_id": "VARCHAR(64) DEFAULT ''",
            "workspace_id": "VARCHAR(64) DEFAULT ''",
            "project_id": "VARCHAR(64) DEFAULT ''",
            "customer_name": "VARCHAR(256) DEFAULT ''",
            "owner": "VARCHAR(128) DEFAULT ''",
            "tags": "TEXT DEFAULT '[]'",
            "queued_at": "TIMESTAMP",
            "retry_count": "INTEGER DEFAULT 0",
            "parent_scan_id": "VARCHAR(32) DEFAULT ''",
            "request_data": "JSONB DEFAULT '{}'",
        }
        for name, definition in columns.items():
            cur.execute(
                f"ALTER TABLE scan_tasks ADD COLUMN IF NOT EXISTS {name} {definition}"
            )

    def _ensure_asset_columns(self, cur) -> None:
        columns = {
            "tenant_id": "VARCHAR(64) DEFAULT ''",
            "workspace_id": "VARCHAR(64) DEFAULT ''",
            "project_id": "VARCHAR(64) DEFAULT ''",
            "supplier_id": "VARCHAR(64) DEFAULT ''",
        }
        for name, definition in columns.items():
            cur.execute(
                f"ALTER TABLE assets ADD COLUMN IF NOT EXISTS {name} {definition}"
            )

    def _ensure_sbom_columns(self, cur) -> None:
        columns = {
            "record_key": "VARCHAR(128) DEFAULT ''",
            "tenant_id": "VARCHAR(64) DEFAULT ''",
            "workspace_id": "VARCHAR(64) DEFAULT ''",
            "project_id": "VARCHAR(64) DEFAULT ''",
            "source": "VARCHAR(64) DEFAULT 'upload'",
            "metadata": "JSONB DEFAULT '{}'",
            "updated_at": "TIMESTAMP DEFAULT CURRENT_TIMESTAMP",
        }
        for name, definition in columns.items():
            cur.execute(
                f"ALTER TABLE sbom_records ADD COLUMN IF NOT EXISTS {name} {definition}"
            )

    def _ensure_project_columns(self, cur) -> None:
        columns = {
            "tenant_id": "VARCHAR(64) DEFAULT ''",
            "workspace_id": "VARCHAR(64) DEFAULT ''",
        }
        for name, definition in columns.items():
            cur.execute(
                f"ALTER TABLE projects ADD COLUMN IF NOT EXISTS {name} {definition}"
            )

    def _ensure_supplier_columns(self, cur) -> None:
        columns = {
            "tenant_id": "VARCHAR(64) DEFAULT ''",
            "workspace_id": "VARCHAR(64) DEFAULT ''",
        }
        for name, definition in columns.items():
            cur.execute(
                f"ALTER TABLE suppliers ADD COLUMN IF NOT EXISTS {name} {definition}"
            )

    def _ensure_finding_columns(self, cur) -> None:
        columns = {
            "tenant_id": "VARCHAR(64) DEFAULT ''",
            "workspace_id": "VARCHAR(64) DEFAULT ''",
            "project_id": "VARCHAR(64) DEFAULT ''",
        }
        for name, definition in columns.items():
            cur.execute(
                f"ALTER TABLE findings ADD COLUMN IF NOT EXISTS {name} {definition}"
            )

    def _ensure_audit_columns(self, cur) -> None:
        columns = {
            "tenant_id": "VARCHAR(64) DEFAULT ''",
            "workspace_id": "VARCHAR(64) DEFAULT ''",
            "project_id": "VARCHAR(64) DEFAULT ''",
        }
        for name, definition in columns.items():
            cur.execute(
                f"ALTER TABLE audit_logs ADD COLUMN IF NOT EXISTS {name} {definition}"
            )

    def get(self, scan_id: str) -> dict[str, Any] | None:
        conn = _get_pg_connection()
        try:
            with conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
                cur.execute(
                    "SELECT * FROM scan_tasks WHERE scan_id = %s",
                    (scan_id,),
                )
                row = cur.fetchone()
                if not row:
                    return None
                result = dict(row)
                # 解析 report_paths JSON
                try:
                    result["report_paths"] = json.loads(result.get("report_paths", "[]"))
                except (json.JSONDecodeError, TypeError):
                    result["report_paths"] = []
                # 格式时间
                for field in ("created_at", "completed_at", "started_at"):
                    if result.get(field) and hasattr(result[field], "isoformat"):
                        result[field] = result[field].isoformat()
                for field in ("queued_at",):
                    if result.get(field) and hasattr(result[field], "isoformat"):
                        result[field] = result[field].isoformat()
                try:
                    result["tags"] = json.loads(result.get("tags", "[]"))
                except (json.JSONDecodeError, TypeError):
                    result["tags"] = []
                if isinstance(result.get("request_data"), str):
                    try:
                        result["request_data"] = json.loads(result["request_data"])
                    except (json.JSONDecodeError, TypeError):
                        result["request_data"] = {}
                elif not isinstance(result.get("request_data"), dict):
                    result["request_data"] = {}
                return result
        finally:
            conn.close()

    def set(self, scan_id: str, data: dict[str, Any]) -> None:
        conn = _get_pg_connection()
        try:
            with conn.cursor() as cur:
                report_paths = json.dumps(data.get("report_paths", []), ensure_ascii=False)
                tags = json.dumps(data.get("tags", []), ensure_ascii=False)
                request_data = json.dumps(
                    data.get("request_data", {}),
                    ensure_ascii=False,
                )
                cur.execute(
                    """INSERT INTO scan_tasks
                       (scan_id, tenant_id, workspace_id, project_id,
                        project_name, customer_name, owner, tags,
                        project_path, status, overall_score,
                        overall_level, total_components, total_findings, report_paths,
                        request_data, error, created_at, queued_at, retry_count,
                        parent_scan_id)
                       VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s,
                               %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                       ON CONFLICT (scan_id) DO UPDATE SET
                        tenant_id = EXCLUDED.tenant_id,
                        workspace_id = EXCLUDED.workspace_id,
                        project_id = EXCLUDED.project_id,
                        project_name = EXCLUDED.project_name,
                        customer_name = EXCLUDED.customer_name,
                        owner = EXCLUDED.owner,
                        tags = EXCLUDED.tags,
                        project_path = EXCLUDED.project_path,
                        status = EXCLUDED.status,
                        overall_score = EXCLUDED.overall_score,
                        overall_level = EXCLUDED.overall_level,
                        total_components = EXCLUDED.total_components,
                        total_findings = EXCLUDED.total_findings,
                        report_paths = EXCLUDED.report_paths,
                        request_data = EXCLUDED.request_data,
                        error = EXCLUDED.error""",
                    (
                        scan_id,
                        data.get("tenant_id", ""),
                        data.get("workspace_id", ""),
                        data.get("project_id", ""),
                        data.get("project_name", ""),
                        data.get("customer_name", ""),
                        data.get("owner", ""),
                        tags,
                        data.get("project_path", ""),
                        data.get("status", "pending"),
                        data.get("overall_score", 0.0),
                        data.get("overall_level", ""),
                        data.get("total_components", 0),
                        data.get("total_findings", 0),
                        report_paths,
                        request_data,
                        data.get("error", ""),
                        data.get("created_at", datetime.now().isoformat()),
                        data.get("queued_at", data.get("created_at", datetime.now().isoformat())),
                        data.get("retry_count", 0),
                        data.get("parent_scan_id", ""),
                    ),
                )
            conn.commit()
        finally:
            conn.close()

    def update(self, scan_id: str, data: dict[str, Any]) -> None:
        """更新扫描任务的部分字段。

        列名只允许来自 _SCAN_TASK_COLUMNS 白名单，并用 psycopg2.sql.Identifier
        交给驱动安全引用；值一律走参数绑定。列名与值两条路径都不接受调用方
        输入直接拼进 SQL。

        Raises:
            ValueError: data 中包含 scan_tasks 不存在的字段。
        """
        from psycopg2 import sql

        conn = _get_pg_connection()
        try:
            with conn.cursor() as cur:
                set_parts = []
                values = []
                for key, val in data.items():
                    if key == "scan_id":
                        continue
                    if key not in _SCAN_TASK_COLUMNS:
                        raise ValueError(f"scan_tasks 不支持的更新字段: {key}")
                    if key in ("report_paths", "tags", "request_data"):
                        val = json.dumps(val, ensure_ascii=False)
                    set_parts.append(sql.SQL("{} = %s").format(sql.Identifier(key)))
                    values.append(val)
                if set_parts:
                    values.append(scan_id)
                    query = sql.SQL("UPDATE scan_tasks SET {} WHERE scan_id = %s").format(
                        sql.SQL(", ").join(set_parts)
                    )
                    cur.execute(query, values)
            conn.commit()
        finally:
            conn.close()

    def list_all(self) -> dict[str, dict[str, Any]]:
        conn = _get_pg_connection()
        try:
            with conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
                cur.execute(
                    "SELECT * FROM scan_tasks ORDER BY created_at DESC LIMIT 200"
                )
                rows = cur.fetchall()
                result = {}
                for row in rows:
                    d = dict(row)
                    try:
                        d["report_paths"] = json.loads(d.get("report_paths", "[]"))
                    except (json.JSONDecodeError, TypeError):
                        d["report_paths"] = []
                    for field in ("created_at", "completed_at", "started_at"):
                        if d.get(field) and hasattr(d[field], "isoformat"):
                            d[field] = d[field].isoformat()
                    if d.get("queued_at") and hasattr(d["queued_at"], "isoformat"):
                        d["queued_at"] = d["queued_at"].isoformat()
                    try:
                        d["tags"] = json.loads(d.get("tags", "[]"))
                    except (json.JSONDecodeError, TypeError):
                        d["tags"] = []
                    if isinstance(d.get("request_data"), str):
                        try:
                            d["request_data"] = json.loads(d["request_data"])
                        except (json.JSONDecodeError, TypeError):
                            d["request_data"] = {}
                    elif not isinstance(d.get("request_data"), dict):
                        d["request_data"] = {}
                    result[d["scan_id"]] = d
                return result
        finally:
            conn.close()

    def delete(self, scan_id: str) -> bool:
        conn = _get_pg_connection()
        try:
            with conn.cursor() as cur:
                cur.execute("DELETE FROM scan_tasks WHERE scan_id = %s", (scan_id,))
                affected = cur.rowcount
            conn.commit()
            return affected > 0
        finally:
            conn.close()

    def set_result(self, scan_id: str, result_data: dict[str, Any]) -> None:
        conn = _get_pg_connection()
        try:
            with conn.cursor() as cur:
                cur.execute(
                    """INSERT INTO scan_results (scan_id, result_data)
                       VALUES (%s, %s)
                       ON CONFLICT (scan_id) DO UPDATE SET
                       result_data = EXCLUDED.result_data""",
                    (
                        scan_id,
                        json.dumps(result_data, ensure_ascii=False),
                    ),
                )
            conn.commit()
        finally:
            conn.close()

    def get_result(self, scan_id: str) -> dict[str, Any] | None:
        conn = _get_pg_connection()
        try:
            with conn.cursor() as cur:
                cur.execute(
                    "SELECT result_data FROM scan_results WHERE scan_id = %s",
                    (scan_id,),
                )
                row = cur.fetchone()
                if not row:
                    return None
                data = row[0]
                if isinstance(data, str):
                    return json.loads(data)
                return dict(data)
        finally:
            conn.close()

    def upsert_assets(self, scan_id: str, assets: list[dict[str, Any]]) -> None:
        task = self.get(scan_id) or {}
        conn = _get_pg_connection()
        try:
            with conn.cursor() as cur:
                for asset in assets:
                    tenant_id = asset.get("tenant_id", task.get("tenant_id", ""))
                    workspace_id = asset.get(
                        "workspace_id",
                        task.get("workspace_id", ""),
                    )
                    project_id = asset.get("project_id", task.get("project_id", ""))
                    cur.execute(
                        """INSERT INTO assets
                           (tenant_id, workspace_id, project_id, project_name,
                            component_name, component_version, ecosystem, purl,
                            license_name, license_spdx_id, risk_score, risk_level,
                            findings_count, critical_count, last_scan_id, metadata)
                           VALUES (%s, %s, %s, %s, %s, %s, %s, %s,
                                   %s, %s, %s, %s, %s, %s, %s, %s)
                           ON CONFLICT (tenant_id, workspace_id, project_name,
                                        component_name, component_version, ecosystem)
                           DO UPDATE SET
                            project_id = EXCLUDED.project_id,
                            purl = EXCLUDED.purl,
                            license_name = EXCLUDED.license_name,
                            license_spdx_id = EXCLUDED.license_spdx_id,
                            risk_score = EXCLUDED.risk_score,
                            risk_level = EXCLUDED.risk_level,
                            findings_count = EXCLUDED.findings_count,
                            critical_count = EXCLUDED.critical_count,
                            last_scan_id = EXCLUDED.last_scan_id,
                            metadata = EXCLUDED.metadata,
                            last_seen_at = CURRENT_TIMESTAMP""",
                        (
                            tenant_id,
                            workspace_id,
                            project_id,
                            asset.get("project", ""),
                            asset.get("name", ""),
                            asset.get("version", ""),
                            asset.get("ecosystem", ""),
                            asset.get("purl", ""),
                            asset.get("license", ""),
                            asset.get("license_spdx_id", ""),
                            asset.get("score", 0),
                            asset.get("level", ""),
                            asset.get("vulns", 0),
                            asset.get("critical", 0),
                            scan_id,
                            json.dumps(asset, ensure_ascii=False),
                        ),
                    )
            conn.commit()
        finally:
            conn.close()

    def list_assets(self) -> list[dict[str, Any]]:
        conn = _get_pg_connection()
        try:
            with conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
                cur.execute(
                    """SELECT tenant_id, workspace_id, component_name,
                              component_version, ecosystem,
                              purl, license_name, license_spdx_id,
                              MAX(risk_score) AS risk_score,
                              MAX(findings_count) AS findings_count,
                              MAX(critical_count) AS critical_count,
                              COUNT(DISTINCT project_name) AS projects,
                              ARRAY_AGG(DISTINCT project_name) AS project_names,
                              ARRAY_AGG(DISTINCT supplier_id) AS supplier_ids,
                              MAX(project_id) AS project_id,
                              MAX(last_scan_id) AS last_scan_id
                       FROM assets
                       GROUP BY tenant_id, workspace_id,
                                component_name, component_version, ecosystem,
                                purl, license_name, license_spdx_id
                       ORDER BY risk_score DESC, findings_count DESC"""
                )
                rows = cur.fetchall()
                assets = []
                for idx, row in enumerate(rows, start=1):
                    assets.append(
                        {
                            "id": idx,
                            "tenant_id": row["tenant_id"] or "",
                            "workspace_id": row["workspace_id"] or "",
                            "name": row["component_name"],
                            "version": row["component_version"],
                            "ecosystem": row["ecosystem"] or "其他",
                            "projects": row["projects"],
                            "project": (row["project_names"] or [""])[0] or "",
                            "project_names": [
                                p for p in (row["project_names"] or []) if p
                            ],
                            "project_id": row["project_id"] or "",
                            "supplier_id": ([
                                s for s in (row["supplier_ids"] or []) if s
                            ] or [""])[0],
                            "vulns": row["findings_count"],
                            "critical": row["critical_count"],
                            "score": row["risk_score"],
                            "license": row["license_name"] or row["license_spdx_id"],
                            "purl": row["purl"],
                            "last_scan_id": row["last_scan_id"],
                        }
                    )
                return assets
        finally:
            conn.close()

    def set_findings(self, scan_id: str, findings: list[dict[str, Any]]) -> None:
        task = self.get(scan_id) or {}
        conn = _get_pg_connection()
        try:
            with conn.cursor() as cur:
                for finding in findings:
                    finding_id = str(finding.get("id", ""))
                    if not finding_id:
                        continue
                    tenant_id = finding.get("tenant_id", task.get("tenant_id", ""))
                    workspace_id = finding.get(
                        "workspace_id",
                        task.get("workspace_id", ""),
                    )
                    project_id = finding.get("project_id", task.get("project_id", ""))
                    cur.execute(
                        "SELECT status, status_history FROM findings WHERE finding_id = %s",
                        (finding_id,),
                    )
                    row = cur.fetchone()
                    status = finding.get("status", "待确认")
                    history = finding.get("status_history", [])
                    if row:
                        status = row[0] or status
                        history = row[1] or history
                    cur.execute(
                        """INSERT INTO findings
                           (finding_id, scan_id, tenant_id, workspace_id,
                            project_id, project_name, component_name,
                            component_version, title, severity, category,
                            status, data, status_history)
                           VALUES (%s, %s, %s, %s, %s, %s, %s,
                                   %s, %s, %s, %s, %s, %s, %s)
                           ON CONFLICT (finding_id) DO UPDATE SET
                            tenant_id = EXCLUDED.tenant_id,
                            workspace_id = EXCLUDED.workspace_id,
                            project_id = EXCLUDED.project_id,
                            project_name = EXCLUDED.project_name,
                            component_name = EXCLUDED.component_name,
                            component_version = EXCLUDED.component_version,
                            data = EXCLUDED.data,
                            title = EXCLUDED.title,
                            severity = EXCLUDED.severity,
                            category = EXCLUDED.category,
                            status = EXCLUDED.status,
                            status_history = EXCLUDED.status_history,
                            updated_at = CURRENT_TIMESTAMP""",
                        (
                            finding_id,
                            scan_id,
                            tenant_id,
                            workspace_id,
                            project_id,
                            finding.get("project", ""),
                            finding.get("component", ""),
                            finding.get("component_version", ""),
                            finding.get("title", ""),
                            finding.get("severity", ""),
                            finding.get("type", ""),
                            status,
                            json.dumps(finding, ensure_ascii=False),
                            json.dumps(history, ensure_ascii=False),
                        ),
                    )
            conn.commit()
        finally:
            conn.close()

    def list_findings(self) -> list[dict[str, Any]]:
        conn = _get_pg_connection()
        try:
            with conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
                cur.execute("SELECT data, status, status_history FROM findings ORDER BY updated_at DESC")
                rows = cur.fetchall()
                findings = []
                for row in rows:
                    data = row["data"]
                    if isinstance(data, str):
                        data = json.loads(data)
                    data = dict(data)
                    data["status"] = row["status"]
                    data["status_history"] = row["status_history"] or []
                    findings.append(data)
                return findings
        finally:
            conn.close()

    def update_finding_status(
        self,
        finding_id: str,
        status: str,
        comment: str = "",
    ) -> dict[str, Any] | None:
        conn = _get_pg_connection()
        try:
            with conn.cursor() as cur:
                cur.execute(
                    "SELECT data, status_history FROM findings WHERE finding_id = %s",
                    (finding_id,),
                )
                row = cur.fetchone()
                if not row:
                    return None
                data = row[0]
                if isinstance(data, str):
                    data = json.loads(data)
                data = dict(data)
                history = row[1] or []
                history.append(
                    {
                        "status": status,
                        "comment": comment,
                        "updated_at": datetime.now().isoformat(),
                    }
                )
                data["status"] = status
                data["status_history"] = history
                cur.execute(
                    """UPDATE findings
                       SET status = %s, data = %s, status_history = %s,
                           updated_at = CURRENT_TIMESTAMP
                       WHERE finding_id = %s""",
                    (
                        status,
                        json.dumps(data, ensure_ascii=False),
                        json.dumps(history, ensure_ascii=False),
                        finding_id,
                    ),
                )
            conn.commit()
            return data
        finally:
            conn.close()

    def add_audit_event(self, event: dict[str, Any]) -> None:
        conn = _get_pg_connection()
        try:
            with conn.cursor() as cur:
                cur.execute(
                    """INSERT INTO audit_logs
                       (scan_id, tenant_id, workspace_id, project_id,
                        action, project_name, metadata, created_at)
                       VALUES (%s, %s, %s, %s, %s, %s, %s, %s)""",
                    (
                        event.get("scan_id", ""),
                        event.get("tenant_id", ""),
                        event.get("workspace_id", ""),
                        event.get("project_id", ""),
                        event.get("action", ""),
                        event.get("project_name", ""),
                        json.dumps(event, ensure_ascii=False),
                        event.get("created_at", datetime.now().isoformat()),
                    ),
                )
            conn.commit()
        finally:
            conn.close()

    def list_audit_events(self) -> list[dict[str, Any]]:
        conn = _get_pg_connection()
        try:
            with conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
                cur.execute(
                    "SELECT * FROM audit_logs ORDER BY created_at DESC LIMIT 500"
                )
                result = []
                for row in cur.fetchall():
                    data = dict(row)
                    metadata = data.get("metadata") or {}
                    if isinstance(metadata, str):
                        metadata = json.loads(metadata)
                    data.update(metadata if isinstance(metadata, dict) else {})
                    for field in ("created_at",):
                        if data.get(field) and hasattr(data[field], "isoformat"):
                            data[field] = data[field].isoformat()
                    result.append(data)
                return result
        finally:
            conn.close()

    def upsert_tenant(self, tenant: dict[str, Any]) -> dict[str, Any]:
        now = datetime.now().isoformat()
        tenant_id = tenant.get("tenant_id") or uuid.uuid4().hex[:12]
        conn = _get_pg_connection()
        try:
            with conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
                cur.execute(
                    """INSERT INTO tenants
                       (tenant_id, name, description, status, metadata,
                        created_at, updated_at)
                       VALUES (%s, %s, %s, %s, %s, %s, %s)
                       ON CONFLICT (tenant_id) DO UPDATE SET
                        name = EXCLUDED.name,
                        description = EXCLUDED.description,
                        status = EXCLUDED.status,
                        metadata = EXCLUDED.metadata,
                        updated_at = CURRENT_TIMESTAMP
                       RETURNING *""",
                    (
                        tenant_id,
                        tenant.get("name", ""),
                        tenant.get("description", ""),
                        tenant.get("status", "active"),
                        json.dumps(tenant.get("metadata", {}), ensure_ascii=False),
                        tenant.get("created_at", now),
                        now,
                    ),
                )
                row = cur.fetchone()
            conn.commit()
            return self._json_row_to_dict(row, ("metadata",))
        finally:
            conn.close()

    def list_tenants(self) -> list[dict[str, Any]]:
        conn = _get_pg_connection()
        try:
            with conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
                cur.execute("SELECT * FROM tenants ORDER BY updated_at DESC")
                return [
                    self._json_row_to_dict(row, ("metadata",))
                    for row in cur.fetchall()
                ]
        finally:
            conn.close()

    def upsert_workspace(self, workspace: dict[str, Any]) -> dict[str, Any]:
        now = datetime.now().isoformat()
        workspace_id = workspace.get("workspace_id") or uuid.uuid4().hex[:12]
        conn = _get_pg_connection()
        try:
            with conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
                cur.execute(
                    """INSERT INTO workspaces
                       (workspace_id, tenant_id, name, description, status,
                        metadata, created_at, updated_at)
                       VALUES (%s, %s, %s, %s, %s, %s, %s, %s)
                       ON CONFLICT (workspace_id) DO UPDATE SET
                        tenant_id = EXCLUDED.tenant_id,
                        name = EXCLUDED.name,
                        description = EXCLUDED.description,
                        status = EXCLUDED.status,
                        metadata = EXCLUDED.metadata,
                        updated_at = CURRENT_TIMESTAMP
                       RETURNING *""",
                    (
                        workspace_id,
                        workspace.get("tenant_id", ""),
                        workspace.get("name", ""),
                        workspace.get("description", ""),
                        workspace.get("status", "active"),
                        json.dumps(workspace.get("metadata", {}), ensure_ascii=False),
                        workspace.get("created_at", now),
                        now,
                    ),
                )
                row = cur.fetchone()
            conn.commit()
            return self._json_row_to_dict(row, ("metadata",))
        finally:
            conn.close()

    def list_workspaces(self) -> list[dict[str, Any]]:
        conn = _get_pg_connection()
        try:
            with conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
                cur.execute("SELECT * FROM workspaces ORDER BY updated_at DESC")
                return [
                    self._json_row_to_dict(row, ("metadata",))
                    for row in cur.fetchall()
                ]
        finally:
            conn.close()

    def upsert_project(self, project: dict[str, Any]) -> dict[str, Any]:
        now = datetime.now().isoformat()
        project_id = project.get("project_id") or uuid.uuid4().hex[:12]
        conn = _get_pg_connection()
        try:
            with conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
                cur.execute(
                    """INSERT INTO projects
                       (project_id, tenant_id, workspace_id, project_name,
                        customer_name, owner, tags, description, status,
                        metadata, created_at, updated_at)
                       VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                       ON CONFLICT (project_id) DO UPDATE SET
                        tenant_id = EXCLUDED.tenant_id,
                        workspace_id = EXCLUDED.workspace_id,
                        project_name = EXCLUDED.project_name,
                        customer_name = EXCLUDED.customer_name,
                        owner = EXCLUDED.owner,
                        tags = EXCLUDED.tags,
                        description = EXCLUDED.description,
                        status = EXCLUDED.status,
                        metadata = EXCLUDED.metadata,
                        updated_at = CURRENT_TIMESTAMP
                       RETURNING *""",
                    (
                        project_id,
                        project.get("tenant_id", ""),
                        project.get("workspace_id", ""),
                        project.get("project_name", ""),
                        project.get("customer_name", ""),
                        project.get("owner", ""),
                        json.dumps(project.get("tags", []), ensure_ascii=False),
                        project.get("description", ""),
                        project.get("status", "active"),
                        json.dumps(project.get("metadata", {}), ensure_ascii=False),
                        project.get("created_at", now),
                        now,
                    ),
                )
                row = cur.fetchone()
            conn.commit()
            return self._project_row_to_dict(row)
        finally:
            conn.close()

    def list_projects(self) -> list[dict[str, Any]]:
        conn = _get_pg_connection()
        try:
            with conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
                cur.execute("SELECT * FROM projects ORDER BY updated_at DESC")
                return [self._project_row_to_dict(row) for row in cur.fetchall()]
        finally:
            conn.close()

    def get_project(self, project_id: str) -> dict[str, Any] | None:
        conn = _get_pg_connection()
        try:
            with conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
                cur.execute(
                    "SELECT * FROM projects WHERE project_id = %s OR project_name = %s",
                    (project_id, project_id),
                )
                row = cur.fetchone()
                return self._project_row_to_dict(row) if row else None
        finally:
            conn.close()

    def delete_project(self, project_id: str) -> bool:
        conn = _get_pg_connection()
        try:
            with conn.cursor() as cur:
                cur.execute("DELETE FROM projects WHERE project_id = %s", (project_id,))
                affected = cur.rowcount
            conn.commit()
            return affected > 0
        finally:
            conn.close()

    def set_project_member(
        self,
        project_id: str,
        member: dict[str, Any],
    ) -> dict[str, Any]:
        now = datetime.now().isoformat()
        conn = _get_pg_connection()
        try:
            with conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
                cur.execute(
                    """INSERT INTO project_members
                       (project_id, username, role, permissions, created_at, updated_at)
                       VALUES (%s, %s, %s, %s, %s, %s)
                       ON CONFLICT (project_id, username) DO UPDATE SET
                        role = EXCLUDED.role,
                        permissions = EXCLUDED.permissions,
                        updated_at = CURRENT_TIMESTAMP
                       RETURNING *""",
                    (
                        project_id,
                        member.get("username", ""),
                        member.get("role", "viewer"),
                        json.dumps(member.get("permissions", []), ensure_ascii=False),
                        member.get("created_at", now),
                        now,
                    ),
                )
                row = cur.fetchone()
            conn.commit()
            return self._json_row_to_dict(row, ("permissions",))
        finally:
            conn.close()

    def list_project_members(self, project_id: str = "") -> list[dict[str, Any]]:
        conn = _get_pg_connection()
        try:
            with conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
                if project_id:
                    cur.execute(
                        "SELECT * FROM project_members WHERE project_id = %s "
                        "ORDER BY updated_at DESC",
                        (project_id,),
                    )
                else:
                    cur.execute(
                        "SELECT * FROM project_members ORDER BY updated_at DESC"
                    )
                return [
                    self._json_row_to_dict(row, ("permissions",))
                    for row in cur.fetchall()
                ]
        finally:
            conn.close()

    def upsert_asset(self, asset: dict[str, Any]) -> dict[str, Any]:
        conn = _get_pg_connection()
        try:
            with conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
                cur.execute(
                    """INSERT INTO assets
                       (tenant_id, workspace_id, project_id, project_name,
                        supplier_id, component_name, component_version, ecosystem,
                        purl, license_name, license_spdx_id, risk_score,
                        risk_level, findings_count, critical_count, metadata)
                       VALUES (%s, %s, %s, %s, %s, %s, %s, %s,
                               %s, %s, %s, %s, %s, %s, %s, %s)
                       ON CONFLICT (tenant_id, workspace_id, project_name,
                                    component_name, component_version, ecosystem)
                       DO UPDATE SET
                        project_id = EXCLUDED.project_id,
                        supplier_id = EXCLUDED.supplier_id,
                        purl = EXCLUDED.purl,
                        license_name = EXCLUDED.license_name,
                        license_spdx_id = EXCLUDED.license_spdx_id,
                        risk_score = EXCLUDED.risk_score,
                        risk_level = EXCLUDED.risk_level,
                        findings_count = EXCLUDED.findings_count,
                        critical_count = EXCLUDED.critical_count,
                        metadata = EXCLUDED.metadata,
                        last_seen_at = CURRENT_TIMESTAMP
                       RETURNING *""",
                    (
                        asset.get("tenant_id", ""),
                        asset.get("workspace_id", ""),
                        asset.get("project_id", ""),
                        asset.get("project", ""),
                        asset.get("supplier_id", ""),
                        asset.get("name", ""),
                        asset.get("version", ""),
                        asset.get("ecosystem", ""),
                        asset.get("purl", ""),
                        asset.get("license", ""),
                        asset.get("license_spdx_id", ""),
                        asset.get("score", 0),
                        asset.get("level", "unknown"),
                        asset.get("vulns", 0),
                        asset.get("critical", 0),
                        json.dumps(asset, ensure_ascii=False),
                    ),
                )
                row = cur.fetchone()
            conn.commit()
            return self._asset_row_to_dict(row)
        finally:
            conn.close()

    def delete_asset(self, asset_id: str) -> bool:
        conn = _get_pg_connection()
        try:
            with conn.cursor() as cur:
                cur.execute("DELETE FROM assets WHERE id = %s", (asset_id,))
                affected = cur.rowcount
            conn.commit()
            return affected > 0
        finally:
            conn.close()

    def upsert_supplier(self, supplier: dict[str, Any]) -> dict[str, Any]:
        now = datetime.now().isoformat()
        supplier_id = supplier.get("supplier_id") or uuid.uuid4().hex[:12]
        conn = _get_pg_connection()
        try:
            with conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
                cur.execute(
                    """INSERT INTO suppliers
                       (supplier_id, tenant_id, workspace_id, name, contact,
                        email, phone, qualification_status, risk_level, blacklist,
                        components, metadata, created_at, updated_at)
                       VALUES (%s, %s, %s, %s, %s, %s, %s,
                               %s, %s, %s, %s, %s, %s, %s)
                       ON CONFLICT (supplier_id) DO UPDATE SET
                        tenant_id = EXCLUDED.tenant_id,
                        workspace_id = EXCLUDED.workspace_id,
                        name = EXCLUDED.name,
                        contact = EXCLUDED.contact,
                        email = EXCLUDED.email,
                        phone = EXCLUDED.phone,
                        qualification_status = EXCLUDED.qualification_status,
                        risk_level = EXCLUDED.risk_level,
                        blacklist = EXCLUDED.blacklist,
                        components = EXCLUDED.components,
                        metadata = EXCLUDED.metadata,
                        updated_at = CURRENT_TIMESTAMP
                       RETURNING *""",
                    (
                        supplier_id,
                        supplier.get("tenant_id", ""),
                        supplier.get("workspace_id", ""),
                        supplier.get("name", ""),
                        supplier.get("contact", ""),
                        supplier.get("email", ""),
                        supplier.get("phone", ""),
                        supplier.get("qualification_status", "未评估"),
                        supplier.get("risk_level", "unknown"),
                        bool(supplier.get("blacklist", False)),
                        json.dumps(supplier.get("components", []), ensure_ascii=False),
                        json.dumps(supplier.get("metadata", {}), ensure_ascii=False),
                        supplier.get("created_at", now),
                        now,
                    ),
                )
                row = cur.fetchone()
            conn.commit()
            return self._supplier_row_to_dict(row)
        finally:
            conn.close()

    def list_suppliers(self) -> list[dict[str, Any]]:
        conn = _get_pg_connection()
        try:
            with conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
                cur.execute("SELECT * FROM suppliers ORDER BY updated_at DESC")
                return [self._supplier_row_to_dict(row) for row in cur.fetchall()]
        finally:
            conn.close()

    def delete_supplier(self, supplier_id: str) -> bool:
        conn = _get_pg_connection()
        try:
            with conn.cursor() as cur:
                cur.execute("DELETE FROM suppliers WHERE supplier_id = %s", (supplier_id,))
                affected = cur.rowcount
            conn.commit()
            return affected > 0
        finally:
            conn.close()

    def set_sbom_record(self, record: dict[str, Any]) -> dict[str, Any]:
        now = datetime.now().isoformat()
        record_key = str(record.get("id") or record.get("record_key") or uuid.uuid4().hex[:12])
        conn = _get_pg_connection()
        try:
            with conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
                cur.execute(
                    """INSERT INTO sbom_records
                       (record_key, tenant_id, workspace_id, project_id,
                        project_name, scan_id, sbom_data, format, version,
                        source, metadata, created_at, updated_at)
                       VALUES (%s, %s, %s, %s, %s, %s, %s,
                               %s, %s, %s, %s, %s, %s)
                       ON CONFLICT (record_key) WHERE record_key <> '' DO UPDATE SET
                        tenant_id = EXCLUDED.tenant_id,
                        workspace_id = EXCLUDED.workspace_id,
                        project_id = EXCLUDED.project_id,
                        project_name = EXCLUDED.project_name,
                        scan_id = EXCLUDED.scan_id,
                        sbom_data = EXCLUDED.sbom_data,
                        format = EXCLUDED.format,
                        version = EXCLUDED.version,
                        source = EXCLUDED.source,
                        metadata = EXCLUDED.metadata,
                        updated_at = CURRENT_TIMESTAMP
                       RETURNING *""",
                    (
                        record_key,
                        record.get("tenant_id", ""),
                        record.get("workspace_id", ""),
                        record.get("project_id", ""),
                        record.get("project_name", ""),
                        record.get("scan_id", ""),
                        json.dumps(record.get("sbom_data", {}), ensure_ascii=False),
                        record.get("format", "cyclonedx"),
                        record.get("version", "1.5"),
                        record.get("source", "upload"),
                        json.dumps(record.get("metadata", {}), ensure_ascii=False),
                        record.get("created_at", now),
                        now,
                    ),
                )
                row = cur.fetchone()
            conn.commit()
            return self._sbom_row_to_dict(row)
        finally:
            conn.close()

    def list_sbom_records(self) -> list[dict[str, Any]]:
        conn = _get_pg_connection()
        try:
            with conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
                cur.execute("SELECT * FROM sbom_records ORDER BY created_at DESC")
                return [self._sbom_row_to_dict(row) for row in cur.fetchall()]
        finally:
            conn.close()

    def add_finding_review(
        self,
        finding_id: str,
        review: dict[str, Any],
    ) -> dict[str, Any] | None:
        conn = _get_pg_connection()
        try:
            with conn.cursor() as cur:
                cur.execute(
                    "SELECT data, status_history FROM findings WHERE finding_id = %s",
                    (finding_id,),
                )
                row = cur.fetchone()
                if not row:
                    return None
                data = row[0]
                if isinstance(data, str):
                    data = json.loads(data)
                data = dict(data)
                history = row[1] or []
                if isinstance(history, str):
                    history = json.loads(history)
                reviewed_at = review.get("reviewed_at", datetime.now().isoformat())
                data.setdefault("reviews", []).append({**review, "reviewed_at": reviewed_at})
                status = review.get("status") or data.get("status", "待确认")
                if review.get("status"):
                    data["status"] = status
                    history.append(
                        {
                            "status": status,
                            "comment": review.get("comment", ""),
                            "updated_at": reviewed_at,
                        }
                    )
                cur.execute(
                    """UPDATE findings
                       SET status = %s, data = %s, status_history = %s,
                           updated_at = CURRENT_TIMESTAMP
                       WHERE finding_id = %s""",
                    (
                        status,
                        json.dumps(data, ensure_ascii=False),
                        json.dumps(history, ensure_ascii=False),
                        finding_id,
                    ),
                )
            conn.commit()
            return data
        finally:
            conn.close()

    def add_finding_retest(
        self,
        finding_id: str,
        retest: dict[str, Any],
    ) -> dict[str, Any] | None:
        conn = _get_pg_connection()
        try:
            with conn.cursor() as cur:
                cur.execute(
                    "SELECT data, status_history FROM findings WHERE finding_id = %s",
                    (finding_id,),
                )
                row = cur.fetchone()
                if not row:
                    return None
                data = row[0]
                if isinstance(data, str):
                    data = json.loads(data)
                data = dict(data)
                history = row[1] or []
                if isinstance(history, str):
                    history = json.loads(history)
                tested_at = retest.get("tested_at", datetime.now().isoformat())
                saved_retest = {**retest, "tested_at": tested_at}
                data.setdefault("retests", []).append(saved_retest)
                status = retest.get("status") or data.get("status", "待确认")
                if retest.get("status"):
                    data["status"] = status
                    history.append(
                        {
                            "status": status,
                            "comment": retest.get("comment", ""),
                            "updated_at": tested_at,
                        }
                    )
                cur.execute(
                    """INSERT INTO finding_retests
                       (finding_id, tester, result, status, comment, evidence, tested_at)
                       VALUES (%s, %s, %s, %s, %s, %s, %s)""",
                    (
                        finding_id,
                        retest.get("tester", ""),
                        retest.get("result", "passed"),
                        status,
                        retest.get("comment", ""),
                        json.dumps(retest.get("evidence", {}), ensure_ascii=False),
                        tested_at,
                    ),
                )
                cur.execute(
                    """UPDATE findings
                       SET status = %s, data = %s, status_history = %s,
                           updated_at = CURRENT_TIMESTAMP
                       WHERE finding_id = %s""",
                    (
                        status,
                        json.dumps(data, ensure_ascii=False),
                        json.dumps(history, ensure_ascii=False),
                        finding_id,
                    ),
                )
            conn.commit()
            return data
        finally:
            conn.close()

    def get_config(self, key: str) -> dict[str, Any] | None:
        conn = _get_pg_connection()
        try:
            with conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
                cur.execute(
                    "SELECT config_value, updated_at FROM configs WHERE config_key = %s",
                    (key,),
                )
                row = cur.fetchone()
                if not row:
                    return None
                value = row["config_value"]
                if isinstance(value, str):
                    value = json.loads(value)
                return {
                    "key": key,
                    "value": value,
                    "updated_at": (
                        row["updated_at"].isoformat()
                        if row.get("updated_at") and hasattr(row["updated_at"], "isoformat")
                        else str(row.get("updated_at", ""))
                    ),
                }
        finally:
            conn.close()

    def set_config(self, key: str, value: dict[str, Any]) -> dict[str, Any]:
        conn = _get_pg_connection()
        try:
            with conn.cursor() as cur:
                cur.execute(
                    """INSERT INTO configs (config_key, config_value, updated_at)
                       VALUES (%s, %s, CURRENT_TIMESTAMP)
                       ON CONFLICT (config_key) DO UPDATE SET
                         config_value = EXCLUDED.config_value,
                         updated_at = CURRENT_TIMESTAMP
                       RETURNING updated_at""",
                    (key, json.dumps(value, ensure_ascii=False)),
                )
                row = cur.fetchone()
            conn.commit()
            updated_at = row[0].isoformat() if row and hasattr(row[0], "isoformat") else ""
            return {"key": key, "value": dict(value), "updated_at": updated_at}
        finally:
            conn.close()

    @staticmethod
    def _project_row_to_dict(row: Any) -> dict[str, Any]:
        data = dict(row)
        for key in ("tags", "metadata"):
            if isinstance(data.get(key), str):
                data[key] = json.loads(data[key])
        for field in ("created_at", "updated_at"):
            if data.get(field) and hasattr(data[field], "isoformat"):
                data[field] = data[field].isoformat()
        return data

    @staticmethod
    def _asset_row_to_dict(row: Any) -> dict[str, Any]:
        data = dict(row)
        metadata = data.get("metadata") or {}
        if isinstance(metadata, str):
            metadata = json.loads(metadata)
        return {
            "id": str(data.get("id", "")),
            "name": data.get("component_name", ""),
            "version": data.get("component_version", ""),
            "ecosystem": data.get("ecosystem", "") or "其他",
            "project": data.get("project_name", ""),
            "project_id": data.get("project_id", ""),
            "supplier_id": data.get("supplier_id", ""),
            "projects": 1 if data.get("project_name") else 0,
            "vulns": data.get("findings_count", 0),
            "critical": data.get("critical_count", 0),
            "score": data.get("risk_score", 0),
            "level": data.get("risk_level", "unknown"),
            "license": data.get("license_name") or data.get("license_spdx_id", ""),
            "license_spdx_id": data.get("license_spdx_id", ""),
            "purl": data.get("purl", ""),
            "last_scan_id": data.get("last_scan_id", ""),
            "metadata": metadata,
        }

    @staticmethod
    def _supplier_row_to_dict(row: Any) -> dict[str, Any]:
        data = dict(row)
        for key in ("components", "metadata"):
            if isinstance(data.get(key), str):
                data[key] = json.loads(data[key])
        for field in ("created_at", "updated_at"):
            if data.get(field) and hasattr(data[field], "isoformat"):
                data[field] = data[field].isoformat()
        return data

    @staticmethod
    def _sbom_row_to_dict(row: Any) -> dict[str, Any]:
        data = dict(row)
        for key in ("sbom_data", "metadata"):
            if isinstance(data.get(key), str):
                data[key] = json.loads(data[key])
        for field in ("created_at", "updated_at"):
            if data.get(field) and hasattr(data[field], "isoformat"):
                data[field] = data[field].isoformat()
        data["id"] = data.get("record_key") or str(data.get("id", ""))
        return data

    @staticmethod
    def _json_row_to_dict(row: Any, json_fields: tuple[str, ...]) -> dict[str, Any]:
        data = dict(row)
        for key in json_fields:
            if isinstance(data.get(key), str):
                data[key] = json.loads(data[key])
        for field in ("created_at", "updated_at", "tested_at"):
            if data.get(field) and hasattr(data[field], "isoformat"):
                data[field] = data[field].isoformat()
        return data


# ─────────────────────────────────────────────
# 工厂函数
# ─────────────────────────────────────────────

def create_storage() -> ScanStorage:
    """根据环境变量创建适当的存储后端。

    Returns:
        ScanStorage 实例（FileStorage 或 PostgresStorage）
    """
    if _DATABASE_URL and _DATABASE_URL.startswith("postgresql"):
        try:
            if not HAS_PSYCOPG2:
                logger.warning(
                    "DATABASE_URL 已设置但 psycopg2 未安装。"
                    "执行: pip install psycopg2-binary"
                )
                return FileStorage()
            storage = PostgresStorage()
            logger.info("使用 PostgreSQL 存储 (DATABASE_URL)")
            return storage
        except Exception as e:
            logger.warning(f"PostgreSQL 连接失败，回退到 JSON 文件存储: {e}")
            return FileStorage()
    logger.info("使用 JSON 文件存储 (scan_results.json)")
    return FileStorage()
