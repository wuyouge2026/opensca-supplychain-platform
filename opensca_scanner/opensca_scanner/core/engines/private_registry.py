"""私有仓库扫描引擎。

支持 Nexus (REST API) 和 Artifactory (AQL) 对接，
自动拉取新增组件并与已知漏洞库匹配。
"""

import contextlib
import datetime
import json
import logging
import re
from pathlib import Path
from typing import Any

import httpx

logger = logging.getLogger(__name__)

# ── 默认状态存储路径 ─────────────────────────

REGISTRY_STATE_DIR = Path("data/registry_scans")
REGISTRY_STATE_DIR.mkdir(parents=True, exist_ok=True)

# ── 组件类型映射 ─────────────────────────────

ECOSYSTEM_MAP: dict[str, str] = {
    "maven": "java",
    "npm": "javascript",
    "pypi": "python",
    "docker": "container",
    "nuget": ".net",
    "rubygems": "ruby",
    "cargo": "rust",
    "golang": "go",
    "composer": "php",
    "raw": "other",
}


class RegistryClient:
    """私有仓库客户端基类。"""

    def __init__(self, url: str, username: str = "", password: str = "", token: str = ""):
        self.url = url.rstrip("/")
        self.username = username
        self.password = password
        self.token = token
        self._auth: httpx.Auth | None = None
        self._headers: dict[str, str] = {"Accept": "application/json"}

        if token:
            self._headers["Authorization"] = f"Bearer {token}"
        elif username and password:
            self._auth = httpx.BasicAuth(username, password)

    def fetch_components(self, since: datetime.datetime | None = None) -> list[dict[str, Any]]:
        """拉取新增或变更的组件列表。"""
        raise NotImplementedError

    def fetch_component_details(self, component_id: str) -> dict[str, Any] | None:
        """获取单个组件的详细信息。"""
        raise NotImplementedError

    def test_connection(self) -> bool:
        """测试仓库连接是否正常。"""
        raise NotImplementedError

    @property
    def registry_type(self) -> str:
        return "generic"


class NexusClient(RegistryClient):
    """Nexus Repository Manager 客户端。"""

    def __init__(self, url: str, username: str = "", password: str = "", token: str = ""):
        super().__init__(url, username, password, token)
        self._base_api = f"{self.url}/service/rest/v1"

    @property
    def registry_type(self) -> str:
        return "nexus"

    def test_connection(self) -> bool:
        """测试 Nexus 连接。"""
        try:
            resp = httpx.get(
                f"{self._base_api}/status",
                auth=self._auth,
                headers=self._headers,
                timeout=10,
            )
            return resp.status_code == 200
        except Exception as e:
            logger.warning("Nexus 连接测试失败: %s", e)
            return False

    def fetch_components(
        self, since: datetime.datetime | None = None,
        repository: str = "",
    ) -> list[dict[str, Any]]:
        """从 Nexus 拉取组件列表。

        使用 /components 端点分页获取。
        """
        components: list[dict[str, Any]] = []
        continuation_token = ""
        page = 0

        while True:
            params: dict[str, Any] = {"continuationToken": continuation_token}
            if repository:
                params["repository"] = repository

            try:
                resp = httpx.get(
                    f"{self._base_api}/components",
                    params=params,
                    auth=self._auth,
                    headers=self._headers,
                    timeout=30,
                )
                if resp.status_code != 200:
                    logger.warning("Nexus API 返回 %d: %s", resp.status_code, resp.text[:200])
                    break

                data = resp.json()
                items = data.get("items", [])
                for item in items:
                    component = self._parse_nexus_component(item)
                    if since and component.get("last_modified"):
                        try:
                            modified = datetime.datetime.fromisoformat(component["last_modified"].replace("Z", "+00:00"))
                            if modified < since:
                                continue
                        except (ValueError, TypeError):
                            pass
                    components.append(component)

                continuation_token = data.get("continuationToken", "")
                page += 1
                if not continuation_token:
                    break

            except httpx.TimeoutException:
                logger.warning("Nexus API 超时（第 %d 页），终止分页", page)
                break
            except Exception as e:
                logger.error("Nexus API 错误（第 %d 页）: %s", page, e)
                break

        logger.info("Nexus 拉取到 %d 个组件（仓库: %s）", len(components), repository or "全部")
        return components

    def fetch_component_details(self, component_id: str) -> dict[str, Any] | None:
        """获取 Nexus 组件详情。"""
        try:
            resp = httpx.get(
                f"{self._base_api}/components/{component_id}",
                auth=self._auth,
                headers=self._headers,
                timeout=15,
            )
            if resp.status_code == 200:
                return self._parse_nexus_component(resp.json())
        except Exception as e:
            logger.warning("获取 Nexus 组件详情失败 %s: %s", component_id, e)
        return None

    def list_repositories(self) -> list[dict[str, str]]:
        """列出所有可用的仓库。"""
        try:
            resp = httpx.get(
                f"{self._base_api}/repositories",
                auth=self._auth,
                headers=self._headers,
                timeout=15,
            )
            if resp.status_code == 200:
                return [
                    {"name": r.get("name", ""), "format": r.get("format", ""), "type": r.get("type", "")}
                    for r in resp.json()
                ]
        except Exception as e:
            logger.warning("获取 Nexus 仓库列表失败: %s", e)
        return []

    @staticmethod
    def _parse_nexus_component(item: dict[str, Any]) -> dict[str, Any]:
        """解析 Nexus 组件 JSON。"""
        name = item.get("name", "")
        version = item.get("version", "")
        fmt = item.get("format", "raw")
        assets = item.get("assets", [])

        purl = ""
        for asset in assets:
            purl = asset.get("purl", "") or purl

        return {
            "name": name,
            "version": version,
            "ecosystem": ECOSYSTEM_MAP.get(fmt, fmt),
            "format": fmt,
            "purl": purl,
            "source": "nexus",
            "id": item.get("id", ""),
            "last_modified": item.get("lastModified", ""),
            "registry_url": item.get("url", ""),
        }


class ArtifactoryClient(RegistryClient):
    """JFrog Artifactory 客户端（使用 AQL 查询）。"""

    def __init__(self, url: str, username: str = "", password: str = "", token: str = ""):
        super().__init__(url, username, password, token)
        self._aql_url = f"{self.url}/artifactory/api/search/aql"

    @property
    def registry_type(self) -> str:
        return "artifactory"

    def test_connection(self) -> bool:
        """测试 Artifactory 连接。"""
        try:
            resp = httpx.get(
                f"{self.url}/artifactory/api/system/ping",
                auth=self._auth,
                headers=self._headers,
                timeout=10,
            )
            return resp.status_code == 200
        except Exception as e:
            logger.warning("Artifactory 连接测试失败: %s", e)
            return False

    def fetch_components(
        self, since: datetime.datetime | None = None,
        repo: str = "",
    ) -> list[dict[str, Any]]:
        """通过 AQL 查询拉取组件。"""
        conditions = []
        if repo:
            conditions.append(f'{{"repo":{{"$eq":"{repo}"}}}}')
        if since:
            since_str = since.strftime("%Y-%m-%dT%H:%M:%S.%fZ")
            conditions.append(f'{{"modified":{{"$gt":"{since_str}"}}}}')

        where_clause = ",".join(conditions) if conditions else '"$or":[{"@build.name":{"$match":"*"}}]'
        # 如果完全没有条件，取最近的项目
        aql = f"""items.find(
            {where_clause}
        ).sort({{"$desc": ["modified"]}}).limit(1000)"""

        try:
            resp = httpx.post(
                self._aql_url,
                content=aql,
                auth=self._auth,
                headers={**self._headers, "Content-Type": "text/plain"},
                timeout=60,
            )
            if resp.status_code != 200:
                logger.warning("Artifactory AQL 返回 %d: %s", resp.status_code, resp.text[:200])
                return []

            data = resp.json()
            results = data.get("results", [])

            components: list[dict[str, Any]] = []
            seen: set[str] = set()
            for r in results:
                # 按 name+version 去重（AQL 可能返回多个 artifacts）
                name = self._extract_component_name(r)
                version = self._extract_component_version(r)
                key = f"{name}@{version}"
                if key not in seen:
                    seen.add(key)
                    components.append({
                        "name": name,
                        "version": version,
                        "ecosystem": self._detect_ecosystem(r),
                        "format": r.get("type", ""),
                        "purl": "",
                        "source": "artifactory",
                        "id": r.get("entry", ""),
                        "last_modified": r.get("modified", ""),
                        "registry_url": f"{self.url}/artifactory/{r.get('repo', '')}/{r.get('path', '')}",
                        "repo": r.get("repo", ""),
                        "path": r.get("path", ""),
                        "size": r.get("size", 0),
                    })

            logger.info("Artifactory 拉取到 %d 个组件（仓库: %s）", len(components), repo or "全部")
            return components

        except httpx.TimeoutException:
            logger.warning("Artifactory AQL 查询超时")
            return []
        except Exception as e:
            logger.error("Artifactory AQL 查询失败: %s", e)
            return []

    def fetch_component_details(self, component_id: str) -> dict[str, Any] | None:
        """获取 Artifactory 组件详情。"""
        try:
            resp = httpx.get(
                f"{self.url}/artifactory/api/storage/{component_id}",
                auth=self._auth,
                headers=self._headers,
                timeout=15,
            )
            if resp.status_code == 200:
                data = resp.json()
                return {
                    "name": Path(component_id).stem,
                    "version": self._extract_version_from_path(component_id),
                    "ecosystem": "unknown",
                    "source": "artifactory",
                    "size": data.get("size", 0),
                    "last_modified": data.get("modified", ""),
                    "checksums": data.get("checksums", {}),
                }
        except Exception as e:
            logger.warning("获取 Artifactory 组件详情失败: %s", e)
        return None

    @staticmethod
    def _extract_component_name(artifact: dict[str, Any]) -> str:
        """从 artifact 路径中提取组件名。"""
        path = artifact.get("path", "")
        name = artifact.get("name", "")
        if name:
            # 从文件名中提取组件名（去掉版本号后缀）
            stem = Path(name).stem
            # 去掉常见的版本号模式
            match = re.match(r"^(.+?)[-_](\d[\d.]*[\w.-]*)$", stem)
            if match:
                return match.group(1)
            return stem
        if path:
            parts = [p for p in path.strip("/").split("/") if p]
            # 在路径中找到非版本号的组件名
            for i in range(len(parts) - 2, -1, -1):
                if not re.match(r"^\d[\d.]*[\w.-]*$", parts[i]):
                    return parts[i]
            return parts[-2] if len(parts) >= 2 else parts[0]
        return "unknown"

    @staticmethod
    def _extract_component_version(artifact: dict[str, Any]) -> str:
        """从 artifact 路径中提取版本号。"""
        artifact.get("path", "")
        name = artifact.get("name", "")
        if name:
            # 尝试从文件名提取版本号
            match = re.search(r"[-](\d[\d.]*[\w.-]*?)\.", name)
            if match:
                return match.group(1)
        return "unknown"

    @staticmethod
    def _extract_version_from_path(path: str) -> str:
        match = re.search(r"/(\d[\d.]*[\w.-]*?)/?$", path)
        return match.group(1) if match else "unknown"

    @staticmethod
    def _detect_ecosystem(artifact: dict[str, Any]) -> str:
        path = artifact.get("path", "")
        ext = Path(artifact.get("name", "")).suffix.lower()
        if ".jar" in path or ext == ".jar":
            return "java"
        if ".npm" in path or ext == ".tgz":
            return "javascript"
        if ".pypi" in path or ext == ".whl":
            return "python"
        if ".nuget" in path or ext == ".nupkg":
            return ".net"
        return "other"


# ── 状态管理 ─────────────────────────────────


def get_registry_state(registry_id: str) -> dict[str, Any]:
    """获取仓库的扫描状态。"""
    state_file = REGISTRY_STATE_DIR / f"{registry_id}.json"
    if state_file.exists():
        try:
            return json.loads(state_file.read_text())
        except (json.JSONDecodeError, OSError):
            pass
    return {"last_scan_time": None, "scanned_components": [], "total_scanned": 0}


def save_registry_state(registry_id: str, state: dict[str, Any]) -> None:
    """保存仓库的扫描状态。"""
    state_file = REGISTRY_STATE_DIR / f"{registry_id}.json"
    state_file.write_text(json.dumps(state, ensure_ascii=False, indent=2, default=str))


# ── 客户端工厂 ───────────────────────────────


def create_registry_client(
    registry_type: str,
    url: str,
    username: str = "",
    password: str = "",
    token: str = "",
) -> RegistryClient:
    """创建仓库客户端实例。"""
    # SSRF 防护：仓库 URL 来自请求，统一走出站护栏（内网仓库需显式列入
    # OPENSCA_ALLOWED_OUTBOUND_HOSTS）。
    from opensca_scanner.core.scan_guard import assert_safe_outbound_url

    assert_safe_outbound_url(url, purpose="私有仓库 URL")
    if registry_type == "nexus":
        return NexusClient(url, username, password, token)
    if registry_type == "artifactory":
        return ArtifactoryClient(url, username, password, token)
    raise ValueError(f"不支持的仓库类型: {registry_type}")


# ── 扫描流程 ─────────────────────────────────


def scan_registry(
    registry_type: str,
    url: str,
    username: str = "",
    password: str = "",
    token: str = "",
    repository: str = "",
    registry_id: str = "",
) -> dict[str, Any]:
    """执行一次私有仓库扫描。

    Returns:
        {
            "registry_type": str,
            "url": str,
            "components_found": int,
            "new_components": int,
            "scanned_at": str,
            "components": [...]
        }
    """
    client = create_registry_client(registry_type, url, username, password, token)
    registry_id = registry_id or f"{registry_type}_{hash(url) & 0xFFFFFFFF:08x}"

    # 读取上次扫描状态
    state = get_registry_state(registry_id)
    last_scan = state.get("last_scan_time")
    since = None
    if last_scan:
        with contextlib.suppress(ValueError, TypeError):
            since = datetime.datetime.fromisoformat(last_scan.replace("Z", "+00:00"))

    # 拉取组件
    if registry_type == "nexus":
        components = client.fetch_components(since=since, repository=repository)
    elif registry_type == "artifactory":
        components = client.fetch_components(since=since, repo=repository)
    else:
        components = []

    # 过滤出新增组件
    scanned_set = set(state.get("scanned_components", []))
    new_components = [c for c in components if f"{c['name']}@{c['version']}" not in scanned_set]

    # 更新状态
    scanned_set.update(f"{c['name']}@{c['version']}" for c in components)
    state["last_scan_time"] = datetime.datetime.now(datetime.timezone.utc).isoformat()
    state["scanned_components"] = list(scanned_set)
    state["total_scanned"] = len(scanned_set)
    save_registry_state(registry_id, state)

    return {
        "registry_type": registry_type,
        "url": url,
        "registry_id": registry_id,
        "components_found": len(components),
        "new_components": len(new_components),
        "scanned_at": state["last_scan_time"],
        "total_scanned": state["total_scanned"],
        "components": new_components,
    }
