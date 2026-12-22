"""私有仓库扫描引擎单元测试。"""

from unittest.mock import MagicMock, patch

from opensca_scanner.core.engines.private_registry import (
    REGISTRY_STATE_DIR,
    ArtifactoryClient,
    NexusClient,
    create_registry_client,
    get_registry_state,
    save_registry_state,
    scan_registry,
)


class TestNexusClient:
    """Nexus 客户端测试。"""

    def setup_method(self):
        self.client = NexusClient("https://nexus.example.com", username="admin", password="admin123")

    def test_registry_type(self):
        assert self.client.registry_type == "nexus"

    def test_initialization(self):
        assert self.client.url == "https://nexus.example.com"
        assert self.client._base_api == "https://nexus.example.com/service/rest/v1"

    def test_test_connection_success(self):
        with patch("httpx.get") as mock_get:
            mock_get.return_value = MagicMock(status_code=200)
            assert self.client.test_connection() is True
            # Verify basic call structure (auth objects compare by identity)
            mock_get.assert_called_once()
            args, kwargs = mock_get.call_args
            assert args[0] == "https://nexus.example.com/service/rest/v1/status"
            assert kwargs["headers"] == {"Accept": "application/json"}
            assert kwargs["timeout"] == 10

    def test_test_connection_failure(self):
        with patch("httpx.get", side_effect=Exception("Connection refused")):
            assert self.client.test_connection() is False

    def test_parse_nexus_component(self):
        item = {
            "name": "log4j-core",
            "version": "2.14.1",
            "format": "maven",
            "id": "abc123",
            "lastModified": "2026-06-01T10:00:00Z",
            "assets": [{"purl": "pkg:maven/log4j-core@2.14.1"}],
        }
        parsed = NexusClient._parse_nexus_component(item)
        assert parsed["name"] == "log4j-core"
        assert parsed["version"] == "2.14.1"
        assert parsed["ecosystem"] == "java"
        assert parsed["source"] == "nexus"
        assert "log4j-core" in parsed["purl"]

    def test_fetch_components_pagination(self):
        with patch("httpx.get") as mock_get:
            mock_get.side_effect = [
                MagicMock(status_code=200, json=lambda: {
                    "items": [
                        {"name": "comp-a", "version": "1.0", "format": "npm", "assets": []},
                    ],
                    "continuationToken": "next_page",
                }),
                MagicMock(status_code=200, json=lambda: {
                    "items": [
                        {"name": "comp-b", "version": "2.0", "format": "npm", "assets": []},
                    ],
                    "continuationToken": "",
                }),
            ]
            components = self.client.fetch_components(repository="npm-repo")
            assert len(components) == 2
            assert components[0]["name"] == "comp-a"
            assert components[1]["name"] == "comp-b"
            assert mock_get.call_count == 2

    def test_fetch_components_api_error(self):
        with patch("httpx.get") as mock_get:
            mock_get.return_value = MagicMock(status_code=401, text="Unauthorized")
            components = self.client.fetch_components()
            assert components == []

    def test_list_repositories(self):
        with patch("httpx.get") as mock_get:
            mock_get.return_value = MagicMock(status_code=200, json=lambda: [
                {"name": "maven-releases", "format": "maven", "type": "hosted"},
                {"name": "npm-proxy", "format": "npm", "type": "proxy"},
            ])
            repos = self.client.list_repositories()
            assert len(repos) == 2
            assert repos[0]["name"] == "maven-releases"

    def test_fetch_component_details_not_found(self):
        with patch("httpx.get") as mock_get:
            mock_get.return_value = MagicMock(status_code=404)
            detail = self.client.fetch_component_details("nonexistent-id")
            assert detail is None


class TestArtifactoryClient:
    """Artifactory 客户端测试。"""

    def setup_method(self):
        self.client = ArtifactoryClient("https://artifactory.example.com", token="mytoken")

    def test_registry_type(self):
        assert self.client.registry_type == "artifactory"

    def test_initialization(self):
        assert "Bearer mytoken" in str(self.client._headers.get("Authorization", ""))

    def test_extract_component_name(self):
        name = ArtifactoryClient._extract_component_name({
            "path": "/libs-release-local/org/apache/log4j-core/2.14.1/log4j-core-2.14.1.jar",
            "name": "log4j-core-2.14.1.jar",
        })
        assert "log4j-core" in name

    def test_detect_ecosystem_jar(self):
        eco = ArtifactoryClient._detect_ecosystem({
            "path": "/libs-release-local/org/apache/log4j-core/2.14.1/log4j-core-2.14.1.jar",
            "name": "log4j-core-2.14.1.jar",
        })
        assert eco == "java"

    def test_detect_ecosystem_tgz(self):
        eco = ArtifactoryClient._detect_ecosystem({
            "path": "/npm-repo/lodash/4.17.21/lodash-4.17.21.tgz",
            "name": "lodash-4.17.21.tgz",
        })
        assert eco == "javascript"

    def test_test_connection_success(self):
        with patch("httpx.get") as mock_get:
            mock_get.return_value = MagicMock(status_code=200)
            assert self.client.test_connection() is True

    def test_fetch_components(self):
        with patch("httpx.post") as mock_post:
            mock_post.return_value = MagicMock(status_code=200, json=lambda: {
                "results": [
                    {
                        "repo": "libs-release",
                        "path": "/org/apache/log4j-core/2.14.1",
                        "name": "log4j-core-2.14.1.jar",
                        "type": "jar",
                        "modified": "2026-06-10T10:00:00.000Z",
                        "size": 1024000,
                    },
                ],
            })
            components = self.client.fetch_components(repo="libs-release")
            assert len(components) == 1
            assert components[0]["source"] == "artifactory"
            assert "log4j-core" in components[0]["name"]

    def test_fetch_components_api_error(self):
        with patch("httpx.post") as mock_post:
            mock_post.return_value = MagicMock(status_code=403, text="Forbidden")
            components = self.client.fetch_components()
            assert components == []


class TestRegistryClientFactory:
    """仓库客户端工厂测试。"""

    def test_create_nexus_client(self):
        with patch("opensca_scanner.core.scan_guard.assert_safe_outbound_url"):
            client = create_registry_client("nexus", "https://nexus.example.com")
        assert client.registry_type == "nexus"

    def test_create_artifactory_client(self):
        with patch("opensca_scanner.core.scan_guard.assert_safe_outbound_url"):
            client = create_registry_client("artifactory", "https://artifactory.example.com")
        assert client.registry_type == "artifactory"

    def test_create_invalid_type(self):
        import pytest
        with pytest.raises(ValueError):
            create_registry_client("invalid", "https://example.com")


class TestRegistryState:
    """仓库扫描状态管理测试。"""

    def test_get_default_state(self):
        state = get_registry_state("nonexistent")
        assert state["last_scan_time"] is None
        assert state["total_scanned"] == 0

    def test_save_and_get_state(self):
        state = {"last_scan_time": "2026-06-14T12:00:00", "scanned_components": ["comp@1.0"], "total_scanned": 1}
        save_registry_state("test_registry", state)

        loaded = get_registry_state("test_registry")
        assert loaded["total_scanned"] == 1
        assert "comp@1.0" in loaded["scanned_components"]

        # 清理
        state_file = REGISTRY_STATE_DIR / "test_registry.json"
        if state_file.exists():
            state_file.unlink()


class TestScanRegistry:
    """仓库扫描流程测试。"""

    @patch("opensca_scanner.core.engines.private_registry.NexusClient.test_connection")
    @patch("opensca_scanner.core.engines.private_registry.NexusClient.fetch_components")
    def test_scan_registry(self, mock_fetch, mock_test):
        mock_test.return_value = True
        mock_fetch.return_value = [
            {"name": "comp-a", "version": "1.0", "source": "nexus", "ecosystem": "java", "format": "maven"},
            {"name": "comp-b", "version": "2.0", "source": "nexus", "ecosystem": "java", "format": "maven"},
        ]

        with patch("opensca_scanner.core.scan_guard.assert_safe_outbound_url"):
            result = scan_registry(
                registry_type="nexus",
                url="https://nexus.example.com",
                username="admin",
                password="admin123",
            )

        assert result["components_found"] == 2
        assert result["new_components"] == 2
        assert result["registry_type"] == "nexus"
        assert "registry_id" in result

        # 第二次扫描应无新增
        mock_fetch.return_value = [
            {"name": "comp-a", "version": "1.0", "source": "nexus", "ecosystem": "java", "format": "maven"},
        ]
        with patch("opensca_scanner.core.scan_guard.assert_safe_outbound_url"):
            result2 = scan_registry(
                registry_type="nexus",
                url="https://nexus.example.com",
                username="admin",
                password="admin123",
                registry_id=result["registry_id"],
            )
        assert result2["new_components"] == 0
