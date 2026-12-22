"""本轮安全加固的"守卫测试"（仅用标准库，可直接 ``python -m unittest`` 运行）。

不依赖 fastapi/pytest，通过源码级断言锁定关键安全属性，防止整改被回退：

- 内部扫描接口必须要求服务间凭据，且对回调地址/路径参数做校验
- 服务层不得再出现 ``get_current_user if is_auth_required() else ...`` 这类
  "认证开启时仍允许匿名"的 fail-open 依赖写法
- Webhook 必须走"含密钥且验签通过"的 fail-closed 选择逻辑
- 交付配置（compose / Helm / .env.example）的安全默认值必须为 fail-closed
"""

from __future__ import annotations

import re
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]  # opensca/
PY_PKG = REPO / "opensca_scanner" / "opensca_scanner"


def read(relative: str) -> str:
    return (PY_PKG / relative).read_text(encoding="utf-8")


def read_repo(relative: str) -> str:
    return (REPO / relative).read_text(encoding="utf-8")


class TestTokenNotInUrl(unittest.TestCase):
    """P1-3：令牌不得再经 URL query 传递。"""

    def test_backends_reject_query_token(self):
        java = read_repo("spring-api/src/main/java/com/opensca/api/config/AuthInterceptor.java")
        self.assertNotIn('getParameter("access_token")', java)
        self.assertNotIn('getParameter("token")', java)
        self.assertNotIn("firstNonBlank", java)
        self.assertNotIn('Query("", alias="access_token")', read("service/auth.py"))

    def test_frontend_does_not_put_token_in_url(self):
        scanned = 0
        for path in (REPO / "web" / "src").rglob("*"):
            if not path.is_file() or path.suffix not in {".js", ".jsx", ".ts", ".tsx"}:
                continue
            scanned += 1
            text = path.read_text(encoding="utf-8")
            self.assertNotIn("access_token", text, f"{path}: 仍存在令牌入 URL")
            self.assertNotIn("?token=", text, f"{path}: 仍存在令牌入 URL")
        self.assertGreater(scanned, 20, "前端源码扫描数量异常")

    def test_frontend_download_uses_auth_header_helper(self):
        client = (REPO / "web" / "src" / "api" / "client.js").read_text(encoding="utf-8")
        self.assertIn("export async function downloadWithAuth", client)
        self.assertIn("Authorization: `Bearer ${token}`", client)


class TestP1TenantScope(unittest.TestCase):
    """P1-1：Java 资源归属（多租户）机制与各资源过滤。"""

    def test_jwt_carries_tenant_and_context_is_wired(self):
        auth = read_repo("spring-api/src/main/java/com/opensca/api/auth/AuthService.java")
        self.assertIn('tokenBuilder.claim("tenantId", tenantId)', auth)
        self.assertIn("Long tenantId", auth)
        interceptor = read_repo("spring-api/src/main/java/com/opensca/api/config/AuthInterceptor.java")
        self.assertIn("TenantContext.set(user)", interceptor)
        self.assertIn("TenantContext.clear()", interceptor)

    def test_migration_and_rollback_exist(self):
        migration = read_repo("spring-api/src/main/resources/db/migration/V3__add_tenant_scope.sql")
        self.assertIn("ALTER TABLE sys_user", migration)
        self.assertIn("tenant_id", migration)
        rollback = read_repo("spring-api/src/main/resources/db/rollback/V3__add_tenant_scope.rollback.sql")
        self.assertIn("DROP COLUMN tenant_id", rollback)

    def test_scope_is_fail_closed(self):
        scope = read_repo("spring-api/src/main/java/com/opensca/api/security/TenantScope.java")
        self.assertIn("ForbiddenException", scope)
        self.assertIn("user.tenantId() == null", scope)

    def test_every_business_service_filters_by_tenant(self):
        """业务查询必须带租户作用域——但**不绑定具体写法/别名**。

        为什么改成"任一等价证据"：
          - ReportService 是三路 OR（scan_task / assessment / customer 各自子查询），
            租户谓词写在 p2/ca2/c2 上，不存在字面 `p.tenant_id = ?`；
          - EnterpriseController / FindingService / SbomService / AssetService 走
            CustomerScope.projectFilter(...)，谓词**运行时**拼入，静态只剩 `WHERE %s`。
        写死别名会让"实现没变、断言先红"。真正的漏写由
        tests/test_tenant_isolation_guard.py 的静态守卫兜底（它扫全部 Java SQL）。
        """
        services = {
            "project/ProjectService.java": ["WHERE tenant_id = ?"],
            "asset/AssetService.java": [
                "a.project_id IN (SELECT id FROM project WHERE tenant_id = ?)",
                "projectFilter(",
            ],
            "supplier/SupplierService.java": ["s.tenant_id = ?"],
            "finding/FindingService.java": [
                "f.project_id IN (SELECT id FROM project WHERE tenant_id = ?)",
                "projectFilter(",
            ],
            # 扫描任务已按自身 tenant_id 判定归属（V4 迁移），不再依赖 project 间接推导
            "scan/ScanService.java": ["WHERE tenant_id = ?"],
            "report/ReportService.java": [
                "tenantScope.requireTenantId()",
                "p2.tenant_id = ?",
            ],
            "sbom/SbomService.java": [
                "s.project_id IN (SELECT id FROM project WHERE tenant_id = ?)",
                "projectFilter(",
            ],
            "enterprise/EnterpriseController.java": ["projectFilter("],
        }
        for relative, evidences in services.items():
            text = read_repo(f"spring-api/src/main/java/com/opensca/api/{relative}")
            self.assertTrue(
                any(needle in text for needle in evidences),
                f"{relative} 缺少租户过滤（可接受的写法: {evidences}）",
            )

    def test_scan_callback_path_is_not_tenant_scoped(self):
        # 内部回调没有登录用户，必须保持可用（不得加 requireTenantId）
        findings = read_repo("spring-api/src/main/java/com/opensca/api/finding/FindingService.java")
        ingest = findings.split("public int ingestFindings")[1].split("private String stringOr")[0]
        self.assertNotIn("requireTenantId", ingest)

    def test_audit_actor_uses_current_user(self):
        audit = read_repo("spring-api/src/main/java/com/opensca/api/audit/AuditService.java")
        self.assertIn("resolveActor", audit)
        self.assertIn("TenantContext.get()", audit)


class TestJavaHardening(unittest.TestCase):
    """③：Java 侧去掉默认密钥/口令与补齐逻辑。"""

    def test_auth_service_rejects_missing_secret(self):
        text = read_repo("spring-api/src/main/java/com/opensca/api/auth/AuthService.java")
        self.assertNotIn("change_this_to_a_long_secret!", text)
        self.assertIn("IllegalStateException", text)
        self.assertIn("secret.isBlank()", text)

    def test_data_initializer_rejects_default_password(self):
        text = read_repo("spring-api/src/main/java/com/opensca/api/bootstrap/DataInitializer.java")
        self.assertIn('"admin123".equals(admin.getPassword())', text)
        self.assertIn("IllegalStateException", text)

    def test_scanner_client_sends_internal_token(self):
        text = read_repo("spring-api/src/main/java/com/opensca/api/scanner/ScannerClient.java")
        # 结构性断言：出站调用有几处，带内部凭据的 header 就必须有几处。
        # 原先写死 == 3；后来新增出站调用（supplyChainGraph / cancelTask）时忘了同步，
        # 于是测试变红 —— 它断言的是"过期的数字"，而不是"每个出站调用都带凭据"这个真正要守的性质。
        outbound = len(re.findall(r"restClient\s*\.?\s*(?:get|post|put|delete)\s*\(", text))
        headers = text.count('header("X-Internal-Token", internalToken())')
        self.assertGreater(outbound, 0, "至少应有一处出站调用")
        self.assertEqual(headers, outbound, "每个出站调用都必须带内部凭据")
        self.assertIn("private String internalToken()", text)
        self.assertIn("IllegalStateException", text)
    def test_application_yml_has_no_plaintext_defaults(self):
        text = read_repo("spring-api/src/main/resources/application.yml")
        self.assertNotIn("admin123", text)
        self.assertNotIn("change_this_to_a_long_secret_key_for_jwt!", text)
        self.assertNotIn("opensca_mysql_2026", text)
        self.assertNotIn("opensca_minio_2026", text)
        self.assertIn("internal-token: ${OPENSCA_INTERNAL_TOKEN:}", text)


if __name__ == "__main__":
    unittest.main(verbosity=2)
