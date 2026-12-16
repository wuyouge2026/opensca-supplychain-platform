"""路径匿名化默认值（2026-12-16 数据外发防护）契约测试。

回归红线：**未显式配置时 anonymize_paths 必须为 True**——默认 LLM endpoint 是外部
服务，客户源码路径/文件名不得默认外发；显式传 False 的调用方行为保持不变。
"""

from __future__ import annotations

from opensca_scanner.service.scanner_models import ScannerTaskCreateRequest
from opensca_scanner.service.schemas import ScanRequest


class TestAnonymizePathsDefaults:
    """两端请求模型的默认值都是 True（安全默认）。"""

    def test_public_scan_request_defaults_to_true(self):
        req = ScanRequest(project_path=".")
        assert req.anonymize_paths is True

    def test_internal_task_request_defaults_to_true(self):
        req = ScannerTaskCreateRequest(business_task_id="biz-1", output_prefix="out/1")
        assert req.anonymize_paths is True

    def test_explicit_false_is_preserved(self):
        """显式关闭（管理员接受外发风险）时不得被默认值覆盖。"""
        assert ScanRequest(project_path=".", anonymize_paths=False).anonymize_paths is False
        assert (
            ScannerTaskCreateRequest(
                business_task_id="biz-1", output_prefix="out/1", anonymize_paths=False
            ).anonymize_paths
            is False
        )
