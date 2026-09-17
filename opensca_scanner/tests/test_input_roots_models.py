"""输入根目录白名单的回归测试（AI 模型目录必须可用）。

回归背景：扫描服务对请求中的输入路径做白名单校验（防任意文件读取），但默认根目录
未包含容器内的模型挂载点 ``/models``，导致**启用 AI 的扫描必然被拒**：

    400 {"detail":"ai_model_path 不在允许的输入目录内: /models/chinese-roberta-wwm-ext"}

本用例锁死该行为：容器内模型目录必须被允许，同时白名单外的路径必须仍被拒绝。
"""

import os

import pytest

from opensca_scanner.core.scan_guard import allowed_input_roots, assert_allowed_input_path


def test_container_model_dirs_are_allowed():
    """容器内模型挂载点（本地 RoBERTa / 微调模型）必须在白名单内。"""
    for path in ("/models", "/models/chinese-roberta-wwm-ext", "/models/fine-tuned"):
        # 目录可能不存在于本地开发环境：直接断言根目录白名单包含 /models
        assert_allowed_input_path(path, field="ai_model_path")
    roots = {str(root).replace("\\", "/") for root in allowed_input_roots()}
    assert any(root.endswith("/models") for root in roots), f"/models 不在允许根目录中: {roots}"


def test_paths_outside_allowlist_are_rejected():
    """白名单之外的路径仍必须被拒绝（避免修复时把约束放宽）。"""
    from opensca_scanner.core.scan_guard import UnsafeInputError

    outside = os.path.join(os.path.expanduser("~"), "definitely-not-allowed", "model.bin")
    with pytest.raises(UnsafeInputError):
        assert_allowed_input_path(outside, field="ai_model_path")
