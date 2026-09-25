"""按仓库扫描（路径 A）测试：CI/PR 触发的扫描要能进平台主链路。

背景（docs/decisions 决定 6）：webhook 触发的扫描此前只落在扫描器内部存储、
从不回调 Java，于是 CI 的 findings 进不了平台库，"升级 PR → 自动复测"无法闭环。
修复思路是让平台能直接下发"按仓库扫描"，与手动扫描走同一条流程（同样回调平台）。

这里钉住三件事：
1. 请求模型允许"只给仓库、不给制品"；
2. 仓库输入会被 clone 到工作目录并作为扫描目标（分支沿用请求值）；
3. clone 失败/两个来源都没给 → **可读报错**，绝不静默去扫空目录（否则产出"0 条"毫无意义）。
"""

from __future__ import annotations

from pathlib import Path

import pytest

from opensca_scanner.core.analysis import webhook_handler
from opensca_scanner.service.scanner_models import ScannerTaskCreateRequest
from opensca_scanner.service.scanner_runtime import ScannerRuntime


def _req(**kwargs) -> ScannerTaskCreateRequest:
    base = {
        "business_task_id": "biz-1",
        "output_prefix": "results/biz-1",
    }
    base.update(kwargs)
    return ScannerTaskCreateRequest(**base)


def test_request_accepts_repo_url_without_object_key() -> None:
    req = _req(repo_url="https://gitlab.example.com/g/p.git", repo_branch="main")

    assert req.repo_url.endswith(".git")
    assert req.input_object_key == ""


def test_request_still_accepts_object_key_only() -> None:
    """原有"上传制品"路径不受影响。"""
    req = _req(input_object_key="uploads/biz-1/src.zip")

    assert req.repo_url == ""


def test_clone_input_returns_clone_dir(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    calls: dict = {}

    def fake_clone(repo_url, branch, target_dir, token="", username=""):  # noqa: ARG001
        calls["repo_url"] = repo_url
        calls["branch"] = branch
        Path(target_dir).mkdir(parents=True, exist_ok=True)
        (Path(target_dir) / "package.json").write_text("{}", encoding="utf-8")
        return True

    monkeypatch.setattr(webhook_handler, "clone_repo", fake_clone)
    runtime = ScannerRuntime()

    project_path = runtime._clone_repo_input(
        _req(repo_url="https://gitlab.example.com/g/p.git", repo_branch="feature/x"),
        tmp_path,
    )

    assert project_path == tmp_path / "repo"
    assert (project_path / "package.json").exists()
    assert calls == {"repo_url": "https://gitlab.example.com/g/p.git", "branch": "feature/x"}


def test_clone_failure_raises_readable_error(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(webhook_handler, "clone_repo", lambda *a, **k: False)
    runtime = ScannerRuntime()

    with pytest.raises(ValueError, match="clone 失败"):
        runtime._clone_repo_input(
            _req(repo_url="https://gitlab.example.com/g/p.git", repo_branch="main"), tmp_path
        )


def test_task_without_any_input_fails_fast() -> None:
    """两个来源都没给 → 明确报错（扫空目录产出的"0 条"会被读成"很干净"）。"""
    runtime = ScannerRuntime()

    with pytest.raises(ValueError, match="缺少输入"):
        runtime.run_task(_req())
