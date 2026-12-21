"""opensca-ai sidecar：DepReach 端点与 AI 路由注册的单元测试。"""

from __future__ import annotations

import json
import subprocess
from pathlib import Path

import pytest
from fastapi import HTTPException

from opensca_scanner.service import ai_sidecar_app
from opensca_scanner.service.routers.internal_depreach import DepReachScanRequest, scan_depreach


def _prepare(monkeypatch, tmp_path: Path) -> tuple[Path, Path]:
    work_root = tmp_path / "scan-work"
    project = work_root / "opensca-scan-go-1" / "project"
    project.mkdir(parents=True)
    outside = tmp_path / "outside"
    outside.mkdir()
    cwd = tmp_path / "cwd"
    cwd.mkdir()
    monkeypatch.chdir(cwd)  # 隔离其它用例可能的 chdir（_env_list 会把当前目录加入模块根）
    monkeypatch.setenv("OPENSCA_DEPREACH_WORK_ROOT", str(work_root))
    monkeypatch.setenv("OPENSCA_MODULE_ROOTS", str(tmp_path / "modules"))
    modules = tmp_path / "modules"
    modules.mkdir(exist_ok=True)
    return project, outside


def test_ai_sidecar_暴露预期路由():
    paths = set(ai_sidecar_app.app.openapi()["paths"])
    for expected in (
        "/api/health",
        "/api/internal/ai/suggestion",
        "/api/internal/ai/remediation",
        "/api/internal/copilot/chat",
        "/api/internal/models/datasets",
        "/api/internal/depreach/scan",
    ):
        assert expected in paths, f"缺少路由: {expected}"


def test_depreach_project_path_必须在工作目录内(monkeypatch, tmp_path):
    _, outside = _prepare(monkeypatch, tmp_path)
    with pytest.raises(HTTPException) as exc:
        scan_depreach(DepReachScanRequest(project_path=str(outside)))
    assert exc.value.status_code == 400
    assert "project_path" in exc.value.detail


def test_depreach_不存在的项目路径返回400(monkeypatch, tmp_path):
    project, _ = _prepare(monkeypatch, tmp_path)
    missing = project.parent / "missing"
    with pytest.raises(HTTPException) as exc:
        scan_depreach(DepReachScanRequest(project_path=str(missing)))
    assert exc.value.status_code == 400


def test_depreach_path_必须在模块根目录内(monkeypatch, tmp_path):
    project, outside = _prepare(monkeypatch, tmp_path)
    with pytest.raises(HTTPException) as exc:
        scan_depreach(
            DepReachScanRequest(project_path=str(project), depreach_path=str(outside))
        )
    assert exc.value.status_code == 400
    assert "depreach_path" in exc.value.detail


def test_depreach_path_缺失按降级原因返回(monkeypatch, tmp_path):
    project, _ = _prepare(monkeypatch, tmp_path)
    missing_module = tmp_path / "modules" / "missing"
    out = scan_depreach(
        DepReachScanRequest(project_path=str(project), depreach_path=str(missing_module))
    )
    assert out["findings"] == []
    assert "DepReach 模块不可用" in out["skipped_reason"]


def test_depreach_桥接成功解析findings(monkeypatch, tmp_path):
    project, _ = _prepare(monkeypatch, tmp_path)
    captured: dict = {}

    def fake_run(cmd, **kwargs):
        captured["cmd"] = cmd
        captured["cwd"] = kwargs.get("cwd")
        out_path = Path(cmd[cmd.index("--out") + 1])
        out_path.write_text(
            json.dumps(
                {
                    "findings": [{"id": "CVE-2024-99999", "package_name": "requests"}],
                    "skipped_reason": "",
                    "elapsed_ms": 5,
                }
            ),
            encoding="utf-8",
        )
        return subprocess.CompletedProcess(cmd, 0, "", "")

    monkeypatch.setattr(subprocess, "run", fake_run)
    out = scan_depreach(DepReachScanRequest(project_path=str(project), jobs=4))
    assert out["findings"] == [{"id": "CVE-2024-99999", "package_name": "requests"}]
    assert out["skipped_reason"] == ""
    assert "--skip-update" in captured["cmd"]  # 默认跳过每次扫描的 VDB 更新
    # 桥接在临时 CWD 中运行（DepReach 会在 CWD 生成 reports/），不污染 sidecar 工作目录
    assert captured["cwd"] != str(project)


def test_depreach_桥接超时返回降级原因(monkeypatch, tmp_path):
    project, _ = _prepare(monkeypatch, tmp_path)

    def fake_run(cmd, **kwargs):
        raise subprocess.TimeoutExpired(cmd, kwargs.get("timeout", 30))

    monkeypatch.setattr(subprocess, "run", fake_run)
    out = scan_depreach(DepReachScanRequest(project_path=str(project), timeout_seconds=60))
    assert out["findings"] == []
    assert "超时" in out["skipped_reason"]


def test_depreach_桥接无结果文件返回降级原因(monkeypatch, tmp_path):
    project, _ = _prepare(monkeypatch, tmp_path)
    monkeypatch.setattr(
        subprocess,
        "run",
        lambda cmd, **kwargs: subprocess.CompletedProcess(cmd, 1, "", "kaboom"),
    )
    out = scan_depreach(DepReachScanRequest(project_path=str(project)))
    assert out["findings"] == []
    assert "桥接异常退出" in out["skipped_reason"]
    assert "kaboom" in out["skipped_reason"]
