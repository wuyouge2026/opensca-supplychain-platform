"""RuleHub 集成任务测试（平台侧改造）。

覆盖：
- run_rulehub_update 的配置门槛（未配置 skipped / 客户端缺失 skipped）
- subprocess 命令参数与 PYTHONPATH 注入
- 更新状态落盘（last-update.json）
- get_rulehub_status 的远端/本地版本对比
- beat 调度条件化（OPENSCA_RULEHUB_ENABLED 开关，子进程隔离验证）
"""

from __future__ import annotations

import json
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

import pytest

from opensca_scanner.service import rulehub_tasks

ADMIN_TOKEN = "test-admin-token-123456"
READER_TOKEN = "test-reader-token-123456"


@pytest.fixture()
def clean_rulehub_env(monkeypatch, tmp_path: Path):
    """清空 RuleHub 相关环境变量并指向临时目录。"""
    for var in ("OPENSCA_RULEHUB_ENABLED", "OPENSCA_RULEHUB_URL",
                "OPENSCA_RULEHUB_TOKEN", "OPENSCA_RULEHUB_CHANNELS",
                "OPENSCA_RULEHUB_CLIENT_ROOT", "OPENSCA_RULEHUB_TIMEOUT"):
        monkeypatch.delenv(var, raising=False)
    monkeypatch.setenv("DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("OPENSCA_LIBPACK_ROOT", str(tmp_path / "libpack"))
    return tmp_path


def _fake_client_root(tmp_path: Path) -> Path:
    """构造一个假的 rulehub_client 代码根（子进程参数校验用）。"""
    root = tmp_path / "rulehub-fake"
    (root / "rulehub_client").mkdir(parents=True)
    (root / "rulehub_client" / "__init__.py").write_text("", encoding="utf-8")
    return root


def test_run_update_skipped_without_config(clean_rulehub_env):
    result = rulehub_tasks.run_rulehub_update()
    assert result["skipped"] is True
    assert "OPENSCA_RULEHUB_URL" in result["reason"]


def test_run_update_skipped_without_client_root(clean_rulehub_env, monkeypatch):
    monkeypatch.setenv("OPENSCA_RULEHUB_URL", "http://127.0.0.1:8300")
    monkeypatch.setenv("OPENSCA_RULEHUB_TOKEN", READER_TOKEN)
    monkeypatch.setenv("OPENSCA_RULEHUB_CLIENT_ROOT", str(clean_rulehub_env / "no-such"))
    result = rulehub_tasks.run_rulehub_update()
    assert result["skipped"] is True
    assert "rulehub_client 代码不存在" in result["reason"]


def test_run_update_builds_expected_command(clean_rulehub_env, monkeypatch):
    """验证子进程命令、通道过滤与 PYTHONPATH 注入。"""
    client_root = _fake_client_root(clean_rulehub_env)
    monkeypatch.setenv("OPENSCA_RULEHUB_URL", "http://127.0.0.1:8300")
    monkeypatch.setenv("OPENSCA_RULEHUB_TOKEN", READER_TOKEN)
    monkeypatch.setenv("OPENSCA_RULEHUB_CHANNELS", "platform, trivy-db")
    monkeypatch.setenv("OPENSCA_RULEHUB_CLIENT_ROOT", str(client_root))
    captured: dict[str, Any] = {}

    def fake_run(cmd, **kwargs):
        captured["cmd"] = cmd
        captured["env"] = kwargs["env"]
        return subprocess.CompletedProcess(cmd, 0, stdout="[OK] platform: updated",
                                           stderr="")

    monkeypatch.setattr(rulehub_tasks.subprocess, "run", fake_run)
    result = rulehub_tasks.run_rulehub_update()
    assert result["ok"] is True
    cmd = captured["cmd"]
    assert cmd[1:3] == ["-m", "rulehub_client"]
    assert "--hub" in cmd and "http://127.0.0.1:8300" in cmd
    assert "--channels" in cmd and "platform,trivy-db" in cmd
    assert str(client_root) in captured["env"]["PYTHONPATH"]
    assert captured["env"]["PYTHONPATH"].startswith(str(client_root))


def test_run_update_state_persisted(clean_rulehub_env, monkeypatch):
    """更新结果写入 DATA_DIR/rulehub/last-update.json。"""
    client_root = _fake_client_root(clean_rulehub_env)
    monkeypatch.setenv("OPENSCA_RULEHUB_URL", "http://127.0.0.1:8300")
    monkeypatch.setenv("OPENSCA_RULEHUB_TOKEN", READER_TOKEN)
    monkeypatch.setenv("OPENSCA_RULEHUB_CLIENT_ROOT", str(client_root))
    monkeypatch.setattr(rulehub_tasks.subprocess, "run",
                        lambda cmd, **kw: subprocess.CompletedProcess(cmd, 1,
                                                                      stdout="", stderr="boom"))
    result = rulehub_tasks.run_rulehub_update()
    assert result["ok"] is False
    state = json.loads(rulehub_tasks._state_path().read_text(encoding="utf-8"))
    assert state["exit_code"] == 1
    assert state["ok"] is False


def test_run_update_timeout_reported(clean_rulehub_env, monkeypatch):
    client_root = _fake_client_root(clean_rulehub_env)
    monkeypatch.setenv("OPENSCA_RULEHUB_URL", "http://127.0.0.1:8300")
    monkeypatch.setenv("OPENSCA_RULEHUB_TOKEN", READER_TOKEN)
    monkeypatch.setenv("OPENSCA_RULEHUB_CLIENT_ROOT", str(client_root))
    monkeypatch.setenv("OPENSCA_RULEHUB_TIMEOUT", "10")

    def slow_run(cmd, **kwargs):
        raise subprocess.TimeoutExpired(cmd, 10)

    monkeypatch.setattr(rulehub_tasks.subprocess, "run", slow_run)
    result = rulehub_tasks.run_rulehub_update()
    assert result["ok"] is False and result["reason"] == "timeout"
    assert result["exit_code"] == -2


def test_status_compares_hub_and_local(clean_rulehub_env, monkeypatch):
    """远端通道版本 vs 本地 state 版本对比与 upToDate 判定。"""
    monkeypatch.setenv("OPENSCA_RULEHUB_URL", "http://127.0.0.1:8300")
    monkeypatch.setenv("OPENSCA_RULEHUB_TOKEN", READER_TOKEN)
    libpack = clean_rulehub_env / "libpack"
    (libpack / ".rulehub").mkdir(parents=True)
    (libpack / ".rulehub" / "state.json").write_text(
        json.dumps({"platform": {"version": "v-old", "kind": "full",
                                 "applied_at": "2026-11-05 10:00:00"},
                    "trivy-db": {"version": "v-old", "kind": "full",
                                 "applied_at": "2026-11-05 09:00:00"}}),
        encoding="utf-8")

    payload = json.dumps({"channels": [
        {"name": "platform", "kind": "sync", "latest_version": "v-new",
         "version_count": 2},
        {"name": "trivy-db", "kind": "upload", "latest_version": "v-old",
         "version_count": 1},
        {"name": "models", "kind": "upload", "latest_version": "",
         "version_count": 0},
    ]}).encode()

    class FakeResp:
        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def read(self):
            return payload

    monkeypatch.setattr(rulehub_tasks.urllib.request, "urlopen",
                        lambda req, timeout=15: FakeResp())
    status = rulehub_tasks.get_rulehub_status()
    assert status["hubReachable"] is True
    by_name = {c["name"]: c for c in status["channels"]}
    assert by_name["platform"]["upToDate"] is False
    assert by_name["platform"]["localVersion"] == "v-old"
    assert by_name["platform"]["localAppliedAt"] == "2026-11-05 10:00:00"
    assert by_name["trivy-db"]["upToDate"] is True
    assert by_name["trivy-db"]["localAppliedAt"] == "2026-11-05 09:00:00"
    # 远端尚无版本的通道：不判定为落后
    assert by_name["models"]["upToDate"] is False


def test_status_unconfigured_reports_error(clean_rulehub_env):
    status = rulehub_tasks.get_rulehub_status()
    assert status["hubReachable"] is False
    assert "OPENSCA_RULEHUB_URL" in status["error"]


def test_trigger_async_runs_and_records(clean_rulehub_env, monkeypatch):
    """异步触发：running 状态 → 后台线程执行 → 终态落盘（人工按钮链路）。"""
    client_root = _fake_client_root(clean_rulehub_env)
    monkeypatch.setenv("OPENSCA_RULEHUB_URL", "http://127.0.0.1:8300")
    monkeypatch.setenv("OPENSCA_RULEHUB_TOKEN", READER_TOKEN)
    monkeypatch.setenv("OPENSCA_RULEHUB_CLIENT_ROOT", str(client_root))
    monkeypatch.setattr(rulehub_tasks.subprocess, "run", lambda cmd, **kw:
                        subprocess.CompletedProcess(cmd, 0, stdout=
                            json.dumps([{"channel": "platform", "action": "updated",
                                         "version": "v2", "kind": "full"}]), stderr=""))
    started = rulehub_tasks.trigger_rulehub_update_async(channels=["platform"])
    assert started["status"] == "running"
    assert started["channels"] == ["platform"]
    assert started["executor"] in ("thread", "celery")
    # 二次触发 → None（防重入）
    assert rulehub_tasks.trigger_rulehub_update_async() is None
    # 等待后台线程终态（状态接口应从 running 变 done）
    deadline = time.time() + 5
    state = {"status": "running"}
    while time.time() < deadline:
        state = rulehub_tasks.get_update_state()
        if state["status"] != "running":
            break
        time.sleep(0.05)
    assert state["status"] == "done", state
    assert state["channelResults"][0]["channel"] == "platform"
    assert state["channelResults"][0]["version"] == "v2"
    # 终态后可再次触发
    assert rulehub_tasks.trigger_rulehub_update_async() is not None


def test_beat_schedule_switch(tmp_path: Path):
    """OPENSCA_RULEHUB_ENABLED 开关：true 替换旧 libpack-refresh 定时，false 保持。"""
    pkg_root = Path(rulehub_tasks.__file__).resolve().parents[1]
    probe = tmp_path / "probe.py"
    probe.write_text(
        "import json, os\n"
        "os.environ['OPENSCA_RULEHUB_ENABLED'] = os.environ['PROBE_MODE']\n"
        "from opensca_scanner.service import celery_app\n"
        "sched = celery_app.celery_app.conf.beat_schedule\n"
        "print(json.dumps({'keys': sorted(sched), 'rulehub':\n"
        "                  'rulehub-update-every-2-hours' in sched}))\n",
        encoding="utf-8")
    for mode, expect_rulehub in (("true", True), ("false", False)):
        r = subprocess.run(
            [sys.executable, str(probe)], capture_output=True, text=True,
            encoding="utf-8", errors="replace", cwd=str(pkg_root),
            env={**__import__('os').environ, "PROBE_MODE": mode,
                 "PYTHONPATH": str(pkg_root.parent)})
        assert r.returncode == 0, r.stderr[-500:]
        out = json.loads(r.stdout.strip().splitlines()[-1])
        assert out["rulehub"] is expect_rulehub, (mode, out)
        if expect_rulehub:
            assert "libpack-refresh-daily" not in out["keys"]
        else:
            assert "libpack-refresh-daily" in out["keys"]
