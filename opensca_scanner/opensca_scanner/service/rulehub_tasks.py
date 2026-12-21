"""RuleHub 规则库/特征库中心集成任务（平台侧改造）。

把平台各检测组件的规则库/特征库更新统一对接 RuleHub 服务：
- Celery 定时任务 ``rulehub_update_task``：调用 rulehub_client 拉取各通道
  最新更新包并原子应用到 libpack（替代旧 refresh_libpack 的"刷新 staging +
  人工应用"两段式流程）；
- ``get_rulehub_status()``：汇总 RuleHub 服务端版本与本地已应用版本，
  供 /api/v1/rulehub/status 与运维诊断；
- ``run_rulehub_update()``：同步执行一次更新（供管理接口手动触发）。

配置（环境变量，全部可选）：
- ``OPENSCA_RULEHUB_ENABLED``：true 时接管定时规则更新（beat 里替换旧任务）
- ``OPENSCA_RULEHUB_URL``：RuleHub 服务地址（如 http://rulehub:8300）
- ``OPENSCA_RULEHUB_TOKEN``：reader Token（只读拉取）
- ``OPENSCA_RULEHUB_CHANNELS``：逗号分隔订阅通道；缺省更新全部通道
- ``OPENSCA_RULEHUB_CLIENT_ROOT``：rulehub_client 代码根（容器内 /opt/rulehub）

为什么用 subprocess 调 rulehub_client 而非进程内 import：rulehub_client 是
独立部署包的单源代码（容器经只读卷挂载），subprocess 隔离其网络/IO 异常，
失败不影响扫描任务进程；同时其零第三方依赖的特性保持不变。
"""

from __future__ import annotations

import json
import logging
import os
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

from opensca_scanner.service.celery_app import celery_app

logger = logging.getLogger(__name__)

DEFAULT_CLIENT_ROOT = "/opt/rulehub"
DEFAULT_TIMEOUT = 900  # 全量包较大时拉取 + 应用可能耗时数分钟


def _cfg() -> dict[str, str]:
    return {
        "url": (os.getenv("OPENSCA_RULEHUB_URL") or "").strip().rstrip("/"),
        "token": (os.getenv("OPENSCA_RULEHUB_TOKEN") or "").strip(),
        "channels": (os.getenv("OPENSCA_RULEHUB_CHANNELS") or "").strip(),
        "client_root": (os.getenv("OPENSCA_RULEHUB_CLIENT_ROOT") or DEFAULT_CLIENT_ROOT).strip(),
        "libpack_root": (os.getenv("OPENSCA_LIBPACK_ROOT") or "/opt/opensca/libpack/current").strip(),
        "timeout": (os.getenv("OPENSCA_RULEHUB_TIMEOUT") or str(DEFAULT_TIMEOUT)).strip(),
    }


def rulehub_enabled() -> bool:
    """是否启用 RuleHub 更新链路（显式开启才接管，默认关闭保持既有行为）。"""
    return (os.getenv("OPENSCA_RULEHUB_ENABLED") or "").strip().lower() in (
        "1", "true", "yes", "on")


def _state_path() -> Path:
    data_dir = Path(os.getenv("DATA_DIR") or os.getenv("OUTPUT_DIR") or "./data")
    return data_dir / "rulehub" / "last-update.json"


# 更新状态统一以状态文件为权威源：api 触发、worker（Celery）/线程执行均写同一
# DATA_DIR 卷，跨进程可见；内存锁仅防同进程并发触发竞态。
_STATE_LOCK = threading.Lock()
# running 超过该秒数自愈为 interrupted（进程崩溃/重启遗留的任务）
_RUNNING_STALE_SECONDS = 1800


def _save_update_state(result: dict[str, Any]) -> None:
    """记录最近一次更新结果（供 /api/v1/rulehub/status 与运维排查）。"""
    try:
        path = _state_path()
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_suffix(".tmp")
        tmp.write_text(json.dumps(result, ensure_ascii=False, indent=2),
                       encoding="utf-8")
        tmp.replace(path)
    except OSError as exc:  # noqa: BLE001 - 状态记录失败不影响更新结果
        logger.warning("rulehub 更新状态写入失败: %s", exc)


def get_update_state() -> dict[str, Any]:
    """当前/最近一次更新状态（人工触发按钮与状态页的统一数据源）。

    Returns:
        {status: idle|running|done|failed|interrupted, channels?, channelResults?, ...}
        running 超过窗口自愈为 interrupted（进程崩溃遗留）。
    """
    try:
        path = _state_path()
        if not path.is_file():
            return {"status": "idle"}
        state = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {"status": "idle"}
    if state.get("status") == "running":
        started = str(state.get("started_at") or "")
        try:
            started_ts = time.mktime(time.strptime(started, "%Y-%m-%d %H:%M:%S"))
            if time.time() - started_ts > _RUNNING_STALE_SECONDS:
                state["status"] = "interrupted"
                state["reason"] = "更新任务超时未完成（可能进程重启），可重新触发"
        except ValueError:
            pass
    state.pop("stdout", None)  # 状态接口不带大段输出
    return state


def trigger_rulehub_update_async(channels: list[str] | None = None,
                                 force: bool = False) -> dict[str, Any] | None:
    """异步触发一次更新（人工触发按钮入口）：立即返回。

    执行位置选择（关键：libpack 写权限在 worker 容器）：
    - 配置了 broker（REDIS_URL）→ 投递 Celery 任务到 worker 执行
      （worker 对 libpack 卷可写，api 通常只读）；
    - 无 broker（本地/单机）→ api 进程内后台线程执行。

    Returns:
        {"status": "running", "channels": [...], "executor": "celery"|"thread"}；
        已有任务在跑时返回 None（调用方 409）。
    """
    with _STATE_LOCK:
        current = get_update_state()  # 锁内读取：跨进程防重入（worker/线程执行均写此文件）
        if current.get("status") == "running":
            return None
        chans = channels or ([c.strip() for c in
                              (os.getenv("OPENSCA_RULEHUB_CHANNELS") or "").split(",")
                              if c.strip()] or None)
        _save_update_state({
            "status": "running", "channels": chans or [],
            "started_at": time.strftime("%Y-%m-%d %H:%M:%S"),
        })

    broker = (os.getenv("REDIS_URL") or "").strip()
    if broker:
        rulehub_update_task.delay(channels=list(chans) if chans else None,
                                  force=force)
        executor = "celery"
    else:
        thread = threading.Thread(target=_execute_update_job,
                                  args=(chans, force), name="rulehub-update", daemon=True)
        thread.start()
        executor = "thread"
    return {"status": "running", "channels": chans or [], "executor": executor}


def _execute_update_job(channels: list[str] | None, force: bool) -> None:
    """线程模式执行体：终态由 run_rulehub_update 内部写入状态文件。"""
    run_rulehub_update(channels=channels, force=force)


def run_rulehub_update(channels: list[str] | None = None,
                       force: bool = False) -> dict[str, Any]:
    """同步执行一次 rulehub_client 更新（阻塞，供 Celery 任务/管理接口复用）。

    Returns:
        {"ok": bool, "exit_code": int, "stdout": str, "stderr": str,
         "skipped": bool, "reason": str}
    """
    cfg = _cfg()
    if not cfg["url"] or not cfg["token"]:
        return {"ok": False, "skipped": True, "exit_code": -1, "stdout": "",
                "stderr": "", "reason": "未配置 OPENSCA_RULEHUB_URL / OPENSCA_RULEHUB_TOKEN"}
    client_root = Path(cfg["client_root"])
    if not (client_root / "rulehub_client").is_dir():
        return {"ok": False, "skipped": True, "exit_code": -1, "stdout": "",
                "stderr": "", "reason": f"rulehub_client 代码不存在: {client_root}"
                                        f"（容器需挂载 RuleHub 部署包目录）"}

    cmd = [sys.executable, "-m", "rulehub_client", "update",
           "--hub", cfg["url"], "--token", cfg["token"],
           "--root", cfg["libpack_root"], "--json"]
    chans = channels or ([c.strip() for c in cfg["channels"].split(",") if c.strip()]
                         or None)
    if chans:
        cmd += ["--channels", ",".join(chans)]
    if force:
        cmd += ["--force"]

    env = {**os.environ, "PYTHONPATH": str(client_root) + os.pathsep
           + os.environ.get("PYTHONPATH", "")}
    started = time.time()
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True,
                              encoding="utf-8", errors="replace",
                              cwd=str(client_root), env=env,
                              timeout=int(cfg["timeout"]))
    except subprocess.TimeoutExpired:
        result = {"ok": False, "skipped": False, "status": "failed", "exit_code": -2,
                  "stdout": "", "stderr": f"更新超时（>{cfg['timeout']}s）", "reason": "timeout",
                  "started_at": time.strftime("%Y-%m-%d %H:%M:%S"),
                  "elapsed_seconds": round(time.time() - started, 1)}
        _save_update_state(result)
        return result
    except OSError as exc:
        result = {"ok": False, "skipped": False, "status": "failed", "exit_code": -3,
                  "stdout": "", "stderr": str(exc), "reason": "spawn-failed",
                  "started_at": time.strftime("%Y-%m-%d %H:%M:%S")}
        _save_update_state(result)
        return result

    result = {
        "ok": proc.returncode == 0, "skipped": False,
        "status": "done" if proc.returncode == 0 else "failed",
        "exit_code": proc.returncode,
        "stdout": proc.stdout[-4000:], "stderr": proc.stderr[-2000:],
        "reason": "done" if proc.returncode == 0 else f"exit={proc.returncode}",
        "started_at": time.strftime("%Y-%m-%d %H:%M:%S"),
        "finished_at": time.strftime("%Y-%m-%d %H:%M:%S"),
        "elapsed_seconds": round(time.time() - started, 1),
        "channelResults": _parse_channel_results(proc.stdout),
    }
    _save_update_state(result)
    logger.info("RuleHub 更新完成: ok=%s 用时 %.1fs", result["ok"],
                result["elapsed_seconds"])
    return result


def _parse_channel_results(stdout: str) -> list[dict[str, Any]]:
    """解析 rulehub_client --json 输出（取最后一行合法 JSON）。"""
    for line in reversed((stdout or "").strip().splitlines()):
        line = line.strip()
        if line.startswith("[") and line.endswith("]"):
            try:
                data = json.loads(line)
                if isinstance(data, list):
                    return data
            except json.JSONDecodeError:
                continue
    return []


def get_rulehub_status() -> dict[str, Any]:
    """汇总 RuleHub 服务端版本与本地应用状态（供状态接口/诊断）。

    Returns:
        {"enabled", "hubReachable", "channels": [{name, hubVersion,
         localVersion, upToDate}], "lastUpdate": {...}|None, "error": str}
    """
    cfg = _cfg()
    status: dict[str, Any] = {
        "enabled": rulehub_enabled(), "hubReachable": False, "channels": [],
        "lastUpdate": None, "error": "",
    }
    try:
        state_path = _state_path()
        if state_path.is_file():
            status["lastUpdate"] = json.loads(state_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        logger.warning("读取本地更新状态失败: %s", exc)

    if not cfg["url"] or not cfg["token"]:
        status["error"] = "未配置 OPENSCA_RULEHUB_URL / OPENSCA_RULEHUB_TOKEN"
        return status

    req = urllib.request.Request(
        f"{cfg['url']}/api/v1/channels",
        headers={"Authorization": f"Bearer {cfg['token']}",
                 "User-Agent": "opensca-scanner/1.0"})
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            data = json.loads(resp.read())
        status["hubReachable"] = True
    except (urllib.error.URLError, OSError, json.JSONDecodeError) as exc:
        status["error"] = f"RuleHub 不可达: {exc}"
        return status

    # 本地已应用版本与时间（rulehub_client 的 state 文件）
    local: dict[str, dict] = {}
    try:
        state_file = Path(cfg["libpack_root"]) / ".rulehub" / "state.json"
        if state_file.is_file():
            for ch, st in json.loads(state_file.read_text(encoding="utf-8")).items():
                local[ch] = {"version": st.get("version", ""),
                             "appliedAt": st.get("applied_at", ""),
                             "kind": st.get("kind", "")}
    except (OSError, json.JSONDecodeError) as exc:
        logger.warning("读取 libpack rulehub 状态失败: %s", exc)

    for ch in data.get("channels", []):
        name = ch.get("name") or ""
        hub_version = ch.get("latest_version") or ""
        local_info = local.get(name) or {}
        local_version = local_info.get("version", "")
        status["channels"].append({
            "name": name, "kind": ch.get("kind"),
            "hubVersion": hub_version, "localVersion": local_version,
            "localAppliedAt": local_info.get("appliedAt", ""),
            "localKind": local_info.get("kind", ""),
            "upToDate": bool(hub_version) and hub_version == local_version,
        })
    return status


# ── Celery 定时任务（由 beat 调度，OPENSCA_RULEHUB_ENABLED=true 时接管规则更新） ──

@celery_app.task(name="opensca_scanner.service.celery_app.rulehub_update_task")
def rulehub_update_task(channels: list[str] | None = None,
                        force: bool = False) -> dict[str, Any]:
    """定时拉取 RuleHub 各通道最新规则并原子应用到 libpack。

    失败不重试：下一次定时调度自然重试；避免大包任务在队列中堆积。
    """
    # Phase 3h：RuleHub 更新调度/执行已迁入 opensca-go 时，旧 beat 触发的任务直接跳过，
    # 避免 Go 定时器与 Celery beat 重复更新 libpack。
    if (os.getenv("OPENSCA_GO_OWNS_RULEHUB_UPDATE") or "").strip().lower() in {
        "1", "true", "yes", "on"
    }:
        return {"ok": True, "skipped": True, "reason": "rulehub update owned by opensca-go"}
    result = run_rulehub_update(channels=channels, force=force)
    if result.get("skipped"):
        logger.warning("RuleHub 更新跳过: %s", result.get("reason"))
    elif not result.get("ok"):
        logger.error("RuleHub 更新失败: %s | stderr: %s",
                     result.get("reason"), result.get("stderr", "")[-500:])
    return result
