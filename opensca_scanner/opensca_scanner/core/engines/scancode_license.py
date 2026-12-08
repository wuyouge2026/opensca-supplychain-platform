#!/usr/bin/env python3
"""ScanCode 许可证深度扫描（R-07）：版权声明 / 非标许可证识别。

为什么需要：平台既有许可证链路只认 SPDX 标准 ID（GB/T 43848 §6.3 的
"非标准许可证识别"与"版权归属分析"缺位）。ScanCode Toolkit 的
``--license --copyright`` 恰好补这两块：

  - 非标/自定义许可证文本 → ScanCode license key（含 no_license_found 之外
    的未知 key），映射回平台口径：无法归一 SPDX 的记 license_name 原文；
  - 版权声明（copyright statements）→ 组件 raw_metadata.copyrights。

运行形态：venv 内 CLI（/opt/scancode-venv/bin/scancode），路径由
``SCANNER_SCANCODE_PATH`` 提供；**独立 venv 安装** —— scancode 锁定大量
第三方版本，绝不与主应用同环境（实测教训口径）。

工程约束：
  - 超时 300s；失败/超时降级为"不补齐"，绝不阻塞扫描（宁缺毋错）；
  - 只对**缺许可证**的组件做回填，不覆盖既有 SPDX 结论。
"""
from __future__ import annotations

import json
import logging
import os
import subprocess
from pathlib import Path
from typing import Any

logger = logging.getLogger(__name__)

_DEFAULT_TIMEOUT = 300
# E-02 实测（扫描 #90，600MB 安装包）：对整个项目目录全量扫描直接 300s 超时。
# 改为定向扫描：只扫缺失许可证组件所在目录；组件无 paths 时退化为
# 仅根目录浅层扫描（max-depth 1，抓根 LICENSE/COPYING 作为项目级证据）。
_MAX_TARGET_DIRS = 30
_ROOT_SCAN_MAX_DEPTH = 1


def _record_degradation(reason: str) -> None:
    """登记扫描降级（可观测），扫描域无包上下文时静默跳过。"""
    try:
        from opensca_scanner.core import scan_degradations

        scan_degradations.record("scancode", reason, "scancode_license", "warning")
    except Exception as exc:  # noqa: BLE001 —— 降级登记绝不能反向影响主流程
        logger.debug("scancode 降级登记失败: %s", exc)


class ScancodeLicenseEngine:
    """ScanCode CLI 封装：文件级许可证 + 版权声明。"""

    def __init__(self, scancode_path: str = "", timeout: int = _DEFAULT_TIMEOUT):
        self.scancode_path = scancode_path or os.environ.get("SCANNER_SCANCODE_PATH", "")
        self.timeout = timeout

    def is_available(self) -> bool:
        if not self.scancode_path or not os.path.isfile(self.scancode_path):
            return False
        try:
            result = subprocess.run(
                [self.scancode_path, "--version"],
                capture_output=True, text=True, timeout=30, check=False,
            )
            return result.returncode == 0
        except (OSError, subprocess.SubprocessError):
            return False

    def scan_licenses(
        self,
        project_path: str,
        target_dirs: list[str] | None = None,
    ) -> list[dict[str, Any]]:
        """对目录执行许可证+版权扫描，返回文件级结果。

        Args:
            project_path: 项目根目录（结果路径归一化的基准）
            target_dirs: 定向扫描的子目录（项目相对路径）。为空时只做根目录
                浅层扫描（max-depth 1）；传 ``["."]`` 表示全量扫描（小项目专用）。

        Returns:
            [{path, licenses: [key...], license_names: [...], copyrights: [...]}]
            失败返回 [] 并登记 warning（调用方决定是否降级提示）。
        """
        root = Path(project_path)
        dirs = [d for d in (target_dirs or []) if d]
        if dirs == ["."] or not dirs:
            # 空目标：根目录浅层扫描（只抓根目录的 LICENSE/NOTICE/COPYING）
            targets = [str(root)]
            extra_args = ["--max-depth", str(_ROOT_SCAN_MAX_DEPTH)] if not dirs else []
        else:
            # 定向扫描：存在的子目录全量（不限深度），一次进程带多个路径
            existing = [str(root / d) for d in dirs if (root / d).is_dir()][:_MAX_TARGET_DIRS]
            if not existing:
                logger.info("ScanCode 定向目录均不存在，回退根目录浅层扫描")
                targets, extra_args = [str(root)], ["--max-depth", str(_ROOT_SCAN_MAX_DEPTH)]
            else:
                targets, extra_args = existing, []

        cmd = [
            self.scancode_path,
            "--license", "--copyright",
            "--json", "-",
            "--timeout", "60.0",          # 单文件超时（scancode 自带）
            "--processes", "2",
            *extra_args,
            *targets,
        ]
        # 安全红线（实测教训）：scancode 在异常时会把完整 os.environ 打进错误堆栈，
        # 而父进程环境里有 JWT secret / 内部凭据 —— 必须传最小环境，杜绝凭据经
        # 错误日志外泄。独立 venv + 白名单环境变量，缺什么补什么，绝不全量继承。
        minimal_env = {
            "PATH": os.environ.get("PATH", "/usr/local/bin:/usr/bin:/bin"),
            "LANG": os.environ.get("LANG", "C.UTF-8"),
            "HOME": "/tmp",
            "TMPDIR": "/tmp",
            "LC_CTYPE": "C.UTF-8",
        }
        try:
            proc = subprocess.run(
                cmd, capture_output=True, text=True, timeout=self.timeout, check=False,
                env=minimal_env,
            )
        except subprocess.TimeoutExpired:
            logger.warning("ScanCode 许可证扫描超时（%ss）", self.timeout)
            _record_degradation(
                f"ScanCode 许可证深度扫描超时（{self.timeout}s），本次版权/非标许可证回填未完成"
            )
            return []
        except (OSError, subprocess.SubprocessError) as exc:
            logger.warning("ScanCode 许可证扫描失败: %s", exc)
            _record_degradation(f"ScanCode 许可证深度扫描失败：{exc}")
            return []
        stdout = proc.stdout or ""
        if not stdout.strip():
            return []
        # 实测：scancode 把 JSON 与「Scanning done. ...」摘要混写 stdout ——
        # 用 raw_decode 只取首个 JSON 值，忽略尾部文本
        try:
            doc, _ = json.JSONDecoder().raw_decode(stdout[stdout.index("{"):])
        except (ValueError, json.JSONDecodeError) as exc:
            logger.warning("ScanCode 输出无法解析: %s", exc)
            _record_degradation(f"ScanCode 许可证扫描输出无法解析：{exc}")
            return []

        # 实测：输出路径带扫描目录名前缀（scancode-fixture/liba/x.py），
        # 归一化为项目相对路径，便于与组件 paths 匹配。
        # E-02 定向扫描：多目标时输出路径以传入的绝对目标为前缀，
        # 逐目标剥前缀并回补项目相对目录，保证与组件 paths 同一坐标系。
        root = Path(project_path)
        root_name = root.name
        target_prefixes = []
        for d in dirs:
            if not (root / d).is_dir():
                continue
            rel_dir = d.replace("\\", "/").strip("/")
            if rel_dir == ".":
                rel_dir = ""
            target_prefixes.append((str(root / d).rstrip("/"), rel_dir))
        target_prefixes = target_prefixes[:_MAX_TARGET_DIRS]
        # 输出格式 4.1.0 实测：文件条目用 license_detections[].matches[].license_expression
        # （scancode key，如 mit）与 copyrights[].copyright —— 没有虚构的 licenses/value 键。
        # LicenseRef-scancode-* 是非标许可证（GB/T 43848 非标识别的证据本体），如实保留。
        out: list[dict[str, Any]] = []
        for f in doc.get("files") or []:
            if not isinstance(f, dict) or f.get("type") == "directory":
                continue
            path = str(f.get("path") or "")
            norm_target = None
            for abs_prefix, rel_dir in target_prefixes:
                if path.startswith(abs_prefix + "/"):
                    rest = path[len(abs_prefix) + 1:]
                    path = f"{rel_dir}/{rest}" if rel_dir else rest
                    norm_target = rel_dir or "."
                    break
            if norm_target is None and root_name and path.startswith(root_name + "/"):
                path = path[len(root_name) + 1:]
            lic_keys: list[str] = []
            lic_spdx: list[str] = []
            for d in f.get("license_detections") or []:
                for m in d.get("matches") or []:
                    if not isinstance(m, dict):
                        continue
                    expr = str(m.get("license_expression") or "")
                    spdx = str(m.get("license_expression_spdx") or "")
                    if expr and expr not in lic_keys:
                        lic_keys.append(expr)
                    if spdx and spdx not in lic_spdx:
                        lic_spdx.append(spdx)
            copyright_statements = [
                str(c.get("copyright") or "").strip()
                for c in f.get("copyrights") or []
                if isinstance(c, dict) and c.get("copyright")
            ]
            if path and (lic_keys or copyright_statements):
                out.append({
                    "path": path,
                    "licenses": lic_keys,
                    "license_spdx": lic_spdx,
                    "copyrights": copyright_statements[:5],
                })
        return out

    @staticmethod
    def enrich_components(
        components: list[Any],
        file_results: list[dict[str, Any]],
        project_fallback: bool = True,
    ) -> int:
        """用文件级结果回填缺许可证组件（就地修改；返回回填数）。

        匹配策略：组件 paths 中的文件 → 命中文件结果的许可证/版权。
        只回填 license_spdx_id 为空的组件，不覆盖既有结论。

        Args:
            components: 组件包装列表（ec.component）
            file_results: scan_licenses 的文件级结果
            project_fallback: E-02 兼容回填——组件无 paths（bare manifest）时，
                用根目录文件结果作为项目级证据回填（根 LICENSE 是整个交付物的
                许可证证据，而不是"无结论"）。
        """
        def _dir_key(p: str) -> str:
            d = str(Path(p).parent).lower()
            # 根目录归一：Path("requirements.txt").parent == "."，与 scancode 的 "" 不一致
            return "" if d in (".", "") else d

        by_dir: dict[str, list[dict[str, Any]]] = {}
        for fr in file_results:
            by_dir.setdefault(_dir_key(fr["path"]), []).append(fr)

        root_results = by_dir.get("", []) if project_fallback else []
        enriched = 0
        for ec in components or []:
            comp = getattr(ec, "component", None)
            if comp is None or getattr(comp, "license_spdx_id", ""):
                continue
            hits: list[dict[str, Any]] = []
            comp_paths = list(getattr(comp, "paths", []) or [])
            for p in comp_paths:
                hits.extend(by_dir.get(_dir_key(p), []))
            if not hits and not comp_paths and root_results:
                # E-02：bare manifest 组件无文件路径 → 根目录许可证作为项目级证据。
                # 只回填 SPDX 归一结论与非标声明原文，不伪造版权归属。
                hits = list(root_results)
            if not hits:
                continue
            licenses: list[str] = []
            copyrights: list[str] = []
            spdx_all: list[str] = []
            for h in hits:
                for lic in h.get("licenses", []):
                    if lic not in licenses:
                        licenses.append(lic)
                for s in h.get("license_spdx", []):
                    if s not in spdx_all:
                        spdx_all.append(s)
                for cph in h.get("copyrights", []):
                    if cph not in copyrights:
                        copyrights.append(cph)
            if not licenses and not copyrights:
                continue
            # SPDX 归一优先（license_expression_spdx）；非标（LicenseRef-scancode-*）
            # 不冒充 SPDX ID，进 raw_metadata 供人工审核（GB/T 43848 非标识别口径）
            spdx_clean = [s for s in spdx_all if not s.startswith("LicenseRef-")]
            if licenses and spdx_clean:
                comp.license_spdx_id = spdx_clean[0]
                if not comp.license_name:
                    comp.license_name = licenses[0]
            meta = dict(getattr(comp, "raw_metadata", {}) or {})
            meta["scancode_licenses"] = licenses[:8]
            meta["scancode_license_spdx"] = hits[0].get("license_spdx", [])[:8]
            meta["copyrights"] = copyrights[:5]
            if not comp_paths and root_results:
                meta["scancode_evidence_scope"] = "project_root"
            comp.raw_metadata = meta
            enriched += 1
        return enriched
