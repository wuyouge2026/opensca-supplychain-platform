#!/usr/bin/env python3
# -*- coding: utf-8 -*-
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

    def scan_licenses(self, project_path: str) -> list[dict[str, Any]]:
        """对目录执行许可证+版权扫描，返回文件级结果。

        Returns:
            [{path, licenses: [key...], license_names: [...], copyrights: [...]}]
            失败返回 [] 并登记 warning（调用方决定是否降级提示）。
        """
        cmd = [
            self.scancode_path,
            "--license", "--copyright",
            "--json", "-",
            "--timeout", "60.0",          # 单文件超时（scancode 自带）
            "--processes", "2",
            project_path,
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
        except (OSError, subprocess.SubprocessError) as exc:
            logger.warning("ScanCode 许可证扫描失败: %s", exc)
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
            return []

        # 实测：输出路径带扫描目录名前缀（scancode-fixture/liba/x.py），
        # 归一化为项目相对路径，便于与组件 paths 匹配
        root_name = Path(project_path).name
        # 输出格式 4.1.0 实测：文件条目用 license_detections[].matches[].license_expression
        # （scancode key，如 mit）与 copyrights[].copyright —— 没有虚构的 licenses/value 键。
        # LicenseRef-scancode-* 是非标许可证（GB/T 43848 非标识别的证据本体），如实保留。
        out: list[dict[str, Any]] = []
        for f in doc.get("files") or []:
            if not isinstance(f, dict) or f.get("type") == "directory":
                continue
            path = str(f.get("path") or "")
            if root_name and path.startswith(root_name + "/"):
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
    def enrich_components(components: list[Any], file_results: list[dict[str, Any]]) -> int:
        """用文件级结果回填缺许可证组件（就地修改；返回回填数）。

        匹配策略：组件 paths 中的文件 → 命中文件结果的许可证/版权。
        只回填 license_spdx_id 为空的组件，不覆盖既有结论。
        """
        def _dir_key(p: str) -> str:
            d = str(Path(p).parent).lower()
            # 根目录归一：Path("requirements.txt").parent == "."，与 scancode 的 "" 不一致
            return "" if d in (".", "") else d

        by_dir: dict[str, list[dict[str, Any]]] = {}
        for fr in file_results:
            by_dir.setdefault(_dir_key(fr["path"]), []).append(fr)

        enriched = 0
        for ec in components or []:
            comp = getattr(ec, "component", None)
            if comp is None or getattr(comp, "license_spdx_id", ""):
                continue
            hits: list[dict[str, Any]] = []
            for p in getattr(comp, "paths", []) or []:
                hits.extend(by_dir.get(_dir_key(p), []))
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
            comp.raw_metadata = meta
            enriched += 1
        return enriched
