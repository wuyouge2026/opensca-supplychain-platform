"""许可证数据端点（SPDX 清单）。

**为什么要有这个端点**：许可证策略（`license_policy`）里配置的是 **SPDX ID**，
用户手敲 ID 时很容易写错（`Apache-2.0` 写成 `Apache2`、`GPL-3.0-only` 写成 `GPL-3.0`）。
写错的规则**不会报错**，只会静默落进兜底档——而兜底是"需审查"，看起来像"谨慎"，
实际是配置根本没生效。所以要把官方清单暴露出来做候选与校验。

数据源：`rules/spdx-license-list.json`（SPDX 官方清单离线快照，来源与版本见文件头；
分发与更新走 libpack，见 `docs/offline-deployment-checklist.md §12.5`）。

查找顺序（为什么要有回落）：优先规则目录（libpack 的 `platform/` 或 `OPENSCA_RULES_DIR`），
其次包内 `rules/`。**包内回落必须保留** —— `rules_dir()` 优先看 `OPENSCA_RULES_DIR`，
现场若只配了该变量而目录内无本文件，硬切会让端点从"可用"倒退成"未就绪"。
"""

from __future__ import annotations

import json
import logging
from pathlib import Path
from typing import Any

from fastapi import APIRouter, Depends, Query

from opensca_scanner.service.auth import is_auth_required, require_auth

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/license", tags=["许可证"])

# 显式覆盖（测试/特殊部署用）；为空时按 _resolve_spdx_list_path() 解析
_SPDX_LIST_PATH: Path | None = None
_CACHE: dict[str, Any] = {}


def _resolve_spdx_list_path() -> Path:
    """解析 SPDX 清单路径：规则目录优先，回落包内 ``rules/``。"""
    if _SPDX_LIST_PATH is not None:
        return _SPDX_LIST_PATH
    packaged = Path(__file__).resolve().parents[1] / "rules" / "spdx-license-list.json"
    from opensca_scanner.core.runtime_mode import rules_dir

    candidate = Path(rules_dir()) / "spdx-license-list.json"
    return candidate if candidate.exists() else packaged


def _load_list() -> dict[str, Any] | None:
    """按 mtime 缓存加载（libpack 可能原子替换该文件）。

    文件缺失返回 None —— 调用方必须据此返回明确的"清单未就绪"，而不是空列表
    （空列表会被前端读成"没有任何合法许可证"）。
    """
    path = _resolve_spdx_list_path()
    try:
        mtime = path.stat().st_mtime
    except OSError:
        return None
    if _CACHE.get("key") != (str(path), mtime):
        try:
            _CACHE["data"] = json.loads(path.read_text(encoding="utf-8"))
        except (json.JSONDecodeError, OSError) as exc:
            logger.warning("SPDX 清单读取失败: %s", exc)
            _CACHE["data"] = None
        _CACHE["key"] = (str(path), mtime)
    return _CACHE.get("data")


@router.get("/spdx-ids")
def spdx_ids(
    query: str = Query("", description="按 ID/名称模糊过滤（大小写不敏感）"),
    include_deprecated: bool = Query(True, description="是否包含 SPDX 已废弃的 ID（如 GPL-3.0）"),
    limit: int = Query(0, ge=0, le=2000, description="最多返回条数，0 表示不限制"),
    user: dict[str, Any] | None = Depends(require_auth if is_auth_required() else lambda: None),
) -> dict[str, Any]:
    """返回 SPDX 许可证 ID 清单（供策略配置做候选与拼写校验）。"""
    payload = _load_list()
    if payload is None:
        return {
            "available": False,
            "notice": "SPDX 许可证清单未就绪（规则目录与包内 rules/spdx-license-list.json 均缺失或损坏）："
            "请从 libpack 安装或重新生成，不要据此判定许可证 ID 合法性",
            "licenses": [],
        }

    licenses = payload.get("licenses") or []
    if not include_deprecated:
        licenses = [item for item in licenses if not item.get("deprecated")]
    if query.strip():
        needle = query.strip().lower()
        licenses = [
            item
            for item in licenses
            if needle in str(item.get("id", "")).lower() or needle in str(item.get("name", "")).lower()
        ]
    if limit:
        licenses = licenses[:limit]

    return {
        "available": True,
        "licenseListVersion": payload.get("licenseListVersion", ""),
        "generatedFrom": payload.get("generatedFrom", ""),
        "total": len(payload.get("licenses") or []),
        "count": len(licenses),
        "licenses": [
            {"id": item.get("id", ""), "name": item.get("name", ""), "deprecated": bool(item.get("deprecated"))}
            for item in licenses
        ],
    }
