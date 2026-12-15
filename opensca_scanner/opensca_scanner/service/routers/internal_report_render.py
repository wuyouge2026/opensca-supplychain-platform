"""标准报告（按项目最近一次扫描的 ``report.json``）渲染内部端点。

为什么放在扫描服务：``Report`` 模型与 HTML/JSON/PDF 渲染口径都在 ``core/``（CON-1），
Java 侧只负责取 ``report.json``、调用本端点、落对象存储与登记，不重写渲染逻辑。

负载契约（spring ``ReportGenerationService`` 依赖本 docstring）::

    {
      "report": { /* 完整 Report 模型 dict，即 report.json 的内容 */ },
      "formats": ["html", "json"]      # 至少一种；可用值 html / json / pdf
    }

响应 200::

    {
      "files": [
        {"format": "html", "filename": "report.html", "contentBase64": "..."},
        {"format": "json", "filename": "report.json", "contentBase64": "..."}
      ],
      "failures": [
        {"format": "pdf", "reason": "当前环境未安装 Playwright，无法生成 PDF"}
      ]
    }

校验：
- ``formats`` 缺失/为空 → 400
- 未知 format → 400 并列出可用格式
- ``report`` 缺失或无法还原为 ``Report`` → 400
- 单个格式渲染失败（含 PDF 缺 Playwright）只进 ``failures``，不影响其它格式，
  也不返回 500。
"""

from __future__ import annotations

import base64
import logging
import re
import tempfile
from pathlib import Path
from typing import Any

from fastapi import APIRouter, Depends, HTTPException
from pydantic import ValidationError

from opensca_scanner.core.models import Report
from opensca_scanner.core.report.html_renderer import HTMLRenderer
from opensca_scanner.core.report.json_renderer import JSONRenderer
from opensca_scanner.core.report.pdf_renderer import PDFRenderer
from opensca_scanner.service.auth import require_internal_token

logger = logging.getLogger(__name__)

# 可用格式与扩展名的单一来源（校验文案、文件名都从这里取，避免多处漂移）。
VALID_FORMATS: tuple[str, ...] = ("html", "json", "pdf")
FORMAT_EXTENSIONS: dict[str, str] = {"html": "html", "json": "json", "pdf": "pdf"}
PDF_UNAVAILABLE_REASON = "当前环境未安装 Playwright，无法生成 PDF"

router = APIRouter(
    prefix="/internal/reports",
    tags=["internal-standard-report"],
    # 内部接口统一要求服务间凭据（fail-closed），与 internal_composite/internal_customer 一致
    dependencies=[Depends(require_internal_token)],
)


def _parse_formats(raw: Any) -> list[str]:
    """校验并规整 ``formats``：空数组/非数组、未知格式都转 400（不静默丢弃）。"""
    if not isinstance(raw, list) or not raw:
        raise HTTPException(
            status_code=400,
            detail="formats 不能为空，至少提供一种格式；可用格式: " + "、".join(VALID_FORMATS),
        )
    formats: list[str] = []
    for item in raw:
        if not isinstance(item, str):
            raise HTTPException(
                status_code=400,
                detail=f"不支持的报告格式: {item!r}；可用格式: " + "、".join(VALID_FORMATS),
            )
        fmt = item.strip().lower()
        if fmt not in VALID_FORMATS:
            raise HTTPException(
                status_code=400,
                detail=f"不支持的报告格式: {item}；可用格式: " + "、".join(VALID_FORMATS),
            )
        if fmt not in formats:  # 去重但保留调用方顺序
            formats.append(fmt)
    return formats


def _parse_report(payload: dict[str, Any]) -> Report:
    """把 ``report.json`` 内容还原为 ``Report`` 模型；缺失或形状不对给 400。"""
    raw_report = payload.get("report")
    if raw_report is None:
        raise HTTPException(status_code=400, detail="缺少 report（完整 Report 模型）")
    if not isinstance(raw_report, dict):
        raise HTTPException(status_code=400, detail="report 必须是对象（Report 模型）")
    try:
        return Report(**raw_report)
    except (ValidationError, TypeError, ValueError) as exc:
        raise HTTPException(
            status_code=400, detail=f"report 无法还原为 Report 模型：{exc}"
        ) from exc


_ASSET_LINK_RE = re.compile(r'<link[^>]+href="assets/([^"]+)"[^>]*>')
_ASSET_SCRIPT_RE = re.compile(r'<script[^>]+src="assets/([^"]+)"[^>]*></script>')


def _inline_assets(html: str, template_dir: Path) -> str:
    """把模板引用的本地 ``assets/`` 资源内联进 HTML，返回自包含单文件。

    为什么要它：``HTMLRenderer`` 生成的 HTML 通过相对路径引用
    ``assets/tailwind.min.css`` / ``assets/echarts.min.js``（扫描流程会把 assets/ 目录
    一起交付）。但标准报告通过 HTTP 单文件下载（``/api/reports/{id}/download`` 只返回
    一个对象），拿到的 HTML 找不到同目录 assets/，样式与图表全部丢失。这里把引用替换成
    内联 ``<style>`` / ``<script>``，保证下载单个文件即可离线打开。

    找不到资源文件时保留原引用（不让整次渲染失败），由日志提示。
    """
    assets_dir = template_dir / "assets"

    def _read(name: str) -> str | None:
        try:
            return (assets_dir / name).read_text(encoding="utf-8")
        except OSError:
            logger.warning("报告资源文件缺失，保持外链: %s", name)
            return None

    def _link(match: re.Match[str]) -> str:
        name = match.group(1)
        if not name.endswith(".css"):
            return match.group(0)
        content = _read(name)
        if content is None:
            return match.group(0)
        return f"<style>\n{content}\n</style>"

    def _script(match: re.Match[str]) -> str:
        name = match.group(1)
        if not name.endswith(".js"):
            return match.group(0)
        content = _read(name)
        if content is None:
            return match.group(0)
        return f"<script>\n{content}\n</script>"

    html = _ASSET_LINK_RE.sub(_link, html)
    return _ASSET_SCRIPT_RE.sub(_script, html)


def _render_format(report: Report, fmt: str, target: Path) -> bytes:
    """按格式调用既有渲染器；不在这里新写任何渲染逻辑。"""
    if fmt == "html":
        renderer = HTMLRenderer()
        renderer.render(report, str(target))
        html = target.read_text(encoding="utf-8")
        target.write_text(_inline_assets(html, Path(renderer.template_dir)), encoding="utf-8")
    elif fmt == "json":
        JSONRenderer().render(report, str(target))
    elif fmt == "pdf":
        renderer = PDFRenderer(HTMLRenderer())
        if not getattr(renderer, "_available", False):
            raise RuntimeError(PDF_UNAVAILABLE_REASON)
        renderer.render(report, str(target))
    else:  # pragma: no cover - _parse_formats 已拦截
        raise ValueError(f"不支持的报告格式: {fmt}")
    return target.read_bytes()


def render_standard_report(payload: dict[str, Any]) -> dict[str, Any]:
    """按给定 ``Report`` dict 渲染标准报告文件（base64 返回）。

    Args:
        payload: ``{"report": {...}, "formats": ["html", ...]}``，见模块 docstring。

    Returns:
        ``{"files": [{format, filename, contentBase64}], "failures": [{format, reason}]}``

    Raises:
        HTTPException: 400（负载非法、formats 为空/含未知格式、report 缺失/无法解析）。
            单个格式的渲染失败只进入 ``failures``，不抛 500。
    """
    if not isinstance(payload, dict):
        raise HTTPException(status_code=400, detail="负载必须是 JSON 对象")

    formats = _parse_formats(payload.get("formats"))
    report = _parse_report(payload)

    files: list[dict[str, str]] = []
    failures: list[dict[str, str]] = []

    with tempfile.TemporaryDirectory() as folder:
        for fmt in formats:
            extension = FORMAT_EXTENSIONS[fmt]
            filename = f"report.{extension}"
            target = Path(folder) / filename
            try:
                content = _render_format(report, fmt, target)
            except RuntimeError as exc:
                # PDF 缺 Playwright 是可预期降级：给可读原因，不 500、不影响其它格式
                reason = str(exc) if str(exc) == PDF_UNAVAILABLE_REASON else (
                    f"{fmt.upper()} 渲染失败：{exc}"
                )
                logger.warning("标准报告格式 %s 渲染失败: %s", fmt, reason)
                failures.append({"format": fmt, "reason": reason})
                continue
            except Exception as exc:  # noqa: BLE001 - 单个格式失败按 failures 返回
                reason = f"{fmt.upper()} 渲染失败：{exc}"
                logger.warning("标准报告格式 %s 渲染失败: %s", fmt, exc)
                failures.append({"format": fmt, "reason": reason})
                continue
            files.append(
                {
                    "format": fmt,
                    "filename": filename,
                    "contentBase64": base64.b64encode(content).decode("ascii"),
                }
            )

    logger.info(
        "标准报告渲染完成：project=%s，成功 %d 个格式，失败 %d 个格式",
        report.project_name,
        len(files),
        len(failures),
    )
    return {"files": files, "failures": failures}


router.post("/render")(render_standard_report)
