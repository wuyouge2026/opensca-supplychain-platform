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
from datetime import datetime
from pathlib import Path
from typing import Any

from fastapi import APIRouter, Depends, HTTPException
from pydantic import ValidationError

from opensca_scanner.core.models import (
    Component,
    DimensionScores,
    EnhancedComponent,
    Finding,
    Report,
    Vulnerability,
)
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


def _looks_like_renderer_report(raw: dict[str, Any]) -> bool:
    """判断是否为 JSONRenderer 形态（report.json：schemaVersion/summary/components/findings）。

    注意与内部模型形态区分：内部形态有 enhanced_components / all_findings。
    """
    if "enhanced_components" in raw or "all_findings" in raw:
        return False
    return any(k in raw for k in ("schemaVersion", "components", "findings", "summary"))


def _finding_from_renderer(raw: dict[str, Any]) -> Finding:
    """把 JSONRenderer 的 finding 字典转为 Finding 模型（去掉 schemaVersion）。"""
    data = {k: v for k, v in raw.items() if k != "schemaVersion"}
    data.setdefault("rule_id", "")
    data.setdefault("rule_name", "")
    data.setdefault("category", "")
    data.setdefault("severity", "medium")
    data.setdefault("description", "")
    if data.get("extra_data") is None:
        data["extra_data"] = {}
    return Finding(**data)


def _report_from_renderer_dict(raw: dict[str, Any]) -> Report:
    """把 JSONRenderer 形态的 report.json 还原为内部 Report 模型。

    背景（2026-12-21 修复）：Spring 标准报告生成（ReportGenerationService）会把对象存储中的
    report.json（JSONRenderer 形态：components/findings/summary）作为 ``report`` 直接传给本端点；
    而 ``Report(**raw)`` 只认内部模型字段（enhanced_components/all_findings），结果是
    components/findings 全部被忽略，渲染出空白报告。这里做一次形态转换。
    """
    engine = raw.get("engine") if isinstance(raw.get("engine"), dict) else {}
    summary = raw.get("summary") if isinstance(raw.get("summary"), dict) else {}
    dims = raw.get("dimension_scores")
    if not isinstance(dims, dict):
        dims = summary.get("dimension_scores") if isinstance(summary.get("dimension_scores"), dict) else {}

    components: list[EnhancedComponent] = []
    for item in raw.get("components") or []:
        if not isinstance(item, dict):
            continue
        component = Component(
            name=str(item.get("name") or ""),
            vendor=str(item.get("vendor") or ""),
            version=str(item.get("version") or ""),
            language=str(item.get("language") or ""),
            paths=list(item.get("paths") or []),
            purl=str(item.get("purl") or ""),
            license_name=str(item.get("license_name") or ""),
            license_spdx_id=str(item.get("license_spdx_id") or ""),
        )
        vulnerabilities = [
            Vulnerability(**v)
            for v in (item.get("matched_vulnerabilities") or [])
            if isinstance(v, dict)
        ]
        component_findings = [
            _finding_from_renderer(f)
            for f in (item.get("findings") or [])
            if isinstance(f, dict)
        ]
        suggested_fix = item.get("suggested_fix")
        components.append(
            EnhancedComponent(
                component=component,
                matched_vulnerabilities=vulnerabilities,
                findings=component_findings,
                risk_score=float(item.get("risk_score") or 0.0),
                risk_level=str(item.get("risk_level") or "unknown"),
                suggested_fix=suggested_fix if isinstance(suggested_fix, dict) else {},
            )
        )

    all_findings = [
        _finding_from_renderer(f)
        for f in (raw.get("findings") or [])
        if isinstance(f, dict)
    ]
    sbom_entries = [dict(s) for s in (raw.get("sbom") or []) if isinstance(s, dict)]
    dimension_scores = DimensionScores(
        **{
            k: float(dims.get(k, 0.0) or 0.0)
            for k in (
                "vulnerability_density",
                "exploit_difficulty",
                "malicious_risk",
                "license_risk",
                "source_risk",
                "version_policy",
                "deprecated",
            )
        }
    )
    return Report(
        project_name=str(raw.get("project_name") or "project"),
        scan_time=raw.get("scan_time") or datetime.now(),
        engine_version=str(engine.get("version") or "1.0.0"),
        total_components=int(summary.get("total_components", len(components)) or 0),
        vulnerable_components=int(summary.get("vulnerable_components", 0) or 0),
        overall_score=float(summary.get("overall_score", 0.0) or 0.0),
        overall_level=str(summary.get("overall_level") or "unknown"),
        dimension_scores=dimension_scores,
        enhanced_components=components,
        all_findings=all_findings,
        sbom_entries=sbom_entries,
        tool_name=str(engine.get("name") or "OpenSCA Scanner"),
        tool_version=str(engine.get("version") or "1.0.0"),
        detector_status=raw.get("detector_status") if isinstance(raw.get("detector_status"), dict) else {},
    )


def _parse_report(payload: dict[str, Any]) -> Report:
    """把 ``report.json`` 内容还原为 ``Report`` 模型；缺失或形状不对给 400。

    同时兼容两种形态：
    - 内部模型形态（enhanced_components/all_findings，Go 扫描器渲染时使用）；
    - JSONRenderer 形态（report.json：schemaVersion/summary/components/findings，
      Spring ReportGenerationService 标准报告再生成使用）。
    """
    raw_report = payload.get("report")
    if raw_report is None:
        raise HTTPException(status_code=400, detail="缺少 report（完整 Report 模型）")
    if not isinstance(raw_report, dict):
        raise HTTPException(status_code=400, detail="report 必须是对象（Report 模型）")
    try:
        if _looks_like_renderer_report(raw_report):
            return _report_from_renderer_dict(raw_report)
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


def _render_format(report: Report, fmt: str, target: Path, report_template: str = "default") -> bytes:
    """按格式调用既有渲染器；不在这里新写任何渲染逻辑。"""
    template_name = "evaluation/index.html" if report_template == "evaluation" else "report.html"
    if fmt == "html":
        renderer = HTMLRenderer(template_name=template_name)
        renderer.render(report, str(target))
        html = target.read_text(encoding="utf-8")
        target.write_text(_inline_assets(html, Path(renderer.template_dir)), encoding="utf-8")
    elif fmt == "json":
        JSONRenderer().render(report, str(target))
    elif fmt == "pdf":
        renderer = PDFRenderer(HTMLRenderer(template_name=template_name))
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
    report_template = str(payload.get("report_template") or "default").strip().lower()
    if report_template not in ("default", "evaluation"):
        raise HTTPException(status_code=400, detail="report_template 仅支持 default 或 evaluation")
    report = _parse_report(payload)

    files: list[dict[str, str]] = []
    failures: list[dict[str, str]] = []

    with tempfile.TemporaryDirectory() as folder:
        for fmt in formats:
            extension = FORMAT_EXTENSIONS[fmt]
            filename = f"report.{extension}"
            target = Path(folder) / filename
            try:
                content = _render_format(report, fmt, target, report_template)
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
