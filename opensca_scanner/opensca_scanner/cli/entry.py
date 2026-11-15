"""CLI 入口点。

使用 typer 框架提供命令行接口。
"""

import json
import sys

import typer
from rich.console import Console
from rich.table import Table

# 集中化日志配置（模块加载时自动生效）
from opensca_scanner import __version__, setup_logging
from opensca_scanner.cli.scan_engine import ScanEngine
from opensca_scanner.core.report.json_renderer import JSONRenderer

setup_logging()

app = typer.Typer(
    name="opensca-scanner",
    help="OpenSCA 供应链安全评估引擎",
    add_completion=False,
)
console = Console()


@app.command()
def scan(
    project_path: str = typer.Argument(
        ..., help="待扫描的项目路径或依赖文件路径"
    ),
    output_formats: str = typer.Option(
        "html,json",
        "--format",
        "-f",
        help="输出格式，逗号分隔（支持 html, json）",
    ),
    output_dir: str = typer.Option(
        "./output",
        "--output-dir",
        "-o",
        help="报告输出目录",
    ),
    config_path: str = typer.Option(
        "",
        "--config",
        "-c",
        help="配置文件路径（可选）",
    ),
    db_demo_path: str = typer.Option(
        "",
        "--demo",
        help="demo 数据路径（用于 mock 模式）",
    ),
    json_stdout: bool = typer.Option(
        False,
        "--json-stdout",
        help="输出 JSON 报告到 stdout（管道友好，需同时指定 --format json）",
    ),
    enable_cn_vuln: bool = typer.Option(
        True,
        "--cn-vuln/--no-cn-vuln",
        help="启用 CN 漏洞检测",
    ),
    enable_malicious: bool = typer.Option(
        True,
        "--malicious/--no-malicious",
        help="启用恶意包检测",
    ),
    enable_source_risk: bool = typer.Option(
        True,
        "--source-risk/--no-source-risk",
        help="启用来源风险检测",
    ),
    enable_version_policy: bool = typer.Option(
        True,
        "--version-policy/--no-version-policy",
        help="启用版本策略检测",
    ),
    enable_license_check: bool = typer.Option(
        True,
        "--license-check/--no-license-check",
        help="启用许可证检测",
    ),
    trivy_path: str = typer.Option(
        "",
        "--trivy-path",
        help="Trivy CLI 路径（如 /usr/local/bin/trivy），留空则不启用",
    ),
    trivy_scan_type: str = typer.Option(
        "fs",
        "--trivy-scan-type",
        help="Trivy 扫描模式：fs=文件系统扫描, image=Docker 镜像扫描",
    ),
    semgrep_path: str = typer.Option(
        "",
        "--semgrep-path",
        help="Semgrep CLI 路径（如 /usr/local/bin/semgrep），留空则不启用",
    ),
    semgrep_config: str = typer.Option(
        "auto",
        "--semgrep-config",
        help="Semgrep 规则配置（auto=内置规则，或规则目录/文件路径）",
    ),
    depreach_path: str = typer.Option(
        "",
        "--depreach-path",
        help="DepReach 源码目录路径（含 depreach.py），留空则不启用",
    ),
    osvscanner_path: str = typer.Option(
        "",
        "--osvscanner-path",
        help="OSV-Scanner CLI 路径（如 /usr/local/bin/osv-scanner），留空则不启用",
    ),
    jelly_path: str = typer.Option(
        "",
        "--jelly-path",
        help="Jelly CLI 路径（如 /usr/local/bin/jelly），留空则不启用",
    ),
    jelly_vulns_path: str = typer.Option(
        "",
        "--jelly-vulns",
        help="Jelly 漏洞模式 JSON 文件路径（需与 --jelly-path 同时设置）",
    ),
    custom_rules_path: str = typer.Option(
        "",
        "--custom-rules",
        help="自定义规则目录路径（可选），目录中的 .yaml/.yml/.json 文件将被加载为自定义规则",
    ),
    enable_ai: bool = typer.Option(
        False,
        "--ai/--no-ai",
        help="启用 AI 分析功能（需配置 NLP 模型）",
    ),
    ai_model_path: str = typer.Option(
        "",
        "--ai-model-path",
        help="NLP 模型路径（如 D:\\path\\to\\chinese-roberta-wwm-ext）",
    ),
    ai_threshold: float = typer.Option(
        0.8,
        "--ai-threshold",
        help="AI 分析阈值（0.0-1.0），越高越严格",
    ),
    enable_llm: bool = typer.Option(
        False,
        "--enable-llm",
        help="启用 LLM 辅助版本范围抽取（需配置 API key）",
    ),
    llm_api_key: str = typer.Option(
        "",
        "--llm-api-key",
        help="LLM API Key（如 DeepSeek API key）",
    ),
    llm_endpoint: str = typer.Option(
        "https://api.deepseek.com/v1/chat/completions",
        "--llm-endpoint",
        help="LLM API 端点",
    ),
    cli_path: str = typer.Option(
        "",
        "--cli-path",
        help="OpenSCA CLI 二进制路径（提供后将使用真实 CLI 扫描，否则使用 mock 模式）",
    ),
    cn_vuln_db: str = typer.Option(
        "",
        "--cn-vuln-db",
        help="国内漏洞库 SQLite 数据库路径（优先于 JSON 文件）",
    ),
    report_template: str = typer.Option(
        "default",
        "--report-template",
        help="报告模板：default=通用模板, evaluation=评估服务专用模板",
    ),
    anonymize_paths: bool = typer.Option(
        False,
        "--anonymize-paths",
        help="脱敏处理：将绝对路径替换为相对路径",
    ),
    audit_log: str = typer.Option(
        "",
        "--audit-log",
        help="审计日志输出路径（如 ./audit/scan.log），留空则不记录",
    ),
    sbom_sign_key: str = typer.Option(
        "",
        "--sbom-sign-key",
        help="SBOM 签名私钥路径（PEM 格式），签入 CycloneDX 的 signature 字段",
    ),
    dedup_strategy: str = typer.Option(
        "standard",
        "--dedup-strategy",
        help="去重策略：standard=后胜出+信息合并, aggressive=保留更高CVSS分, minimal=仅CVE去重",
    ),
    enable_summary: bool = typer.Option(
        False,
        "--enable-summary/--no-summary",
        help="启用风险摘要生成（含执行摘要和TOP N推荐）",
    ),
    enable_compliance: bool = typer.Option(
        False,
        "--enable-compliance/--no-compliance",
        help="启用等保 2.0 合规检查",
    ),
    enable_container_check: bool = typer.Option(
        False,
        "--enable-container-check/--no-container-check",
        help="启用容器镜像配置合规检测（Dockerfile 最佳实践检查）",
    ),
    dast_url: str = typer.Option(
        "",
        "--dast-url",
        help="DAST 动态测试目标 URL（如 http://localhost:8080），需配合 --dast-path",
    ),
    dast_path: str = typer.Option(
        "",
        "--dast-path",
        help="DAST 工具路径（如 /usr/local/bin/nuclei），留空则不启用",
    ),
    enable_lifecycle_check: bool = typer.Option(
        False,
        "--enable-lifecycle-check/--no-lifecycle-check",
        help="启用组件生命周期检测（EOL/停服/过旧组件检查）",
    ),
    enable_code_clone: bool = typer.Option(
        False,
        "--enable-code-clone/--no-code-clone",
        help="启用代码片段克隆检测（基于 scancode-toolkit / MinHash）",
    ),
    fingerprint_db_path: str = typer.Option(
        "",
        "--fingerprint-db",
        help="已知开源组件 MinHash 指纹库路径（JSON 格式）",
    ),
    enable_cicd_check: bool = typer.Option(
        False,
        "--enable-cicd-check/--no-cicd-check",
        help="启用 CI/CD 工作流安全检测（zizmor；需本机有 zizmor 二进制，缺失则跳过）",
    ),
    zizmor_path: str = typer.Option(
        "",
        "--zizmor-path",
        help="zizmor 可执行文件路径；留空则从 PATH 查找",
    ),
    vex_document: str = typer.Option(
        "",
        "--vex-document",
        help="VEX 文档（CycloneDX/OpenVEX 的 JSON 字符串或文件路径）；留空不做 VEX 消费",
    ),
    enable_misconfig_check: bool = typer.Option(
        False,
        "--misconfig-check/--no-misconfig-check",
        help="启用 IaC/镜像配置合规扫描（trivy config，需 --trivy-path；默认关闭）",
    ),
) -> None:
    """扫描项目依赖并生成供应链安全评估报告。"""
    # 解析输出格式
    formats = [
        f.strip().lower()
        for f in output_formats.split(",")
        if f.strip()
    ]

    # 验证去重策略
    valid_strategies = ["standard", "aggressive", "minimal"]
    if dedup_strategy not in valid_strategies:
        console.print(
            f"[red]无效的去重策略 '{dedup_strategy}'，"
            f"可选值: {', '.join(valid_strategies)}[/red]"
        )
        raise typer.Exit(code=1)

    if not json_stdout:
        console.print("[bold]OpenSCA 供应链安全评估[/bold]")
        console.print(f"  项目路径: {project_path}")
        console.print(f"  输出格式: {', '.join(formats)}")
        console.print(f"  输出目录: {output_dir}")
        if cli_path:
            console.print(f"  CLI 路径: {cli_path}")
        console.print()

    # 初始化扫描引擎
    # 如果启用了 AI 但未指定模型路径，使用默认路径
    final_ai_model_path = ai_model_path
    if enable_ai and not ai_model_path:
        import os as os_mod
        default_model_path = os_mod.path.join(
            os_mod.path.dirname(os_mod.path.dirname(__file__)),
            "../models/chinese-roberta-wwm-ext"
        )
        final_ai_model_path = os_mod.path.normpath(default_model_path)

    engine = ScanEngine(
        cli_path=cli_path,
        mock=not bool(cli_path),
        db_demo_path=db_demo_path or "",
        config_path=config_path or "",
        enable_cn_vuln=enable_cn_vuln,
        enable_malicious=enable_malicious,
        enable_source_risk=enable_source_risk,
        enable_version_policy=enable_version_policy,
        enable_license_check=enable_license_check,
        trivy_path=trivy_path,
        trivy_scan_type=trivy_scan_type,
        semgrep_path=semgrep_path,
        semgrep_config=semgrep_config,
        depreach_path=depreach_path,
        osvscanner_path=osvscanner_path,
        jelly_path=jelly_path,
        jelly_vulns_path=jelly_vulns_path,
        custom_rules_path=custom_rules_path,
        enable_ai=enable_ai,
        ai_model_path=final_ai_model_path,
        ai_threshold=ai_threshold,
        enable_llm=enable_llm,
        llm_api_key=llm_api_key,
        llm_endpoint=llm_endpoint,
        cn_vuln_db=cn_vuln_db,
        report_template=report_template,
        anonymize_paths=anonymize_paths,
        audit_log=audit_log,
        sbom_sign_key=sbom_sign_key,
        dedup_strategy=dedup_strategy,
        enable_summary=enable_summary,
        enable_compliance=enable_compliance,
        enable_container_check=enable_container_check,
        dast_url=dast_url,
        dast_path=dast_path,
        enable_lifecycle_check=enable_lifecycle_check,
        enable_code_clone=enable_code_clone,
        fingerprint_db_path=fingerprint_db_path,
        enable_cicd_check=enable_cicd_check,
        zizmor_path=zizmor_path,
        vex_document=vex_document,
        enable_misconfig_check=enable_misconfig_check,
    )

    # 运行扫描
    status_context = console.status("[bold green]正在扫描...") if not json_stdout else _nullcontext()
    with status_context:
        try:
            report = engine.run(project_path, formats, output_dir)
        except Exception as e:
            if not json_stdout:
                console.print(f"[red]扫描失败: {e}[/red]")
            raise typer.Exit(code=1) from e

    # json-stdout 输出纯 JSON 到 stdout
    if json_stdout and "json" in formats:
        renderer = JSONRenderer()
        data = renderer.render_to_dict(report)
        json.dump(data, sys.stdout, ensure_ascii=False, indent=None)
        sys.stdout.write("\n")
        sys.stdout.flush()
    else:
        console.print()
        console.print(
            f"[green]扫描完成：{report.total_components} 个组件，"
            f"{len(report.all_findings)} 个发现[/green]"
        )
        console.print(
            f"[green]综合评分：{report.overall_score:.1f}/100 "
            f"({report.overall_level})[/green]"
        )
        console.print(f"[green]报告已生成：{output_dir}/[/green]")


def _nullcontext():
    """返回一个空的上下文管理器，用于在 json-stdout 模式下替换 console.status。"""
    import contextlib
    return contextlib.nullcontext()


@app.command()
def version() -> None:
    """输出版本信息。"""
    console.print(f"OpenSCA Scanner v{__version__}")


@app.command()
def vulndb_update(
    json_path: str = typer.Argument(
        ..., help="漏洞库 JSON 文件路径"
    ),
    db_path: str = typer.Option(
        "./vulndb.sqlite",
        "--db",
        "-d",
        help="目标 SQLite 数据库路径",
    ),
) -> None:
    """从 JSON 文件增量更新国内漏洞库。"""
    import os as _os_mod
    if not _os_mod.path.isfile(json_path):
        console.print(f"[red]JSON 文件不存在: {json_path}[/red]")
        raise typer.Exit(code=1)

    from opensca_scanner.core.vulndb.updater import VulnDBUpdater

    updater = VulnDBUpdater(db_path)
    count = updater.update_from_json(json_path)
    console.print(f"[green]已更新 {count} 条漏洞记录到 {db_path}[/green]")


@app.command()
def serve(
    host: str = typer.Option(
        "127.0.0.1",
        "--host",
        help="监听地址",
    ),
    port: int = typer.Option(
        8000,
        "--port",
        "-p",
        help="监听端口",
    ),
    reload: bool = typer.Option(
        False,
        "--reload",
        help="热重载模式（开发用）",
    ),
) -> None:
    """启动 FastAPI 服务。"""
    import uvicorn

    console.print("[bold]OpenSCA Scanner API 服务[/bold]")
    console.print(f"  地址: http://{host}:{port}")
    console.print(f"  API文档: http://{host}:{port}/docs")
    console.print()

    uvicorn.run(
        "opensca_scanner.service.fastapi_app:app",
        host=host,
        port=port,
        reload=reload,
    )


@app.command()
def vulndb_build(
    json_path: str = typer.Argument(
        ..., help="漏洞库 JSON 文件或目录路径"
    ),
    db_path: str = typer.Option(
        "./vulndb.sqlite",
        "--db",
        "-d",
        help="输出 SQLite 数据库路径",
    ),
) -> None:
    """从 JSON 漏洞库构建 SQLite 索引。"""
    from pathlib import Path

    from opensca_scanner.core.vulndb.builder import VulnDBBuilder

    builder = VulnDBBuilder(db_path)
    path = Path(json_path)
    if path.is_dir():
        count = builder.build_from_json_dir(json_path)
    else:
        count = builder.build_from_json(json_path)

    console.print(f"[green]成功导入 {count} 条漏洞记录到 {db_path}[/green]")


@app.command()
def scan_multi(
    project_list: str = typer.Argument(
        ..., help="项目列表文件路径（每行一个路径，或 JSON 数组）"
    ),
    output_dir: str = typer.Option(
        "./batch_output",
        "--output-dir",
        "-o",
        help="批量输出目录",
    ),
    output_formats: str = typer.Option(
        "json",
        "--format",
        "-f",
        help="输出格式（逗号分隔）",
    ),
    config_path: str = typer.Option(
        "",
        "--config",
        "-c",
        help="配置文件路径（可选）",
    ),
    db_demo_path: str = typer.Option(
        "",
        "--demo",
        help="demo 数据路径",
    ),
    enable_cn_vuln: bool = typer.Option(
        True,
        "--cn-vuln/--no-cn-vuln",
    ),
    enable_malicious: bool = typer.Option(
        True,
        "--malicious/--no-malicious",
    ),
    enable_source_risk: bool = typer.Option(
        True,
        "--source-risk/--no-source-risk",
    ),
    enable_version_policy: bool = typer.Option(
        True,
        "--version-policy/--no-version-policy",
    ),
    enable_license_check: bool = typer.Option(
        True,
        "--license-check/--no-license-check",
    ),
    enable_ai: bool = typer.Option(
        False,
        "--ai/--no-ai",
        help="启用 AI 分析（需配置 NLP 模型）",
    ),
    ai_model_path: str = typer.Option(
        "",
        "--ai-model-path",
        help="NLP 模型路径",
    ),
    ai_threshold: float = typer.Option(
        0.8,
        "--ai-threshold",
        help="AI 检测阈值",
    ),
    enable_llm: bool = typer.Option(
        False,
        "--enable-llm",
        help="启用 LLM 辅助版本范围抽取",
    ),
    llm_api_key: str = typer.Option(
        "",
        "--llm-api-key",
        help="LLM API Key",
    ),
    llm_endpoint: str = typer.Option(
        "https://api.deepseek.com/v1/chat/completions",
        "--llm-endpoint",
        help="LLM API 端点",
    ),
    custom_rules_path: str = typer.Option(
        "",
        "--custom-rules",
        help="自定义规则目录路径",
    ),
    cli_path: str = typer.Option(
        "",
        "--cli-path",
        help="OpenSCA CLI 二进制路径（提供后将使用真实 CLI 扫描，否则使用 mock 模式）",
    ),
    cn_vuln_db: str = typer.Option(
        "",
        "--cn-vuln-db",
        help="国内漏洞库 SQLite 数据库路径（优先于 JSON 文件）",
    ),
    report_template: str = typer.Option(
        "default",
        "--report-template",
        help="报告模板：default=通用模板, evaluation=评估服务专用模板",
    ),
) -> None:
    """批量扫描多个项目。"""
    from opensca_scanner.service.batch_scanner import BatchScanner

    console.print("[bold]OpenSCA 批量安全扫描[/bold]")
    console.print(f"  项目列表: {project_list}")
    console.print(f"  输出目录: {output_dir}")
    if cli_path:
        console.print(f"  CLI 路径: {cli_path}")
    console.print()

    # 加载项目列表
    try:
        projects = BatchScanner.load_project_list(project_list)
    except (FileNotFoundError, ValueError) as e:
        console.print(f"[red]加载项目列表失败: {e}[/red]")
        raise typer.Exit(code=1) from e

    if not projects:
        console.print("[yellow]项目列表为空[/yellow]")
        raise typer.Exit(code=0)

    formats = [
        f.strip().lower()
        for f in output_formats.split(",")
        if f.strip()
    ]

    console.print(f"  共 [bold]{len(projects)}[/bold] 个项目")
    console.print()

    scanner = BatchScanner(
        cli_path=cli_path,
        mock=not bool(cli_path),
        db_demo_path=db_demo_path or "",
        config_path=config_path or "",
        enable_cn_vuln=enable_cn_vuln,
        enable_malicious=enable_malicious,
        enable_source_risk=enable_source_risk,
        enable_version_policy=enable_version_policy,
        enable_license_check=enable_license_check,
        enable_ai=enable_ai,
        ai_model_path=ai_model_path,
        ai_threshold=ai_threshold,
        enable_llm=enable_llm,
        llm_api_key=llm_api_key,
        llm_endpoint=llm_endpoint,
        custom_rules_path=custom_rules_path,
        cn_vuln_db=cn_vuln_db,
        report_template=report_template,
    )

    with console.status("[bold green]正在批量扫描..."):
        summary = scanner.scan_all(projects, output_dir, formats)

    # 显示结果表格
    table = Table(title="批量扫描结果")
    table.add_column("项目", style="cyan")
    table.add_column("评分", justify="right")
    table.add_column("等级", style="yellow")
    table.add_column("组件数", justify="right")
    table.add_column("状态")

    for proj in summary.get("projects", []):
        if proj["status"] == "success":
            table.add_row(
                proj["project_name"],
                f"{proj['overall_score']:.1f}",
                proj["overall_level"],
                str(proj["total_components"]),
                "[green]✓[/green]",
            )
        else:
            table.add_row(
                proj.get("project_path", ""),
                "-",
                "-",
                "-",
                "[red]✗[/red]",
            )

    console.print(table)
    console.print()
    console.print(f"[green]批量扫描完成！汇总报告: {output_dir}/batch_summary.json[/green]")


if __name__ == "__main__":
    app()
