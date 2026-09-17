"""报告渲染器单元测试。"""

import json
import os
import tempfile
from datetime import datetime
from pathlib import Path

import pytest

from opensca_scanner.core.models import (
    Component,
    DimensionScores,
    EnhancedComponent,
    Finding,
    Report,
)
from opensca_scanner.core.report.html_renderer import HTMLRenderer
from opensca_scanner.core.report.json_renderer import JSONRenderer
from opensca_scanner.core.report.pdf_renderer import PDFRenderer

# 模板目录路径（相对于 tests/）
TEMPLATE_DIR = str(
    Path(__file__).parent.parent / "opensca_scanner" / "templates"
)


@pytest.fixture
def sample_report() -> Report:
    """返回一个示例 Report 对象（新评分模型：越高越危险）。"""
    comp1 = Component(
        name="lib-a",
        vendor="org.example",
        version="1.0.0",
        language="java",
        license_spdx_id="MIT",
        purl="pkg:maven/org.example/lib-a@1.0.0",
        paths=["/project/pom.xml"],
    )
    comp2 = Component(
        name="lib-b",
        vendor="com.bad",
        version="2.0.0",
        language="python",
        license_spdx_id="SSPL-1.0",
        purl="pkg:pypi/lib-b@2.0.0",
        paths=["/project/requirements.txt"],
    )

    finding1 = Finding(
        rule_id="malicious.confirmed",
        rule_name="恶意包检测",
        category="malicious",
        severity="critical",
        description="检测到恶意包 lib-b",
        recommendation="请移除该组件",
        component_name="lib-b",
        component_version="2.0.0",
        extra_data={
            "blacklist_name": "lib-b",
            "match_type": "exact",
            "base_score": 95,
        },
    )
    finding2 = Finding(
        rule_id="version.unpinned",
        rule_name="版本策略检测",
        category="version_policy",
        severity="medium",
        description="组件 lib-a 使用了非固定版本 '1.*'",
        recommendation="建议锁定具体版本",
        component_name="lib-a",
        component_version="1.*",
        extra_data={"policy_type": "unpinned", "version": "1.*", "base_score": 42},
    )

    ec1 = EnhancedComponent(
        component=comp1,
        matched_vulnerabilities=[],
        findings=[finding2],
        risk_score=42.0,
        risk_level="Medium",
    )
    ec2 = EnhancedComponent(
        component=comp2,
        matched_vulnerabilities=[],
        findings=[finding1],
        risk_score=95.0,
        risk_level="Critical",
    )

    ds = DimensionScores(
        vulnerability_density=0.0,
        exploit_difficulty=0.0,
        malicious_risk=95.0,
        license_risk=0.0,
        source_risk=0.0,
        version_policy=42.0,
    )

    return Report(
        project_name="test-project",
        scan_time=datetime(2025, 6, 12, 10, 30, 0),
        engine_version="1.0.0",
        total_components=2,
        vulnerable_components=1,
        overall_score=72.5,
        overall_level="Medium",
        dimension_scores=ds,
        enhanced_components=[ec1, ec2],
        all_findings=[finding1, finding2],
        sbom_entries=[
            {
                "name": "lib-a",
                "vendor": "org.example",
                "version": "1.0.0",
                "license_spdx_id": "MIT",
                "purl": "pkg:maven/org.example/lib-a@1.0.0",
                "path": "/project/pom.xml",
            },
            {
                "name": "lib-b",
                "vendor": "com.bad",
                "version": "2.0.0",
                "license_spdx_id": "SSPL-1.0",
                "purl": "pkg:pypi/lib-b@2.0.0",
                "path": "/project/requirements.txt",
            },
        ],
        tool_name="OpenSCA Scanner",
        tool_version="1.0.0",
    )


@pytest.fixture
def empty_report() -> Report:
    """返回空的 Report 对象。"""
    return Report(
        project_name="empty-project",
        scan_time=datetime(2025, 1, 1),
        total_components=0,
        vulnerable_components=0,
        overall_score=0.0,
        overall_level="None",
        enhanced_components=[],
        all_findings=[],
        sbom_entries=[],
    )


class TestJSONRenderer:
    """JSON 渲染器测试。"""

    @pytest.fixture
    def json_renderer(self) -> JSONRenderer:
        return JSONRenderer()

    def test_json_render_output(
        self, json_renderer: JSONRenderer, sample_report: Report
    ):
        """测试 JSON 文件生成。"""
        with tempfile.NamedTemporaryFile(
            suffix=".json", delete=False, mode="w"
        ) as f:
            output_path = f.name

        try:
            result = json_renderer.render(sample_report, output_path)
            # 渲染器返回 realpath（长路径），f.name 可能是 8.3 短路径：按 realpath 归一
            assert os.path.realpath(result) == os.path.realpath(output_path)
            assert Path(output_path).exists()

            with open(output_path, encoding="utf-8") as f:
                data = json.load(f)

            assert data["project_name"] == "test-project"
            assert data["summary"]["total_components"] == 2
            assert data["summary"]["total_findings"] == 2
            assert data["summary"]["overall_score"] == 72.5
        finally:
            if Path(output_path).exists():
                os.unlink(output_path)

    def test_json_structure(
        self, json_renderer: JSONRenderer, sample_report: Report
    ):
        """测试 JSON 结构完整性。"""
        data = json_renderer.render_to_dict(sample_report)

        # 顶层字段
        assert "project_name" in data
        assert "scan_time" in data
        assert "engine" in data
        assert "summary" in data
        assert "dimension_scores" in data
        assert "risk_level_distribution" in data
        assert "findings" in data
        assert "components" in data
        assert "sbom" in data

        # 引擎信息
        assert data["engine"]["version"] == "1.0.0"
        assert data["engine"]["name"] == "OpenSCA Scanner"

        # 维度评分
        ds = data["dimension_scores"]
        assert "malicious_risk" in ds
        assert ds["malicious_risk"] == 95.0

        # 发现列表
        assert len(data["findings"]) == 2
        assert data["findings"][0]["severity"] == "critical"
        assert data["findings"][0]["category"] == "malicious"

        # 组件列表
        assert len(data["components"]) == 2
        assert data["components"][0]["name"] == "lib-a"
        assert data["components"][0]["risk_score"] == 42.0

        # SBOM
        assert len(data["sbom"]) == 2

        # 风险分布
        assert "critical" in data["risk_level_distribution"]

    def test_json_empty_report(
        self, json_renderer: JSONRenderer, empty_report: Report
    ):
        """测试空报告。"""
        data = json_renderer.render_to_dict(empty_report)
        assert data["project_name"] == "empty-project"
        assert data["summary"]["total_components"] == 0
        assert data["summary"]["overall_score"] == 0.0
        assert data["summary"]["overall_level"] == "None"
        assert len(data["findings"]) == 0
        assert len(data["components"]) == 0

    def test_json_report_can_be_serialized(
        self, json_renderer: JSONRenderer, sample_report: Report
    ):
        """测试 JSON 报告可以被序列化。"""
        data = json_renderer.render_to_dict(sample_report)
        json_str = json.dumps(data, ensure_ascii=False)
        assert len(json_str) > 0
        reloaded = json.loads(json_str)
        assert reloaded["project_name"] == "test-project"


class TestHTMLRenderer:
    """HTML 渲染器测试。"""

    @pytest.fixture
    def html_renderer(self) -> HTMLRenderer:
        """使用默认模板路径初始化渲染器。"""
        return HTMLRenderer()

    def test_html_render_output(
        self, html_renderer: HTMLRenderer, sample_report: Report
    ):
        """测试 HTML 文件生成。"""
        with tempfile.NamedTemporaryFile(
            suffix=".html", delete=False, mode="w"
        ) as f:
            output_path = f.name

        try:
            result = html_renderer.render(sample_report, output_path)
            # 渲染器返回 realpath（长路径），f.name 可能是 8.3 短路径：按 realpath 归一
            assert os.path.realpath(result) == os.path.realpath(output_path)
            assert Path(output_path).exists()
            assert Path(output_path).stat().st_size > 0
        finally:
            if Path(output_path).exists():
                os.unlink(output_path)

    def test_html_contains_sections(
        self, html_renderer: HTMLRenderer, sample_report: Report
    ):
        """测试 HTML 包含关键内容。"""
        with tempfile.NamedTemporaryFile(
            suffix=".html", delete=False, mode="w"
        ) as f:
            output_path = f.name

        try:
            html_renderer.render(sample_report, output_path)
            with open(output_path, encoding="utf-8") as f:
                content = f.read()

            # 包含关键页面元素
            assert "test-project" in content
            assert "OpenSCA" in content
            assert "72.5" in content
            # 包含 ECharts
            assert "echarts" in content
            # 包含 TailwindCSS
            # 报告已离线化（审计 P2-8）：应引用本地 tailwind 产物，且不得再外联 CDN
            assert "tailwind.min.css" in content or "tailwindcss" in content
            assert "cdn.tailwindcss.com" not in content
            # 包含综合评估结论标题
            assert "综合评估结论" in content
            # 包含六维风险雷达图标题
            assert "六维风险雷达图" in content
            # 包含组件风险清单标题
            assert "组件风险清单" in content
            # 包含修复建议标题
            assert "修复建议" in content
            # 包含 SBOM 清单标题
            assert "SBOM 清单" in content
            # 包含许可证分析标题
            assert "许可证分析" in content
        finally:
            if Path(output_path).exists():
                os.unlink(output_path)

    def test_html_empty_report(
        self, html_renderer: HTMLRenderer, empty_report: Report
    ):
        """测试空报告 HTML 生成。"""
        with tempfile.NamedTemporaryFile(
            suffix=".html", delete=False, mode="w"
        ) as f:
            output_path = f.name

        try:
            result = html_renderer.render(empty_report, output_path)
            # 渲染器返回 realpath（长路径），f.name 可能是 8.3 短路径：按 realpath 归一
            assert os.path.realpath(result) == os.path.realpath(output_path)
            with open(output_path, encoding="utf-8") as f:
                content = f.read()

            assert "empty-project" in content
            assert "0.0" in content
        finally:
            if Path(output_path).exists():
                os.unlink(output_path)

    def test_html_renderer_with_custom_template_dir(self):
        """测试自定义模板目录初始化。"""
        renderer = HTMLRenderer()
        # 使用默认路径
        assert renderer.template_dir is not None


class TestPDFRenderer:
    """PDF 渲染器测试。"""

    @pytest.fixture
    def pdf_renderer(self) -> PDFRenderer:
        """使用默认模板路径初始化渲染器。"""
        renderer = PDFRenderer(
            html_renderer=HTMLRenderer(template_dir=TEMPLATE_DIR)
        )
        # 强制标记为可用，使未安装 Playwright 的环境也能测试流程逻辑
        renderer._available = True
        return renderer

    @pytest.fixture
    def temp_output_dir(self):
        """创建临时输出目录（替代 tmp_path 避免 Windows 权限问题）。"""
        dir_path = tempfile.mkdtemp()
        yield dir_path
        import shutil
        shutil.rmtree(dir_path, ignore_errors=True)

    def test_pdf_playwright_not_available(
        self, pdf_renderer: PDFRenderer, sample_report: Report, temp_output_dir: str
    ):
        """Playwright 不可用时抛出明确的 ImportError。"""
        # 模拟 playwright 不可用
        pdf_renderer._available = False

        output_path = os.path.join(temp_output_dir, "test.pdf")
        with pytest.raises(ImportError, match="Playwright"):
            pdf_renderer.render(sample_report, output_path)

    def test_pdf_renderer_flow(
        self,
        pdf_renderer: PDFRenderer,
        sample_report: Report,
        temp_output_dir: str,
        monkeypatch,
    ):
        """验证 PDF 渲染流程能正确生成临时 HTML 并调用 PDF 生成。"""
        # Mock the _generate_pdf method to just create an empty file
        def mock_generate(html_path: str, _output_path: str) -> str:
            Path(_output_path).write_text("dummy pdf content", encoding="utf-8")
            return _output_path

        monkeypatch.setattr(pdf_renderer, "_generate_pdf", mock_generate)

        output_path = os.path.join(temp_output_dir, "test.pdf")
        result = pdf_renderer.render(sample_report, output_path)
        # 渲染器返回 realpath（长路径），f.name 可能是 8.3 短路径：按 realpath 归一
        assert os.path.realpath(result) == os.path.realpath(output_path)
        assert Path(output_path).exists()
        assert Path(output_path).read_text(encoding="utf-8") == "dummy pdf content"

    def test_pdf_cleanup_temp_html(
        self,
        pdf_renderer: PDFRenderer,
        sample_report: Report,
        temp_output_dir: str,
        monkeypatch,
    ):
        """验证临时 HTML 文件在 render 后被清理。"""
        recorded_temp_path = []

        original_render = pdf_renderer.html_renderer.render

        def recording_render(report, output_path):
            recorded_temp_path.append(output_path)
            return original_render(report, output_path)

        monkeypatch.setattr(
            pdf_renderer.html_renderer, "render", recording_render
        )

        # Mock _generate_pdf to just create a dummy file
        def mock_generate(html_path: str, _output_path: str) -> str:
            Path(_output_path).write_text("dummy pdf", encoding="utf-8")
            return _output_path

        monkeypatch.setattr(pdf_renderer, "_generate_pdf", mock_generate)

        output_path = os.path.join(temp_output_dir, "test.pdf")
        pdf_renderer.render(sample_report, output_path)

        # 验证临时 HTML 文件已被清理
        for temp_path in recorded_temp_path:
            assert not Path(temp_path).exists(), (
                f"临时文件未被清理: {temp_path}"
            )

    def test_pdf_renderer_raises_on_render_error(
        self,
        pdf_renderer: PDFRenderer,
        sample_report: Report,
        temp_output_dir: str,
        monkeypatch,
    ):
        """当 _generate_pdf 抛出异常时，render 应抛出 RuntimeError。"""
        def mock_generate_fail(html_path: str, _output_path: str) -> str:
            raise RuntimeError("PDF generation failed")

        monkeypatch.setattr(pdf_renderer, "_generate_pdf", mock_generate_fail)

        output_path = os.path.join(temp_output_dir, "test.pdf")
        with pytest.raises(RuntimeError, match="PDF 生成失败"):
            pdf_renderer.render(sample_report, output_path)
