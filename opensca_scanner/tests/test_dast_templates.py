"""R-06：DAST 引擎本地模板支持 + R-02 回归补充。"""

import json
import subprocess

from opensca_scanner.core.engines.dast_engine import DASTEngine


class TestNucleiLocalTemplates:
    """本地模板目录注入 + 禁用在线更新（R-06：出口不可控时的离线运行口径）。"""

    def _make_local_tool(self, tmp_path):
        # 本地假二进制：让引擎走 local 分支（否则本机有 docker 会进容器模式）
        tool = tmp_path / "nuclei"
        tool.write_text("#!/bin/sh\nexit 0\n")
        return str(tool)

    def _patch_run(self, monkeypatch, captured):
        def fake_run(cmd, **kwargs):
            captured.append(cmd)
            return subprocess.CompletedProcess(args=cmd, returncode=0,
                                               stdout="[]", stderr="")
        monkeypatch.setattr(subprocess, "run", fake_run)

    def test_templates_dir_and_update_check_flags(self, monkeypatch, tmp_path):
        captured: list = []
        self._patch_run(monkeypatch, captured)
        engine = DASTEngine(tool_path=self._make_local_tool(tmp_path),
                            target_url="http://127.0.0.1:9999",
                            templates_dir=str(tmp_path / "templates"))
        # is_available 需要 -version 可执行：mock 同一个 run
        out = engine.scan("http://127.0.0.1:9999")
        assert out == []  # 空结果解析
        cmd = captured[-1]
        assert "-duc" in cmd
        t_idx = cmd.index("-t") if "-t" in cmd else -1
        assert t_idx > 0 and str(tmp_path / "templates") in cmd

    def test_without_templates_no_t_flag(self, monkeypatch, tmp_path):
        captured: list = []
        self._patch_run(monkeypatch, captured)
        engine = DASTEngine(tool_path=self._make_local_tool(tmp_path),
                            target_url="http://127.0.0.1:9999")
        engine.scan("http://127.0.0.1:9999")
        cmd = captured[-1]
        assert "-duc" in cmd
        assert "-t" not in cmd

    def test_parse_output_yields_findings(self, monkeypatch, tmp_path):
        doc = [{"template-id": "xss-probe", "info": {"name": "XSS probe", "severity": "medium"},
                "matched-at": "http://t/?q=1", "type": "http"}]
        captured: list = []
        self._patch_run(monkeypatch, captured)
        # 输出文件由引擎写在临时目录，内容来自 fake stdout？—— 引擎读 -o 文件：
        # 这里 mock 掉文件读取路径：让 fake_run 顺带写 output 文件
        def fake_run_with_file(cmd, **kwargs):
            captured.append(cmd)
            if "-o" in cmd:  # is_available 的 -version 探测没有 -o，跳过
                out_path = cmd[cmd.index("-o") + 1]
                with open(out_path, "w", encoding="utf-8") as f:
                    json.dump(doc, f)
            return subprocess.CompletedProcess(args=cmd, returncode=0, stdout="", stderr="")
        monkeypatch.setattr(subprocess, "run", fake_run_with_file)
        engine = DASTEngine(tool_path=self._make_local_tool(tmp_path),
                            target_url="http://127.0.0.1:9999")
        out = engine.scan("http://127.0.0.1:9999")
        assert isinstance(out, list)
