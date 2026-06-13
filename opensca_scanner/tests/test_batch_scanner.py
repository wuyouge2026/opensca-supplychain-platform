"""批量扫描器测试。"""

import json
import os
import tempfile

import pytest

from opensca_scanner.service.batch_scanner import BatchScanner


class TestBatchScanner:
    """测试 BatchScanner。"""

    def test_load_project_list_text(self):
        """从文本文件加载项目列表。"""
        with tempfile.NamedTemporaryFile(
            mode="w", suffix=".txt", delete=False, encoding="utf-8"
        ) as f:
            f.write("/project/a\n")
            f.write("/project/b\n")
            f.write("/project/c\n")
            tmp_path = f.name

        try:
            projects = BatchScanner.load_project_list(tmp_path)
            assert len(projects) == 3
            assert projects == ["/project/a", "/project/b", "/project/c"]
        finally:
            os.unlink(tmp_path)

    def test_load_project_list_json(self):
        """从 JSON 文件加载项目列表。"""
        with tempfile.NamedTemporaryFile(
            mode="w", suffix=".json", delete=False, encoding="utf-8"
        ) as f:
            json.dump(["/project/a", "/project/b"], f)
            tmp_path = f.name

        try:
            projects = BatchScanner.load_project_list(tmp_path)
            assert len(projects) == 2
            assert projects == ["/project/a", "/project/b"]
        finally:
            os.unlink(tmp_path)

    def test_load_project_list_empty(self):
        """空文件返回空列表。"""
        with tempfile.NamedTemporaryFile(
            mode="w", suffix=".txt", delete=False, encoding="utf-8"
        ) as f:
            f.write("")
            tmp_path = f.name

        try:
            projects = BatchScanner.load_project_list(tmp_path)
            assert projects == []
        finally:
            os.unlink(tmp_path)

    def test_load_project_list_not_found(self):
        """不存在的文件抛出 FileNotFoundError。"""
        with pytest.raises(FileNotFoundError):
            BatchScanner.load_project_list("/nonexistent/path.txt")

    def test_scan_all_empty_list(self):
        """空项目列表不应报错。"""
        scanner = BatchScanner(mock=True)
        with tempfile.TemporaryDirectory() as tmpdir:
            summary = scanner.scan_all([], tmpdir)
            assert summary["batch_scan"]["total_projects"] == 0
            assert summary["batch_scan"]["success_count"] == 0
