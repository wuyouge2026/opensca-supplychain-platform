"""扫描期 Maven 构建门禁测试（对应问题清单第 4 项）。

历史缺陷：可达性预处理的 `_try_maven_compile` 会**无条件**执行
`mvn compile` —— 等于在客户的源码目录上跑客户自己的构建脚本（pom 里的
exec 插件、私有仓库地址、外网下载都会真实发生）。同时
`except (FileNotFoundError, subprocess.TimeoutExpired, Exception)` 里
`Exception` 已覆盖前两者，等于全吞且不区分原因。

修复后应满足：
1. 默认**不执行** subprocess（显式 opt-in 才允许）；
2. 开启后确实执行，并能分别处理 缺 mvn / 超时 / 非零退出；
3. 超时可通过环境变量调整，非法值回退默认而不崩。
"""

import subprocess

import pytest

from opensca_scanner.core.engines.depreach_engine import DepReachEngine

POM = "/proj/pom.xml"


@pytest.fixture(autouse=True)
def _clean_env(monkeypatch):
    monkeypatch.delenv("OPENSCA_ALLOW_MAVEN_COMPILE", raising=False)
    monkeypatch.delenv("OPENSCA_MAVEN_COMPILE_TIMEOUT", raising=False)


class TestDefaultDeny:
    def test_no_subprocess_by_default(self, monkeypatch):
        """默认不得执行 mvn（这是本次修复的核心不变式）。"""
        calls = []
        monkeypatch.setattr(subprocess, "run", lambda *a, **k: calls.append(a))

        assert DepReachEngine._try_maven_compile("/proj", POM) is False
        assert calls == [], "默认配置下不应执行任何构建命令"

    @pytest.mark.parametrize("value", ["0", "false", "", "no", "off"])
    def test_falsey_values_keep_it_disabled(self, monkeypatch, value):
        monkeypatch.setenv("OPENSCA_ALLOW_MAVEN_COMPILE", value)
        calls = []
        monkeypatch.setattr(subprocess, "run", lambda *a, **k: calls.append(a))

        assert DepReachEngine._try_maven_compile("/proj", POM) is False
        assert calls == []


class TestOptIn:
    @pytest.mark.parametrize("value", ["1", "true", "TRUE", "yes", "on"])
    def test_enabled_runs_mvn_once(self, monkeypatch, value):
        monkeypatch.setenv("OPENSCA_ALLOW_MAVEN_COMPILE", value)
        captured = {}

        class _Result:
            returncode = 0

        def fake_run(cmd, **kwargs):
            captured["cmd"] = cmd
            captured["kwargs"] = kwargs
            return _Result()

        monkeypatch.setattr(subprocess, "run", fake_run)

        assert DepReachEngine._try_maven_compile("/proj", POM) is True
        assert captured["cmd"][:3] == ["mvn", "-q", "-f"]
        assert captured["cmd"][3] == POM
        assert "compile" in captured["cmd"]
        assert captured["kwargs"]["timeout"] == 120

    def test_timeout_env_is_honoured(self, monkeypatch):
        monkeypatch.setenv("OPENSCA_ALLOW_MAVEN_COMPILE", "1")
        monkeypatch.setenv("OPENSCA_MAVEN_COMPILE_TIMEOUT", "7")
        captured = {}

        class _Result:
            returncode = 0

        monkeypatch.setattr(
            subprocess, "run", lambda cmd, **kw: (captured.update(kw), _Result())[1]
        )

        DepReachEngine._try_maven_compile("/proj", POM)
        assert captured["timeout"] == 7

    def test_invalid_timeout_falls_back(self, monkeypatch):
        monkeypatch.setenv("OPENSCA_ALLOW_MAVEN_COMPILE", "1")
        monkeypatch.setenv("OPENSCA_MAVEN_COMPILE_TIMEOUT", "abc")

        class _Result:
            returncode = 0

        captured = {}
        monkeypatch.setattr(
            subprocess, "run", lambda cmd, **kw: (captured.update(kw), _Result())[1]
        )

        DepReachEngine._try_maven_compile("/proj", POM)
        assert captured["timeout"] == 120, "非法超时值必须回退默认，而不是抛错"

    def test_non_zero_exit_returns_false(self, monkeypatch):
        monkeypatch.setenv("OPENSCA_ALLOW_MAVEN_COMPILE", "1")

        class _Result:
            returncode = 1

        monkeypatch.setattr(subprocess, "run", lambda *a, **k: _Result())
        assert DepReachEngine._try_maven_compile("/proj", POM) is False


class TestFailureModes:
    def test_missing_mvn_degrades_quietly(self, monkeypatch):
        """mvn 不存在是正常降级，不得抛异常。"""
        monkeypatch.setenv("OPENSCA_ALLOW_MAVEN_COMPILE", "1")

        def fake_run(*a, **k):
            raise FileNotFoundError("mvn not found")

        monkeypatch.setattr(subprocess, "run", fake_run)
        assert DepReachEngine._try_maven_compile("/proj", POM) is False

    def test_timeout_degrades(self, monkeypatch):
        monkeypatch.setenv("OPENSCA_ALLOW_MAVEN_COMPILE", "1")

        def fake_run(*a, **k):
            raise subprocess.TimeoutExpired(cmd="mvn", timeout=120)

        monkeypatch.setattr(subprocess, "run", fake_run)
        assert DepReachEngine._try_maven_compile("/proj", POM) is False

    def test_oserror_degrades(self, monkeypatch):
        monkeypatch.setenv("OPENSCA_ALLOW_MAVEN_COMPILE", "1")

        def fake_run(*a, **k):
            raise OSError("permission denied")

        monkeypatch.setattr(subprocess, "run", fake_run)
        assert DepReachEngine._try_maven_compile("/proj", POM) is False
