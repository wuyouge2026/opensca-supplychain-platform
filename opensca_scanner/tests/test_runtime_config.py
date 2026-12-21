"""系统配置单一事实源（runtime_config）与 LLM 网关读取口径的单元测试。"""

from __future__ import annotations

import json
from pathlib import Path

from opensca_scanner.service import llm_gateway, runtime_config


def test_load_system_config_默认值与文件覆盖(monkeypatch, tmp_path: Path):
    cfg_file = tmp_path / "system_config.json"
    cfg_file.write_text(
        json.dumps({"ai_enabled": False, "llm_enabled": False, "scanTimeout": 600}),
        encoding="utf-8",
    )
    monkeypatch.setenv("OPENSCA_SYSTEM_CONFIG_FILE", str(cfg_file))
    cfg = runtime_config.load_system_config()
    assert cfg["ai_enabled"] is False
    assert cfg["llm_enabled"] is False
    assert cfg["scanTimeout"] == 600
    assert cfg["auditEnabled"] is True  # 默认值保留


def test_load_system_config_文件缺失或损坏回落默认值(monkeypatch, tmp_path: Path):
    missing = tmp_path / "missing.json"
    monkeypatch.setenv("OPENSCA_SYSTEM_CONFIG_FILE", str(missing))
    assert runtime_config.load_system_config()["logLevel"] == "INFO"

    broken = tmp_path / "broken.json"
    broken.write_text("{not json", encoding="utf-8")
    assert runtime_config.load_system_config(str(broken))["logLevel"] == "INFO"


def test_update_system_config_原子写回并保留其它键(monkeypatch, tmp_path: Path):
    cfg_file = tmp_path / "system_config.json"
    cfg_file.write_text(
        json.dumps({"ai_enabled": False, "llm_enabled": False, "llm_api_key": "sk-keep"}),
        encoding="utf-8",
    )
    monkeypatch.setenv("OPENSCA_SYSTEM_CONFIG_FILE", str(cfg_file))
    updated = runtime_config.update_system_config({"ai_model_path": "/app/data/models/v1"})
    assert updated["ai_model_path"] == "/app/data/models/v1"
    persisted = json.loads(cfg_file.read_text(encoding="utf-8"))
    assert persisted["ai_model_path"] == "/app/data/models/v1"
    assert persisted["llm_enabled"] is False
    assert persisted["llm_api_key"] == "sk-keep"
    # 不残留临时文件
    assert not list(tmp_path.glob("system_config.json.*.tmp"))


def test_llm_settings_优先读_OPENSCA_SYSTEM_CONFIG_FILE(monkeypatch, tmp_path: Path):
    cfg_file = tmp_path / "system_config.json"
    cfg_file.write_text(
        json.dumps(
            {
                "llm_enabled": False,
                "llm_endpoint": "https://llm.example.invalid/v1",
                "llm_api_key": "sk-test",
                "llm_model": "demo-model",
            }
        ),
        encoding="utf-8",
    )
    monkeypatch.setenv("OPENSCA_SYSTEM_CONFIG_FILE", str(cfg_file))
    settings = llm_gateway.llm_settings()
    assert settings["enabled"] is False
    assert settings["endpoint"] == "https://llm.example.invalid/v1"
    assert settings["model"] == "demo-model"
    assert llm_gateway.llm_configured(settings) is False

    # 切流默认配置未开启 LLM：即使 endpoint/key 已配置也不应被判定为可用
    cfg_file.write_text(
        json.dumps(
            {
                "llm_enabled": True,
                "llm_endpoint": "https://llm.example.invalid/v1",
                "llm_api_key": "sk-test",
                "llm_model": "demo-model",
            }
        ),
        encoding="utf-8",
    )
    assert llm_gateway.llm_configured(llm_gateway.llm_settings()) is True
