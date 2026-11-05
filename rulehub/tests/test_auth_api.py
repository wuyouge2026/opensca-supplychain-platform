"""认证增强测试：多 Token 同名轮换、whoami、弱 Token 告警。"""

from __future__ import annotations

import logging
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from rulehub.app import create_app
from rulehub.config import Settings, load_tokens, parse_token_pairs
from rulehub.syncer import USER_AGENT  # noqa: F401 - 触发包导入


def make_app(tmp_path: Path, tokens: str) -> TestClient:
    import os
    os.environ["RULEHUB_TOKENS"] = tokens
    try:
        s = Settings(data_dir=tmp_path / "data")
        s.ensure_dirs()
        return TestClient(create_app(s))
    finally:
        os.environ.pop("RULEHUB_TOKENS", None)


def test_parse_token_pairs_multiple_same_role():
    pairs = parse_token_pairs("admin:tok-a, admin:tok-b ,scanner:tok-c,,bad-entry")
    assert pairs == [("admin", "tok-a"), ("admin", "tok-b"), ("scanner", "tok-c")]


def test_same_role_tokens_both_valid(tmp_path: Path):
    client = make_app(tmp_path, "admin:tok-a,admin:tok-b")
    for tok in ("tok-a", "tok-b"):
        r = client.get("/api/v1/auth/whoami",
                       headers={"Authorization": f"Bearer {tok}"})
        assert r.status_code == 200
        assert r.json() == {"name": "admin", "role": "admin"}


def test_token_rotation_old_and_new_interchangeable(tmp_path: Path):
    """轮换场景：新旧 Token 并存期间两者都可发布。"""
    client = make_app(tmp_path, "admin:old-tok,admin:new-tok,scanner:r1")
    body = {"name": "custom-ch", "kind": "upload", "description": "轮换期发布"}
    for tok in ("old-tok", "new-tok"):
        r = client.post("/api/v1/channels", json=body,
                        headers={"Authorization": f"Bearer {tok}"})
        if r.status_code == 409:  # 第二次创建通道已存在，同样说明鉴权通过
            assert "已存在" in r.json()["detail"]
        else:
            assert r.status_code == 200
    # reader 不能发布
    r = client.post("/api/v1/channels", json={"name": "x2", "kind": "upload"},
                    headers={"Authorization": "Bearer r1"})
    assert r.status_code == 403


def test_revoked_token_rejected(tmp_path: Path):
    client = make_app(tmp_path, "admin:tok-a")
    r = client.get("/api/v1/auth/whoami",
                   headers={"Authorization": "Bearer retired-token"})
    assert r.status_code == 401


def test_whoami_reader_role(tmp_path: Path):
    client = make_app(tmp_path, "admin:a-token-long,scanner:r-token-long")
    r = client.get("/api/v1/auth/whoami",
                   headers={"Authorization": "Bearer r-token-long"})
    assert r.json() == {"name": "scanner", "role": "reader"}


def test_weak_token_warning_logged(tmp_path: Path, caplog):
    with caplog.at_level(logging.WARNING, logger="rulehub.config"):
        load_tokens_for_test("admin:short,scanner:this-is-a-strong-token-123456")
    assert any("Token 长度不足" in rec.message for rec in caplog.records)


def load_tokens_for_test(raw: str):
    import os
    os.environ["RULEHUB_TOKENS"] = raw
    try:
        return load_tokens()
    finally:
        os.environ.pop("RULEHUB_TOKENS", None)
