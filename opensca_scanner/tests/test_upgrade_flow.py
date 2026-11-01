"""R-02 末端对接：真实 git 流程测试（本地裸仓，file:// remote，无外部服务）。"""

import json
import subprocess
from pathlib import Path

import pytest

from opensca_scanner.core.upgrade_pr import (
    apply_patch_to_repo,
    build_patch_plan,
    run_upgrade_flow,
)

LOG4J_VULNS = [{"affected_version": "[2.0.0,2.15.0)", "cve_id": "CVE-2021-44228"}]

POM = """<?xml version="1.0"?>
<project xmlns="http://maven.apache.org/POM/4.0.0">
  <modelVersion>4.0.0</modelVersion>
  <groupId>com.bench</groupId>
  <artifactId>demo</artifactId>
  <version>1.0.0</version>
  <dependencies>
    <dependency>
      <groupId>org.apache.logging.log4j</groupId>
      <artifactId>log4j-core</artifactId>
      <version>2.14.1</version>
    </dependency>
  </dependencies>
</project>
"""


def _init_repo_with_pom(work: Path) -> str:
    """建一个带初始提交的裸仓 + 工作克隆，返回 file:// clone URL。"""
    bare = work / "origin.git"
    seed = work / "seed"
    seed.mkdir(parents=True)
    (seed / "pom.xml").write_text(POM, encoding="utf-8")
    def git(*args, cwd=None):
        subprocess.run(["git", *args], cwd=cwd or str(seed), check=True,
                       capture_output=True, text=True)
    git("init", "-q", "-b", "main")
    git("-c", "user.email=t@t", "-c", "user.name=t", "add", ".")
    git("-c", "user.email=t@t", "-c", "user.name=t", "commit", "-qm", "init")
    git("init", "-q", "--bare", "-b", "main", str(bare))
    git("remote", "add", "origin", str(bare))
    git("push", "-q", "-u", "origin", "main")
    return bare.as_uri()


class TestApplyPatch:
    def test_maven_rewrite_is_real(self, tmp_path):
        (tmp_path / "pom.xml").write_text(POM, encoding="utf-8")
        plan = build_patch_plan("pom.xml", "org.apache.logging.log4j:log4j-core",
                                "2.14.1", LOG4J_VULNS)
        changed = apply_patch_to_repo(str(tmp_path), plan)
        text = Path(changed).read_text(encoding="utf-8")
        assert "<version>2.15.0</version>" in text
        assert "<version>2.14.1</version>" not in text

    def test_npm_rewrite_preserves_other_keys(self, tmp_path):
        pkg = {"name": "demo", "dependencies": {"lodash": "4.17.20", "express": "4.18.0"}}
        (tmp_path / "package.json").write_text(json.dumps(pkg, indent=2), encoding="utf-8")
        plan = build_patch_plan("package.json", "lodash", "4.17.20",
                                [{"affected_version": "(*,4.17.21)", "cve_id": "CVE-2020-8203"}])
        changed = apply_patch_to_repo(str(tmp_path), plan)
        doc = json.loads(Path(changed).read_text(encoding="utf-8"))
        assert doc["dependencies"]["lodash"] == "^4.17.21"
        assert doc["dependencies"]["express"] == "4.18.0"  # 其他键不动

    def test_idempotent_target_version_raises_meaningful(self, tmp_path):
        pom = POM.replace("2.14.1", "2.15.0")
        (tmp_path / "pom.xml").write_text(pom, encoding="utf-8")
        plan = build_patch_plan("pom.xml", "org.apache.logging.log4j:log4j-core",
                                "2.14.1", LOG4J_VULNS)
        with pytest.raises(ValueError, match="未在"):
            apply_patch_to_repo(str(tmp_path), plan)


class TestUpgradeFlow:
    def test_full_flow_local_bare_repo(self, tmp_path):
        clone_url = _init_repo_with_pom(tmp_path)
        plan = build_patch_plan("pom.xml", "org.apache.logging.log4j:log4j-core",
                                "2.14.1", LOG4J_VULNS,
                                {"project_name": "bench", "scan_id": 77})
        pr_calls = []

        class FakeProvider:
            def create_pull_request(self, plan, base_branch="main"):
                pr_calls.append((plan["branch"], base_branch))
                return {"url": "file://fake/pr/1", "number": 1}

        out = run_upgrade_flow(plan, clone_url=clone_url, token="",
                               provider=FakeProvider(), base_branch="main",
                               work_root=str(tmp_path / "work"), push=True)
        assert out["pushed"] is True
        assert out["pr"]["number"] == 1
        assert pr_calls[0][0] == plan["branch"]
        # 远端分支确实存在（裸仓里能 checkout 到该分支并读到新版本）
        verify = tmp_path / "verify"
        verify.mkdir()
        subprocess.run(["git", "clone", "-q", "-b", plan["branch"], clone_url, str(verify)],
                       check=True, capture_output=True)
        text = (verify / "pom.xml").read_text(encoding="utf-8")
        assert "<version>2.15.0</version>" in text

    def test_dry_run_push_false_no_pr(self, tmp_path):
        clone_url = _init_repo_with_pom(tmp_path / "a")
        plan = build_patch_plan("pom.xml", "org.apache.logging.log4j:log4j-core",
                                "2.14.1", LOG4J_VULNS)

        class FakeProvider:
            def create_pull_request(self, plan, base_branch="main"):
                raise AssertionError("push=False 不应创建 PR")

        out = run_upgrade_flow(plan, clone_url=clone_url, token="",
                               provider=FakeProvider(), work_root=str(tmp_path / "w2"),
                               push=False)
        assert out["pushed"] is False and out["pr"] == {}
