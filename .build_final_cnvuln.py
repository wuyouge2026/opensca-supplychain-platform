# -*- coding: utf-8 -*-
"""把 .nvd_cnvuln_full.json 与仓库 demo JSON 合并，构建最终 vulndb.sqlite + cn_vuln_db.json。

用法（fetch 完成后）：
  python .build_final_cnvuln.py <staging_platform_dir>
产物：<staging_platform_dir>/cn_vuln_db.json + vulndb.sqlite
"""
import json
import sys
import tempfile
from pathlib import Path

ROOT = Path(r"D:\AI编程项目\供应链\opensca")
sys.path.insert(0, str(ROOT / "opensca_scanner"))

from opensca_scanner.core.intel.libpack_refresh import (  # noqa: E402
    _dedup_by_product_cve,
    merge_cn_vuln,
)
from opensca_scanner.core.vulndb.builder import VulnDBBuilder  # noqa: E402


def main() -> None:
    staging = Path(sys.argv[1]) if len(sys.argv) > 1 else ROOT / "cnvuln-staging"
    platform = staging / "platform"
    platform.mkdir(parents=True, exist_ok=True)

    nvd_path = ROOT / ".nvd_cnvuln_full.json"
    nvd_records = json.loads(nvd_path.read_text(encoding="utf-8"))
    print(f"NVD records loaded: {len(nvd_records)}")

    # 既有库：demo JSON（国内编号在里面的 6 条 log4j 记录 + 1 条恶意包记录）
    demo_path = ROOT / "opensca_scanner" / "opensca_scanner" / "rules" / "cn_vuln_db.json"
    current = json.loads(demo_path.read_text(encoding="utf-8"))
    print(f"existing records: {len(current)}")

    merged = merge_cn_vuln(current, nvd_records)
    merged = [e for e in merged if e.get("product") and e.get("version_range")]
    merged = _dedup_by_product_cve(merged)
    print(f"merged+deduped: {len(merged)}")

    (platform / "cn_vuln_db.json").write_text(
        json.dumps(merged, ensure_ascii=False, indent=1), encoding="utf-8")

    db_path = platform / "vulndb.sqlite"
    if db_path.exists():
        db_path.unlink()
    with tempfile.TemporaryDirectory() as tmp:
        tmp_json = Path(tmp) / "cn_vuln_db.json"
        tmp_json.write_text(json.dumps(merged, ensure_ascii=False), encoding="utf-8")
        built = VulnDBBuilder(str(db_path)).build_from_json(str(tmp_json))
    print(f"sqlite built: {built} records -> {db_path}")

    import sqlite3
    conn = sqlite3.connect(str(db_path))
    count = conn.execute("SELECT COUNT(*) FROM cn_vuln").fetchone()[0]
    log4shell = conn.execute(
        "SELECT COUNT(*) FROM cn_vuln WHERE cve_id='CVE-2021-44228'").fetchone()[0]
    conn.close()
    print(f"verify: count={count}, log4shell rows={log4shell}")
    print(f"db size: {db_path.stat().st_size / 1024 / 1024:.1f} MB")


if __name__ == "__main__":
    main()
