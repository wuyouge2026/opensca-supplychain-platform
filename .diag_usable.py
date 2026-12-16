import os
import sqlite3
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, r"D:\AI编程项目\供应链\opensca\opensca_scanner")

from opensca_scanner.core.vulndb.builder import VulnDBBuilder  # noqa: E402
from opensca_scanner.core.vulndb.reader import VulnDBReader  # noqa: E402

tmp = Path(tempfile.mkdtemp())
db = tmp / "vulndb.sqlite"
seed = tmp / "seed.json"
seed.write_text('[{"vendor":"org.apache.logging.log4j","product":"log4j-core","version_range":"[2.0.0,2.3.2)||[2.4.0,2.12.3)||[2.13.0,2.13.2)","id":"X1","cve_id":"CVE-2020-9488"}]', encoding="utf-8")
VulnDBBuilder(str(db)).build_from_json(str(seed))

for vendor in ("org.apache.logging.log4j", "apache", ""):
    with VulnDBReader(str(db)) as r:
        rows = r.query_by_vendor_product(vendor=vendor, product="log4j-core")
    print(f"vendor={vendor!r} -> {len(rows)} rows")

conn = sqlite3.connect(str(db))
q = ("SELECT * FROM cn_vuln WHERE (vendor = ? OR vendor = '' OR ? LIKE '%' || vendor || '%') AND product = ?")
print("direct query:", conn.execute(q, ("org.apache.logging.log4j", "org.apache.logging.log4j", "log4j-core")).fetchall())
conn.close()
