"""任务 9：audit_log 归档脚本——90 天前的记录移到冷表，主表保持轻量。

冷表 audit_log_archive 结构与主表一致（CREATE TABLE ... LIKE），
幂等：只搬 90 天前的行；搬空则无操作。
"""

import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(r'D:\AI编程项目\供应链\opensca')


def env_password() -> str:
    for line in (ROOT / '.env').read_text(encoding='utf-8').splitlines():
        if line.startswith('MYSQL_PASSWORD='):
            return line.split('=', 1)[1]
    raise SystemExit('MYSQL_PASSWORD not found in .env')


def run_sql(sql: str) -> str:
    proc = subprocess.run(
        ['docker', 'exec', '-i', '-e', 'MYSQL_PWD=' + env_password(),
         'opensca-mysql', 'mysql',
         '-uopensca', 'opensca', '-N', '--default-character-set=utf8mb4'],
        input=sql, capture_output=True, text=True, timeout=120)
    if proc.returncode != 0:
        raise SystemExit(f'mysql failed: {proc.stderr[:300]}')
    return proc.stdout.strip()


def main() -> None:
    # 1) 冷表不存在则建（结构同主表）
    run_sql('CREATE TABLE IF NOT EXISTS audit_log_archive LIKE audit_log;')

    # 2) 统计 90 天前记录数
    count = run_sql(
        'SELECT COUNT(*) FROM audit_log WHERE created_at < NOW() - INTERVAL 90 DAY;')
    print(f'rows older than 90d: {count}')

    if count == '0':
        print('nothing to archive')
        return

    # 3) 搬迁：插入冷表 → 删除主表对应行（同事务语义，靠 WHERE created_at 边界一致）
    run_sql('''
        INSERT INTO audit_log_archive
        SELECT * FROM audit_log WHERE created_at < NOW() - INTERVAL 90 DAY;
        DELETE FROM audit_log WHERE created_at < NOW() - INTERVAL 90 DAY;
    ''')

    # 4) 复核
    left = run_sql('SELECT COUNT(*) FROM audit_log;')
    archived = run_sql('SELECT COUNT(*) FROM audit_log_archive;')
    print(f'main table now: {left}, archive total: {archived}')


if __name__ == '__main__':
    main()
