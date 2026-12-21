package scan

import (
	"database/sql"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	_ "modernc.org/sqlite"
)

// 本文件是 Python core/vulndb/reader.py + core/cn_vuln_db.py 的 Go 移植：
// 国内漏洞库 SQLite 优先（CNVulnRule），JSON 兜底。
//
// 解析优先级（对齐 resolve_default_cn_vuln_db）：
//   显式参数（请求 cn_vuln_db）> 环境变量 OPENSCA_CN_VULN_DB > <rules_dir>/vulndb.sqlite；
// 每个候选都必须是绝对路径（显式/环境变量）且可打开并含 cn_vuln 表才算可用。

const (
	envCNVulnDB       = "OPENSCA_CN_VULN_DB"
	defaultVulnDBName = "vulndb.sqlite"
)

// UsableCNVulnSQLite 判断路径是否为可用的 CN 漏洞 SQLite 库（存在、可打开、有 cn_vuln 表）。
func UsableCNVulnSQLite(path string) bool {
	path = strings.TrimSpace(path)
	if path == "" {
		return false
	}
	info, err := os.Stat(path)
	if err != nil || info.IsDir() {
		return false
	}
	db, err := sql.Open("sqlite", path)
	if err != nil {
		return false
	}
	defer db.Close()
	var name string
	err = db.QueryRow("SELECT name FROM sqlite_master WHERE type='table' AND name='cn_vuln'").Scan(&name)
	return err == nil && name == "cn_vuln"
}

// ResolveCNVulnSQLite 解析国内漏洞库 SQLite 路径；全链不可用返回空串（JSON 兜底）。
func ResolveCNVulnSQLite(explicit, rulesDir string) string {
	for _, candidate := range []string{strings.TrimSpace(explicit), strings.TrimSpace(os.Getenv(envCNVulnDB))} {
		if candidate == "" {
			continue
		}
		if !filepath.IsAbs(candidate) {
			continue
		}
		if UsableCNVulnSQLite(candidate) {
			return candidate
		}
	}
	if strings.TrimSpace(rulesDir) != "" {
		defaultPath := filepath.Join(rulesDir, defaultVulnDBName)
		if UsableCNVulnSQLite(defaultPath) {
			return defaultPath
		}
	}
	return ""
}

func cnVulnSelectColumns() string {
	return "COALESCE(id,''), COALESCE(cve_id,''), COALESCE(cnnvd_id,''), COALESCE(cnvd_id,''), " +
		"COALESCE(name,''), COALESCE(description,''), COALESCE(suggestion,''), COALESCE(vendor,''), " +
		"COALESCE(product,''), COALESCE(version_range,''), COALESCE(attack_type,''), COALESCE(release_date,''), " +
		"COALESCE(security_level_id,0), COALESCE(exploit_level_id,0)"
}

// QueryCNVulnSQLite 按厂商名+产品名查询漏洞（对齐 VulnDBReader.query_by_vendor_product）。
func QueryCNVulnSQLite(dbPath, vendor, product string) ([]cnVulnEntry, error) {
	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		return nil, err
	}
	defer db.Close()
	base := "SELECT " + cnVulnSelectColumns() + " FROM cn_vuln WHERE "
	var rows *sql.Rows
	if strings.TrimSpace(vendor) != "" {
		rows, err = db.Query(base+"(vendor = ? OR vendor = '' OR ? LIKE '%' || vendor || '%') AND product = ?",
			vendor, vendor, product)
	} else {
		rows, err = db.Query(base+"product = ?", product)
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	entries := []cnVulnEntry{}
	for rows.Next() {
		var e cnVulnEntry
		if err := rows.Scan(&e.ID, &e.CveID, &e.CnnvdID, &e.CnvdID, &e.Name, &e.Description, &e.Suggestion,
			&e.Vendor, &e.Product, &e.VersionRange, &e.AttackType, &e.ReleaseDate, &e.SecurityLevelID, &e.ExploitLevelID); err != nil {
			return nil, err
		}
		entries = append(entries, e)
	}
	return entries, rows.Err()
}

// CountCNVulnSQLite 返回 cn_vuln 表记录数（读不到返回 0）。
func CountCNVulnSQLite(dbPath string) int {
	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		return 0
	}
	defer db.Close()
	var count int
	if err := db.QueryRow("SELECT COUNT(*) FROM cn_vuln").Scan(&count); err != nil {
		return 0
	}
	return count
}

// EnsureVulnDBTable 创建 cn_vuln 表（测试与本地库初始化用，与 Python vulndb/models.py 同构）。
func EnsureVulnDBTable(dbPath string) error {
	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		return err
	}
	defer db.Close()
	stmts := []string{
		`CREATE TABLE IF NOT EXISTS cn_vuln (
			id TEXT PRIMARY KEY,
			cve_id TEXT DEFAULT '',
			cnnvd_id TEXT DEFAULT '',
			cnvd_id TEXT DEFAULT '',
			name TEXT DEFAULT '',
			description TEXT DEFAULT '',
			suggestion TEXT DEFAULT '',
			vendor TEXT DEFAULT '',
			product TEXT DEFAULT '',
			version_range TEXT DEFAULT '',
			attack_type TEXT DEFAULT '',
			release_date TEXT DEFAULT '',
			security_level_id INTEGER DEFAULT 0,
			exploit_level_id INTEGER DEFAULT 0,
			source TEXT DEFAULT 'cn_vuln',
			created_at TEXT DEFAULT (datetime('now')),
			updated_at TEXT DEFAULT (datetime('now'))
		)`,
		"CREATE INDEX IF NOT EXISTS idx_cn_vuln_vendor ON cn_vuln(vendor)",
		"CREATE INDEX IF NOT EXISTS idx_cn_vuln_product ON cn_vuln(product)",
		"CREATE INDEX IF NOT EXISTS idx_cn_vuln_cve_id ON cn_vuln(cve_id)",
		"CREATE INDEX IF NOT EXISTS idx_cn_vuln_cnnvd_id ON cn_vuln(cnnvd_id)",
	}
	for _, stmt := range stmts {
		if _, err := db.Exec(stmt); err != nil {
			return fmt.Errorf("初始化 cn_vuln 表失败: %w", err)
		}
	}
	return nil
}

// InsertCNVulnEntry 写入一条漏洞记录（测试夹具用）。
func InsertCNVulnEntry(dbPath string, e cnVulnEntry) error {
	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		return err
	}
	defer db.Close()
	_, err = db.Exec(`INSERT INTO cn_vuln (id, cve_id, cnnvd_id, cnvd_id, name, description, suggestion, vendor, product,
		version_range, attack_type, release_date, security_level_id, exploit_level_id)
		VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		e.ID, e.CveID, e.CnnvdID, e.CnvdID, e.Name, e.Description, e.Suggestion, e.Vendor, e.Product,
		e.VersionRange, e.AttackType, e.ReleaseDate, e.SecurityLevelID, e.ExploitLevelID)
	return err
}
