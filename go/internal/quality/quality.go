// Package quality 是 Python core/quality/detection_quality.py + core/typosquat.py 的 Go 移植
// （Phase 3i）：用带标签的恶意包数据集评估 libpack 恶意库直配与 typosquat 相似度信号，
// 输出 precision/recall/F1/误报率与未命中/误报样例（JSON + Markdown）。
package quality

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

type sample struct {
	Name      string `json:"name"`
	Ecosystem string `json:"ecosystem"`
	OsvID     string `json:"osv_id"`
	Label     int    `json:"label"`
}

type datasetDoc struct {
	Meta    map[string]any `json:"meta"`
	Samples []sample       `json:"samples"`
}

type repoSignals struct {
	maliciousDB     bool
	maliciousDBType string
	typosquat       bool
	typosquatSignal string
	similarTo       string
	anySignal       bool
}

var popularPackages = map[string][]string{
	"pypi":   {"tensorflow", "torch", "requests", "numpy", "pandas", "django", "flask", "scipy", "boto3", "cryptography", "setuptools", "urllib3", "fastapi"},
	"npm":    {"lodash", "express", "react", "axios", "webpack", "typescript", "chalk", "commander", "request", "debug", "jquery", "moment", "vue"},
	"maven":  {"log4j-core", "guava", "jackson-databind", "spring-core", "commons-lang3"},
	"golang": {"gorilla/mux", "go-sql-driver/mysql", "gin-gonic/gin"},
}

func levenshtein(a, b string, cap int) int {
	if a == b {
		return 0
	}
	if len(a)-len(b) > cap || len(b)-len(a) > cap {
		return cap + 1
	}
	ar, br := []rune(a), []rune(b)
	prev := make([]int, len(br)+1)
	for j := range prev {
		prev[j] = j
	}
	for i := 1; i <= len(ar); i++ {
		cur := make([]int, len(br)+1)
		cur[0] = i
		rowMin := i
		for j := 1; j <= len(br); j++ {
			cost := 1
			if ar[i-1] == br[j-1] {
				cost = 0
			}
			v := prev[j] + 1
			if cur[j-1]+1 < v {
				v = cur[j-1] + 1
			}
			if prev[j-1]+cost < v {
				v = prev[j-1] + cost
			}
			cur[j] = v
			if v < rowMin {
				rowMin = v
			}
		}
		if rowMin > cap {
			return cap + 1
		}
		prev = cur
	}
	return prev[len(br)]
}

type maliciousEntry struct {
	name, product, typ, language, source, target string
}

func loadMaliciousEntries(root string) []maliciousEntry {
	if strings.TrimSpace(root) == "" {
		return nil
	}
	raw, err := os.ReadFile(filepath.Join(root, "platform", "malicious_packages.json"))
	if err != nil {
		return nil
	}
	var rows []map[string]any
	if err := json.Unmarshal(raw, &rows); err != nil {
		return nil
	}
	out := make([]maliciousEntry, 0, len(rows))
	for _, row := range rows {
		get := func(k string) string {
			v, _ := row[k].(string)
			return strings.TrimSpace(v)
		}
		out = append(out, maliciousEntry{name: get("name"), product: get("product"), typ: get("type"), language: get("language"), source: get("source"), target: get("target")})
	}
	return out
}

func checkName(name, eco string, entries []maliciousEntry, maxDistance int) (bool, string, string) {
	n := strings.ToLower(strings.TrimSpace(name))
	if n == "" {
		return false, "", ""
	}
	eco = strings.ToLower(strings.TrimSpace(eco))
	for _, e := range entries {
		if e.typ != "typosquatting" {
			continue
		}
		eEco := strings.ToLower(e.language)
		if eEco == "" {
			eEco = strings.ToLower(e.source)
		}
		dbName := strings.ToLower(e.name)
		if dbName == "" {
			dbName = strings.ToLower(e.product)
		}
		if eEco == eco && dbName == n && e.target != "" {
			return true, "malicious-db", e.target
		}
	}
	for _, cand := range popularPackages[eco] {
		if n == strings.ToLower(cand) {
			return false, "", ""
		}
		if dist := levenshtein(n, strings.ToLower(cand), maxDistance); dist <= maxDistance {
			return true, "name-similarity", cand
		}
	}
	return false, "", ""
}

func evaluateSignals(name, eco, root string, entries []maliciousEntry) repoSignals {
	sig := repoSignals{}
	nLower := strings.ToLower(strings.TrimSpace(name))
	for _, e := range entries {
		if strings.ToLower(e.name) == nLower && nLower != "" {
			sig.maliciousDB = true
			sig.maliciousDBType = e.typ
			break
		}
	}
	typo, signal, similar := checkName(name, eco, entries, 2)
	sig.typosquat = typo
	if typo {
		sig.typosquatSignal = signal
		sig.similarTo = similar
	}
	sig.anySignal = sig.maliciousDB || sig.typosquat
	return sig
}

func findDataset(explicit string) (string, error) {
	candidates := []string{}
	if strings.TrimSpace(explicit) != "" {
		return explicit, nil
	}
	if env := strings.TrimSpace(os.Getenv("OPENSCA_DATASET_DIR")); env != "" {
		candidates = append(candidates, filepath.Join(env, "malicious-package"))
	}
	candidates = append(candidates, "/app/datasets/malicious-package")
	for _, dir := range candidates {
		entries, err := os.ReadDir(dir)
		if err != nil {
			continue
		}
		names := []string{}
		for _, ent := range entries {
			if !ent.IsDir() && strings.HasPrefix(ent.Name(), "real-dataset-") && strings.HasSuffix(ent.Name(), ".json") {
				names = append(names, ent.Name())
			}
		}
		if len(names) > 0 {
			sort.Strings(names)
			return filepath.Join(dir, names[len(names)-1]), nil
		}
	}
	return "", fmt.Errorf("未找到数据集：datasets/malicious-package/real-dataset-*.json（可用 OPENSCA_DATASET_DIR 指定）")
}

// Evaluate 评估数据集并返回与 Python evaluate() 同形的报告。
func Evaluate(datasetPath, libpackRoot string) (map[string]any, error) {
	raw, err := os.ReadFile(datasetPath)
	if err != nil {
		return nil, err
	}
	var doc datasetDoc
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, err
	}
	entries := loadMaliciousEntries(libpackRoot)
	tp, fp, tn, fn := 0, 0, 0, 0
	maliciousHits, typosquatHits := 0, 0
	missed := []map[string]any{}
	falsePos := []map[string]any{}
	for _, s := range doc.Samples {
		sig := evaluateSignals(s.Name, s.Ecosystem, libpackRoot, entries)
		if sig.maliciousDB {
			maliciousHits++
		}
		if sig.typosquat {
			typosquatHits++
		}
		switch {
		case s.Label == 1 && sig.anySignal:
			tp++
		case s.Label == 1 && !sig.anySignal:
			fn++
			if len(missed) < 30 {
				missed = append(missed, map[string]any{"name": s.Name, "ecosystem": s.Ecosystem, "osv_id": s.OsvID})
			}
		case s.Label == 0 && sig.anySignal:
			fp++
			if len(falsePos) < 30 {
				ev := map[string]any{"name": s.Name, "ecosystem": s.Ecosystem, "malicious_db": sig.maliciousDB, "typosquat": sig.typosquat, "any_signal": sig.anySignal}
				if sig.maliciousDBType != "" {
					ev["malicious_db_type"] = sig.maliciousDBType
				}
				if sig.typosquat {
					ev["typosquat_signal"] = sig.typosquatSignal
					ev["similar_to"] = sig.similarTo
				}
				falsePos = append(falsePos, map[string]any{"name": s.Name, "ecosystem": s.Ecosystem, "evidence": ev})
			}
		case s.Label == 0 && !sig.anySignal:
			tn++
		}
	}
	ratio := func(num, den int) float64 {
		if den == 0 {
			return 0
		}
		return float64(num) / float64(den)
	}
	round4 := func(v float64) float64 { return float64(int(v*10000+0.5)) / 10000 }
	precision := ratio(tp, tp+fp)
	recall := ratio(tp, tp+fn)
	f1 := 0.0
	if precision+recall != 0 {
		f1 = 2 * precision * recall / (precision + recall)
	}
	fpr := ratio(fp, fp+tn)
	meta := doc.Meta
	if meta == nil {
		meta = map[string]any{}
	}
	return map[string]any{
		"dataset":                  datasetPath,
		"dataset_meta":             meta,
		"evaluated_at":             time.Now().Format("2006-01-02T15:04:05-0700"),
		"counts":                   map[string]any{"total": len(doc.Samples), "tp": tp, "fp": fp, "tn": tn, "fn": fn},
		"metrics":                  map[string]any{"precision": round4(precision), "recall": round4(recall), "f1": round4(f1), "false_positive_rate": round4(fpr)},
		"per_signal_hits":          map[string]any{"malicious_db_hits": maliciousHits, "typosquat_hits": typosquatHits},
		"missed_malicious_samples": missed,
		"false_positive_samples":   falsePos,
	}, nil
}

func ToMarkdown(report map[string]any) string {
	m, _ := report["metrics"].(map[string]any)
	c, _ := report["counts"].(map[string]any)
	hits, _ := report["per_signal_hits"].(map[string]any)
	var b strings.Builder
	b.WriteString("# 恶意包检测质量自检报告（G-18）\n\n")
	fmt.Fprintf(&b, "- 数据集：`%v`（评估时间 %v）\n", report["dataset"], report["evaluated_at"])
	fmt.Fprintf(&b, "- 样本：%v（TP %v / FP %v / TN %v / FN %v）\n", c["total"], c["tp"], c["fp"], c["tn"], c["fn"])
	fmt.Fprintf(&b, "- **Precision %v ｜ Recall %v ｜ F1 %v ｜ 误报率 %v**\n", m["precision"], m["recall"], m["f1"], m["false_positive_rate"])
	fmt.Fprintf(&b, "- 信号命中：恶意库直配 %v 次；typosquat 相似度 %v 次\n\n", hits["malicious_db_hits"], hits["typosquat_hits"])
	b.WriteString("## 未命中的恶意样例（补库线索，Top 30）\n\n| 包名 | 生态 | OSV |\n|---|---|---|\n")
	if list, ok := report["missed_malicious_samples"].([]map[string]any); ok {
		for _, s := range list {
			fmt.Fprintf(&b, "| %v | %v | %v |\n", s["name"], s["ecosystem"], s["osv_id"])
		}
	}
	b.WriteString("\n## 误报样例（按证据复核，Top 30）\n\n| 包名 | 生态 | 证据 |\n|---|---|---|\n")
	if list, ok := report["false_positive_samples"].([]map[string]any); ok {
		for _, s := range list {
			ev, _ := s["evidence"].(map[string]any)
			fmt.Fprintf(&b, "| %v | %v | %v:%v |\n", s["name"], s["ecosystem"], ev["typosquat_signal"], ev["similar_to"])
		}
	}
	return b.String()
}

// DefaultDatasetPath 暴露给 CLI/scheduler。
func DefaultDatasetPath(explicit string) (string, error) { return findDataset(explicit) }

// WriteOutputs 写出 detection-quality-<stamp>.json 与 detection-quality-latest.md。
func WriteOutputs(report map[string]any, outDir string, now time.Time) (string, string, error) {
	if strings.TrimSpace(outDir) == "" {
		outDir = "/app/data/quality"
	}
	if err := os.MkdirAll(outDir, 0o755); err != nil {
		return "", "", err
	}
	stamp := now.Format("20060102-1504")
	jsonPath := filepath.Join(outDir, "detection-quality-"+stamp+".json")
	mdPath := filepath.Join(outDir, "detection-quality-latest.md")
	raw, err := json.MarshalIndent(report, "", " ")
	if err != nil {
		return "", "", err
	}
	if err := os.WriteFile(jsonPath, raw, 0o644); err != nil {
		return "", "", err
	}
	if err := os.WriteFile(mdPath, []byte(ToMarkdown(report)), 0o644); err != nil {
		return "", "", err
	}
	return jsonPath, mdPath, nil
}
