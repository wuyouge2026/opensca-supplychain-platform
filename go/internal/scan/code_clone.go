package scan

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

// 本文件是 Python core/engines/scancode_engine.py（CodeCloneEngine）与
// core/aggregator/result_merger.py::merge_to_findings_code_clone 的 Go 移植（Phase 3d）：
//   - Phase 1 scancode-toolkit（Docker）在 Go 侧未启用（镜像未预置 scancode / 无 Docker socket）；
//   - Phase 2 MinHash（纯 Go）：源码文件 shingle → 64 维 MinHash 签名 → 已知指纹库比对优先，
//     无命中时项目内 LSH 分带跨文件克隆检测（阈值 0.6、512KB/800 文件闸门、跳过配置类扩展名）；
//   - Phase 3 license_header 默认关闭（FP-CLONE-01，仅诊断用），Go 不产出 license_header 克隆。

const (
	cloneMaxFileBytes   = 512 * 1024
	cloneMaxFiles       = 800
	cloneMinHashBands   = 8
	cloneMinHashHashes  = 64
	cloneShingleSize    = 5
	cloneMinHashDefault = 0.6
)

var cloneSourceExtensions = map[string]bool{
	".py": true, ".js": true, ".jsx": true, ".ts": true, ".tsx": true, ".java": true, ".go": true, ".rs": true,
	".c": true, ".cpp": true, ".h": true, ".hpp": true, ".cs": true, ".rb": true, ".php": true, ".swift": true,
	".kt": true, ".scala": true, ".m": true, ".mm": true, ".vue": true, ".svelte": true, ".css": true,
	".scss": true, ".less": true, ".html": true, ".xml": true, ".yaml": true, ".yml": true, ".json": true,
	".toml": true, ".cfg": true, ".conf": true, ".sh": true, ".bash": true, ".zsh": true, ".ps1": true,
	".gradle": true, ".sbt": true, ".cmake": true, ".makefile": true, ".dockerfile": true,
}

var cloneConfigOnlyExtensions = map[string]bool{
	".yaml": true, ".yml": true, ".json": true, ".xml": true, ".toml": true, ".cfg": true, ".conf": true,
	".ini": true, ".properties": true, ".plist": true, ".env": true,
}

var cloneFirstClassExtensions = map[string]bool{
	".py": true, ".js": true, ".jsx": true, ".ts": true, ".tsx": true, ".java": true, ".go": true, ".rs": true,
	".c": true, ".cpp": true, ".h": true, ".hpp": true, ".cs": true, ".rb": true, ".php": true, ".swift": true,
	".kt": true, ".scala": true, ".m": true, ".mm": true, ".vue": true, ".svelte": true,
}

var cloneExcludeDirs = map[string]bool{
	".git": true, ".svn": true, "__pycache__": true, "node_modules": true,
	".venv": true, "venv": true, ".tox": true, "dist": true, "build": true, ".eggs": true,
	"target": true, ".gradle": true, "vendor": true, ".terraform": true,
}

var cloneExcludeFiles = map[string]bool{
	"package-lock.json": true, "yarn.lock": true, "pnpm-lock.yaml": true,
	"Gemfile.lock": true, "poetry.lock": true, "Cargo.lock": true,
	"go.sum": true, "composer.lock": true,
}

var cloneWordPattern = regexp.MustCompile(`[A-Za-z0-9_]+`)

// collectCloneSourceFiles 对齐 _collect_source_files(apply_caps=True)：真源码优先采样。
func collectCloneSourceFiles(projectPath string) ([]string, error) {
	info, err := os.Stat(projectPath)
	if err != nil || !info.IsDir() {
		return nil, fmt.Errorf("项目路径不是目录: %s", projectPath)
	}
	files := []string{}
	err = filepath.WalkDir(projectPath, func(path string, d os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return nil
		}
		if d.IsDir() {
			if path != projectPath && cloneExcludeDirs[d.Name()] {
				return filepath.SkipDir
			}
			return nil
		}
		name := d.Name()
		if cloneExcludeFiles[name] {
			return nil
		}
		lower := strings.ToLower(name)
		ext := strings.ToLower(filepath.Ext(name))
		isSource := cloneSourceExtensions[ext] || lower == "makefile" || lower == "dockerfile" || lower == "gemfile" || lower == "cmakelists.txt"
		if !isSource {
			return nil
		}
		if cloneConfigOnlyExtensions[ext] {
			// FP-CLONE-01：纯配置/标记文件默认不参与克隆采样。
			return nil
		}
		if fi, statErr := d.Info(); statErr == nil && fi.Size() > cloneMaxFileBytes {
			return nil
		}
		files = append(files, path)
		return nil
	})
	if err != nil {
		return nil, err
	}
	sort.Strings(files)
	if len(files) > cloneMaxFiles {
		first := []string{}
		others := []string{}
		for _, f := range files {
			if cloneFirstClassExtensions[strings.ToLower(filepath.Ext(f))] {
				first = append(first, f)
			} else {
				others = append(others, f)
			}
		}
		kept := append([]string{}, first[:minInt(len(first), cloneMaxFiles)]...)
		if len(kept) < cloneMaxFiles {
			need := cloneMaxFiles - len(kept)
			kept = append(kept, others[:minInt(len(others), need)]...)
		}
		files = kept
	}
	return files, nil
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}

// cloneMinHash 对齐 _compute_minhash：每个 shingle 只算一次 SHA256 前 8 位，
// 再用 (seed*2+1)*0x9E3779B1 的 32 位乘法散列取最小值。
func cloneMinHash(path string) map[uint32]struct{} {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	words := cloneWordPattern.FindAllString(strings.ToLower(string(raw)), -1)
	if len(words) < cloneShingleSize {
		return nil
	}
	shingleHashes := map[uint32]struct{}{}
	for i := 0; i+cloneShingleSize <= len(words); i++ {
		shingle := strings.Join(words[i:i+cloneShingleSize], " ")
		sum := sha256.Sum256([]byte(shingle))
		shingleHashes[binary.BigEndian.Uint32(sum[:4])] = struct{}{}
	}
	if len(shingleHashes) == 0 {
		return nil
	}
	sig := map[uint32]struct{}{}
	for seed := uint64(1); seed <= cloneMinHashHashes; seed++ {
		mult := uint32(((seed * 2) + 1) * 0x9E3779B1)
		var minHash uint32
		first := true
		for h := range shingleHashes {
			v := h * mult
			if first || v < minHash {
				minHash = v
				first = false
			}
		}
		if !first {
			sig[minHash] = struct{}{}
		}
	}
	return sig
}

func cloneJaccard(a, b map[uint32]struct{}) float64 {
	if len(a) == 0 || len(b) == 0 {
		return 0
	}
	inter := 0
	if len(a) > len(b) {
		a, b = b, a
	}
	for v := range a {
		if _, ok := b[v]; ok {
			inter++
		}
	}
	union := len(a) + len(b) - inter
	if union == 0 {
		return 0
	}
	return float64(inter) / float64(union)
}

// loadCloneFingerprints 读取已知开源组件 MinHash 指纹库（{component: [hash,...]}）。
func loadCloneFingerprints(path string) map[string]map[uint32]struct{} {
	path = strings.TrimSpace(path)
	if path == "" {
		return nil
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	parsed := map[string][]uint32{}
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return nil
	}
	out := make(map[string]map[uint32]struct{}, len(parsed))
	for name, sigs := range parsed {
		set := make(map[uint32]struct{}, len(sigs))
		for _, v := range sigs {
			set[v] = struct{}{}
		}
		if len(set) > 0 {
			out[name] = set
		}
	}
	return out
}

func cloneRound2(v float64) float64 {
	return float64(int(v*100+0.5)) / 100
}

// RunCodeClone 执行 MinHash 代码克隆检测（对应 CodeCloneEngine._scan_with_minhash）。
func RunCodeClone(projectPath, fingerprintsPath string) ([]map[string]any, string, error) {
	files, err := collectCloneSourceFiles(projectPath)
	if err != nil {
		return nil, "", err
	}
	clones := []map[string]any{}
	if len(files) == 0 {
		return clones, "minhash", nil
	}
	signatures := map[string]map[uint32]struct{}{}
	for _, file := range files {
		if sig := cloneMinHash(file); len(sig) > 0 {
			signatures[file] = sig
		}
	}
	if fingerprints := loadCloneFingerprints(fingerprintsPath); len(fingerprints) > 0 {
		names := make([]string, 0, len(fingerprints))
		for name := range fingerprints {
			names = append(names, name)
		}
		sort.Strings(names)
		for _, file := range sortedCloneKeys(signatures) {
			sig := signatures[file]
			bestName := ""
			bestScore := 0.0
			for _, name := range names {
				score := cloneJaccard(sig, fingerprints[name])
				if score > bestScore {
					bestScore = score
					bestName = name
				}
			}
			if bestName != "" && bestScore >= cloneMinHashDefault {
				clones = append(clones, map[string]any{
					"component_name":    bestName,
					"component_version": "",
					"match_type":        "minhash_fingerprint",
					"file_path":         file,
					"confidence":        cloneRound2(bestScore),
					"description":       fmt.Sprintf("文件与 %s 指纹相似 (相似度: %.0f%%)", bestName, bestScore*100),
					"evidence":          fmt.Sprintf("minhash_similarity=%.3f", bestScore),
				})
			}
		}
	}
	if len(clones) == 0 {
		clones = detectIntraProjectClones(signatures)
	}
	return clones, "minhash", nil
}

func sortedCloneKeys(m map[string]map[uint32]struct{}) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func detectIntraProjectClones(signatures map[string]map[uint32]struct{}) []map[string]any {
	clones := []map[string]any{}
	files := sortedCloneKeys(signatures)
	if len(files) < 2 {
		return clones
	}
	sigLen := 1 << 30
	for _, sig := range signatures {
		if len(sig) < sigLen {
			sigLen = len(sig)
		}
	}
	bandSize := sigLen / cloneMinHashBands
	if bandSize < 1 {
		bandSize = 1
	}
	type pair struct{ a, b int }
	buckets := map[string][]int{}
	for idx, file := range files {
		ordered := make([]uint32, 0, len(signatures[file]))
		for v := range signatures[file] {
			ordered = append(ordered, v)
		}
		sort.Slice(ordered, func(i, j int) bool { return ordered[i] < ordered[j] })
		for b := 0; b < cloneMinHashBands; b++ {
			start := b * bandSize
			if start+bandSize > len(ordered) {
				break
			}
			key := fmt.Sprintf("%d:", b)
			for _, v := range ordered[start : start+bandSize] {
				key += fmt.Sprintf("%d,", v)
			}
			buckets[key] = append(buckets[key], idx)
		}
	}
	candidates := map[pair]struct{}{}
	bucketKeys := make([]string, 0, len(buckets))
	for k := range buckets {
		bucketKeys = append(bucketKeys, k)
	}
	sort.Strings(bucketKeys)
	for _, k := range bucketKeys {
		members := buckets[k]
		if len(members) < 2 || len(members) > 64 {
			continue
		}
		for i := 0; i < len(members); i++ {
			for j := i + 1; j < len(members); j++ {
				a, b := members[i], members[j]
				if a > b {
					a, b = b, a
				}
				candidates[pair{a, b}] = struct{}{}
			}
		}
	}
	pairs := make([]pair, 0, len(candidates))
	for p := range candidates {
		pairs = append(pairs, p)
	}
	sort.Slice(pairs, func(i, j int) bool {
		if pairs[i].a != pairs[j].a {
			return pairs[i].a < pairs[j].a
		}
		return pairs[i].b < pairs[j].b
	})
	for _, p := range pairs {
		pathA, pathB := files[p.a], files[p.b]
		score := cloneJaccard(signatures[pathA], signatures[pathB])
		if score >= cloneMinHashDefault {
			clones = append(clones, map[string]any{
				"component_name":    filepath.Base(pathA),
				"component_version": "",
				"match_type":        "intra_project_clone",
				"file_path":         pathA + " ↔ " + pathB,
				"confidence":        cloneRound2(score),
				"description":       fmt.Sprintf("项目内文件克隆 (相似度: %.0f%%)", score*100),
				"evidence":          fmt.Sprintf("minhash_similarity=%.3f", score),
			})
		}
	}
	return clones
}

// MergeCodeCloneFindings 对齐 ResultMerger.merge_to_findings_code_clone。
func MergeCodeCloneFindings(items []map[string]any, calc *ScoreCalculator) []Finding {
	findings := make([]Finding, 0, len(items))
	for _, item := range items {
		matchType := getStr(item, "match_type", "unknown")
		if matchType == "license_header" {
			continue
		}
		componentName := getStr(item, "component_name", "unknown")
		componentVersion := getStr(item, "component_version", "")
		confidence := getFloat(item, "confidence", 0.5)
		filePath := getStr(item, "file_path", "")
		evidence := getStr(item, "evidence", "")
		severity := "medium"
		switch {
		case matchType == "license" || matchType == "license_header":
			severity = "medium"
		case matchType == "minhash_fingerprint":
			if confidence >= 0.7 {
				severity = "medium"
			} else {
				severity = "low"
			}
		case strings.HasPrefix(matchType, "package_ref"):
			severity = "medium"
		case matchType == "intra_project_clone":
			severity = "info"
		}
		recommendation := "请审查代码克隆情况，确认是否需要提取为公共模块。"
		if matchType == "license" || matchType == "license_header" {
			recommendation = fmt.Sprintf("代码中包含 %s 许可证引用，请确认该组件是否已声明为依赖，并检查许可证合规性。", componentName)
		} else if matchType == "minhash_fingerprint" {
			if componentVersion != "" {
				recommendation = fmt.Sprintf("代码片段与 %s@%s 高度相似，建议声明为正式依赖并移除重复代码。", componentName, componentVersion)
			} else {
				recommendation = fmt.Sprintf("代码片段与 %s 高度相似，建议确认是否使用了该组件并正确声明依赖。", componentName)
			}
		} else if strings.HasPrefix(matchType, "package_ref") {
			if componentVersion != "" {
				recommendation = fmt.Sprintf("检测到 %s@%s 包引用，建议通过包管理器统一管理依赖版本。", componentName, componentVersion)
			} else {
				recommendation = fmt.Sprintf("检测到 %s 包引用，建议通过包管理器声明依赖。", componentName)
			}
		}
		f := NewFinding()
		f.RuleID = "CODE_CLONE_" + strings.NewReplacer("-", "_", ".", "_").Replace(strings.ToUpper(componentName))
		f.RuleName = "CodeClone: " + componentName
		f.Category = "code_clone"
		f.Severity = severity
		f.Description = "[CodeClone] " + getStr(item, "description", "")
		f.Recommendation = recommendation
		f.ExtraData = map[string]any{
			"source":          "code-clone",
			"match_type":      matchType,
			"confidence":      confidence,
			"file_path":       filePath,
			"evidence":        evidence,
			"clone_component": componentName,
			"clone_version":   componentVersion,
			"base_score":      calc.RiskBaseScores["vulnerability.cvss_7_9"],
		}
		if filePath != "" {
			f.ComponentName = pyBasename(filePath)
		} else {
			f.ComponentName = componentName
		}
		f.ComponentVersion = componentVersion
		findings = append(findings, f)
	}
	return findings
}
