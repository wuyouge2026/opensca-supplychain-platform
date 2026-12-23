package scan

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strings"
	"time"
)

// 本文件对应 Python cli/scan_engine.py 的组件构建辅助函数（依赖文档组件注入、
// 从发现反推组件）与 core/purl_normalizer.py, core/report/sbom/cyclonedx_ext.py。

// EcosystemMap 是语言 → PURL 类型的映射（对齐 ECOSYSTEM_MAP）。
var EcosystemMap = map[string]string{
	"python": "pypi", "javascript": "npm", "java": "maven", "golang": "golang",
	"rust": "cargo", "ruby": "gem", "php": "packagist", "dotnet": "nuget",
	"csharp": "nuget", "swift": "swift", "kotlin": "maven", "scala": "maven",
	"cpp": "conan", "c++": "conan", "dart": "pub", "typescript": "npm",
	"js": "npm", "ts": "npm",
}

// FullNameFromPURL 从 npm PURL 还原带作用域的完整包名（对齐 full_name_from_purl）。
func FullNameFromPURL(purl string) string {
	if purl == "" || !strings.HasPrefix(purl, "pkg:npm/") {
		return ""
	}
	pathPart := purl[len("pkg:npm/"):]
	if idx := strings.LastIndex(pathPart, "@"); idx >= 0 {
		pathPart = pathPart[:idx]
	}
	pathPart = strings.ReplaceAll(pathPart, "%40", "@")
	if !strings.HasPrefix(pathPart, "@") {
		return ""
	}
	scope, name, found := strings.Cut(pathPart, "/")
	if !found || scope == "" || scope == "@" || name == "" {
		return ""
	}
	return scope + "/" + name
}

// GeneratePURL 从组件元数据生成 PURL（对齐 generate_purl）。
func GeneratePURL(c Component) string {
	if c.Name == "" {
		return ""
	}
	pkgType := EcosystemMap[strings.ToLower(strings.TrimSpace(c.Language))]
	if pkgType == "" {
		pkgType = "generic"
	}
	name := strings.ToLower(strings.TrimSpace(c.Name))
	version := strings.ToLower(strings.TrimSpace(c.Version))
	namespace := ""
	if pkgType == "npm" && strings.HasPrefix(name, "@") {
		if parts := strings.SplitN(name, "/", 2); len(parts) == 2 {
			namespace = "%40" + parts[0][1:]
			name = parts[1]
		}
	} else if pkgType == "maven" && c.Vendor != "" || c.Vendor != "" {
		namespace = strings.ToLower(strings.TrimSpace(c.Vendor))
	}
	if namespace != "" {
		return "pkg:" + pkgType + "/" + namespace + "/" + name + "@" + version
	}
	return "pkg:" + pkgType + "/" + name + "@" + version
}

// NormalizePURL 规范化 PURL（对齐 normalize_purl）。
func NormalizePURL(purl string) string {
	if purl == "" {
		return ""
	}
	purl = strings.ToLower(strings.TrimSpace(purl))
	if !strings.HasPrefix(purl, "pkg:") {
		purl = "pkg:" + purl
	}
	if strings.HasPrefix(purl, "pkg:npm/") {
		after := purl[len("pkg:npm/"):]
		positions := []int{}
		for i, c := range after {
			if c == '@' {
				positions = append(positions, i)
			}
		}
		if len(positions) >= 2 {
			last := positions[len(positions)-1]
			pathPart := strings.ReplaceAll(after[:last], "@", "%40")
			purl = "pkg:npm/" + pathPart + after[last:]
		} else if len(positions) == 1 && strings.HasPrefix(after, "@") {
			pathPart := strings.Replace(after, "@", "%40", 1)
			purl = "pkg:npm/" + pathPart
		}
	}
	return purl
}

type dependencyComponent struct {
	Name    string
	Version string
	Purl    string
	PkgType string
	BomRef  string
}

// iterDependencyComponents 对齐 _iter_dependency_components。
func iterDependencyComponents(document map[string]any) []dependencyComponent {
	rawComponents, ok := document["components"].([]any)
	if !ok {
		return nil
	}
	out := []dependencyComponent{}
	for _, raw := range rawComponents {
		item, ok := raw.(map[string]any)
		if !ok {
			continue
		}
		name := strings.TrimSpace(getStr(item, "name", ""))
		if name == "" {
			continue
		}
		purl := strings.TrimSpace(getStr(item, "purl", ""))
		if full := FullNameFromPURL(purl); full != "" {
			name = full
		}
		out = append(out, dependencyComponent{
			Name:    name,
			Version: strings.TrimSpace(getStr(item, "version", "")),
			Purl:    purl,
			PkgType: strings.TrimSpace(getStr(item, "type", "")),
			BomRef:  strings.TrimSpace(getStr(item, "bom-ref", "")),
		})
	}
	return out
}

// ComponentsFromDependencyDocument 把依赖文档组件转为 Component（规则前置注入用）。
func ComponentsFromDependencyDocument(document map[string]any) []Component {
	entries := iterDependencyComponents(document)
	out := make([]Component, 0, len(entries))
	for _, e := range entries {
		version := e.Version
		if version == "" {
			version = "unknown"
		}
		out = append(out, Component{
			Name:     e.Name,
			Version:  version,
			Language: e.PkgType,
			Purl:     e.Purl,
			Paths:    []string{},
			RawMetadata: map[string]any{
				"component_source": "dependency-document",
				"bom_ref":          e.BomRef,
			},
		})
	}
	return out
}

// ComponentFindingsFromDependencyDocument 把依赖文档组件转为占位 Finding（供反推组件）。
func ComponentFindingsFromDependencyDocument(document map[string]any) []Finding {
	entries := iterDependencyComponents(document)
	out := make([]Finding, 0, len(entries))
	for _, e := range entries {
		f := NewFinding()
		f.RuleID = "DEPENDENCY_COMPONENT"
		f.RuleName = "依赖清单组件"
		f.Category = "dependency"
		f.Severity = "info"
		desc := "依赖文档中的组件：" + e.Name
		if e.Version != "" {
			desc += "@" + e.Version
		}
		f.Description = desc
		f.ExtraData = map[string]any{
			"source":                "dependency-document",
			"purl":                  e.Purl,
			"pkg_type":              e.PkgType,
			"bom_ref":               e.BomRef,
			"component_placeholder": true,
		}
		f.ComponentName = e.Name
		f.ComponentVersion = e.Version
		out = append(out, f)
	}
	return out
}

var componentSources = map[string]bool{
	"trivy": true, "osv-scanner": true, "depreach": true, "dependency-document": true,
}

// BackfillComponentsFromFindings 用 SCA 引擎发现反推组件清单（对齐 backfill_components_from_findings）。
func BackfillComponentsFromFindings(enhanced []EnhancedComponent, allFindings []Finding) []EnhancedComponent {
	if enhanced == nil {
		enhanced = []EnhancedComponent{}
	}
	known := map[string]bool{}
	for _, ec := range enhanced {
		known[strings.ToLower(strings.TrimSpace(ec.Component.Name))+"\x00"+strings.TrimSpace(ec.Component.Version)] = true
	}
	type group struct {
		key      string
		findings []Finding
	}
	order := []string{}
	groups := map[string]*group{}
	for _, f := range allFindings {
		rawSource := getStr(f.ExtraData, "source", "")
		sources := []string{}
		for _, part := range strings.Split(rawSource, "+") {
			if t := strings.TrimSpace(part); t != "" {
				sources = append(sources, t)
			}
		}
		if len(sources) > 0 {
			matched := false
			for _, s := range sources {
				if componentSources[s] {
					matched = true
					break
				}
			}
			if !matched {
				continue
			}
		}
		name := strings.TrimSpace(f.ComponentName)
		if name == "" {
			continue
		}
		version := strings.TrimSpace(f.ComponentVersion)
		key := strings.ToLower(name) + "\x00" + version
		if known[key] {
			continue
		}
		// 同一 key 可能跨多个非连续位置：Python 用 dict 聚集（按首次出现排序）
		g, exists := groups[key]
		if !exists {
			g = &group{key: key}
			groups[key] = g
			order = append(order, key)
		}
		g.findings = append(g.findings, f)
	}
	for _, key := range order {
		g := groups[key]
		first := g.findings[0]
		path := getStr(first.ExtraData, "pkg_path", "")
		lang := getStr(first.ExtraData, "pkg_type", "")
		if lang == "" {
			lang = getStr(first.ExtraData, "ecosystem", "")
		}
		version := strings.TrimSpace(first.ComponentVersion)
		if version == "" {
			version = "unknown"
		}
		paths := []string{}
		if path != "" {
			paths = append(paths, path)
		}
		comp := Component{
			Name:     strings.TrimSpace(first.ComponentName),
			Version:  version,
			Language: lang,
			Paths:    paths,
			Purl:     getStr(first.ExtraData, "purl", ""),
			RawMetadata: map[string]any{
				"component_source":         getStr(first.ExtraData, "source", ""),
				"backfilled_from_findings": true,
			},
		}
		ec := EnhancedComponent{
			Component:    comp,
			Findings:     append([]Finding{}, g.findings...),
			SuggestedFix: map[string]any{},
		}
		enhanced = append(enhanced, ec)
	}
	return enhanced
}

// EnsureFindingsSlices 把 Finding 列表中的 nil extra_data/status 归一，避免序列化出现 null。
func normalizeFinding(f Finding) Finding {
	if f.ExtraData == nil {
		f.ExtraData = map[string]any{}
	}
	if f.Status == "" {
		f.Status = "open"
	}
	return f
}

// ---- CycloneDX SBOM 生成（对齐 core/report/sbom/cyclonedx_ext.py）----

var cyclonedxHashAlgs = map[string]bool{
	"MD5": true, "SHA-1": true, "SHA-256": true, "SHA-384": true, "SHA-512": true,
	"SHA3-256": true, "SHA3-512": true, "BLAKE2b-256": true, "BLAKE2b-512": true,
}

func indexTrivyHashes(trivyDoc map[string]any) map[string][]map[string]any {
	index := map[string][]map[string]any{}
	if trivyDoc == nil {
		return index
	}
	components, _ := trivyDoc["components"].([]any)
	for _, raw := range components {
		c, ok := raw.(map[string]any)
		if !ok {
			continue
		}
		hashes := []map[string]any{}
		rawHashes, _ := c["hashes"].([]any)
		for _, hr := range rawHashes {
			h, ok := hr.(map[string]any)
			if !ok {
				continue
			}
			content := getStr(h, "content", "")
			alg := strings.ToUpper(getStr(h, "alg", ""))
			if content == "" || !cyclonedxHashAlgs[alg] {
				continue
			}
			hashes = append(hashes, map[string]any{"alg": alg, "content": content})
		}
		if len(hashes) == 0 {
			continue
		}
		purl := getStr(c, "purl", "")
		name := getStr(c, "name", "")
		version := getStr(c, "version", "")
		if purl != "" {
			if _, ok := index[purl]; !ok {
				index[purl] = hashes
			}
		}
		if name != "" && version != "" {
			key := name + "@" + version
			if _, ok := index[key]; !ok {
				index[key] = hashes
			}
		}
	}
	return index
}

func componentIdentityHash(comp Component) string {
	identity := comp.Name + "@" + comp.Version
	if comp.Purl != "" {
		identity = comp.Purl
	}
	if comp.Vendor != "" {
		identity += "|" + comp.Vendor
	}
	if comp.Language != "" {
		identity += "|" + comp.Language
	}
	sum := sha256.Sum256([]byte(identity))
	return hex.EncodeToString(sum[:])
}

// MapComponentToGB 对齐 gb_t_43698.map_component_to_gb。
func MapComponentToGB(component Component, findings []Finding) map[string]any {
	vulnIDs := []string{}
	for _, f := range findings {
		if f.Category == "vulnerability" {
			vulnIDs = append(vulnIDs, f.RuleID)
		}
	}
	license := component.LicenseSpdxID
	if license == "" {
		license = component.LicenseName
	}
	return map[string]any{
		"software_name":  component.Name,
		"version":        component.Version,
		"supplier":       component.Vendor,
		"license":        license,
		"purl":           component.Purl,
		"dependency":     "",
		"vuln_id":        strings.Join(vulnIDs, "; "),
		"component_type": component.Language,
	}
}

func trivyEdgesToBomRefs(trivyDoc map[string]any, components []EnhancedComponent, rootRef string) []map[string]any {
	byKey := map[string]string{}
	byPurl := map[string]string{}
	for _, ec := range components {
		comp := ec.Component
		ref := comp.Purl
		if ref == "" {
			ref = "pkg:generic/" + comp.Name + "@" + comp.Version
		}
		if comp.Name != "" && comp.Version != "" {
			byKey[strings.ToLower(comp.Name+"@"+comp.Version)] = ref
		}
		if comp.Purl != "" {
			byPurl[comp.Purl] = ref
		}
	}
	trivyComponents := map[string]map[string]any{}
	if trivyDoc != nil {
		rawComponents, _ := trivyDoc["components"].([]any)
		for _, raw := range rawComponents {
			entry, ok := raw.(map[string]any)
			if !ok {
				continue
			}
			for _, key := range []string{getStr(entry, "bom-ref", ""), getStr(entry, "purl", "")} {
				if key != "" {
					trivyComponents[key] = entry
				}
			}
		}
	}
	resolve := func(reference string) string {
		if reference == "" {
			return ""
		}
		if hit, ok := byPurl[reference]; ok {
			return hit
		}
		entry := trivyComponents[reference]
		if rootRef != "" && entry != nil {
			typ := getStr(entry, "type", "")
			if typ == "application" || typ == "file" {
				return rootRef
			}
		}
		name := getStr(entry, "name", "")
		version := getStr(entry, "version", "")
		if name != "" && version != "" {
			if hit, ok := byKey[strings.ToLower(name+"@"+version)]; ok {
				return hit
			}
		}
		if name != "" {
			prefix := strings.ToLower(name) + "@"
			candidates := map[string]bool{}
			for k, v := range byKey {
				if strings.HasPrefix(k, prefix) {
					candidates[v] = true
				}
			}
			if len(candidates) == 1 {
				for v := range candidates {
					return v
				}
			}
		}
		return ""
	}
	edges := []map[string]any{}
	if trivyDoc == nil {
		return edges
	}
	rawDeps, _ := trivyDoc["dependencies"].([]any)
	for _, raw := range rawDeps {
		item, ok := raw.(map[string]any)
		if !ok {
			continue
		}
		source := resolve(getStr(item, "ref", ""))
		if source == "" {
			continue
		}
		targets := []string{}
		seen := map[string]bool{}
		rawTargets, _ := item["dependsOn"].([]any)
		for _, tr := range rawTargets {
			target := resolve(pyStringOr(tr, ""))
			if target != "" && target != source && !seen[target] {
				seen[target] = true
				targets = append(targets, target)
			}
		}
		if len(targets) > 0 {
			edges = append(edges, map[string]any{"ref": source, "dependsOn": targets})
		}
	}
	return edges
}

// GenerateCycloneDXSBOM 生成 CycloneDX 1.5 SBOM（对齐 generate_cyclonedx_sbom）。
// openscaResult 可为 nil；trivyDependencies 为 trivy cyclonedx 文档（可为 nil）。
func GenerateCycloneDXSBOM(projectName string, components []EnhancedComponent, openscaResult *OpenSCAResult, trivyDependencies map[string]any, now time.Time) map[string]any {
	artifactHashes := indexTrivyHashes(trivyDependencies)
	cyclonedxComponents := make([]map[string]any, 0, len(components))
	for _, ec := range components {
		comp := ec.Component
		bomRef := comp.Purl
		if bomRef == "" {
			bomRef = "pkg:generic/" + comp.Name + "@" + comp.Version
		}
		realHashes := artifactHashes[bomRef]
		if len(realHashes) == 0 {
			realHashes = artifactHashes[comp.Name+"@"+comp.Version]
		}
		var hashes []map[string]any
		hashSource := "identity"
		if len(realHashes) > 0 {
			hashes = realHashes
			hashSource = "artifact"
		} else {
			hashes = []map[string]any{{"alg": "SHA-256", "content": componentIdentityHash(comp)}}
		}
		gbEntry := MapComponentToGB(comp, ec.Findings)
		gbEntry["hash_source"] = hashSource
		desc := comp.Name
		if comp.Vendor != "" {
			desc = comp.Vendor + "/" + comp.Name
		}
		entry := map[string]any{
			"bom-ref":     bomRef,
			"type":        "library",
			"name":        comp.Name,
			"version":     comp.Version,
			"hashes":      hashes,
			"description": desc,
			"gb_sbom":     gbEntry,
		}
		if comp.Purl != "" {
			entry["purl"] = comp.Purl
		}
		if comp.Vendor != "" {
			entry["group"] = comp.Vendor
		}
		refs := []map[string]any{}
		refTypes := map[string]string{
			"source_repository_url": "vcs", "vcs_url": "vcs",
			"repository_url": "distribution", "homepage": "website",
		}
		for _, srcKey := range []string{"source_repository_url", "vcs_url", "repository_url", "homepage"} {
			if val := getStr(comp.RawMetadata, srcKey, ""); val != "" {
				refs = append(refs, map[string]any{"type": refTypes[srcKey], "url": val})
			}
		}
		if len(refs) > 0 {
			entry["externalReferences"] = refs
		}
		cyclonedxComponents = append(cyclonedxComponents, entry)
	}
	rootRef := ""
	if projectName != "" {
		rootRef = "pkg:generic/" + projectName + ":root"
	}
	var extraEdges []map[string]any
	if trivyDependencies != nil {
		extraEdges = trivyEdgesToBomRefs(trivyDependencies, components, rootRef)
	}
	if len(extraEdges) > 0 && rootRef != "" {
		for _, edge := range extraEdges {
			if getStr(edge, "ref", "") == rootRef {
				cyclonedxComponents = append(cyclonedxComponents, map[string]any{
					"bom-ref":     rootRef,
					"type":        "application",
					"name":        projectName,
					"version":     "",
					"description": projectName + "（项目根节点，由 trivy 依赖关系推导）",
				})
				break
			}
		}
	}
	dependencies := buildDependencyGraph(components, openscaResult, extraEdges)
	return map[string]any{
		"$schema":      "http://cyclonedx.org/schema/bom-1.5.schema.json",
		"bomFormat":    "CycloneDX",
		"specVersion":  "1.5",
		"serialNumber": "urn:uuid:" + projectName + "-" + now.Format("20060102150405"),
		"version":      1,
		"metadata": map[string]any{
			"timestamp": now.UTC().Format("2006-01-02T15:04:05Z"),
			"tools":     []map[string]any{{"vendor": "opensca-scanner", "name": "OpenSCA Scanner"}},
			"component": map[string]any{"name": projectName, "type": "application"},
		},
		"components":   cyclonedxComponents,
		"dependencies": dependencies,
	}
}

func buildDependencyGraph(components []EnhancedComponent, openscaResult *OpenSCAResult, extraEdges []map[string]any) []map[string]any {
	if len(extraEdges) > 0 {
		return extraEdges
	}
	edges := []map[string]any{}
	if openscaResult != nil && openscaResult.RawJSON != nil {
		rawDeps, _ := openscaResult.RawJSON["dependencies"].([]any)
		if rawDeps == nil {
			rawDeps, _ = openscaResult.RawJSON["depends_on"].([]any)
		}
		bomRefMap := map[string]string{}
		for _, ec := range components {
			comp := ec.Component
			ref := comp.Purl
			if ref == "" {
				ref = "pkg:generic/" + comp.Name + "@" + comp.Version
			}
			bomRefMap[comp.Name] = ref
		}
		for _, raw := range rawDeps {
			dep, ok := raw.(map[string]any)
			if !ok {
				continue
			}
			depRef, ok := bomRefMap[getStr(dep, "name", "")]
			if !ok {
				continue
			}
			depends := []string{}
			if rawDepends, ok := dep["depends"].([]any); ok {
				for _, dn := range rawDepends {
					if dRef, ok := bomRefMap[pyStringOr(dn, "")]; ok {
						depends = append(depends, dRef)
					}
				}
			}
			if len(depends) > 0 {
				edges = append(edges, map[string]any{"ref": depRef, "dependsOn": depends})
			}
		}
	}
	if len(edges) == 0 {
		for _, ec := range components {
			comp := ec.Component
			ref := comp.Purl
			if ref == "" {
				ref = "pkg:generic/" + comp.Name + "@" + comp.Version
			}
			edges = append(edges, map[string]any{"ref": ref, "dependsOn": []string{}})
		}
	}
	return edges
}

// DirectDependencyRefs 从 CycloneDX 依赖图取直接依赖键集合（对齐 _direct_dependency_refs）。
func DirectDependencyRefs(document map[string]any) map[string]bool {
	keys := map[string]bool{}
	if document == nil {
		return keys
	}
	metadata, _ := document["metadata"].(map[string]any)
	rootComp, _ := metadata["component"].(map[string]any)
	rootRef := strings.TrimSpace(getStr(rootComp, "bom-ref", ""))
	rawComponents, compOK := document["components"].([]any)
	rawDependencies, depOK := document["dependencies"].([]any)
	if rootRef == "" || !compOK || !depOK {
		return keys
	}
	byRef := map[string]map[string]any{}
	for _, raw := range rawComponents {
		item, ok := raw.(map[string]any)
		if !ok {
			continue
		}
		if ref := strings.TrimSpace(getStr(item, "bom-ref", "")); ref != "" {
			byRef[ref] = item
		}
		// 部分 CycloneDX 生成器的 dependsOn 引用 purl 而不是 bom-ref；两者都登记，
		// 否则直接依赖会被漏掉，direct_only 结果不完整。
		if purl := strings.TrimSpace(getStr(item, "purl", "")); purl != "" {
			if _, exists := byRef[purl]; !exists {
				byRef[purl] = item
			}
		}
	}
	edges := map[string][]string{}
	for _, raw := range rawDependencies {
		dep, ok := raw.(map[string]any)
		if !ok {
			continue
		}
		ref := strings.TrimSpace(getStr(dep, "ref", ""))
		if ref == "" {
			continue
		}
		children := []string{}
		if rawChildren, ok := dep["dependsOn"].([]any); ok {
			for _, c := range rawChildren {
				if s, ok := c.(string); ok {
					children = append(children, s)
				}
			}
		}
		edges[ref] = children
	}
	keyOf := func(ref string) string {
		item := byRef[ref]
		if item == nil {
			return ""
		}
		name := strings.TrimSpace(getStr(item, "name", ""))
		if full := FullNameFromPURL(strings.TrimSpace(getStr(item, "purl", ""))); full != "" {
			name = full
		}
		version := strings.TrimSpace(getStr(item, "version", ""))
		if version != "" {
			return name + "@" + version
		}
		return name
	}
	for _, firstRef := range edges[rootRef] {
		first := byRef[firstRef]
		children := edges[firstRef]
		firstType := ""
		if first != nil {
			firstType = strings.ToLower(strings.TrimSpace(getStr(first, "type", "")))
		}
		if firstType == "file" || len(children) > 0 {
			for _, childRef := range children {
				if k := keyOf(childRef); k != "" {
					keys[k] = true
				}
			}
			continue
		}
		if k := keyOf(firstRef); k != "" {
			keys[k] = true
		}
	}
	delete(keys, "")
	return keys
}

// MarshalIndentNoEscape 输出与 Python json.dumps(ensure_ascii=False, indent=2) 等效的 JSON。
// encoding/json 默认会转义 <, >, &；这里关闭 HTML 转义以保持报告可读且与 Python 一致。
func MarshalIndentNoEscape(v any) ([]byte, error) {
	var buf strings.Builder
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return []byte(strings.TrimRight(buf.String(), "\n") + "\n"), nil
}
