package httpapi

import (
	"net/http"
	"sort"
	"strings"
)

// supplyChainGraph 是 Python core/analysis/supply_chain_graph.py 的 Go 移植（Phase 3e）：
// 输入 components/dependencies/findings/binary_components/severity_weights/top_n，
// 输出 nodes/edges/criticalPath/stats/summary（与 Python 响应字段一致）。

var graphDefaultSeverityWeights = []string{"critical", "high", "medium", "low", "info"}
var graphDefaultWeights = map[string]int{"critical": 40, "high": 20, "medium": 8, "low": 3, "info": 1}
var graphSeverityAlias = map[string]string{
	"极危": "critical", "严重": "critical", "高危": "high", "中危": "medium",
	"低危": "low", "信息": "info", "安全": "info",
}

type graphNode struct {
	ID                 string   `json:"id"`
	Name               string   `json:"name"`
	Version            string   `json:"version"`
	Ecosystem          string   `json:"ecosystem"`
	Source             string   `json:"source"`
	Score              float64  `json:"score"`
	MaxSeverity        string   `json:"maxSeverity"`
	VulnerabilityCount int      `json:"vulnerabilityCount"`
	Flags              []string `json:"flags"`
	Direct             bool     `json:"direct"`
	Depth              int      `json:"depth"`
}

func graphStr(m map[string]any, key string) string {
	if v, ok := m[key]; ok && v != nil {
		if s, ok := v.(string); ok {
			return strings.TrimSpace(s)
		}
	}
	return ""
}

func graphStrings(v any) []string {
	out := []string{}
	if list, ok := v.([]any); ok {
		for _, item := range list {
			if s, ok := item.(string); ok && strings.TrimSpace(s) != "" {
				out = append(out, strings.TrimSpace(s))
			}
		}
	}
	return out
}

func graphMaps(v any) []map[string]any {
	list, _ := v.([]any)
	out := make([]map[string]any, 0, len(list))
	for _, item := range list {
		if m, ok := item.(map[string]any); ok {
			out = append(out, m)
		}
	}
	return out
}

func graphNormalizeSeverity(v any) string {
	raw, _ := v.(string)
	raw = strings.ToLower(strings.TrimSpace(raw))
	if alias, ok := graphSeverityAlias[raw]; ok {
		return alias
	}
	return raw
}

func graphCoordinate(component map[string]any) string {
	if explicit := graphStr(component, "id"); explicit != "" {
		return explicit
	}
	if purl := graphStr(component, "purl"); purl != "" {
		return purl
	}
	name := graphStr(component, "name")
	version := graphStr(component, "version")
	ecosystem := graphStr(component, "ecosystem")
	base := name
	if ecosystem != "" {
		base = ecosystem + ":" + name
	}
	if version != "" {
		return base + "@" + version
	}
	return base
}

func graphRefKeys(component map[string]any) []string {
	keys := []string{
		graphStr(component, "bom-ref"),
		graphStr(component, "purl"),
		graphCoordinate(component),
	}
	name, version := graphStr(component, "name"), graphStr(component, "version")
	if name != "" && version != "" {
		keys = append(keys, name+"@"+version)
	}
	out := []string{}
	seen := map[string]bool{}
	for _, k := range keys {
		if k != "" && !seen[k] {
			seen[k] = true
			out = append(out, k)
		}
	}
	return out
}

func graphAdjacency(nodes map[string]*graphNode, edges [][2]string) (map[string][]string, map[string]int) {
	adj := map[string][]string{}
	indeg := map[string]int{}
	for id := range nodes {
		adj[id] = []string{}
		indeg[id] = 0
	}
	for _, e := range edges {
		if _, ok := nodes[e[0]]; !ok {
			continue
		}
		if _, ok := nodes[e[1]]; !ok {
			continue
		}
		adj[e[0]] = append(adj[e[0]], e[1])
		indeg[e[1]]++
	}
	return adj, indeg
}

func graphDepthsAndCycles(nodes map[string]*graphNode, edges [][2]string) (map[string]int, int) {
	adj, indeg := graphAdjacency(nodes, edges)
	depth := map[string]int{}
	queue := []string{}
	for id := range nodes {
		depth[id] = 0
		if indeg[id] == 0 {
			queue = append(queue, id)
		}
	}
	visited := 0
	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		visited++
		for _, target := range adj[cur] {
			if depth[cur]+1 > depth[target] {
				depth[target] = depth[cur] + 1
			}
			indeg[target]--
			if indeg[target] == 0 {
				queue = append(queue, target)
			}
		}
	}
	return depth, len(nodes) - visited
}

func graphCriticalPath(nodes map[string]*graphNode, nodeOrder []string, edges [][2]string) []string {
	if len(nodes) == 0 {
		return []string{}
	}
	adj, indeg := graphAdjacency(nodes, edges)
	type bestEntry struct {
		score float64
		path  []string
	}
	best := map[string]bestEntry{}
	for id, node := range nodes {
		best[id] = bestEntry{score: node.Score, path: []string{id}}
	}
	working := map[string]int{}
	queue := []string{}
	for id, deg := range indeg {
		working[id] = deg
		if deg == 0 {
			queue = append(queue, id)
		}
	}
	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		for _, target := range adj[cur] {
			candidate := best[cur].score + nodes[target].Score
			curPath := best[cur].path
			old := best[target]
			if candidate > old.score || (candidate == old.score && len(curPath)+1 > len(old.path)) {
				newPath := append(append([]string{}, curPath...), target)
				best[target] = bestEntry{score: candidate, path: newPath}
			}
			working[target]--
			if working[target] == 0 {
				queue = append(queue, target)
			}
		}
	}
	bestPath := []string{}
	bestScore := -1.0
	for _, id := range nodeOrder {
		if entry, ok := best[id]; ok && entry.score > bestScore {
			bestScore, bestPath = entry.score, entry.path
		}
	}
	if len(bestPath) == 0 {
		return []string{}
	}
	if len(bestPath) > 1 || nodes[bestPath[0]].Score > 0 {
		return bestPath
	}
	return []string{}
}

func buildSupplyChainGraph(payload map[string]any, topN int) map[string]any {
	weights := map[string]int{}
	for k, v := range graphDefaultWeights {
		weights[k] = v
	}
	order := append([]string{}, graphDefaultSeverityWeights...)
	if custom, ok := payload["severity_weights"].(map[string]any); ok {
		for k, v := range custom {
			sev := graphNormalizeSeverity(k)
			val := 0
			switch t := v.(type) {
			case float64:
				val = int(t)
			case int:
				val = t
			}
			if _, exists := weights[sev]; !exists {
				order = append(order, sev)
			}
			weights[sev] = val
		}
	}

	nodes := map[string]*graphNode{}
	nodeOrder := []string{}
	refToID := map[string]string{}
	addComponent := func(component map[string]any, defaultSource string) string {
		id := graphCoordinate(component)
		if id == "" {
			return ""
		}
		node, ok := nodes[id]
		if !ok {
			name := graphStr(component, "name")
			if name == "" {
				name = id
			}
			source := graphStr(component, "source")
			if source == "" {
				source = defaultSource
			}
			direct, _ := component["direct"].(bool)
			node = &graphNode{ID: id, Name: name, Version: graphStr(component, "version"),
				Ecosystem: graphStr(component, "ecosystem"), Source: source,
				Flags: graphStrings(component["flags"]), Direct: direct}
			nodes[id] = node
			nodeOrder = append(nodeOrder, id)
		}
		for _, key := range graphRefKeys(component) {
			if _, exists := refToID[key]; !exists {
				refToID[key] = id
			}
		}
		return id
	}
	components := graphMaps(payload["components"])
	binaryComponents := graphMaps(payload["binary_components"])
	for _, c := range components {
		addComponent(c, "sca")
	}
	for _, c := range binaryComponents {
		copyMap := map[string]any{}
		for k, v := range c {
			copyMap[k] = v
		}
		if _, exists := copyMap["source"]; !exists {
			copyMap["source"] = "binary"
		}
		addComponent(copyMap, "binary")
	}

	rawDeps := graphMaps(payload["dependencies"])
	if len(rawDeps) == 0 {
		all := append(append([]map[string]any{}, components...), binaryComponents...)
		for _, c := range all {
			ref := graphCoordinate(c)
			for _, target := range graphStrings(c["dependsOn"]) {
				rawDeps = append(rawDeps, map[string]any{"ref": ref, "dependsOn": []any{target}})
			}
		}
	}
	edges := [][2]string{}
	edgeSeen := map[[2]string]bool{}
	unresolved := 0
	for _, entry := range rawDeps {
		sourceRef := graphStr(entry, "ref")
		sourceID, sourceOK := refToID[sourceRef]
		for _, targetRef := range graphStrings(entry["dependsOn"]) {
			targetID, targetOK := refToID[targetRef]
			if sourceOK && targetOK && sourceID != targetID {
				pair := [2]string{sourceID, targetID}
				if !edgeSeen[pair] {
					edgeSeen[pair] = true
					edges = append(edges, pair)
				}
			} else if targetRef != "" && !targetOK {
				unresolved++
			}
		}
	}

	findingsByID := map[string][]string{}
	for _, finding := range graphMaps(payload["findings"]) {
		key := graphStr(finding, "component")
		if key == "" {
			key = graphStr(finding, "component_name")
		}
		if key == "" {
			continue
		}
		resolved := ""
		if _, ok := nodes[key]; ok {
			resolved = key
		} else if mapped, ok := refToID[key]; ok {
			resolved = mapped
		}
		if resolved == "" {
			continue
		}
		sev := graphNormalizeSeverity(finding["severity"])
		if sev == "" {
			sev = "info"
		}
		findingsByID[resolved] = append(findingsByID[resolved], sev)
	}
	severityIndex := map[string]int{}
	for i, k := range order {
		severityIndex[k] = i
	}
	for id, node := range nodes {
		severities := findingsByID[id]
		node.VulnerabilityCount = len(severities)
		total := 0
		for _, sev := range severities {
			if w, ok := weights[sev]; ok {
				total += w
			} else {
				total += weights["info"]
			}
		}
		node.Score = float64(total)
		if node.Score > 100 {
			node.Score = 100
		}
		if len(severities) > 0 {
			best, bestIdx := severities[0], severityIndex[severities[0]]
			if _, known := severityIndex[severities[0]]; !known {
				bestIdx = len(order)
			}
			for _, sev := range severities[1:] {
				idx, known := severityIndex[sev]
				if !known {
					idx = len(order)
				}
				if idx < bestIdx {
					best, bestIdx = sev, idx
				}
			}
			node.MaxSeverity = best
		}
	}

	depth, cycles := graphDepthsAndCycles(nodes, edges)
	maxDepth, roots := 0, 0
	for id, node := range nodes {
		node.Depth = depth[id]
		if node.Depth > maxDepth {
			maxDepth = node.Depth
		}
		if node.Depth == 0 {
			roots++
		}
	}
	criticalPath := graphCriticalPath(nodes, nodeOrder, edges)
	nodeList := make([]map[string]any, 0, len(nodeOrder))
	byID := map[string]*graphNode{}
	for _, id := range nodeOrder {
		n := nodes[id]
		byID[id] = n
		nodeList = append(nodeList, map[string]any{
			"id": n.ID, "name": n.Name, "version": n.Version, "ecosystem": n.Ecosystem,
			"source": n.Source, "score": round1(n.Score), "maxSeverity": n.MaxSeverity,
			"vulnerabilityCount": n.VulnerabilityCount, "flags": n.Flags, "direct": n.Direct, "depth": n.Depth,
		})
	}
	edgeList := make([]map[string]any, 0, len(edges))
	for _, e := range edges {
		edgeList = append(edgeList, map[string]any{"from": e[0], "to": e[1]})
	}
	stats := map[string]any{
		"nodes": len(nodes), "edges": len(edges), "maxDepth": maxDepth, "roots": roots,
		"unresolvedDependencies": unresolved, "cycles": cycles,
	}
	// summarize
	sorted := append([]*graphNode{}, byID2List(byID)...)
	sort.SliceStable(sorted, func(i, j int) bool { return sorted[i].Score > sorted[j].Score })
	if topN < 1 {
		topN = 1
	}
	topNodes := []map[string]any{}
	for _, n := range sorted {
		if len(topNodes) >= topN {
			break
		}
		if n.Score > 0 {
			topNodes = append(topNodes, map[string]any{
				"id": n.ID, "name": n.Name, "version": n.Version,
				"score": round1(n.Score), "maxSeverity": n.MaxSeverity, "source": n.Source,
			})
		}
	}
	summaryPath := []map[string]any{}
	for _, id := range criticalPath {
		n := byID[id]
		summaryPath = append(summaryPath, map[string]any{"id": id, "name": n.Name, "score": round1(n.Score)})
	}
	return map[string]any{
		"nodes": nodeList, "edges": edgeList, "criticalPath": criticalPath, "stats": stats,
		"summary": map[string]any{"stats": stats, "topNodes": topNodes, "criticalPath": summaryPath},
	}
}

func byID2List(m map[string]*graphNode) []*graphNode {
	out := make([]*graphNode, 0, len(m))
	for _, v := range m {
		out = append(out, v)
	}
	return out
}

func round1(v float64) float64 {
	return float64(int(v*10+0.5)) / 10
}

func (s *Server) handleSupplyChainGraph(w http.ResponseWriter, r *http.Request) {
	body, err := readJSONObjectWithLimit(w, r, maxComplianceRequestBody)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	topN := 5
	if raw, ok := body["top_n"]; ok {
		switch v := raw.(type) {
		case interface{ Int64() (int64, error) }:
			if n, err := v.Int64(); err == nil && n > 0 {
				topN = int(n)
			}
		case float64:
			if v > 0 {
				topN = int(v)
			}
		}
	}
	writeJSON(w, http.StatusOK, buildSupplyChainGraph(body, topN))
}
