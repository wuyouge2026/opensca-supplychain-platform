package rulehub

import (
	"archive/tar"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
)

// ManifestName 是更新包内固定清单文件名。
const ManifestName = "manifest.json"

// SHA256File 流式计算文件 sha256。
func SHA256File(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// ComputeManifest 递归计算目录清单（path 使用 POSIX 分隔符，按路径排序）。
func ComputeManifest(sourceDir string) ([]map[string]any, int64, error) {
	var files []map[string]any
	var total int64
	err := filepath.WalkDir(sourceDir, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() || !d.Type().IsRegular() {
			return nil
		}
		rel, err := filepath.Rel(sourceDir, path)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		info, err := d.Info()
		if err != nil {
			return err
		}
		sum, err := SHA256File(path)
		if err != nil {
			return err
		}
		files = append(files, map[string]any{"path": rel, "size": info.Size(), "sha256": sum})
		total += info.Size()
		return nil
	})
	if err != nil {
		return nil, 0, err
	}
	if files == nil {
		files = []map[string]any{}
	}
	sort.Slice(files, func(i, j int) bool {
		return files[i]["path"].(string) < files[j]["path"].(string)
	})
	return files, total, nil
}

// DiffManifests 计算 base → target 的差异：changed 为新增/修改，deletes 为被删除路径（排序）。
func DiffManifests(base, target []map[string]any) ([]map[string]any, []string) {
	baseMap := make(map[string]string, len(base))
	for _, f := range base {
		baseMap[toStr(f["path"])] = toStr(f["sha256"])
	}
	targetMap := make(map[string]string, len(target))
	changed := []map[string]any{}
	for _, f := range target {
		p := toStr(f["path"])
		targetMap[p] = toStr(f["sha256"])
		if old, ok := baseMap[p]; !ok || old != toStr(f["sha256"]) {
			changed = append(changed, f)
		}
	}
	deletes := make([]string, 0)
	for p := range baseMap {
		if _, ok := targetMap[p]; !ok {
			deletes = append(deletes, p)
		}
	}
	sort.Strings(deletes)
	return changed, deletes
}

// BuildFullPackage 生成全量 tar.gz（先写 manifest.json，再写文件）。
func BuildFullPackage(sourceDir, outPath, channel, version, notes string) (map[string]any, error) {
	if err := os.MkdirAll(filepath.Dir(outPath), 0o755); err != nil {
		return nil, err
	}
	files, total, err := ComputeManifest(sourceDir)
	if err != nil {
		return nil, err
	}
	manifest := map[string]any{
		"channel":    channel,
		"version":    version,
		"kind":       "full",
		"notes":      notes,
		"files":      files,
		"file_count": len(files),
		"total_size": total,
	}
	if err := writeTarGz(outPath, manifest, sourceDir); err != nil {
		return nil, err
	}
	sum, err := SHA256File(outPath)
	if err != nil {
		return nil, err
	}
	st, err := os.Stat(outPath)
	if err != nil {
		return nil, err
	}
	pkg := map[string]any{"filename": filepath.Base(outPath), "sha256": sum, "size": st.Size()}
	// 与 Python 版一致：包内 manifest.json 不含 full_package；登记用 manifest 追加该字段。
	manifest["full_package"] = pkg
	return map[string]any{
		"filename": pkg["filename"],
		"sha256":   sum,
		"size":     st.Size(),
		"manifest": manifest,
	}, nil
}

// BuildIncrementalPackage 生成相对 baseDir 的增量 tar.gz。
func BuildIncrementalPackage(baseDir, targetDir, outPath, channel, version, baseVersion string) (map[string]any, error) {
	if err := os.MkdirAll(filepath.Dir(outPath), 0o755); err != nil {
		return nil, err
	}
	baseFiles, _, err := ComputeManifest(baseDir)
	if err != nil {
		return nil, err
	}
	targetFiles, targetTotal, err := ComputeManifest(targetDir)
	if err != nil {
		return nil, err
	}
	changed, deletes := DiffManifests(baseFiles, targetFiles)
	var diffTotal int64
	for _, f := range changed {
		diffTotal += toInt64(f["size"])
	}
	manifest := map[string]any{
		"channel":           channel,
		"version":           version,
		"kind":              "incremental",
		"base_version":      baseVersion,
		"file_count":        len(changed),
		"total_size":        diffTotal,
		"target_total_size": targetTotal,
		"files":             changed,
		"deletes":           deletes,
	}
	if err := writeTarGz(outPath, manifest, targetDir); err != nil {
		return nil, err
	}
	sum, err := SHA256File(outPath)
	if err != nil {
		return nil, err
	}
	st, err := os.Stat(outPath)
	if err != nil {
		return nil, err
	}
	return map[string]any{
		"filename": filepath.Base(outPath),
		"sha256":   sum,
		"size":     st.Size(),
		"manifest": manifest,
	}, nil
}

// ReadPackageManifest 读取更新包内 manifest.json（不解包全部文件）。
func ReadPackageManifest(packagePath string) (map[string]any, error) {
	f, err := os.Open(packagePath)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		return nil, err
	}
	defer gz.Close()
	tr := tar.NewReader(gz)
	for {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, err
		}
		if filepath.ToSlash(h.Name) == ManifestName {
			raw, err := io.ReadAll(tr)
			if err != nil {
				return nil, err
			}
			var manifest map[string]any
			if err := json.Unmarshal(raw, &manifest); err != nil {
				return nil, err
			}
			return manifest, nil
		}
	}
	return nil, fmt.Errorf("更新包缺少 %s: %s", ManifestName, filepath.Base(packagePath))
}

// writeTarGz 写 tar.gz：manifest.json 为首个成员，随后按 manifest.files 写入文件。
func writeTarGz(outPath string, manifest map[string]any, sourceDir string) error {
	rawManifest, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return err
	}
	f, err := os.Create(outPath)
	if err != nil {
		return err
	}
	defer f.Close()
	gz := gzip.NewWriter(f)
	tw := tar.NewWriter(gz)
	writeErr := func() error {
		if err := tw.WriteHeader(&tar.Header{
			Name: ManifestName, Mode: 0o644, Size: int64(len(rawManifest)),
		}); err != nil {
			return err
		}
		if _, err := tw.Write(rawManifest); err != nil {
			return err
		}
		for _, entry := range toMapSlice(manifest["files"]) {
			rel := toStr(entry["path"])
			full := filepath.Join(sourceDir, filepath.FromSlash(rel))
			info, err := os.Stat(full)
			if err != nil {
				return err
			}
			hdr, err := tar.FileInfoHeader(info, "")
			if err != nil {
				return err
			}
			hdr.Name = rel
			hdr.Mode = 0o644
			if err := tw.WriteHeader(hdr); err != nil {
				return err
			}
			src, err := os.Open(full)
			if err != nil {
				return err
			}
			_, copyErr := io.Copy(tw, src)
			_ = src.Close()
			if copyErr != nil {
				return copyErr
			}
		}
		return nil
	}()
	if writeErr != nil {
		_ = tw.Close()
		_ = gz.Close()
		return writeErr
	}
	if err := tw.Close(); err != nil {
		_ = gz.Close()
		return err
	}
	return gz.Close()
}
