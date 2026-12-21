package rulehub

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
)

var safeNameRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)
var packageNameRe = regexp.MustCompile(`^(full|incr)-[A-Za-z0-9._-]+\.tar\.gz$`)

// IncrementalWorthRatio 增量变更体积超过目标内容该比例时视为“增量无益”，拒绝生成。
const IncrementalWorthRatio = 0.8

// ValidateName 校验通道名/版本号字符集（防路径注入）。
func ValidateName(name, what string) error {
	if !safeNameRe.MatchString(name) {
		return fmt.Errorf("%s仅允许字母数字与 . _ - （1~64 位）: %q", what, name)
	}
	return nil
}

// Publisher 负责版本发布与更新包管理。
type Publisher struct {
	store *Store
	cfg   Config
	locks sync.Map // channel -> *sync.Mutex
}

// NewPublisher 构造 Publisher。
func NewPublisher(store *Store, cfg Config) *Publisher {
	if cfg.KeepVersions <= 0 {
		cfg.KeepVersions = 5
	}
	return &Publisher{store: store, cfg: cfg}
}

func (p *Publisher) channelLock(channel string) *sync.Mutex {
	v, _ := p.locks.LoadOrStore(channel, &sync.Mutex{})
	return v.(*sync.Mutex)
}

// ChannelDir 返回通道对象目录。
func (p *Publisher) ChannelDir(channel string) string {
	return filepath.Join(p.cfg.ObjectsDir(), channel)
}

// VersionDir 返回版本内容目录（v-{version}）。
func (p *Publisher) VersionDir(channel, version string) string {
	return filepath.Join(p.ChannelDir(channel), "v-"+version)
}

// PackagesDir 返回通道更新包目录。
func (p *Publisher) PackagesDir(channel string) string {
	return filepath.Join(p.ChannelDir(channel), "packages")
}

// PublishFromDir 把目录内容发布为通道新版本。
//
// preservePrevious=true（同步语义）：把上一版本中本次未覆盖的文件保留进新版本；
// 上传发布用 false（全量替换）。内容哈希与最新版本一致时幂等返回（created=false）。
func (p *Publisher) PublishFromDir(channel, sourceDir, notes, version string, preservePrevious bool) (map[string]any, error) {
	if err := ValidateName(channel, "通道名"); err != nil {
		return nil, err
	}
	mu := p.channelLock(channel)
	mu.Lock()
	defer mu.Unlock()

	if preservePrevious {
		latest, err := p.store.LatestVersion(channel)
		if err != nil {
			return nil, err
		}
		if latest != "" {
			prevDir := p.VersionDir(channel, latest)
			if st, err := os.Stat(prevDir); err == nil && st.IsDir() {
				if err := mergeMissingFiles(prevDir, sourceDir); err != nil {
					return nil, err
				}
			}
		}
	}
	files, total, err := ComputeManifest(sourceDir)
	if err != nil {
		return nil, err
	}
	contentHash := manifestContentHash(files)
	latest, err := p.store.LatestVersion(channel)
	if err != nil {
		return nil, err
	}
	if latest != "" && versionSuffix(latest) == contentHash {
		return map[string]any{
			"channel": channel, "version": latest, "created": false,
			"file_count": len(files), "total_size": total,
		}, nil
	}
	if version != "" {
		if err := ValidateName(version, "版本号"); err != nil {
			return nil, err
		}
		if _, exists, err := p.store.GetVersion(channel, version); err != nil {
			return nil, err
		} else if exists {
			return nil, fmt.Errorf("版本已存在: %s@%s", channel, version)
		}
	} else {
		version = time.Now().Format("20060102-150405") + "-" + contentHash
	}
	if _, exists, err := p.store.GetVersion(channel, version); err != nil {
		return nil, err
	} else if exists {
		return map[string]any{
			"channel": channel, "version": version, "created": false,
			"file_count": len(files), "total_size": total,
		}, nil
	}
	versionTarget := p.VersionDir(channel, version)
	if err := os.MkdirAll(filepath.Dir(versionTarget), 0o755); err != nil {
		return nil, err
	}
	pkgPath := filepath.Join(p.PackagesDir(channel), "full-"+version+".tar.gz")
	pkg, err := BuildFullPackage(sourceDir, pkgPath, channel, version, notes)
	if err != nil {
		return nil, err
	}
	// 打包成功后再落内容目录，保证入库版本一定可服务
	if err := copyDir(sourceDir, versionTarget); err != nil {
		return nil, err
	}
	manifest := pkg["manifest"].(map[string]any)
	if err := p.store.PublishVersion(channel, version, manifest, notes); err != nil {
		_ = os.RemoveAll(versionTarget)
		_ = os.Remove(pkgPath)
		return nil, err
	}
	p.pruneOldVersions(channel)
	return map[string]any{
		"channel": channel, "version": version, "created": true,
		"file_count": len(files), "total_size": total,
	}, nil
}

// GetIncremental 获取/生成相对 since 的增量包。
func (p *Publisher) GetIncremental(channel, version, since string) (map[string]any, error) {
	if err := ValidateName(channel, "通道名"); err != nil {
		return nil, err
	}
	if err := ValidateName(version, "版本号"); err != nil {
		return nil, err
	}
	if err := ValidateName(since, "基准版本号"); err != nil {
		return nil, err
	}
	if cached, found, err := p.store.GetPackage(channel, version, "incremental", since); err != nil {
		return nil, err
	} else if found {
		cachedPath := filepath.Join(p.PackagesDir(channel), cached.Filename)
		if st, err := os.Stat(cachedPath); err == nil && !st.IsDir() {
			return map[string]any{"filename": cached.Filename, "sha256": cached.SHA256, "size": cached.Size}, nil
		}
	}
	baseDir := p.VersionDir(channel, since)
	targetDir := p.VersionDir(channel, version)
	if st, err := os.Stat(baseDir); err != nil || !st.IsDir() {
		return nil, fmt.Errorf("基准版本内容不存在（可能已按保留策略清理）: %s，请改用全量包", since)
	}
	if st, err := os.Stat(targetDir); err != nil || !st.IsDir() {
		return nil, fmt.Errorf("目标版本内容不存在: %s", version)
	}
	incrName := fmt.Sprintf("incr-%s-to-%s.tar.gz", since, version)
	outPath := filepath.Join(p.PackagesDir(channel), incrName)
	pkg, err := BuildIncrementalPackage(baseDir, targetDir, outPath, channel, version, since)
	if err != nil {
		return nil, err
	}
	manifest := pkg["manifest"].(map[string]any)
	diffTotal := toInt64(manifest["total_size"])
	targetTotal := toInt64(manifest["target_total_size"])
	if targetTotal > 0 && float64(diffTotal) > float64(targetTotal)*IncrementalWorthRatio {
		_ = os.Remove(outPath)
		return nil, fmt.Errorf("变更内容(%dMB)超过目标内容(%dMB)的一半，增量无益，请使用全量包",
			diffTotal/1024/1024, targetTotal/1024/1024)
	}
	filename := toStr(pkg["filename"])
	sha := toStr(pkg["sha256"])
	size := toInt64(pkg["size"])
	if err := p.store.RegisterPackage(channel, version, "incremental", since, filename, sha, size); err != nil {
		return nil, err
	}
	return map[string]any{"filename": filename, "sha256": sha, "size": size}, nil
}

// PackagePath 返回更新包磁盘路径（文件名白名单校验，防路径穿越）。
func (p *Publisher) PackagePath(channel, filename string) (string, error) {
	if !packageNameRe.MatchString(filename) {
		return "", fmt.Errorf("非法包文件名: %s", filename)
	}
	path := filepath.Join(p.PackagesDir(channel), filename)
	if st, err := os.Stat(path); err != nil || st.IsDir() {
		return "", fmt.Errorf("更新包不存在: %s", filename)
	}
	return path, nil
}

// pruneOldVersions 按保留策略清理旧版本内容目录、全量包与数据库记录。
func (p *Publisher) pruneOldVersions(channel string) {
	keep := p.cfg.KeepVersions
	maxID, err := p.store.MaxVersionID(channel)
	if err != nil {
		return
	}
	stale, err := p.store.ListVersionsBefore(channel, maxID, keep)
	if err != nil {
		return
	}
	for _, version := range stale {
		_ = os.RemoveAll(p.VersionDir(channel, version))
		if pkg, found, err := p.store.GetPackage(channel, version, "full", ""); err == nil && found {
			_ = os.Remove(filepath.Join(p.PackagesDir(channel), pkg.Filename))
		}
		// 同时清理该版本的增量包文件与数据库记录（修正 Python 版仅删文件留悬空记录的问题）
		for _, kind := range []string{"incremental"} {
			if dir, err := os.ReadDir(p.PackagesDir(channel)); err == nil {
				prefix := "incr-"
				suffix := "-to-" + version + ".tar.gz"
				for _, de := range dir {
					if !de.IsDir() && strings.HasPrefix(de.Name(), prefix) && strings.HasSuffix(de.Name(), suffix) {
						_ = os.Remove(filepath.Join(p.PackagesDir(channel), de.Name()))
					}
				}
			}
			_ = kind
		}
		_ = p.store.DeleteVersionRecords(channel, version)
	}
}

// mergeMissingFiles 把 prevDir 中 srcDir 没有的文件复制进 srcDir（同步语义保留非受管文件）。
func mergeMissingFiles(prevDir, srcDir string) error {
	return filepath.WalkDir(prevDir, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() || !d.Type().IsRegular() {
			return nil
		}
		rel, err := filepath.Rel(prevDir, path)
		if err != nil {
			return err
		}
		dst := filepath.Join(srcDir, rel)
		if _, err := os.Stat(dst); err == nil {
			return nil
		} else if !os.IsNotExist(err) {
			return err
		}
		if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
			return err
		}
		return copyFile(path, dst)
	})
}

func copyDir(srcDir, dstDir string) error {
	return filepath.WalkDir(srcDir, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(srcDir, path)
		if err != nil {
			return err
		}
		target := filepath.Join(dstDir, rel)
		if d.IsDir() {
			return os.MkdirAll(target, 0o755)
		}
		if !d.Type().IsRegular() {
			return nil
		}
		if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
			return err
		}
		return copyFile(path, target)
	})
}

func copyFile(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.Create(dst)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		_ = out.Close()
		return err
	}
	return out.Close()
}

func manifestContentHash(files []map[string]any) string {
	sums := make([]string, 0, len(files))
	for _, f := range files {
		sums = append(sums, toStr(f["sha256"]))
	}
	sort.Strings(sums)
	raw, _ := json.Marshal(sums)
	h := sha256.Sum256(raw)
	return hex.EncodeToString(h[:])[:8]
}

func versionSuffix(version string) string {
	if i := strings.LastIndex(version, "-"); i >= 0 {
		return version[i+1:]
	}
	return version
}
