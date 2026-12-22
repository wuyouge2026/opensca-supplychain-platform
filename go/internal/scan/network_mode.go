package scan

import (
	"os"
	"strings"
)

// NetworkModeOffline 返回是否处于离线/气隙网络模式（OPENSCA_NETWORK_MODE）。
// 离线模式下 Trivy/OSV 跳过联网更新，避免扫描阻塞在镜像源 DB 下载。
func NetworkModeOffline() bool {
	raw := strings.ToLower(strings.TrimSpace(os.Getenv("OPENSCA_NETWORK_MODE")))
	switch raw {
	case "offline", "air-gapped", "airgapped", "airgap", "none", "disconnected":
		return true
	default:
		return false
	}
}
