package scan

import "testing"

// offlineLicenseEnv 把许可证补全切到离线（无镜像/无快照）：避免单测访问公网注册表，
// 同时保证 golden 夹具的许可证字段与 Python 生成 golden 时一致（均为空 → "未声明许可证"）。
func offlineLicenseEnv(t *testing.T) {
	t.Helper()
	t.Setenv("OPENSCA_NETWORK_MODE", "offline")
	t.Setenv("OPENSCA_LICENSE_SNAPSHOT", "")
	t.Setenv("OPENSCA_NPM_REGISTRY", "")
	t.Setenv("OPENSCA_PYPI_MIRROR", "")
	t.Setenv("OPENSCA_MAVEN_MIRROR", "")
	t.Setenv("OPENSCA_LIBPACK_ROOT", "")
}
