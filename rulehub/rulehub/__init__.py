"""RuleHub — 供应链安全评估平台规则库 / 特征库中心服务。

职责：
1. 集中托管平台各检测组件（OpenSCA、Trivy、Semgrep、OSV-Scanner、Jelly 等）
   的规则库 / 特征库数据（channel 通道化）。
2. 从上游权威源在线同步最新规则，或接收管理员上传的离线规则包。
3. 为每个版本生成带 sha256 校验清单（manifest）的全量 / 增量更新包，
   供各检测组件（rulehub_client）在线更新使用。

版本: 1.2.0
"""

__version__ = "1.2.0"
API_PREFIX = "/api/v1"
