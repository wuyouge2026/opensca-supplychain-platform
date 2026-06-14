"""加密算法合规检测引擎。

检测代码中是否使用了弱加密算法（MD5、DES、SHA1、RC4、ECB 模式等），
并提供合规建议。支持 Semgrep 规则和内置正则匹配两种模式。
"""

import logging
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

logger = logging.getLogger(__name__)


@dataclass
class CryptoRule:
    """加密算法检测规则。"""
    id: str
    name: str
    severity: str  # "critical" | "high" | "medium" | "low"
    languages: list[str]
    patterns: list[str]  # 正则表达式模式
    message: str
    recommendation: str
    cwe_id: str = ""
    category: str = "encryption_risk"


# ═══════════════════════════════════════════════════
# 弱加密算法检测规则集
# ═══════════════════════════════════════════════════

CRYPTO_RULES: list[CryptoRule] = [
    # ── MD5 ────────────────────────────────────
    CryptoRule(
        id="CRYPTO_MD5_HASH",
        name="使用 MD5 哈希算法",
        severity="high",
        languages=["python", "java", "javascript", "go"],
        patterns=[
            r"md5",
            r"MD5",
            r"MessageDigest\.getInstance\(\"MD5",
            r"hashlib\.md5",
            r"crypto\.createHash\('md5",
            r"crypto/createHash\('md5",
            r"x/crypto/md5",
        ],
        message="MD5 已被证实存在碰撞攻击，不应用于安全场景",
        recommendation="使用 SHA-256 或 SHA-3 替代 MD5",
        cwe_id="CWE-327",
    ),
    # ── DES ────────────────────────────────────
    CryptoRule(
        id="CRYPTO_DES",
        name="使用 DES 加密算法",
        severity="high",
        languages=["python", "java", "javascript", "go"],
        patterns=[
            r"DES/",
            r'DESede',
            r"Cipher\.getInstance\(\"DES",
            r"Crypto\.Cipher\.DES",
            r"crypto/des",
            r'crypto\.createCipheriv\("des',
        ],
        message="DES 密钥长度仅 56 位，易被暴力破解",
        recommendation="使用 AES-256 替代 DES/3DES",
        cwe_id="CWE-326",
    ),
    # ── SHA1 ───────────────────────────────────
    CryptoRule(
        id="CRYPTO_SHA1",
        name="使用 SHA-1 哈希算法",
        severity="medium",
        languages=["python", "java", "javascript", "go"],
        patterns=[
            r"sha1",
            r"SHA-1",
            r"SHA1",
            r"hashlib\.sha1",
            r"MessageDigest\.getInstance\(\"SHA-?1",
            r"crypto\.createHash\('sha1",
            r"x/crypto/sha1",
        ],
        message="SHA-1 已被 SHAttered 攻击证实存在碰撞",
        recommendation="使用 SHA-256 或 SHA-3 替代 SHA-1",
        cwe_id="CWE-328",
    ),
    # ── RC4 ────────────────────────────────────
    CryptoRule(
        id="CRYPTO_RC4",
        name="使用 RC4 流密码",
        severity="high",
        languages=["python", "java", "javascript", "go"],
        patterns=[
            r"RC4",
            r"rc4",
            r"ARC4",
            r"Cipher\.getInstance\(\"RC4",
        ],
        message="RC4 存在多种已知攻击（如偏置攻击），已被 TLS 禁用",
        recommendation="使用 AES-GCM 或 ChaCha20 替代 RC4",
        cwe_id="CWE-327",
    ),
    # ── ECB 模式 ───────────────────────────────
    CryptoRule(
        id="CRYPTO_ECB_MODE",
        name="使用 ECB 加密模式",
        severity="high",
        languages=["python", "java", "javascript", "go"],
        patterns=[
            r'AES/ECB',
            r'DES/ECB',
            r'ECB/PKCS5Padding',
            r'cipher_modes\.ECB',
            r'mode-ecb',
        ],
        message="ECB 模式对相同明文块产生相同密文，泄露数据模式",
        recommendation="使用 AES-GCM 或 AES-CBC + HMAC 替代 ECB",
        cwe_id="CWE-327",
    ),
    # ── 弱 RSA 密钥 ────────────────────────────
    CryptoRule(
        id="CRYPTO_WEAK_RSA",
        name="使用弱 RSA 密钥长度",
        severity="high",
        languages=["python", "java", "javascript", "go"],
        patterns=[
            r"RSA.*512",
            r"RSA.*1024",
            r"KeyPairGenerator.*512",
            r"KeyPairGenerator.*1024",
            r"rsa\.GenerateKey.*512",
            r"rsa\.GenerateKey.*1024",
        ],
        message="RSA 密钥长度低于 2048 位已不安全",
        recommendation="使用 RSA-2048 或更高；优先考虑 ECDSA",
        cwe_id="CWE-326",
    ),
    # ── SSLv3 / TLS 1.0 ───────────────────────
    CryptoRule(
        id="CRYPTO_SSL_V3",
        name="使用不安全的 SSL/TLS 版本",
        severity="critical",
        languages=["python", "java", "javascript", "go"],
        patterns=[
            r"SSLv3",
            r"SSLv2",
            r"TLSv1[_.]0",
            r"PROTOCOL_SSLv3",
            r"PROTOCOL_TLSv1[_.]0",
            r"ssl\.PROTOCOL_SSLv3",
            r"tls\.VersionTLS10",
        ],
        message="SSLv3 和 TLS 1.0 存在 POODLE/BEAST 等严重漏洞",
        recommendation="使用 TLS 1.2 或 TLS 1.3",
        cwe_id="CWE-326",
    ),
    # ── 硬编码密钥 ─────────────────────────────
    CryptoRule(
        id="CRYPTO_HARDCODED_KEY",
        name="硬编码加密密钥",
        severity="critical",
        languages=["python", "java", "javascript", "go"],
        patterns=[
            r'secret\s*=\s*["\'][A-Za-z0-9+/=]{20,}',
            r'private_key\s*=\s*["\'].+',
            r'api[_-]?secret\s*=\s*["\'][A-Za-z0-9]{16,}',
            r'ENCRYPTION_KEY\s*=\s*["\'].{16,}',
        ],
        message="硬编码密钥可被逆向工程提取，导致加密完全失效",
        recommendation="使用密钥管理服务（如 AWS KMS / Vault）或环境变量注入",
        cwe_id="CWE-321",
    ),
    # ── Python 特定 ────────────────────────────
    CryptoRule(
        id="CRYPTO_PY_ECB",
        name="PyCryptodome ECB 模式",
        severity="high",
        languages=["python"],
        patterns=[
            r"AES\.new.*ECB",
            r"DES\.new.*ECB",
            r"from Crypto\.Cipher.*AES.*ECB",
            r"mode=ECB",
        ],
        message="PyCryptodome ECB 模式泄露明文模式",
        recommendation="使用 AES-GCM 或 AES-CBC",
        cwe_id="CWE-327",
    ),
    # ── Java 特定 ──────────────────────────────
    CryptoRule(
        id="CRYPTO_JAVA_SECURERANDOM",
        name="使用不安全的 SecureRandom",
        severity="medium",
        languages=["java"],
        patterns=[
            r"SecureRandom.*SHA1PRNG",
            r"SecureRandom.*getInstance\(\"SHA1PRNG",
        ],
        message="SHA1PRNG 在不同平台表现不一致，可能导致密钥可预测",
        recommendation="使用 SecureRandom.getInstanceStrong() 或默认构造函数",
        cwe_id="CWE-330",
    ),
    # ── JavaScript 特定 ────────────────────────
    CryptoRule(
        id="CRYPTO_JS_MATH_RANDOM",
        name="使用 Math.random() 生成密钥",
        severity="critical",
        languages=["javascript"],
        patterns=[
            r"Math\.random\(\).*key",
            r"Math\.random\(\).*secret",
            r"Math\.random\(\).*token",
            r"Math\.random\(\).*password",
        ],
        message="Math.random() 不提供加密安全保证",
        recommendation="使用 crypto.randomBytes() 或 Web Crypto API 的 getRandomValues()",
        cwe_id="CWE-338",
    ),
]


class CryptoDetector:
    """加密算法合规检测器。"""

    def __init__(self, rules: list[CryptoRule] | None = None):
        self._rules = rules or CRYPTO_RULES
        self._compiled_patterns: dict[str, list[re.Pattern]] = {}
        self._compile_patterns()

    def _compile_patterns(self) -> None:
        """预编译所有正则模式。"""
        for rule in self._rules:
            self._compiled_patterns[rule.id] = [
                re.compile(p, re.IGNORECASE) for p in rule.patterns
            ]

    def scan_file(self, file_path: str | Path, language: str | None = None) -> list[dict[str, Any]]:
        """扫描单个文件中的加密算法使用情况。

        Args:
            file_path: 文件路径
            language: 文件语言，自动检测 if None

        Returns:
            检测到的风险列表
        """
        path = Path(file_path)
        if not path.exists():
            return []

        if language is None:
            language = self._detect_language(path)

        try:
            content = path.read_text(encoding="utf-8", errors="replace")
        except Exception as e:
            logger.debug("无法读取文件 %s: %s", file_path, e)
            return []

        return self._scan_content(content, language, str(file_path))

    def scan_content(self, content: str, language: str, source: str = "<inline>") -> list[dict[str, Any]]:
        """扫描文本内容中的加密算法使用情况。"""
        return self._scan_content(content, language, source)

    def _scan_content(self, content: str, language: str, source: str) -> list[dict[str, Any]]:
        """执行扫描逻辑。"""
        findings: list[dict[str, Any]] = []
        seen_rules: set[str] = set()

        for rule in self._rules:
            if language not in rule.languages:
                continue

            patterns = self._compiled_patterns.get(rule.id, [])
            for pattern in patterns:
                match = pattern.search(content)
                if match:
                    # 提取匹配上下文
                    start = max(0, match.start() - 40)
                    end = min(len(content), match.end() + 40)
                    context = content[start:end]

                    # 避免同一规则的重复匹配
                    key = f"{rule.id}:{match.group()}"
                    if key not in seen_rules:
                        seen_rules.add(key)
                        findings.append(self._build_finding(rule, match.group(), context, source))
                    break  # 一条规则只匹配一次

        return findings

    def scan_directory(
        self,
        directory: str | Path,
        extensions: dict[str, list[str]] | None = None,
    ) -> list[dict[str, Any]]:
        """递归扫描目录中的所有代码文件。

        Args:
            directory: 目录路径
            extensions: 语言 → 扩展名映射，默认支持常见语言

        Returns:
            所有检测到的风险列表
        """
        if extensions is None:
            extensions = {
                "python": [".py"],
                "java": [".java"],
                "javascript": [".js", ".jsx", ".ts", ".tsx", ".mjs"],
                "go": [".go"],
            }

        all_findings: list[dict[str, Any]] = []
        dir_path = Path(directory)
        if not dir_path.is_dir():
            return []

        for ext_map in extensions.items():
            lang, exts = ext_map
            for ext in exts:
                for file_path in dir_path.rglob(f"*{ext}"):
                    if self._should_skip(file_path):
                        continue
                    findings = self.scan_file(file_path, lang)
                    all_findings.extend(findings)

        return all_findings

    @staticmethod
    def _detect_language(path: Path) -> str:
        """根据文件扩展名检测语言。"""
        ext = path.suffix.lower()
        ext_map = {
            ".py": "python",
            ".java": "java",
            ".js": "javascript",
            ".jsx": "javascript",
            ".ts": "javascript",
            ".tsx": "javascript",
            ".mjs": "javascript",
            ".go": "go",
        }
        return ext_map.get(ext, "unknown")

    @staticmethod
    def _should_skip(path: Path) -> bool:
        """跳过不需要扫描的文件/目录。"""
        skip_dirs = {"node_modules", ".git", "__pycache__", "venv", ".venv", "dist", "build", ".npm-cache"}
        for part in path.parts:
            if part in skip_dirs:
                return True
        # 跳过大型或二进制文件
        try:
            if path.stat().st_size > 1024 * 1024:  # > 1MB
                return True
        except OSError:
            return True
        return False

    @staticmethod
    def _build_finding(rule: CryptoRule, match: str, context: str, source: str) -> dict[str, Any]:
        """构建检测结果。"""
        return {
            "rule_id": rule.id,
            "rule_name": rule.name,
            "category": rule.category,
            "severity": rule.severity,
            "description": rule.message,
            "recommendation": rule.recommendation,
            "match": match,
            "context": context.strip(),
            "file": source,
            "cwe_id": rule.cwe_id,
            "languages": rule.languages,
        }


# ── 合规检测报告 ─────────────────────────────


def generate_crypto_compliance_report(findings: list[dict[str, Any]]) -> dict[str, Any]:
    """生成加密算法合规检测报告。"""
    severity_count = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    type_count: dict[str, int] = {}

    for f in findings:
        sev = f.get("severity", "low")
        severity_count[sev] = severity_count.get(sev, 0) + 1

        name = f.get("rule_name", "unknown")
        type_count[name] = type_count.get(name, 0) + 1

    # 计算合规分数（满分 100，扣分制）
    score = 100
    score -= severity_count.get("critical", 0) * 25
    score -= severity_count.get("high", 0) * 10
    score -= severity_count.get("medium", 0) * 5
    score -= severity_count.get("low", 0) * 2
    score = max(0, score)

    return {
        "total_findings": len(findings),
        "severity_distribution": severity_count,
        "type_distribution": type_count,
        "compliance_score": score,
        "compliance_level": "pass" if score >= 80 else ("warn" if score >= 60 else "fail"),
        "findings": findings,
    }
