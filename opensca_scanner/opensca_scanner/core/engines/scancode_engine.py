"""代码片段/克隆检测引擎。

检测代码仓库中与已知开源组件代码相似的文件片段，
识别未声明的依赖（"隐性"组件风险）。

工作流程（三阶段降级）:
    Phase 1 — scancode-toolkit（Docker，高精度）
    Phase 2 — MinHash 指纹匹配（纯 Python，中等精度）
    Phase 3 — 许可证头文件正则匹配（默认关闭，见 enable_header_check）

用法:
    engine = CodeCloneEngine()
    result = engine.analyze("/path/to/project")
    # result = {"clones": [...], "method": "scancode|minhash|header"}
"""

import hashlib
import json
import logging
import os
import re
import subprocess
from pathlib import Path
from typing import Any

logger = logging.getLogger(__name__)

# ── 常见开源许可证头文件正则 ─────────────────
# FP-CLONE-01（2026-12-16）：本表仅供显式 opt-in 的诊断用途
# （enable_header_check=True）。许可证头匹配默认不再作为克隆发现上报——
# 许可证合规是 licenseCheck / license_resolver / scancode_license 链路的
# 职责；真实数据实测 150 条 CODE_CLONE_MPL_2_0 medium 全是这类噪声。

LICENSE_HEADER_PATTERNS: dict[str, list[re.Pattern]] = {
    "apache-2.0": [
        re.compile(r"Licensed under the Apache License, Version 2\.0", re.IGNORECASE),
        re.compile(r"http://www\.apache\.org/licenses/LICENSE-2\.0", re.IGNORECASE),
    ],
    "gpl-3.0": [
        re.compile(r"GNU General Public License.*?version 3", re.IGNORECASE | re.DOTALL),
        re.compile(r"GNU GENERAL PUBLIC LICENSE.*?Version 3", re.IGNORECASE | re.DOTALL),
        re.compile(r"Free Software Foundation.*?version 3", re.IGNORECASE | re.DOTALL),
    ],
    "gpl-2.0": [
        re.compile(r"GNU General Public License.*?version 2", re.IGNORECASE | re.DOTALL),
        re.compile(r"GNU GENERAL PUBLIC LICENSE.*?Version 2", re.IGNORECASE | re.DOTALL),
    ],
    "mit": [
        re.compile(r"MIT License", re.IGNORECASE),
        re.compile(r"Permission is hereby granted, free of charge", re.IGNORECASE),
    ],
    "bsd-2-clause": [
        re.compile(r"Redistribution and use in source and binary forms", re.IGNORECASE),
        re.compile(r"BSD.*[2C]lause", re.IGNORECASE),
    ],
    "bsd-3-clause": [
        re.compile(r"BSD 3-Clause", re.IGNORECASE),
        re.compile(r"Redistribution and use.*source and binary.*modifications", re.IGNORECASE | re.DOTALL),
    ],
    "lgpl-2.1": [
        re.compile(r"GNU Lesser General Public License", re.IGNORECASE),
        re.compile(r"LGPL", re.IGNORECASE),
    ],
    "mpl-2.0": [
        re.compile(r"Mozilla Public License", re.IGNORECASE),
        # Q-01 实测（扫描 #90 冒烟）：裸 "MPL" 会命中 exa-MPL-e / te-MPL-ate /
        # com-MPL-ete 等普通英文单词（case-insensitive 子串），100 个 YAML
        # 全被误标成 MPL 许可证头。加词边界限定，只认独立缩写（MPL-2.0/
        # SPDX-License-Identifier: MPL 等）。
        re.compile(r"\bMPL\b", re.IGNORECASE),
    ],
}


class CodeCloneEngine:
    """代码片段/克隆检测引擎。

    支持三种检测方法，按精度和成本自动降级：
    1. scancode-toolkit（Docker）：完整文件指纹匹配
    2. MinHash：快速近似匹配
    3. 许可证头文件：最简单的正则匹配
    """

    # P-01 实测教训（扫描 #90，600MB 安装包）：无上限的 MinHash 全量比较耗时 17 分钟
    # （CPU 100%），产出 2280 条低价值克隆（大量结构雷同的 YAML 配置互相"相似"）。
    # 三个闸门：文件大小上限（超大文件多为打包产物/资源文件，克隆信号无意义）、
    # 文件数上限（超限时按"真源码优先"采样）、LSH 分带（O(n²) 对比改桶内对比）。
    DEFAULT_MAX_FILE_BYTES = 512 * 1024          # 单文件 512KB 上限
    DEFAULT_MAX_CLONE_FILES = 800                # 参与指纹比较的文件数上限
    MINHASH_BANDS = 8                            # LSH 分带数（每带 len(sig)//8 个值）

    def __init__(
        self,
        scancode_image: str = "aboutcode/scancode-toolkit",
        docker_timeout: int = 600,
        enable_minhash: bool = True,
        enable_header_check: bool = False,
        minhash_threshold: float = 0.6,
        known_fingerprints_path: str = "",
        max_file_bytes: int = DEFAULT_MAX_FILE_BYTES,
        max_clone_files: int = DEFAULT_MAX_CLONE_FILES,
        clone_include_config_files: bool = False,
    ):
        """初始化 CodeCloneEngine。

        Args:
            scancode_image: scancode-toolkit Docker 镜像名
            docker_timeout: Docker 执行超时（秒）
            enable_minhash: 是否启用 MinHash 备选
            enable_header_check: 是否启用许可证头文件检查。FP-CLONE-01 起
                默认关闭：许可证头不是克隆，合规由 licenseCheck 链路负责；
                opt-in 仅用于诊断，Stage 合并层会把这类结果降级为 license
                类别，不再进入 code_clone。
            minhash_threshold: MinHash Jaccard 相似度阈值
            known_fingerprints_path: 已知开源指纹库路径
            max_file_bytes: 单文件参与比较的字节上限（超过跳过，防止打包产物拖垮耗时）
            max_clone_files: 参与指纹比较的文件数上限（超限按真源码优先采样）
            clone_include_config_files: 是否把纯配置文件（yaml/json/xml/…）
                纳入项目内克隆指纹采样。默认 False：纯配置文件结构天然雷同
                （扫描 #90 产出 2280 条 YAML "克隆"；同批真实数据里 400+ 条
                *_YAML info），信噪比过低。置 True 恢复旧的第二梯队行为。
        """
        self.scancode_image = scancode_image
        self.docker_timeout = docker_timeout
        self.enable_minhash = enable_minhash
        self.enable_header_check = enable_header_check
        self.minhash_threshold = minhash_threshold
        self.clone_include_config_files = clone_include_config_files
        self.max_file_bytes = max(64 * 1024, int(max_file_bytes))
        self.max_clone_files = max(64, int(max_clone_files))
        self._fingerprints: dict[str, set[int]] = {}
        self._fingerprint_names: list[str] = []

        # 加载指纹库
        if known_fingerprints_path:
            self._load_fingerprints(known_fingerprints_path)

    # ── 公开 API ──────────────────────────────

    def analyze(self, project_path: str) -> dict[str, Any]:
        """对项目执行代码克隆检测。

        自动选择最佳可用的检测方法。

        Args:
            project_path: 项目目录路径

        Returns:
            {
                "clones": [...],      # 检测到的克隆结果
                "method": "scancode|minhash|header",  # 实际使用的方法
                "stats": {            # 统计信息
                    "files_scanned": N,
                    "clones_found": N,
                    "duration_seconds": N,
                }
            }
        """
        import time
        start = time.time()
        path = Path(project_path)
        if not path.is_dir():
            raise NotADirectoryError(f"项目路径不是目录: {project_path}")

        clones: list[dict[str, Any]] = []
        method = "none"

        # Phase 1: scancode-toolkit（Docker）
        if self._scancode_available():
            try:
                logger.info("Phase 1: 使用 scancode-toolkit 检测代码克隆...")
                clones = self._scan_with_scancode(project_path)
                method = "scancode"
                logger.info(f"scancode-toolkit 完成: {len(clones)} 个克隆发现")
            except Exception as e:
                logger.warning(f"scancode-toolkit 失败，降级: {e}")

        # Phase 2: MinHash 指纹匹配
        if not clones and self.enable_minhash:
            try:
                logger.info("Phase 2: 使用 MinHash 指纹匹配...")
                clones = self._scan_with_minhash(project_path)
                method = "minhash"
                logger.info(f"MinHash 完成: {len(clones)} 个克隆发现")
            except Exception as e:
                logger.warning(f"MinHash 失败，降级: {e}")

        # Phase 3: 许可证头文件检查（FP-CLONE-01：默认关闭，opt-in 仅诊断；
        # 结果不再以 code_clone 类别上报，见 inline_stages.CodeCloneStage.merge）
        if not clones and self.enable_header_check:
            try:
                logger.info("Phase 3: 使用许可证头文件检查...")
                clones = self._scan_license_headers(project_path)
                method = "header"
                logger.info(f"头文件检查完成: {len(clones)} 个克隆发现")
            except Exception as e:
                logger.warning(f"头文件检查失败: {e}")

        duration = time.time() - start
        return {
            "clones": clones,
            "method": method,
            "stats": {
                "files_scanned": self._count_source_files(project_path),
                "clones_found": len(clones),
                "duration_seconds": round(duration, 2),
            },
        }

    # ── Phase 1: scancode-toolkit ─────────────

    def _scancode_available(self) -> bool:
        """检查 Docker 和 scancode-toolkit 镜像是否可用。"""
        try:
            result = subprocess.run(
                ["docker", "info"],
                capture_output=True,
                text=True,
                timeout=10,
            )
            if result.returncode != 0:
                logger.debug("Docker 不可用")
                return False

            # 检查镜像是否存在
            inspect = subprocess.run(
                ["docker", "image", "inspect", self.scancode_image],
                capture_output=True,
                text=True,
                timeout=10,
            )
            return inspect.returncode == 0
        except (FileNotFoundError, subprocess.TimeoutExpired):
            logger.debug("Docker CLI 未找到")
            return False

    def _scan_with_scancode(self, project_path: str) -> list[dict[str, Any]]:
        """使用 scancode-toolkit 扫描代码克隆。

        使用 scancode-toolkit 的 --license 和 --info 模式
        识别文件中的许可证信息和包引用。
        """
        abs_path = os.path.abspath(project_path)
        mount_path = "/project"
        output_path = "/tmp/scancode-output.json"

        # 构建 Docker 命令
        cmd = [
            "docker", "run", "--rm",
            "-v", f"{abs_path}:{mount_path}:ro",
            self.scancode_image,
            "-clipeu",  # license, copyright, info, package, email, url
            "--json", output_path,
            mount_path,
        ]

        try:
            completed = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=self.docker_timeout,
            )
            if completed.returncode != 0:
                # 不直接返回：下面仍会尝试读输出文件（scancode 有时非 0 也会写出部分结果），
                # 但必须留下日志，否则失败会被静默吞掉——本条正是被 ruff F841 逮到的
                logger.warning("scancode 容器退出码 %s：%s", completed.returncode,
                               (completed.stderr or "").strip()[:200])

            # 读取输出文件（挂载的临时目录中）
            # scancode 将结果写入容器内的文件，需要另一种方式读取
            cat_cmd = [
                "docker", "run", "--rm",
                "-v", f"{abs_path}:{mount_path}:ro",
                self.scancode_image,
                "cat", output_path,
            ]
            cat_result = subprocess.run(
                cat_cmd,
                capture_output=True,
                text=True,
                timeout=30,
            )

            if cat_result.returncode != 0:
                logger.warning(f"scancode 输出读取失败: {cat_result.stderr[:200]}")
                return []

            data = json.loads(cat_result.stdout)
            return self._parse_scancode_output(data)

        except json.JSONDecodeError as e:
            logger.error(f"解析 scancode JSON 输出失败: {e}")
            return []
        except subprocess.TimeoutExpired:
            logger.error(f"scancode-toolkit 扫描超时 ({self.docker_timeout}秒)")
            return []
        except FileNotFoundError:
            logger.error("Docker CLI 未找到")
            return []
        except Exception as e:
            logger.error(f"scancode-toolkit 扫描失败: {e}")
            return []

    def _parse_scancode_output(self, data: dict) -> list[dict[str, Any]]:
        """解析 scancode-toolkit 的输出。

        提取许可证匹配、包引用和版权信息，
        转换为标准化的克隆发现列表。
        """
        clones = []
        files = data.get("files", [])

        for f in files:
            path = f.get("path", "")
            licenses = f.get("licenses", [])
            packages = f.get("packages", [])

            # 提取许可证信息
            for lic in licenses:
                spdx = lic.get("spdx_license_key", "") or lic.get("key", "")
                if spdx:
                    clones.append({
                        "component_name": spdx,
                        "component_version": "",
                        "match_type": "license",
                        "file_path": path,
                        "confidence": lic.get("score", 70) / 100.0 if lic.get("score") else 0.7,
                        "description": f"检测到 {spdx} 许可证引用",
                        "evidence": lic.get("short_name", "") or lic.get("key", ""),
                    })

            # 提取包引用（manifest 中声明的依赖）
            for pkg in packages:
                name = pkg.get("name", "") or pkg.get("package_name", "")
                version = pkg.get("version", "")
                type_ = pkg.get("type", "")
                if name:
                    clones.append({
                        "component_name": name,
                        "component_version": version,
                        "match_type": f"package_ref_{type_}" if type_ else "package_ref",
                        "file_path": path,
                        "confidence": 0.9,
                        "description": f"检测到包引用: {name}@{version}",
                        "evidence": f"type={type_}, purl={pkg.get('purl', '')}",
                    })

        # 去重
        return self._deduplicate_clones(clones)

    # ── Phase 2: MinHash 指纹匹配 ────────────

    def _scan_with_minhash(self, project_path: str) -> list[dict[str, Any]]:
        """使用 MinHash 近似指纹匹配检测代码克隆。

        将源代码文件分割为 shingles（n-gram），
        计算 MinHash 签名并与已知开源指纹库比对。

        无指纹库时，使用自引用发现：跨文件复制检测。
        """
        clones = []
        source_files = self._collect_source_files(project_path, apply_caps=True)

        if not source_files:
            return []

        # 计算每个文件的 MinHash 签名
        file_signatures: dict[str, set[int]] = {}
        for file_path in source_files:
            sig = self._compute_minhash(file_path)
            if sig:
                file_signatures[str(file_path)] = sig

        # 与已知指纹库比对
        if self._fingerprints:
            for file_path, file_sig in file_signatures.items():
                best_match, best_score = self._find_best_match(file_sig)
                if best_match and best_score >= self.minhash_threshold:
                    clones.append({
                        "component_name": best_match,
                        "component_version": "",
                        "match_type": "minhash_fingerprint",
                        "file_path": file_path,
                        "confidence": round(best_score, 2),
                        "description": f"文件与 {best_match} 指纹相似 (相似度: {best_score:.0%})",
                        "evidence": f"minhash_similarity={best_score:.3f}",
                    })

        # 跨文件复制检测（同一项目内的重复代码）
        if not clones:
            clones = self._detect_intra_project_clones(file_signatures)

        return clones

    def _compute_minhash(self, file_path: str, num_hashes: int = 64, shingle_size: int = 5) -> set[int] | None:
        """计算文件的 MinHash 签名。

        Args:
            file_path: 文件路径
            num_hashes: 哈希函数数量
            shingle_size: shingle 大小（以单词为单位）

        Returns:
            MinHash 签名集合（哈希值集合）
        """
        try:
            with open(file_path, encoding="utf-8", errors="ignore") as f:
                content = f.read()
        except (OSError, PermissionError):
            return None

        # 提取 shingles
        words = re.findall(r'\w+', content.lower())
        if len(words) < shingle_size:
            return None

        # P-01 性能修复：原实现对每个 (seed, shingle) 组合都算一次 SHA256，
        # 即 64 × shingle 数次哈希——大文件上万 shingle 时是首要 CPU 热点。
        # 改为每个 shingle 只哈希一次，再对哈希值做廉价的整数混合派生各 seed 的
        # 签名值（乘法散列），保持"不同 seed 得到不同排列"的 MinHash 语义。
        shingle_hashes: set[int] = set()
        for i in range(len(words) - shingle_size + 1):
            shingle = " ".join(words[i:i + shingle_size])
            shingle_hashes.add(
                int(hashlib.sha256(shingle.encode()).hexdigest()[:8], 16)
            )

        if not shingle_hashes:
            return None

        # MinHash: 对每个哈希函数取混合后的最小值；相异乘数保证各 seed 排列不同。
        # 取模 2^32 维持与旧实现的值域一致（前 8 位十六进制）。
        _MASK32 = 0xFFFFFFFF
        signatures: set[int] = set()
        for seed in range(1, num_hashes + 1):
            mult = (seed * 2 + 1) * 0x9E3779B1 & _MASK32  # 奇数乘数，避免退化
            min_hash = min((h * mult) & _MASK32 for h in shingle_hashes)
            signatures.add(min_hash)

        return signatures

    def _find_best_match(self, file_sig: set[int]) -> tuple[str | None, float]:
        """在已知指纹库中寻找最佳匹配。

        Args:
            file_sig: 文件的 MinHash 签名

        Returns:
            (组件名称, Jaccard 相似度) 或 (None, 0)
        """
        if not self._fingerprints:
            return None, 0.0

        best_name: str | None = None
        best_score = 0.0

        for name, known_sig in self._fingerprints.items():
            if not known_sig:
                continue
            # Jaccard 相似度
            intersection = len(file_sig & known_sig)
            union = len(file_sig | known_sig)
            if union == 0:
                continue
            score = intersection / union
            if score > best_score:
                best_score = score
                best_name = name

        return best_name, best_score

    def _load_fingerprints(self, path: str) -> None:
        """加载已知开源组件的 MinHash 指纹库。

        指纹库格式（JSON）:
        {
            "component_name": [hash1, hash2, ...],
            ...
        }
        """
        path_obj = Path(path)
        if not path_obj.exists():
            logger.warning(f"指纹库文件不存在: {path}")
            return

        try:
            with open(path_obj, encoding="utf-8") as f:
                data = json.load(f)
            self._fingerprints = {
                name: set(sigs) for name, sigs in data.items()
            }
            self._fingerprint_names = list(self._fingerprints.keys())
            logger.info(f"已加载指纹库: {len(self._fingerprints)} 个组件")
        except (json.JSONDecodeError, OSError) as e:
            logger.warning(f"加载指纹库失败: {e}")

    def _detect_intra_project_clones(
        self, file_signatures: dict[str, set[int]]
    ) -> list[dict[str, Any]]:
        """检测项目内部的跨文件重复代码。

        当没有外部指纹库时，检测项目内高度相似的文件对。

        P-01 性能修复：全量两两比较是 O(n²)（800 文件 ≈ 32 万对，每对还要算
        集合交并），大项目必然 CPU 100%。改用 LSH 分带：把每个签名切成若干带，
        只在带内完全相同的文件对之间算精确 Jaccard——相似文件几乎必然共享至少
        一个带，不相似的文件对在桶阶段就被排除，代价从 O(n²·|sig|) 降到
        O(n·bands + 候选对·|sig|)。
        """
        clones = []
        files = [(p, s) for p, s in file_signatures.items() if s]
        if len(files) < 2:
            return clones

        sig_len = min(len(s) for _, s in files)
        band_size = max(1, sig_len // self.MINHASH_BANDS)

        # LSH 分带建桶：key=(band_idx, tuple(band 内签名值)) → 文件下标列表
        buckets: dict[tuple[int, tuple[int, ...]], list[int]] = {}
        for idx, (_, sig) in enumerate(files):
            ordered = sorted(sig)
            for b in range(self.MINHASH_BANDS):
                chunk = tuple(ordered[b * band_size:(b + 1) * band_size])
                if len(chunk) == band_size:
                    buckets.setdefault((b, chunk), []).append(idx)

        # 只对同桶候选对算精确相似度；去重候选对避免重复计算
        candidate_pairs: set[tuple[int, int]] = set()
        for members in buckets.values():
            if len(members) < 2 or len(members) > 64:
                # 单文件桶无对；超大桶（>64）是同质配置文件，两两比没有增量价值
                continue
            for i in range(len(members)):
                for j in range(i + 1, len(members)):
                    a, b = members[i], members[j]
                    candidate_pairs.add((min(a, b), max(a, b)))

        for a, b in candidate_pairs:
            path_a, sig_a = files[a]
            path_b, sig_b = files[b]

            intersection = len(sig_a & sig_b)
            union = len(sig_a | sig_b)
            if union == 0:
                continue
            score = intersection / union

            if score >= self.minhash_threshold:
                clones.append({
                    "component_name": os.path.basename(path_a),
                    "component_version": "",
                    "match_type": "intra_project_clone",
                    "file_path": f"{path_a} ↔ {path_b}",
                    "confidence": round(score, 2),
                    "description": f"项目内文件克隆 (相似度: {score:.0%})",
                    "evidence": f"minhash_similarity={score:.3f}",
                })

        return clones

    # ── Phase 3: 许可证头文件匹配 ────────────

    def _scan_license_headers(self, project_path: str) -> list[dict[str, Any]]:
        """使用正则匹配许可证头文件。

        扫描源文件头部，匹配已知许可证模板。
        """
        clones = []
        source_files = self._collect_source_files(project_path)

        for file_path in source_files:
            try:
                # 只读文件头部（前 80 行）
                with open(file_path, encoding="utf-8", errors="ignore") as f:
                    header = ""
                    for i, line in enumerate(f):
                        if i >= 80:
                            break
                        header += line
            except (OSError, PermissionError):
                continue

            for license_name, patterns in LICENSE_HEADER_PATTERNS.items():
                for pattern in patterns:
                    if pattern.search(header):
                        clones.append({
                            "component_name": license_name,
                            "component_version": "",
                            "match_type": "license_header",
                            "file_path": str(file_path),
                            "confidence": 0.6,
                            "description": f"检测到 {license_name} 许可证头文件引用",
                            "evidence": f"pattern={pattern.pattern}",
                        })
                        break  # 每个许可证只匹配一次

        return self._deduplicate_clones(clones)

    # ── 辅助方法 ──────────────────────────────

    SOURCE_EXTENSIONS = {
        ".py", ".js", ".jsx", ".ts", ".tsx", ".java", ".go", ".rs",
        ".c", ".cpp", ".h", ".hpp", ".cs", ".rb", ".php", ".swift",
        ".kt", ".scala", ".m", ".mm", ".vue", ".svelte", ".css",
        ".scss", ".less", ".html", ".xml", ".yaml", ".yml", ".json",
        ".toml", ".cfg", ".conf", ".sh", ".bash", ".zsh", ".ps1",
        ".gradle", ".sbt", ".cmake", ".makefile", ".dockerfile",
    }

    EXCLUDE_DIRS = {
        ".git", ".svn", "__pycache__", "node_modules",
        ".venv", "venv", ".tox", "dist", "build", ".eggs",
        "target", ".gradle", "vendor", ".terraform",
    }

    EXCLUDE_FILES = {
        "package-lock.json", "yarn.lock", "pnpm-lock.yaml",
        "Gemfile.lock", "poetry.lock", "Cargo.lock",
        "go.sum", "composer.lock",
    }

    # 真"源码"扩展名（优先采样）；配置/标记类（yaml/json/xml…）相似度天然偏高，
    # 大项目里只作为第二梯队——这是扫描 #90 里 2280 条 YAML "克隆"的直接教训
    FIRST_CLASS_SOURCE_EXTENSIONS = {
        ".py", ".js", ".jsx", ".ts", ".tsx", ".java", ".go", ".rs",
        ".c", ".cpp", ".h", ".hpp", ".cs", ".rb", ".php", ".swift",
        ".kt", ".scala", ".m", ".mm", ".vue", ".svelte",
    }

    # FP-CLONE-01（2026-12-16）：纯配置/标记文件默认**不**参与项目内克隆采样。
    # 同批真实数据里 400+ 条 *_YAML/*_JSON info 全是"结构雷同的配置互为克隆"；
    # 第二梯队采样没能止住洪水。clone_include_config_files=True 可恢复旧行为
    # （如需诊断配置克隆），阈值仍是 minhash_threshold，不额外降低。
    CONFIG_ONLY_EXTENSIONS = {
        ".yaml", ".yml", ".json", ".xml", ".toml", ".cfg", ".conf", ".ini",
        ".properties", ".plist", ".env",
    }

    def _collect_source_files(
        self,
        project_path: str,
        apply_caps: bool = False,
    ) -> list[Path]:
        """收集项目中可扫描的源文件。

        排除二进制文件、版本控制目录和构建产物。

        Args:
            project_path: 项目目录
            apply_caps: 是否应用大小/数量闸门（P-01）。头文件正则检查按行读，
                成本低，不需要闸门；MinHash 全量指纹需要。
        """
        files: list[Path] = []
        oversized = 0
        path = Path(project_path)

        for f in path.rglob("*"):
            if not f.is_file():
                continue

            # 排除目录
            rel = f.relative_to(path)
            parts = rel.parts
            if any(p in self.EXCLUDE_DIRS for p in parts):
                continue

            # 排除特定文件
            if f.name in self.EXCLUDE_FILES:
                continue

            # 检查扩展名
            ext = f.suffix.lower()
            name_lower = f.name.lower()
            if ext in self.SOURCE_EXTENSIONS or name_lower in {
                "makefile", "dockerfile", "gemfile", "cmakelists.txt",
            }:
                # FP-CLONE-01：纯配置文件默认不参与克隆指纹采样（含 MinHash
                # 与头文件检查）；clone_include_config_files=True 恢复。
                if (
                    not self.clone_include_config_files
                    and ext in self.CONFIG_ONLY_EXTENSIONS
                ):
                    continue
                if apply_caps:
                    # 大小闸门：stat 失败按"不跳过"处理（宁可多算不可漏算）
                    try:
                        if f.stat().st_size > self.max_file_bytes:
                            oversized += 1
                            continue
                    except OSError:
                        pass
                files.append(f)

        if apply_caps and len(files) > self.max_clone_files:
            # 数量闸门：真源码（.py/.java/…）优先保留，配置/标记类截断补位
            first_class = [f for f in files
                           if f.suffix.lower() in self.FIRST_CLASS_SOURCE_EXTENSIONS]
            others = [f for f in files
                      if f.suffix.lower() not in self.FIRST_CLASS_SOURCE_EXTENSIONS]
            kept = first_class[: self.max_clone_files]
            if len(kept) < self.max_clone_files:
                kept.extend(others[: self.max_clone_files - len(kept)])
            logger.warning(
                "代码克隆：源文件 %d 个超过上限 %d，按真源码优先采样至 %d 个"
                "（超限 %d 个大文件已跳过）。如需全量请缩小项目目录。",
                len(files), self.max_clone_files, len(kept), oversized,
            )
            files = kept
        elif oversized:
            logger.info("代码克隆：跳过 %d 个超过 %dKB 的大文件", oversized,
                        self.max_file_bytes // 1024)

        logger.debug(f"收集到 {len(files)} 个源文件")
        return files

    @staticmethod
    def _count_source_files(project_path: str) -> int:
        """快速统计源文件数量。"""
        count = 0
        path = Path(project_path)
        for f in path.rglob("*"):
            if f.is_file() and f.suffix.lower() in CodeCloneEngine.SOURCE_EXTENSIONS:
                count += 1
        return count

    @staticmethod
    def _deduplicate_clone_key(clone: dict) -> str:
        """生成克隆结果的去重键。"""
        return f"{clone.get('component_name', '')}|{clone.get('file_path', '')}|{clone.get('match_type', '')}"

    def _deduplicate_clones(self, clones: list[dict]) -> list[dict]:
        """按 (组件名, 文件路径, 匹配类型) 去重。"""
        seen: set[str] = set()
        result = []
        for clone in clones:
            key = self._deduplicate_clone_key(clone)
            if key not in seen:
                seen.add(key)
                result.append(clone)
        return result

    def is_available(self) -> bool:
        """检查是否有至少一种检测方法可用。

        FP-CLONE-01：header 检查默认关闭且 opt-in 仅诊断——两者都关闭时
        引擎视为不可用（此前 enable_header_check=True 会单独撑起可用性，
        导致整次扫描只产出许可证头"克隆"）。
        """
        return (
            self._scancode_available()
            or self.enable_minhash
            or self.enable_header_check
        )

    # ── Mock 模式 ─────────────────────────────

    def analyze_mock(self) -> dict[str, Any]:
        """返回模拟的代码克隆检测结果（用于测试/演示）。

        Returns:
            模拟的克隆检测结果
        """
        return {
            "clones": [
                {
                    "component_name": "lodash",
                    "component_version": "4.17.21",
                    "match_type": "minhash_fingerprint",
                    "file_path": "src/lib/deepClone.js",
                    "confidence": 0.72,
                    "description": "文件与 lodash 指纹相似 (相似度: 72%)",
                    "evidence": "minhash_similarity=0.723",
                },
                {
                    "component_name": "gpl-3.0",
                    "component_version": "",
                    "match_type": "license",
                    "file_path": "lib/third_party/some_tool.c",
                    "confidence": 0.90,
                    "description": "检测到 GPL-3.0 许可证引用",
                    "evidence": "GNU General Public License v3.0",
                },
            ],
            "method": "mock",
            "stats": {
                "files_scanned": 150,
                "clones_found": 2,
                "duration_seconds": 0.05,
            },
        }
