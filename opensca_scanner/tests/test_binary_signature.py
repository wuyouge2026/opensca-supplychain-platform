"""L2 签名判定的验收测试：哈希未命中时，能否可靠判断"这是 openssl 1.1.x 编译产物"。

测试用的 ELF/PE 是**手工构造的最小合法文件**（不是拿真实样本），这样解析器的每个字段
都能被确定性验证；同时对真实的 libssl/zlib 之类做可选抽样（缓存存在时才跑，避免 CI 依赖网络）。

锁住的要点：
① `soname`（制品自身）→ claim=self；`needed`/`abi-version`/`pe-import` → claim=reference；
② 只有 ABI 版本需求时**只报版本族**，不编造补丁号；
③ **纯符号名不构成归属**（规则表里根本没有 symbol 类规则）；
④ 解析失败/规则表缺失都要如实说明，不能返回"看起来没问题"的空结论。
"""

from __future__ import annotations

import struct
from pathlib import Path

import pytest

from opensca_scanner.core.analysis.binary_content import extract_elf, extract_metadata, extract_pe
from opensca_scanner.core.analysis.binary_signature import (
    SignatureSet,
    deep_scan,
    default_signature_path,
)

SECTIONS = {"NULL": 0, "PROGBITS": 1, "STRTAB": 3, "DYNAMIC": 6, "DYNSYM": 11}
DT_NEEDED, DT_SONAME = 1, 14


def build_elf64(
    *,
    dynstr_names: list[str] | None = None,
    needed: list[str] | None = None,
    soname: str = "",
    abi_versions: list[str] | None = None,
    comment: bytes = b"GCC: (Ubuntu 11.4.0-1ubuntu1~22.04) 11.4.0\x00",
    rodata: bytes = b"",
) -> bytes:
    """构造一个**可被真实解析**的最小 ELF64（含 .dynstr/.dynsym/.dynamic/.comment）。

    布局：ELF 头(64B) → 各段内容（8 字节对齐） → 段头表；段头表里 sh_name 指向 .shstrtab。
    """
    names: list[str] = []
    for item in (needed or []):
        names.append(item)
    for item in (abi_versions or []):
        if item not in names:
            names.append(item)
    for item in (dynstr_names or []):
        if item not in names:
            names.append(item)
    if soname and soname not in names:
        names.append(soname)

    dynstr = bytearray()
    offsets: dict[str, int] = {}
    for item in names:
        offsets[item] = len(dynstr)
        dynstr += item.encode() + b"\x00"

    dynsym = bytearray(b"\x00" * 24)  # 第一个符号必须是空符号
    for item in names:
        dynsym += struct.pack("<IBBHQQ", offsets[item], 0x12, 0, 1, 0, 0)

    dynamic = bytearray()
    for item in (needed or []):
        dynamic += struct.pack("<qQ", DT_NEEDED, offsets[item])
    for item in (abi_versions or []):
        dynamic += struct.pack("<qQ", 0x6FFFFFF0, offsets[item])  # 版本需求用任意高位标签即可
    if soname:
        dynamic += struct.pack("<qQ", DT_SONAME, offsets[soname])
    dynamic += struct.pack("<qQ", 0, 0)

    section_specs = [
        (".dynstr", SECTIONS["STRTAB"], bytes(dynstr)),
        (".dynsym", SECTIONS["DYNSYM"], bytes(dynsym)),
        (".dynamic", SECTIONS["DYNAMIC"], bytes(dynamic)),
        (".comment", SECTIONS["PROGBITS"], comment),
        (".rodata", SECTIONS["PROGBITS"], rodata),
    ]
    shstrtab = bytearray(b"\x00")
    name_offsets: dict[str, int] = {}
    for section_name, _, _ in section_specs + [(".shstrtab", 0, b"")]:
        name_offsets[section_name] = len(shstrtab)
        shstrtab += section_name.encode() + b"\x00"

    header_size = 64
    cursor = header_size
    laid_out: list[tuple[str, int, int, int]] = []  # (name, type, offset, size)
    for section_name, section_type, content in section_specs:
        cursor = (cursor + 7) & ~7
        laid_out.append((section_name, section_type, cursor, len(content)))
        cursor += len(content)
    shstrtab_offset = (cursor + 7) & ~7
    shstrtab_size = len(shstrtab)
    cursor = shstrtab_offset + shstrtab_size
    section_table_offset = (cursor + 7) & ~7

    blob = bytearray(b"\x00" * (section_table_offset + 64 * (len(laid_out) + 2)))
    blob[0:4] = b"\x7fELF"
    blob[4] = 2  # 64 位
    blob[5] = 1  # 小端
    blob[6] = 1
    struct.pack_into("<HHI", blob, 0x10, 0x03, 0x3E, 1)  # e_type=ET_DYN, e_machine=x86_64
    struct.pack_into("<Q", blob, 0x28, section_table_offset)
    struct.pack_into("<H", blob, 0x3A, 64)
    struct.pack_into("<H", blob, 0x3C, len(laid_out) + 2)
    struct.pack_into("<H", blob, 0x3E, len(laid_out) + 1)  # .shstrtab 的下标

    for section_name, _, offset, size in laid_out:
        blob[offset : offset + size] = dict((name, content) for name, _, content in section_specs)[section_name]
    blob[shstrtab_offset : shstrtab_offset + shstrtab_size] = shstrtab

    entries = [("", SECTIONS["NULL"], 0, 0)] + laid_out + [(".shstrtab", SECTIONS["STRTAB"], shstrtab_offset, shstrtab_size)]
    for index, (section_name, section_type, offset, size) in enumerate(entries):
        base = section_table_offset + index * 64
        struct.pack_into("<IIQQQQIIQQ", blob, base, name_offsets.get(section_name, 0), section_type,
                         0, 0, offset, size, 0, 0, 8, 0)
    return bytes(blob)


def build_pe64(dll_name: str = "libssl-1_1-x64.dll", function: str = "SSL_CTX_new") -> bytes:
    """构造一个**可被真实解析**的最小 PE32+（含导入表 + 宽字符版本资源）。"""
    section_rva, section_offset, section_size = 0x1000, 0x200, 0x400
    blob = bytearray(b"\x00" * (section_offset + section_size))
    blob[0:2] = b"MZ"
    struct.pack_into("<I", blob, 0x3C, 0x40)
    blob[0x40:0x44] = b"PE\x00\x00"
    optional_size = 0xF0
    struct.pack_into("<HHIIIHH", blob, 0x44, 0x8664, 1, 0, 0, 0, optional_size, 0x0022)
    optional_offset = 0x44 + 20
    struct.pack_into("<H", blob, optional_offset, 0x20B)  # PE32+
    directories_offset = optional_offset + 112
    struct.pack_into("<II", blob, directories_offset + 8, section_rva, 40)  # 导入表目录
    section_header = optional_offset + optional_size
    blob[section_header : section_header + 8] = b".idata\x00\x00"
    struct.pack_into("<IIII", blob, section_header + 8, 0x800, section_rva, section_size, section_offset)

    def at(rva: int) -> int:
        return section_offset + (rva - section_rva)

    dll_rva, thunk_rva, hint_rva = 0x1060, 0x1040, 0x1080
    struct.pack_into("<IIIII", blob, at(section_rva), thunk_rva, 0, 0, dll_rva, thunk_rva)
    blob[at(dll_rva) : at(dll_rva) + len(dll_name)] = dll_name.encode()
    struct.pack_into("<QQ", blob, at(thunk_rva), hint_rva, 0)
    struct.pack_into("<H", blob, at(hint_rva), 0)
    blob[at(hint_rva) + 2 : at(hint_rva) + 2 + len(function)] = function.encode()

    version_text = "\x00".join(["OriginalFilename", "libssl.dll", "ProductName", "OpenSSL"])
    version_offset = at(section_rva) + 0x180
    blob[version_offset : version_offset + len(version_text) * 2] = version_text.encode("utf-16-le")
    return bytes(blob)


SIGNATURES = SignatureSet.load(default_signature_path())


# ── 提取器 ──────────────────────────────────────────────────


def test_extract_elf_reads_soname_needed_and_abi() -> None:
    data = build_elf64(
        needed=["libssl.so.1.1", "libcrypto.so.1.1", "libc.so.6"],
        soname="libssl.so.1.1",
        abi_versions=["OPENSSL_1_1_0", "GLIBC_2.34"],
        rodata=b"OpenSSL 1.1.1w  11 Sep 2023\x00",
    )
    meta = extract_elf(data)

    assert meta.format == "elf" and meta.bits == 64 and meta.arch == "x86_64"
    assert meta.soname == "libssl.so.1.1"
    assert meta.needed == ["libssl.so.1.1", "libcrypto.so.1.1", "libc.so.6"]
    assert "OPENSSL_1_1_0" in meta.abi_versions and "GLIBC_2.34" in meta.abi_versions
    assert "11.4.0" in meta.comment
    assert any("OpenSSL 1.1.1w" in item for item in meta.strings)
    assert ".dynamic" in meta.section_names


def test_extract_pe_reads_imports_and_version_info() -> None:
    meta = extract_pe(build_pe64())

    assert meta.format == "pe" and meta.bits == 64
    assert "libssl-1_1-x64.dll" in meta.pe_imports
    assert "SSL_CTX_new" in meta.pe_imports["libssl-1_1-x64.dll"]
    assert meta.pe_version_info.get("OriginalFilename") == "libssl.dll"


def test_missing_metadata_is_reported_not_guessed() -> None:
    meta = extract_metadata(b"not a binary at all")

    assert meta.format == "unknown"
    assert meta.soname == "" and meta.needed == []
    assert meta.parseError == ""  # 不是"解析失败"，而是"本来就没有结构"


def test_truncated_elf_reports_parse_error() -> None:
    meta = extract_elf(build_elf64(needed=["libssl.so.1.1"])[:80])

    assert meta.parseError, "裁剪过的 ELF 必须报结构化解析失败，而不是返回空结构"


# ── L2 判定：用户要的那个场景 ────────────────────────────────


def test_soname_identifies_self_as_openssl_1_1_x() -> None:
    """制品本身就是 libssl.so.1.1 → claim=self，版本族 1.1.x。"""
    data = build_elf64(soname="libssl.so.1.1", needed=["libc.so.6"])

    result = deep_scan(data, SIGNATURES, "libssl.so.1.1")

    self_findings = [item for item in result.findings if item.claim == "self"]
    assert self_findings and self_findings[0].component == "openssl"
    assert self_findings[0].versionFamily == "1.1.x"
    assert self_findings[0].confidence == "L2-abi"


def test_banner_identifies_openssl_with_exact_version() -> None:
    """没有 SONAME 证据，但内嵌 OpenSSL 横幅 → claim=embedded + 确切版本。"""
    data = build_elf64(rodata=b"OpenSSL 1.1.1w  11 Sep 2023\x00")

    result = deep_scan(data, SIGNATURES, "app.bin")

    banner = [item for item in result.findings if item.kind == "banner"]
    assert banner and banner[0].component == "openssl"
    assert banner[0].version == "1.1.1w"
    assert banner[0].versionFamily == "1.1.x"
    assert banner[0].claim == "embedded"  # 静态链接进调用方，不能说"这个制品就是 openssl"
    assert "OpenSSL 1.1.1w" in banner[0].evidence


def test_needed_only_is_reference_evidence() -> None:
    """只有依赖声明（DT_NEEDED）→ claim=reference，这正是"1.1.x 编译产物"的常见证据。"""
    data = build_elf64(needed=["libssl.so.1.1", "libcrypto.so.1.1"])

    result = deep_scan(data, SIGNATURES, "myapp")

    references = [item for item in result.findings if item.claim == "reference"]
    assert references and references[0].component == "openssl"
    assert references[0].versionFamily == "1.1.x"
    assert not [item for item in result.findings if item.claim == "self"]


def test_abi_only_reports_family_not_fabricated_patch_version() -> None:
    data = build_elf64(abi_versions=["OPENSSL_1_1_0"])

    result = deep_scan(data, SIGNATURES, "opaque.bin")

    finding = next(item for item in result.findings if item.component == "openssl")
    assert finding.versionFamily == "1.1.x"
    assert finding.version == ""  # 只有 ABI 节点时不许编造补丁号


def test_banner_promotes_to_self_when_binary_name_matches() -> None:
    data = build_elf64(rodata=b"OpenSSL 3.0.13 30 Jan 2024\x00")

    result = deep_scan(data, SIGNATURES, "libssl.so.3")

    findings = [item for item in result.findings if item.component == "openssl" and item.claim == "self"]
    assert findings, "文件名/SONAME 与横幅指向同一组件时，才可以说 self"


def test_pe_import_dll_is_reference_with_family() -> None:
    meta = extract_pe(build_pe64())

    result = deep_scan(build_pe64(), SIGNATURES, "service.exe")

    assert result.metadata["format"] == "pe"
    references = [item for item in result.findings if item.component == "openssl"]
    assert references and references[0].claim == "reference"
    assert references[0].versionFamily == "1.1.x"
    assert meta.pe_version_info.get("ProductName") == "OpenSSL"


# ── 诚实性约束 ──────────────────────────────────────────────


def test_no_symbol_only_rules_and_symbols_alone_do_not_attribute() -> None:
    """只有符号名（被引用的函数）时必须**判不出来**——符号只能说明"调用了某库"。"""
    payload = __import__("json").loads(default_signature_path().read_text(encoding="utf-8"))
    assert all(rule["kind"] != "symbol" for rule in payload["rules"]), "规则表不得存在纯符号规则"

    # 这些符号在库里被引用，但没有任何横幅/SONAME/依赖声明 → 不该得出 openssl 结论
    data = build_elf64(needed=["libc.so.6"], dynstr_names=["SSL_CTX_new", "EVP_DigestInit_ex"])
    result = deep_scan(data, SIGNATURES, "caller.bin")

    assert result.findings == []


def test_missing_signature_table_reports_not_ready() -> None:
    result = deep_scan(build_elf64(soname="libssl.so.1.1"), None, "libssl.so.1.1")

    assert result.metadata["signaturesAvailable"] is False
    assert result.findings == []
    assert "未就绪" in result.notice  # 不能给"没有任何已知组件"的假结论


def test_parse_error_still_uses_string_evidence() -> None:
    # 砍掉段头表末尾（结构解析必然失败），但 .rodata 里的横幅还在：
    # 结构失败不等于放弃——字符串证据仍应产出结论，同时如实说明解析未完成
    truncated = build_elf64(rodata=b"zlib version 1.2.11\x00")[:-120]

    result = deep_scan(truncated, SIGNATURES, "broken.so")

    assert result.metadata["parseError"]
    assert "解析未完成" in result.notice
    assert any(item.component == "zlib" for item in result.findings)


def test_rule_table_rules_carry_source() -> None:
    payload = __import__("json").loads(default_signature_path().read_text(encoding="utf-8"))
    for rule in payload["rules"]:
        assert rule.get("source"), f"规则 {rule['id']} 缺少来源说明（不可复核的规则不该存在）"
        assert rule["claim"] in {"self", "embedded", "reference"}


def test_real_binary_from_cache_if_available() -> None:
    """缓存里有真实二进制时做一次真实抽样（缓存不存在则跳过，CI 不依赖网络）。"""
    cache = Path(__file__).resolve().parents[2] / ".cache" / "binary-fingerprints"
    wheels = sorted(cache.glob("*-numpy-*.whl")) if cache.exists() else []
    if not wheels:
        pytest.skip("没有本地缓存制品可抽样")

    import io
    import zipfile

    with zipfile.ZipFile(wheels[0]) as archive:
        target = next((name for name in archive.namelist() if name.endswith(".so")), None)
        if target is None:
            pytest.skip("缓存里的 wheel 没有 .so")
        data = archive.read(target)

    meta = extract_metadata(data)
    result = deep_scan(data, SIGNATURES, Path(target).name)

    assert meta.format == "elf"
    assert meta.parseError == ""
    assert meta.section_names, "真实 .so 至少应有段表"
    assert isinstance(result.findings, list)