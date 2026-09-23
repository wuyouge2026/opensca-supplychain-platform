"""二进制内容提取（L2 的地基）：ELF / PE 元数据 + 有界字符串。

**为什么自己写解析器而不是引 pyelftools/pefile/lief**：
1. 这是离线交付物，多一个依赖就多一份"现场装不上"的风险；而 L2 只需要**很少几类**信息
   （SONAME、NEEDED、ABI 版本需求、PE 导入表、版本资源、字符串），不值得为它引依赖；
2. 提取结果必须**可复核**：每个字段都能指回文件里的偏移，自己解析才好解释"这条结论从哪来"。

**边界很明确**：这里只做"提取事实"，不做任何判定——判定在 `binary_signature.py`，
规则表明文可查。提取器绝不猜：解析不了就返回 `parseError`，而不是返回半真半假的结构。

有界性：字符串提取与符号数量都有上限（默认 20000 条 / 每条 ≤ 512 字节），
避免一个 500MB 的固件把内存吃干。
"""

from __future__ import annotations

import logging
import struct
from dataclasses import dataclass, field
from typing import Any

logger = logging.getLogger(__name__)

DEFAULT_MAX_STRINGS = 20000
DEFAULT_MAX_SYMBOLS = 5000
MAX_STRING_BYTES = 512

ELF_MAGIC = b"\x7fELF"
PE_MAGIC = b"MZ"
MACHO_MAGICS = (b"\xca\xfe\xba\xbe", b"\xbe\xba\xfe\xca", b"\xcf\xfa\xed\xfe", b"\xfe\xed\xfa\xcf")

#: ELF 动态段标签（见 System V ABI）：1=NEEDED，14=SONAME
_DT_NEEDED = 1
_DT_SONAME = 14


@dataclass
class BinaryMetadata:
    """从一个二进制里提取出的事实。**字段为空表示"没提取到"，不表示"不存在"**。"""

    format: str = "unknown"
    arch: str = ""
    endian: str = ""
    bits: int = 0
    soname: str = ""
    needed: list[str] = field(default_factory=list)
    #: 动态符号名（供规则表做"辅助证据"，单靠符号不构成归属）
    symbols: list[str] = field(default_factory=list)
    #: 带版本号的 ABI 标识（如 OPENSSL_1_1_0 / GLIBC_2.34 / ZLIB_1.2.9）
    abi_versions: list[str] = field(default_factory=list)
    section_names: list[str] = field(default_factory=list)
    #: .comment 段（编译器与工具链，用于解释"这条二进制是什么环境编的"）
    comment: str = ""
    #: PE 导入表：DLL → 导入函数名
    pe_imports: dict[str, list[str]] = field(default_factory=dict)
    #: PE 版本资源里的关键字段（OriginalFilename / ProductName / ProductVersion…）
    pe_version_info: dict[str, str] = field(default_factory=dict)
    #: 有界字符串（banner 等文本证据的来源）
    strings: list[str] = field(default_factory=list)
    stringsTruncated: bool = False
    parseError: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "format": self.format,
            "arch": self.arch,
            "bits": self.bits,
            "endian": self.endian,
            "soname": self.soname,
            "needed": self.needed[:50],
            "abiVersions": self.abi_versions[:50],
            "peImports": {dll: funcs[:20] for dll, funcs in list(self.pe_imports.items())[:30]},
            "peVersionInfo": self.pe_version_info,
            "comment": self.comment[:200],
            "symbolCount": len(self.symbols),
            "sectionCount": len(self.section_names),
            "stringCount": len(self.strings),
            "stringsTruncated": self.stringsTruncated,
            "parseError": self.parseError,
        }


# ── 字符串提取（ASCII + UTF-16LE，PE 的版本资源是宽字符） ────────


def extract_strings(data: bytes, min_len: int = 6, limit: int = DEFAULT_MAX_STRINGS) -> tuple[list[str], bool]:
    """提取可打印字符串（ASCII + UTF-16LE）。返回 (字符串列表, 是否被截断)。

    顺序很关键：**先判 UTF-16LE，再判 ASCII**。PE 的版本资源、Windows 侧横幅几乎都是宽字符，
    若先走 ASCII 分支，会把每个宽字符当成"长度为 1 的 ASCII 串"逐个吃掉，
    结果是宽字符文本**整批漏掉**（这个 bug 是被 L2 的 PE 用例抓出来的）。
    判据用"连续两个 可打印+\\x00"这种强特征，避免把普通二进制误判成宽字符。
    """
    found: list[str] = []
    index = 0
    size = len(data)

    def is_wide_start(position: int) -> bool:
        return (
            position + 3 < size
            and 32 <= data[position] < 127
            and data[position + 1] == 0
            and 32 <= data[position + 2] < 127
            and data[position + 3] == 0
        )

    while index < size:
        if is_wide_start(index):
            end = index
            chars: list[str] = []
            while (
                end + 1 < size
                and 32 <= data[end] < 127
                and data[end + 1] == 0
                and len(chars) < MAX_STRING_BYTES
            ):
                chars.append(chr(data[end]))
                end += 2
            if len(chars) >= min_len:
                found.append("".join(chars))
                if len(found) >= limit:
                    return found, True
            index = end
            continue

        byte = data[index]
        if 32 <= byte < 127:
            end = index
            while end < size and 32 <= data[end] < 127 and end - index < MAX_STRING_BYTES:
                end += 1
            if end - index >= min_len:
                found.append(data[index:end].decode("ascii", "ignore"))
                if len(found) >= limit:
                    return found, True
            index = end
            continue
        index += 1
    return found, False


# ── ELF ────────────────────────────────────────────────────


def extract_elf(data: bytes, max_symbols: int = DEFAULT_MAX_SYMBOLS) -> BinaryMetadata:
    """解析 ELF 头/段表/动态段，取 SONAME、NEEDED、动态符号与 ABI 版本标识。"""
    meta = BinaryMetadata(format="elf")
    try:
        if len(data) < 0x40:
            raise ValueError("文件过短")
        bits = 64 if data[4] == 2 else 32
        endian = "<" if data[5] == 1 else ">"
        meta.bits = bits
        meta.endian = "little" if endian == "<" else "big"
        meta.arch = {0x3E: "x86_64", 0x03: "i386", 0xB7: "aarch64", 0x28: "arm", 0xF3: "riscv"}.get(
            struct.unpack_from(endian + "H", data, 0x12)[0], f"machine-0x{struct.unpack_from(endian + 'H', data, 0x12)[0]:x}"
        )

        if bits == 64:
            shoff = struct.unpack_from(endian + "Q", data, 0x28)[0]
            shentsize = struct.unpack_from(endian + "H", data, 0x3A)[0]
            shnum = struct.unpack_from(endian + "H", data, 0x3C)[0]
            shstrndx = struct.unpack_from(endian + "H", data, 0x3E)[0]
        else:
            shoff = struct.unpack_from(endian + "I", data, 0x20)[0]
            shentsize = struct.unpack_from(endian + "H", data, 0x2E)[0]
            shnum = struct.unpack_from(endian + "H", data, 0x30)[0]
            shstrndx = struct.unpack_from(endian + "H", data, 0x32)[0]

        if not shoff or not shentsize or shoff + shentsize * shnum > len(data) + 1:
            raise ValueError("段表越界（可能是裁剪过的文件）")

        sections: list[dict[str, Any]] = []
        for index in range(shnum):
            base = shoff + index * shentsize
            if base + shentsize > len(data):
                break
            if bits == 64:
                name, stype = struct.unpack_from(endian + "II", data, base)
                offset, size = struct.unpack_from(endian + "QQ", data, base + 0x18)
                link = struct.unpack_from(endian + "I", data, base + 0x28)[0]
            else:
                name, stype = struct.unpack_from(endian + "II", data, base)
                offset, size = struct.unpack_from(endian + "II", data, base + 0x10)
                link = struct.unpack_from(endian + "I", data, base + 0x18)
            sections.append({"name_off": name, "type": stype, "offset": offset, "size": size, "link": link})

        def section_bytes(section: dict[str, Any]) -> bytes:
            start = section["offset"]
            end = start + section["size"]
            if start >= len(data):
                return b""
            return data[start:min(end, len(data))]

        # 段名表
        section_names: list[str] = []
        if shstrndx < len(sections):
            names_blob = section_bytes(sections[shstrndx])
            for section in sections:
                section_names.append(_cstr(names_blob, section["name_off"]))
            meta.section_names = [name for name in section_names if name]

        def find(name: str) -> dict[str, Any] | None:
            for idx, section in enumerate(sections):
                if idx < len(section_names) and section_names[idx] == name:
                    return section
            return None

        dynstr = section_bytes(find(".dynstr")) if find(".dynstr") else b""
        dynsym = find(".dynsym")
        if dynstr:
            meta.abi_versions = _abi_version_tokens(dynstr)
        if dynsym is not None and dynstr:
            entry_size = 24 if bits == 64 else 16
            blob = section_bytes(dynsym)
            for position in range(0, len(blob) - entry_size + 1, entry_size):
                name_off = struct.unpack_from(endian + "I", blob, position)[0]
                if not name_off:
                    continue
                name = _cstr(dynstr, name_off)
                if name:
                    meta.symbols.append(name)
                    if len(meta.symbols) >= max_symbols:
                        break

        dynamic = find(".dynamic")
        if dynamic is not None and dynstr:
            entry_size = 16 if bits == 64 else 8
            blob = section_bytes(dynamic)
            for position in range(0, len(blob) - entry_size + 1, entry_size):
                if bits == 64:
                    tag, value = struct.unpack_from(endian + "qQ", blob, position)
                else:
                    tag, value = struct.unpack_from(endian + "iI", blob, position)
                if tag == 0:
                    break
                if tag == _DT_SONAME:
                    meta.soname = _cstr(dynstr, value)
                elif tag == _DT_NEEDED:
                    needed = _cstr(dynstr, value)
                    if needed and needed not in meta.needed:
                        meta.needed.append(needed)

        comment = find(".comment")
        if comment is not None:
            meta.comment = "\n".join(_split_cstrings(section_bytes(comment)))[:500]
    except (struct.error, ValueError, IndexError, OverflowError) as exc:
        meta.parseError = f"{type(exc).__name__}: {exc}"
        logger.debug("ELF 解析失败: %s", exc)

    # 无论结构解析成功与否，都做有界字符串提取：结构坏了 ≠ 内容里没有证据，
    # L2 的兜底恰恰要在这种情况下工作（横幅仍能定位组件）。
    if not meta.strings:
        meta.strings, meta.stringsTruncated = extract_strings(data)
    return meta


def _cstr(blob: bytes, offset: int) -> str:
    if offset < 0 or offset >= len(blob):
        return ""
    end = blob.find(b"\x00", offset)
    if end < 0:
        end = min(offset + 256, len(blob))
    return blob[offset:end].decode("utf-8", "ignore").strip()


def _split_cstrings(blob: bytes) -> list[str]:
    return [item.decode("utf-8", "ignore").strip() for item in blob.split(b"\x00") if item.strip()]


def _abi_version_tokens(dynstr: bytes) -> list[str]:
    """从动态字符串表里找"带版本号的 ABI 标识"。

    形态：`OPENSSL_1_1_0`、`GLIBC_2.34`、`ZLIB_1.2.9`、`LIBXML2_2.4.30`、`CURL_4`——
    这类符号只在**被依赖方**里有定义，出现在一个二进制里说明它依赖该 ABI 的库，
    因此是"依赖证据"而不是"身份证据"（判定侧按 claim=reference 处理）。
    """
    tokens: list[str] = []
    for item in _split_cstrings(dynstr):
        if len(item) > 64 or len(item) < 4:
            continue
        head = item.split("_", 1)[0]
        if not head[:1].isupper() or not all(ch.isalnum() or ch in "_." for ch in item):
            continue
        tail = item[len(head) + 1 :] if "_" in item else ""
        if tail[:1].isdigit():
            tokens.append(item)
    return tokens[:200]


# ── PE ─────────────────────────────────────────────────────


def extract_pe(data: bytes, max_imports: int = 400) -> BinaryMetadata:
    """解析 PE 导入表与版本资源（Windows DLL 归属的关键证据）。"""
    meta = BinaryMetadata(format="pe")
    try:
        if len(data) < 0x40:
            raise ValueError("文件过短")
        pe_offset = struct.unpack_from("<I", data, 0x3C)[0]
        if data[pe_offset : pe_offset + 4] != b"PE\x00\x00":
            raise ValueError("PE 签名不存在")
        machine = struct.unpack_from("<H", data, pe_offset + 4)[0]
        meta.arch = {0x8664: "x86_64", 0x14C: "i386", 0xAA64: "aarch64"}.get(machine, f"machine-0x{machine:x}")
        number_of_sections = struct.unpack_from("<H", data, pe_offset + 6)[0]
        optional_size = struct.unpack_from("<H", data, pe_offset + 20)[0]
        optional_offset = pe_offset + 24
        magic = struct.unpack_from("<H", data, optional_offset)[0]
        meta.bits = 64 if magic == 0x20B else 32
        meta.endian = "little"

        # 数据目录：导入表(index 1) 与资源(index 2)
        directories_offset = optional_offset + (112 if meta.bits == 64 else 96)
        sections_offset = optional_offset + optional_size
        sections: list[tuple[int, int, int, int]] = []  # (va, vsize, raw_offset, raw_size)
        for index in range(number_of_sections):
            base = sections_offset + index * 40
            if base + 40 > len(data):
                break
            section_name = data[base : base + 8].rstrip(b"\x00").decode("ascii", "ignore")
            meta.section_names.append(section_name)
            vsize, va, raw_size, raw_offset = struct.unpack_from("<IIII", data, base + 8)
            sections.append((va, vsize, raw_offset, raw_size))

        def rva_to_offset(rva: int) -> int:
            for va, vsize, raw_offset, raw_size in sections:
                if va <= rva < va + max(vsize, raw_size):
                    return raw_offset + (rva - va)
            return -1

        if directories_offset + 16 <= len(data):
            import_rva, import_size = struct.unpack_from("<II", data, directories_offset + 8)
            if import_rva and import_size:
                cursor = rva_to_offset(import_rva)
                while cursor > 0 and cursor + 20 <= len(data):
                    original_thunk, _time, _forwarder, dll_name_rva, first_thunk = struct.unpack_from(
                        "<IIIII", data, cursor
                    )
                    if not dll_name_rva:
                        break
                    name_offset = rva_to_offset(dll_name_rva)
                    dll = _cstr(data, name_offset) if name_offset > 0 else ""
                    functions: list[str] = []
                    thunk_rva = original_thunk or first_thunk
                    thunk_offset = rva_to_offset(thunk_rva) if thunk_rva else -1
                    step = 8 if meta.bits == 64 else 4
                    pointer_fmt = "<Q" if meta.bits == 64 else "<I"
                    high_bit = 1 << (63 if meta.bits == 64 else 31)
                    while thunk_offset > 0 and thunk_offset + step <= len(data) and len(functions) < 200:
                        value = struct.unpack_from(pointer_fmt, data, thunk_offset)[0]
                        if value == 0:
                            break
                        if not value & high_bit:
                            hint_name = rva_to_offset(value)
                            if hint_name > 0:
                                functions.append(_cstr(data, hint_name + 2))
                        thunk_offset += step
                    if dll:
                        meta.pe_imports[dll] = functions
                    cursor += 20
                    if len(meta.pe_imports) >= max_imports:
                        break

        strings, truncated = extract_strings(data)
        meta.strings = strings
        meta.stringsTruncated = truncated
        meta.pe_version_info = _pe_version_info(strings)
    except (struct.error, ValueError, IndexError, OverflowError) as exc:
        meta.parseError = f"{type(exc).__name__}: {exc}"
        logger.debug("PE 解析失败: %s", exc)
        if not meta.strings:  # 结构失败仍要拿字符串证据（版本资源就是宽字符文本）
            meta.strings, meta.stringsTruncated = extract_strings(data)
            meta.pe_version_info = _pe_version_info(meta.strings)
    return meta


_VERSION_KEYS = ("OriginalFilename", "ProductName", "ProductVersion", "FileVersion", "CompanyName", "InternalName")


def _pe_version_info(strings: list[str]) -> dict[str, str]:
    """从宽字符串里捞版本资源字段。

    为什么用"捞"而不是解析资源目录：资源树解析要走上百行且对畸形文件很脆，
    而版本资源里的字段名是**固定英文标识符**，命中后紧跟其值的形态足够稳定；
    这里只做"有就说、没有就不说"，绝不填空值。
    """
    info: dict[str, str] = {}
    for position, item in enumerate(strings):
        key = item.strip()
        if key in _VERSION_KEYS and position + 1 < len(strings):
            value = strings[position + 1].strip()
            if value and value not in _VERSION_KEYS:
                info.setdefault(key, value[:120])
    return info


def extract_metadata(data: bytes, max_strings: int = DEFAULT_MAX_STRINGS) -> BinaryMetadata:
    """按魔数分派：ELF / PE 走完整解析，其余（Mach-O 等）只做有界字符串提取。"""
    if data[:4] == ELF_MAGIC:
        return extract_elf(data)
    if data[:2] == PE_MAGIC:
        return extract_pe(data)
    meta = BinaryMetadata()
    if data[:4] in MACHO_MAGICS:
        meta.format = "macho"
    meta.strings, meta.stringsTruncated = extract_strings(data, limit=max_strings)
    return meta
