from __future__ import annotations

import collections
import hashlib
import json
import math
import mmap
import mimetypes
import os
import platform
import re
import sqlite3
import stat
import struct
import zipfile
import zlib
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable, Optional

CHUNK_SIZE = 4 * 1024 * 1024
MAX_STRINGS_PER_FILE = 2000
MAX_STRING_LENGTH = 4096
PRINTABLE_DELETE = bytes(range(0, 32)) + bytes(range(127, 256))


class AnalysisCancelled(Exception):
    """Raised when the user cancels an active comparison."""


@dataclass
class ScanStats:
    hashes: dict
    byte_count: int
    zero_bytes: int
    printable_bytes: int
    frequencies: collections.Counter
    crc32: int = 0

    @property
    def entropy(self) -> float:
        if not self.byte_count:
            return 0.0
        total = float(self.byte_count)
        return -sum((count / total) * math.log2(count / total)
                    for count in self.frequencies.values() if count)


class FileReader:
    """Memory-map large files where possible; use bounded reads as a fallback."""

    def __init__(self, path: str):
        self.path = path
        self.handle = open(path, "rb")
        self.size = os.fstat(self.handle.fileno()).st_size
        self.mapping = None
        if self.size:
            try:
                self.mapping = mmap.mmap(self.handle.fileno(), 0, access=mmap.ACCESS_READ)
            except (OSError, ValueError, OverflowError):
                self.mapping = None

    def read(self, offset: int, length: int) -> bytes:
        if length <= 0 or offset >= self.size:
            return b""
        end = min(self.size, offset + length)
        if self.mapping is not None:
            return self.mapping[offset:end]
        self.handle.seek(offset)
        return self.handle.read(end - offset)

    def close(self):
        if self.mapping is not None:
            self.mapping.close()
        self.handle.close()


def _timestamp(value: float) -> str:
    try:
        return datetime.fromtimestamp(value).astimezone().isoformat(timespec="seconds")
    except (OverflowError, OSError, ValueError):
        return "Unavailable"


def _format_size(value: int) -> str:
    amount = float(value)
    for unit in ("B", "KB", "MB", "GB", "TB", "PB"):
        if amount < 1024 or unit == "PB":
            return f"{amount:,.0f} {unit}" if unit == "B" else f"{amount:,.2f} {unit}"
        amount /= 1024
    return f"{value:,} B"


def _file_attributes(path: str) -> dict:
    result = {
        "read_only": False,
        "hidden": Path(path).name.startswith("."),
        "system": False,
        "archive": False,
        "temporary": False,
        "offline": False,
        "compressed": False,
        "encrypted": False,
        "sparse": False,
    }
    if os.name == "nt":
        try:
            import ctypes
            get_attributes = ctypes.windll.kernel32.GetFileAttributesW
            get_attributes.argtypes = [ctypes.c_wchar_p]
            get_attributes.restype = ctypes.c_uint32
            attrs = get_attributes(str(path))
            if attrs != 0xFFFFFFFF:
                result.update({
                    "read_only": bool(attrs & 0x1),
                    "hidden": bool(attrs & 0x2),
                    "system": bool(attrs & 0x4),
                    "directory": bool(attrs & 0x10),
                    "archive": bool(attrs & 0x20),
                    "temporary": bool(attrs & 0x100),
                    "offline": bool(attrs & 0x1000),
                    "compressed": bool(attrs & 0x800),
                    "encrypted": bool(attrs & 0x4000),
                    "sparse": bool(attrs & 0x200),
                })
        except Exception:
            pass
    return result


def _metadata(path: str, info: os.stat_result) -> dict:
    created = getattr(info, "st_birthtime", None)
    if created is None and os.name == "nt":
        created = info.st_ctime
    permissions = stat.filemode(info.st_mode)
    attributes = _file_attributes(path)
    if os.name != "nt":
        attributes["read_only"] = not bool(info.st_mode & stat.S_IWUSR)
    try:
        with open(path, "rb") as handle:
            first_bytes = handle.read(16)
    except OSError:
        first_bytes = b""
    return {
        "name": Path(path).name,
        "folder": str(Path(path).parent),
        "extension": Path(path).suffix.lower() or "(none)",
        "first_16_bytes": first_bytes.hex(" ").upper() or "(empty)",
        "file_signature": _signature(path),
        "size_bytes": info.st_size,
        "size": _format_size(info.st_size),
        "created": _timestamp(created) if created is not None else "Not provided by filesystem",
        "modified": _timestamp(info.st_mtime),
        "accessed": _timestamp(info.st_atime),
        "changed": (_timestamp(info.st_ctime) if os.name != "nt" else "Not provided by standard file metadata"),
        "permissions": permissions,
        "mode_octal": oct(stat.S_IMODE(info.st_mode)),
        "owner_uid": getattr(info, "st_uid", None),
        "group_gid": getattr(info, "st_gid", None),
        "device": getattr(info, "st_dev", None),
        "inode": getattr(info, "st_ino", None),
        "attributes": attributes,
    }


def _signature(path: str) -> str:
    try:
        with open(path, "rb") as handle:
            head = handle.read(132)
    except OSError:
        return "Unreadable"
    if head.startswith(b"MZ"):
        return "DOS / Windows executable family (MZ)"
    if head.startswith(b"Microsoft C/C++ MSF 7.00\r\n\x1aDS\x00\x00\x00"):
        return "Microsoft Program Database (PDB / MSF 7.00)"
    if head.startswith(b"!<arch>\n"):
        return "Unix ar archive (static library / archive)"
    if len(head) >= 132 and head[128:132] == b"DICM":
        return "DICOM medical imaging file"
    if head.startswith(b"MSWIM\x00\x00\x00"):
        return "Windows Imaging (WIM) archive"
    if head.startswith(b"conectix"):
        return "Virtual hard disk (VHD)"
    if head.startswith(b"QFI\xfb"):
        return "QEMU QCOW2 disk image"
    if head.startswith((b"FWS", b"CWS", b"ZWS")):
        return "Shockwave Flash (SWF) file"
    if head.startswith(b"-----BEGIN "):
        first_line = head.split(b"\n", 1)[0].decode("ascii", errors="replace")
        return f"PEM text ({first_line.removeprefix('-----BEGIN ').removesuffix('-----')})"
    if head.startswith(b"\x7fELF"):
        return "ELF executable or shared object"
    if head.startswith(b"\x00asm"):
        return "WebAssembly module"
    if head.startswith(b"dex\n"):
        return "Android DEX bytecode"
    if head.startswith(b"PK\x03\x04") or head.startswith(b"PK\x05\x06") or head.startswith(b"PK\x07\x08"):
        return "ZIP archive"
    if head.startswith(b"%PDF-"):
        return "PDF document"
    if head.startswith(b"\x89PNG\r\n\x1a\n"):
        return "PNG image"
    if head.startswith(b"\xff\xd8\xff"):
        return "JPEG image"
    if head.startswith(b"GIF87a") or head.startswith(b"GIF89a"):
        return "GIF image"
    if head.startswith(b"BM"):
        return "BMP image"
    if head.startswith((b"II*\x00", b"MM\x00*")):
        return "TIFF image"
    if head.startswith((b"\x00\x00\x01\x00", b"\x00\x00\x02\x00")):
        return "Windows icon or cursor"
    if head.startswith(b"8BPS"):
        return "Adobe Photoshop document"
    if head.startswith(b"OTTO"):
        return "OpenType font"
    if head.startswith(b"wOFF"):
        return "WOFF font"
    if head.startswith(b"wOF2"):
        return "WOFF2 font"
    if head.startswith(b"\x00\x01\x00\x00"):
        return "TrueType font"
    if head.startswith(b"Rar!\x1a\x07"):
        return "RAR archive"
    if head.startswith(b"7z\xbc\xaf\x27\x1c"):
        return "7-Zip archive"
    if head.startswith(b"\x1f\x8b"):
        return "GZip stream"
    if head.startswith(b"SQLite format 3\x00"):
        return "SQLite database"
    if head.startswith(b"MSCF"):
        return "Microsoft Cabinet archive"
    if head.startswith(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"):
        return "Compound File Binary Format (OLE)"
    if head.startswith(b"BZh"):
        return "BZip2 stream"
    if head.startswith(b"\xfd7zXZ\x00"):
        return "XZ compressed stream"
    if head.startswith(b"\x28\xb5\x2f\xfd"):
        return "Zstandard stream"
    if head.startswith(b"LZIP"):
        return "LZIP archive"
    if head.startswith(b"\x04\x22\x4d\x18"):
        return "LZ4 frame"
    if head.startswith(b"fLaC"):
        return "FLAC audio"
    if head.startswith(b"ID3"):
        return "MP3 audio (ID3)"
    if head.startswith(b"OggS"):
        return "Ogg media stream"
    if head.startswith(b"RIFF"):
        if len(head) >= 12 and head[8:12] == b"WAVE":
            return "WAVE audio (RIFF)"
        if len(head) >= 12 and head[8:12] == b"WEBP":
            return "WebP image (RIFF)"
        if len(head) >= 12 and head[8:12] == b"AVI ":
            return "AVI video (RIFF)"
        return "RIFF container"
    if len(head) >= 8 and head[4:8] == b"ftyp":
        return "ISO Base Media / MP4 family"
    if head.startswith(b"\xca\xfe\xba\xbe"):
        fat_arch_count = struct.unpack_from(">I", head, 4)[0] if len(head) >= 8 else 0
        java_major = struct.unpack_from(">H", head, 6)[0] if len(head) >= 8 else 0
        if 0 < fat_arch_count <= 32:
            return "Mach-O universal binary"
        if 45 <= java_major <= 100:
            return "Java class file"
    if head.startswith(b"\xbe\xba\xfe\xca"):
        return "Mach-O universal binary"
    if head[:4] in (b"\xfe\xed\xfa\xce", b"\xce\xfa\xed\xfe", b"\xfe\xed\xfa\xcf", b"\xcf\xfa\xed\xfe"):
        return "Mach-O executable"
    guessed, _ = mimetypes.guess_type(path)
    return f"Unknown signature ({guessed})" if guessed else "Unknown / raw binary"


def _read_c_string(handle, offset: int, limit: int = 512) -> str:
    if not offset or offset < 0:
        return ""
    handle.seek(offset)
    raw = handle.read(limit)
    raw = raw.split(b"\x00", 1)[0]
    return raw.decode("ascii", errors="replace")


def _windows_version_info(path: str) -> dict:
    """Read Windows VERSIONINFO resources through the system version.dll."""
    if os.name != "nt":
        return {"available": False, "note": "Windows version resources are only queried on Windows."}
    try:
        import ctypes
        from ctypes import wintypes

        version_dll = ctypes.WinDLL("version", use_last_error=True)
        get_size = version_dll.GetFileVersionInfoSizeW
        get_size.argtypes = [wintypes.LPCWSTR, ctypes.POINTER(wintypes.DWORD)]
        get_size.restype = wintypes.DWORD
        get_info = version_dll.GetFileVersionInfoW
        get_info.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, wintypes.LPVOID]
        get_info.restype = wintypes.BOOL
        query_value = version_dll.VerQueryValueW
        query_value.argtypes = [wintypes.LPCVOID, wintypes.LPCWSTR,
                                ctypes.POINTER(ctypes.c_void_p), ctypes.POINTER(wintypes.UINT)]
        query_value.restype = wintypes.BOOL

        ignored = wintypes.DWORD(0)
        size = get_size(str(path), ctypes.byref(ignored))
        if not size:
            return {"available": False, "note": "No version resource found."}
        buffer = ctypes.create_string_buffer(size)
        if not get_info(str(path), 0, size, buffer):
            return {"available": False, "note": "The version resource could not be read."}
        buffer_ptr = ctypes.cast(buffer, ctypes.c_void_p)

        class FixedFileInfo(ctypes.Structure):
            _fields_ = [
                ("signature", wintypes.DWORD), ("structure_version", wintypes.DWORD),
                ("file_version_ms", wintypes.DWORD), ("file_version_ls", wintypes.DWORD),
                ("product_version_ms", wintypes.DWORD), ("product_version_ls", wintypes.DWORD),
                ("file_flags_mask", wintypes.DWORD), ("file_flags", wintypes.DWORD),
                ("file_os", wintypes.DWORD), ("file_type", wintypes.DWORD),
                ("file_subtype", wintypes.DWORD), ("file_date_ms", wintypes.DWORD),
                ("file_date_ls", wintypes.DWORD),
            ]

        def version_string(ms, ls):
            return f"{ms >> 16}.{ms & 0xFFFF}.{ls >> 16}.{ls & 0xFFFF}"

        fixed_ptr, fixed_length = ctypes.c_void_p(), wintypes.UINT(0)
        fixed = {}
        if query_value(buffer_ptr, "\\", ctypes.byref(fixed_ptr), ctypes.byref(fixed_length)):
            if fixed_length.value >= ctypes.sizeof(FixedFileInfo):
                info = ctypes.cast(fixed_ptr, ctypes.POINTER(FixedFileInfo)).contents
                if info.signature == 0xFEEF04BD:
                    file_types = {0: "Unknown", 1: "Application", 2: "DLL", 3: "Driver",
                                  4: "Font", 5: "Virtual device", 7: "Static library"}
                    flag_names = {0x1: "Debug", 0x2: "Prerelease", 0x4: "Patched",
                                  0x8: "Private build", 0x10: "Info inferred", 0x20: "Special build"}
                    fixed = {
                        "file_version": version_string(info.file_version_ms, info.file_version_ls),
                        "product_version": version_string(info.product_version_ms, info.product_version_ls),
                        "file_type": file_types.get(info.file_type, f"Unknown ({info.file_type})"),
                        "file_flags": [name for mask, name in flag_names.items() if info.file_flags & mask],
                        "file_flags_raw": f"0x{info.file_flags:08X}",
                    }

        translations_ptr, translations_length = ctypes.c_void_p(), wintypes.UINT(0)
        translations = []
        if query_value(buffer_ptr, r"\VarFileInfo\Translation",
                       ctypes.byref(translations_ptr), ctypes.byref(translations_length)):
            word_count = translations_length.value // ctypes.sizeof(wintypes.WORD)
            if word_count >= 2:
                words = (wintypes.WORD * word_count).from_address(translations_ptr.value)
                translations = [(words[index], words[index + 1]) for index in range(0, word_count - 1, 2)]
        if not translations:
            translations = [(0x0409, 0x04B0)]

        string_fields = (
            "CompanyName", "FileDescription", "FileVersion", "InternalName", "LegalCopyright",
            "OriginalFilename", "ProductName", "ProductVersion", "Comments", "LegalTrademarks",
            "PrivateBuild", "SpecialBuild",
        )
        strings = {}
        for language, codepage in translations[:8]:
            for field in string_fields:
                if field in strings:
                    continue
                pointer, length = ctypes.c_void_p(), wintypes.UINT(0)
                query = f"\\StringFileInfo\\{language:04X}{codepage:04X}\\{field}"
                if query_value(buffer_ptr, query, ctypes.byref(pointer), ctypes.byref(length)) and pointer.value:
                    text_value = ctypes.wstring_at(pointer.value, length.value).rstrip("\x00").strip()
                    if text_value:
                        strings[field] = text_value
        return {"available": bool(fixed or strings), "fixed": fixed, "strings": strings}
    except Exception as exc:
        return {"available": False, "note": f"Version resource query failed: {type(exc).__name__}"}


def _range_metrics(path: str, offset: int, length: int, cancel_event=None) -> dict:
    """Hash and measure a file range without loading the complete range in RAM."""
    digest = hashlib.sha256()
    counts = [0] * 256
    total = 0
    try:
        with open(path, "rb") as handle:
            handle.seek(max(0, offset))
            remaining = max(0, length)
            while remaining:
                if cancel_event is not None and cancel_event.is_set():
                    raise AnalysisCancelled()
                block = handle.read(min(CHUNK_SIZE, remaining))
                if not block:
                    break
                digest.update(block)
                total += len(block)
                for value, count in collections.Counter(block).items():
                    counts[value] += count
                remaining -= len(block)
    except OSError:
        return {"sha256": "Unavailable", "entropy_bits_per_byte": None, "bytes": 0}
    if not total:
        entropy = 0.0
    else:
        entropy = -sum((count / total) * math.log2(count / total) for count in counts if count)
    return {"sha256": digest.hexdigest(), "entropy_bits_per_byte": round(entropy, 5), "bytes": total}


def _rich_header(path: str, pe_offset: int) -> dict:
    """Extract the DOS-stub Rich header and hash its exact stored bytes."""
    try:
        with open(path, "rb") as handle:
            handle.seek(0)
            stub = handle.read(min(max(0, pe_offset), 2 * 1024 * 1024))
        rich_at = stub.rfind(b"Rich")
        if rich_at < 0 or rich_at + 8 > len(stub):
            return {"present": False, "sha256": None, "md5": None, "entries": []}
        key = struct.unpack_from("<I", stub, rich_at + 4)[0]
        dans_at = None
        for offset in range(rich_at - 4, 0, -4):
            if struct.unpack_from("<I", stub, offset)[0] ^ key == 0x536E6144:
                dans_at = offset
                break
        if dans_at is None or dans_at + 16 > rich_at:
            return {"present": True, "decoded": False,
                    "sha256": hashlib.sha256(stub[rich_at:rich_at + 8]).hexdigest(),
                    "md5": hashlib.md5(stub[rich_at:rich_at + 8]).hexdigest(), "entries": []}
        raw = stub[dans_at:rich_at + 8]
        entries = []
        for offset in range(dans_at + 16, rich_at, 8):
            if offset + 8 > rich_at:
                break
            comp_id = struct.unpack_from("<I", stub, offset)[0] ^ key
            count = struct.unpack_from("<I", stub, offset + 4)[0] ^ key
            entries.append({"product_id": comp_id >> 16, "build_id": comp_id & 0xFFFF, "count": count})
        return {"present": True, "decoded": True, "offset": dans_at, "length": len(raw),
                "xor_key": f"0x{key:08X}", "sha256": hashlib.sha256(raw).hexdigest(),
                "md5": hashlib.md5(raw).hexdigest(), "entries": entries}
    except (OSError, struct.error):
        return {"present": False, "sha256": None, "md5": None, "entries": []}


def _debug_paths(path: str, rva_to_offset, read_at, directories) -> list[str]:
    debug_dir = next((entry for entry in directories if entry["index"] == 6), None)
    paths = []
    if not debug_dir or not debug_dir["address"] or not debug_dir["size"]:
        return paths
    start = rva_to_offset(debug_dir["address"])
    if start is None:
        return paths
    count = min(debug_dir["size"] // 28, 256)
    for index in range(count):
        item = read_at(start + index * 28, 28)
        if len(item) != 28:
            break
        _characteristics, _timestamp, _major, _minor, kind, size, _address, raw_pointer = struct.unpack(
            "<IIHHIIII", item
        )
        if kind != 2 or not raw_pointer or size < 16:
            continue
        block = read_at(raw_pointer, min(size, 4096))
        if block.startswith(b"RSDS") and len(block) >= 24:
            path_text = block[24:].split(b"\x00", 1)[0].decode("utf-8", errors="replace")
            if path_text:
                paths.append(path_text)
        elif block.startswith(b"NB10") and len(block) >= 16:
            path_text = block[16:].split(b"\x00", 1)[0].decode("utf-8", errors="replace")
            if path_text:
                paths.append(path_text)
    return sorted(set(paths), key=str.casefold)


def _certificate_table(path: str, offset: int, size: int, cancel_event=None) -> dict:
    records = []
    table_hash = hashlib.sha256()
    if not offset or not size:
        return {"present": False, "records": [], "sha256": None}
    remaining = min(size, max(0, os.path.getsize(path) - offset))
    try:
        with open(path, "rb") as handle:
            handle.seek(offset)
            remaining_hash = remaining
            while remaining_hash:
                if cancel_event is not None and cancel_event.is_set():
                    raise AnalysisCancelled()
                block = handle.read(min(CHUNK_SIZE, remaining_hash))
                if not block:
                    break
                table_hash.update(block)
                remaining_hash -= len(block)

            cursor = 0
            while cursor + 8 <= remaining and len(records) < 32:
                handle.seek(offset + cursor)
                header = handle.read(8)
                if len(header) != 8:
                    break
                length, revision, cert_type = struct.unpack("<IHH", header)
                if length < 8 or cursor + length > remaining:
                    break
                cert_digest = hashlib.sha256()
                cert_remaining = length - 8
                while cert_remaining:
                    block = handle.read(min(CHUNK_SIZE, cert_remaining))
                    if not block:
                        break
                    cert_digest.update(block)
                    cert_remaining -= len(block)
                if cert_remaining:
                    break
                records.append({"length": length, "revision": f"0x{revision:04X}",
                                 "type": cert_type, "sha256": cert_digest.hexdigest()})
                cursor += (length + 7) & ~7
            return {"present": remaining > 0, "size": remaining, "records": records,
                "records_truncated": cursor < remaining and len(records) >= 32,
                "sha256": table_hash.hexdigest()}
    except OSError:
        return {"present": True, "records": [], "sha256": None, "note": "Could not read certificate table."}


def _authenticode_status(path: str, certificate_present: bool) -> dict:
    if not certificate_present:
        return {"status": "Not signed", "verified": False, "available": os.name == "nt",
                "method": "WinVerifyTrust" if os.name == "nt" else "Windows only"}
    if os.name != "nt":
        return {"status": "Not checked", "verified": None, "available": False,
                "method": "WinVerifyTrust is available only on Windows."}
    try:
        import ctypes
        from ctypes import wintypes

        class GUID(ctypes.Structure):
            _fields_ = [("Data1", wintypes.DWORD), ("Data2", wintypes.WORD),
                        ("Data3", wintypes.WORD), ("Data4", ctypes.c_ubyte * 8)]

        class WINTRUST_FILE_INFO(ctypes.Structure):
            _fields_ = [("cbStruct", wintypes.DWORD), ("pcwszFilePath", wintypes.LPCWSTR),
                        ("hFile", wintypes.HANDLE), ("pgKnownSubject", ctypes.POINTER(GUID))]

        class WINTRUST_DATA(ctypes.Structure):
            _fields_ = [("cbStruct", wintypes.DWORD), ("pPolicyCallbackData", ctypes.c_void_p),
                        ("pSIPClientData", ctypes.c_void_p), ("dwUIChoice", wintypes.DWORD),
                        ("fdwRevocationChecks", wintypes.DWORD), ("dwUnionChoice", wintypes.DWORD),
                        ("pFile", ctypes.POINTER(WINTRUST_FILE_INFO)), ("dwStateAction", wintypes.DWORD),
                        ("hWVTStateData", wintypes.HANDLE), ("pwszURLReference", wintypes.LPCWSTR),
                        ("dwProvFlags", wintypes.DWORD), ("dwUIContext", wintypes.DWORD),
                        ("pSignatureSettings", ctypes.c_void_p)]

        action = GUID(0x00AAC56B, 0xCD44, 0x11D0,
                      (ctypes.c_ubyte * 8)(0x8C, 0xC2, 0x00, 0xC0, 0x4F, 0xC2, 0x95, 0xEE))
        file_info = WINTRUST_FILE_INFO(ctypes.sizeof(WINTRUST_FILE_INFO), str(path), None, None)
        trust_data = WINTRUST_DATA()
        trust_data.cbStruct = ctypes.sizeof(WINTRUST_DATA)
        trust_data.dwUIChoice = 2  # WTD_UI_NONE
        trust_data.fdwRevocationChecks = 0
        trust_data.dwUnionChoice = 1  # WTD_CHOICE_FILE
        trust_data.pFile = ctypes.pointer(file_info)
        trust_data.dwStateAction = 0  # WTD_STATEACTION_IGNORE
        trust_data.dwProvFlags = 0
        wintrust = ctypes.WinDLL("wintrust", use_last_error=True)
        verify = wintrust.WinVerifyTrust
        verify.argtypes = [wintypes.HWND, ctypes.POINTER(GUID), ctypes.c_void_p]
        verify.restype = wintypes.LONG
        status = int(verify(None, ctypes.byref(action), ctypes.byref(trust_data)))
        status_code = status & 0xFFFFFFFF
        trust_messages = {
            0x800B0100: "No usable Authenticode signature was found.",
            0x800B0004: "The signing subject is not trusted by this system.",
            0x800B0101: "The signing certificate has expired or is not yet valid.",
            0x800B0109: "The certificate chain ends at an untrusted root.",
            0x800B010A: "The certificate chain contains an untrusted test root.",
            0x800B010C: "A certificate in the chain has been revoked.",
            0x800B010E: "The certificate revocation status could not be determined.",
            0x800B0111: "The signing certificate or publisher is explicitly distrusted.",
            0x80096010: "The signed file digest does not match; the file may have changed.",
        }
        if status_code == 0:
            label, verified = "Trusted (revocation not checked)", True
            explanation = "Windows accepted the Authenticode signature and trust chain. Revocation was not requested."
        else:
            label = "No usable signature" if status_code == 0x800B0100 else "Invalid or untrusted"
            verified = False
            explanation = trust_messages.get(status_code, "Windows did not accept the Authenticode signature or trust chain.")
        return {"status": label, "verified": verified, "available": True,
                "hresult": f"0x{status_code:08X}", "explanation": explanation,
                "revocation_checked": False, "method": "Windows WinVerifyTrust"}
    except Exception as exc:
        return {"status": "Verification error", "verified": None, "available": True,
                "error": type(exc).__name__, "method": "Windows WinVerifyTrust"}


def _pe_checksum(path: str, checksum_offset: int, cancel_event=None) -> int:
    """Calculate the PE checksum used by the Windows image loader."""
    total = 0
    size = os.path.getsize(path)
    with open(path, "rb") as handle:
        position = 0
        while position < size:
            if cancel_event is not None and cancel_event.is_set():
                raise AnalysisCancelled()
            block = bytearray(handle.read(min(CHUNK_SIZE, size - position)))
            if not block:
                break
            left = max(0, checksum_offset - position)
            right = min(len(block), checksum_offset + 4 - position)
            if left < right:
                block[left:right] = b"\x00" * (right - left)
            if len(block) & 1:
                block.append(0)
            total += sum(value[0] for value in struct.iter_unpack("<H", block))
            total = (total & 0xFFFF) + (total >> 16)
            position += len(block) if position + len(block) <= size else size - position
    total = (total & 0xFFFF) + (total >> 16)
    total = (total & 0xFFFF) + (total >> 16)
    return (total + size) & 0xFFFFFFFF


def _extract_strings(path: str, cancel_event=None, progress=None, progress_start=92, progress_end=94) -> dict:
    """Collect bounded ASCII/UTF-16 strings using overlapping read-only windows.

    The overlap means a string crossing a 4 MiB boundary is not split or lost.
    Candidate byte ranges are retained briefly so misaligned false positives
    from decoding UTF-16 data as the opposite byte order can be discarded.
    """
    patterns = (
        ("ASCII", re.compile(rb"[\x20-\x7e]{6,4096}"), "ascii"),
        ("UTF-16LE", re.compile(rb"(?:[\x20-\xff]\x00){6,4096}"), "utf-16le"),
        ("UTF-16BE", re.compile(rb"(?:\x00[\x20-\xff]){6,4096}"), "utf-16be"),
    )
    max_candidates = MAX_STRINGS_PER_FILE * 3
    overlap = MAX_STRING_LENGTH * 2 + 2
    candidates = {}
    covered_until = {encoding: 0 for encoding, _pattern, _codec in patterns}
    truncated = False
    bytes_scanned = 0
    reader = FileReader(path)
    try:
        for offset in range(0, reader.size, CHUNK_SIZE):
            if cancel_event is not None and cancel_event.is_set():
                raise AnalysisCancelled()
            core_size = min(CHUNK_SIZE, reader.size - offset)
            window = reader.read(offset, min(core_size + overlap, reader.size - offset))
            bytes_scanned += core_size
            if progress is not None:
                fraction = bytes_scanned / max(1, reader.size)
                progress(int(progress_start + fraction * (progress_end - progress_start)),
                         f"Extracting strings · {Path(path).name} · {_format_size(bytes_scanned)} / {_format_size(reader.size)}")
            for encoding, pattern, codec in patterns:
                for match in pattern.finditer(window):
                    if match.start() >= core_size:
                        break
                    absolute_start = offset + match.start()
                    absolute_end = offset + match.end()
                    if absolute_start < covered_until[encoding]:
                        continue
                    raw = match.group(0)
                    value = raw.decode(codec, errors="ignore")
                    if len(value) < 6:
                        continue
                    key = (encoding, value)
                    if key not in candidates:
                        candidates[key] = {
                            "encoding": encoding,
                            "value": value,
                            "offset": absolute_start,
                            "_end": absolute_end,
                        }
                    if absolute_end > offset + core_size:
                        covered_until[encoding] = max(covered_until[encoding], absolute_end)
                    if len(candidates) >= max_candidates:
                        truncated = True
                        break
                if truncated:
                    break
            if truncated:
                break
    finally:
        reader.close()

    # A UTF-16LE run can look like UTF-16BE when scanning one byte late, and
    # vice versa. Drop the shorter, exactly shifted duplicate while preserving
    # true candidates with different starts or text.
    by_location = {(item["encoding"], item["offset"], item["_end"], item["value"]): key
                   for key, item in candidates.items()}
    discard = set()
    for key, item in candidates.items():
        if item["encoding"] == "UTF-16LE":
            # A leading zero byte from padding immediately before a real LE
            # string can make the same bytes look like a BE string.
            counterpart = ("UTF-16BE", item["offset"] - 1, item["_end"] - 1, item["value"])
            other = by_location.get(counterpart)
            if other is not None:
                discard.add(other)
        elif item["encoding"] == "UTF-16BE" and len(item["value"]) > 6:
            # BE bytes read one byte late can look like an LE string missing
            # its final character (which has no trailing NUL in the file).
            counterpart = ("UTF-16LE", item["offset"] + 1, item["_end"] - 1, item["value"][:-1])
            other = by_location.get(counterpart)
            if other is not None:
                discard.add(other)

    output = []
    seen = set()
    ordered = sorted((item for key, item in candidates.items() if key not in discard),
                     key=lambda item: (item["offset"], item["encoding"], item["value"].casefold()))
    for item in ordered:
        key = (item["encoding"], item["value"])
        if key in seen:
            continue
        if len(output) >= MAX_STRINGS_PER_FILE:
            truncated = True
            break
        seen.add(key)
        output.append({"encoding": item["encoding"], "value": item["value"], "offset": item["offset"]})
    return {"items": output, "count": len(output), "limit": MAX_STRINGS_PER_FILE,
            "truncated": truncated, "bytes_scanned": bytes_scanned}


def _parse_pe(path: str, cancel_event=None) -> Optional[dict]:
    file_size = os.path.getsize(path)
    with open(path, "rb") as handle:
        if handle.read(2) != b"MZ":
            return None
        handle.seek(0x3C)
        raw = handle.read(4)
        if len(raw) != 4:
            return {"format": "PE", "parse_error": "Truncated DOS header"}
        pe_offset = struct.unpack("<I", raw)[0]
        if pe_offset > file_size - 24:
            return {"format": "PE", "parse_error": "PE header offset is outside the file"}
        handle.seek(pe_offset)
        if handle.read(4) != b"PE\x00\x00":
            return None
        coff = handle.read(20)
        if len(coff) != 20:
            return {"format": "PE", "parse_error": "Truncated COFF header"}
        machine, section_count, timestamp, symbol_ptr, symbol_count, optional_size, characteristics = struct.unpack(
            "<HHIIIHH", coff
        )
        optional_offset = pe_offset + 24
        optional = handle.read(optional_size)
        if len(optional) < 2:
            return {"format": "PE", "parse_error": "Missing optional header"}
        magic = struct.unpack_from("<H", optional, 0)[0]
        if magic not in (0x10B, 0x20B):
            return {"format": "PE", "parse_error": f"Unknown optional-header magic 0x{magic:04X}"}
        is_64 = magic == 0x20B
        minimum = 112 if is_64 else 96
        if len(optional) < minimum:
            return {"format": "PE", "parse_error": "Optional header is truncated"}

        def u16(offset):
            return struct.unpack_from("<H", optional, offset)[0]

        def u32(offset):
            return struct.unpack_from("<I", optional, offset)[0]

        image_base = struct.unpack_from("<Q", optional, 24)[0] if is_64 else u32(28)
        directory_count_offset = 108 if is_64 else 92
        directory_offset = 112 if is_64 else 96
        directory_count = min(u32(directory_count_offset), 16)
        directories = []
        directory_names = ["Export", "Import", "Resource", "Exception", "Certificate", "Base relocation",
                           "Debug", "Architecture", "Global pointer", "TLS", "Load config", "Bound import",
                           "IAT", "Delay import", "CLR runtime", "Reserved"]
        for index in range(directory_count):
            pos = directory_offset + index * 8
            if pos + 8 > len(optional):
                break
            address, size = struct.unpack_from("<II", optional, pos)
            directories.append({"index": index, "name": directory_names[index], "address": address, "size": size})

        sections = []
        section_table_offset = optional_offset + optional_size
        handle.seek(section_table_offset)
        # Windows loaders are specified for a small section count; cap hostile
        # headers so later RVA lookups cannot become an unbounded CPU loop.
        for index in range(min(section_count, 96)):
            raw_section = handle.read(40)
            if len(raw_section) != 40:
                break
            name = raw_section[:8].split(b"\x00", 1)[0].decode("ascii", errors="replace")
            virtual_size, virtual_address, raw_size, raw_pointer = struct.unpack_from("<IIII", raw_section, 8)
            section_chars = struct.unpack_from("<I", raw_section, 36)[0]
            flags = {
                "code": bool(section_chars & 0x20),
                "initialized_data": bool(section_chars & 0x40),
                "uninitialized_data": bool(section_chars & 0x80),
                "execute": bool(section_chars & 0x20000000),
                "read": bool(section_chars & 0x40000000),
                "write": bool(section_chars & 0x80000000),
                "discardable": bool(section_chars & 0x02000000),
            }
            sections.append({
                "name": name,
                "virtual_address": f"0x{virtual_address:08X}",
                "virtual_size": virtual_size,
                "raw_offset": f"0x{raw_pointer:08X}",
                "raw_size": raw_size,
                "characteristics": f"0x{section_chars:08X}",
                "flags": flags,
            })

        def rva_to_offset(rva: int) -> Optional[int]:
            if rva < 0:
                return None
            if rva < u32(60):  # headers
                return rva if rva < file_size else None
            for section in sections:
                va = int(section["virtual_address"], 16)
                raw_ptr = int(section["raw_offset"], 16)
                raw_len = section["raw_size"]
                if raw_len and va <= rva < va + raw_len:
                    offset = raw_ptr + (rva - va)
                    return offset if offset < file_size else None
            return None

        def read_at(offset: Optional[int], length: int) -> bytes:
            if offset is None or offset < 0 or offset >= file_size:
                return b""
            handle.seek(offset)
            return handle.read(min(length, file_size - offset))

        dll_imports = []
        imported_symbols = []
        imported_names_for_hash = []
        imported_symbol_count = 0
        imports_truncated = False
        ordinal_imports_present = False
        import_dir = next((d for d in directories if d["index"] == 1), None)
        if import_dir and import_dir["address"]:
            descriptor_offset = rva_to_offset(import_dir["address"])
            if descriptor_offset is not None:
                for _ in range(1024):
                    if cancel_event is not None and cancel_event.is_set():
                        raise AnalysisCancelled()
                    descriptor = read_at(descriptor_offset, 20)
                    if len(descriptor) < 20:
                        break
                    original_thunk, _stamp, _chain, name_rva, first_thunk = struct.unpack("<IIIII", descriptor)
                    if not any((original_thunk, name_rva, first_thunk)):
                        break
                    dll_name = _read_c_string(handle, rva_to_offset(name_rva) or 0)
                    if dll_name:
                        dll_imports.append(dll_name)
                    thunk_rva = original_thunk or first_thunk
                    thunk_offset = rva_to_offset(thunk_rva)
                    if thunk_offset is not None:
                        width = 8 if is_64 else 4
                        ordinal_mask = (1 << (width * 8 - 1))
                        for _symbol in range(10000):
                            if cancel_event is not None and cancel_event.is_set():
                                raise AnalysisCancelled()
                            if imported_symbol_count >= 50000:
                                imports_truncated = True
                                break
                            raw_thunk = read_at(thunk_offset, width)
                            if len(raw_thunk) < width:
                                break
                            value = int.from_bytes(raw_thunk, "little")
                            if value == 0:
                                break
                            symbol_label = None
                            if value & ordinal_mask:
                                ordinal_imports_present = True
                                symbol_label = f"{dll_name}!ordinal_{value & 0xFFFF}"
                            else:
                                name_offset = rva_to_offset(value)
                                if name_offset is not None:
                                    hint_name = read_at(name_offset + 2, 256).split(b"\x00", 1)[0]
                                    symbol = hint_name.decode("ascii", errors="replace")
                                    if symbol:
                                        symbol_label = f"{dll_name}!{symbol}"
                            if symbol_label:
                                imported_symbol_count += 1
                                imported_names_for_hash.append(symbol_label)
                                if len(imported_symbols) < 3000:
                                    imported_symbols.append(symbol_label)
                            thunk_offset += width
                    descriptor_offset += 20

        exports = []
        export_names_declared = 0
        export_dir = next((d for d in directories if d["index"] == 0), None)
        if export_dir and export_dir["address"]:
            exp_offset = rva_to_offset(export_dir["address"])
            exp = read_at(exp_offset, 40)
            if len(exp) >= 40:
                number_names = struct.unpack_from("<I", exp, 24)[0]
                export_names_declared = number_names
                names_rva = struct.unpack_from("<I", exp, 32)[0]
                names_offset = rva_to_offset(names_rva)
                if names_offset is not None:
                    for index in range(min(number_names, 5000)):
                        name_rva_raw = read_at(names_offset + index * 4, 4)
                        if len(name_rva_raw) != 4:
                            break
                        name_rva = struct.unpack("<I", name_rva_raw)[0]
                        name = _read_c_string(handle, rva_to_offset(name_rva) or 0)
                        if name:
                            exports.append(name)

        export_hash_input = ",".join(name.lower() for name in exports).encode("utf-8", errors="replace")
        export_hash_md5 = hashlib.md5(export_hash_input).hexdigest() if exports else None
        export_fingerprint_sha256 = hashlib.sha256(export_hash_input).hexdigest() if exports else None

        machine_names = {
            0x014C: "x86 (i386)", 0x8664: "x64 (AMD64)", 0x01C0: "ARM",
            0x01C4: "ARM Thumb-2", 0xAA64: "ARM64", 0x0200: "Intel Itanium",
            0x5032: "RISC-V 32", 0x5064: "RISC-V 64", 0x5128: "RISC-V 128",
        }
        subsystem_names = {
            0: "Unknown", 1: "Native", 2: "Windows GUI", 3: "Windows Console",
            5: "OS/2 Console", 7: "POSIX Console", 9: "Windows CE GUI",
            10: "EFI Application", 11: "EFI Boot Service Driver", 12: "EFI Runtime Driver",
            13: "EFI ROM", 14: "Xbox", 16: "Windows Boot Application",
        }
        file_flag_names = {
            "Relocations stripped": 0x0001, "Executable image": 0x0002,
            "Line numbers stripped": 0x0004, "Local symbols stripped": 0x0008,
            "Aggressive working-set trim": 0x0010, "Large Address Aware (LAA)": 0x0020,
            "Bytes reversed low": 0x0080, "32-bit machine": 0x0100,
            "Debug information stripped": 0x0200, "Run from swap if removable": 0x0400,
            "Run from swap if network": 0x0800, "System file": 0x1000,
            "DLL": 0x2000, "Uniprocessor only": 0x4000,
        }
        dll_flag_names = {
            "High entropy ASLR": 0x0020, "Dynamic base (ASLR)": 0x0040,
            "Force integrity": 0x0080, "NX compatible (DEP)": 0x0100,
            "No isolation": 0x0200, "No SEH": 0x0400, "Do not bind": 0x0800,
            "AppContainer": 0x1000, "WDM driver": 0x2000,
            "Control Flow Guard (CFG)": 0x4000, "Terminal Server aware": 0x8000,
        }
        file_flags = {name: bool(characteristics & mask) for name, mask in file_flag_names.items()}
        dll_characteristics = u16(70)
        dll_flags = {name: bool(dll_characteristics & mask) for name, mask in dll_flag_names.items()}
        subsystem = u16(68)
        entry_point = u32(16)
        checksum = u32(64)
        clr_dir = next((d for d in directories if d["index"] == 14), None)
        cert_dir = next((d for d in directories if d["index"] == 4), None)

        # Add content fingerprints and entropy to each physical PE section.
        section_end = min(file_size, section_table_offset + section_count * 40)
        max_raw_end = section_end
        section_anomalies = []
        analysis_signals = []
        raw_ranges = []
        for section in sections:
            if cancel_event is not None and cancel_event.is_set():
                raise AnalysisCancelled()
            raw_offset = int(section["raw_offset"], 16)
            raw_size = int(section["raw_size"])
            actual_size = max(0, min(raw_size, file_size - raw_offset)) if raw_offset <= file_size else 0
            metrics = _range_metrics(path, raw_offset, actual_size, cancel_event)
            section["sha256"] = metrics["sha256"]
            section["entropy_bits_per_byte"] = metrics["entropy_bits_per_byte"]
            section["actual_raw_size"] = metrics["bytes"]
            section["access"] = "".join(letter for flag, letter in (
                ("read", "R"), ("write", "W"), ("execute", "X")) if section["flags"].get(flag)) or "—"
            max_raw_end = max(max_raw_end, raw_offset + raw_size)
            if raw_size and raw_offset + raw_size > file_size:
                section_anomalies.append(f"Section {section['name']} extends beyond end of file")
            if section["flags"].get("write") and section["flags"].get("execute"):
                section_anomalies.append(f"Section {section['name']} is writable and executable")
                analysis_signals.append(f"Writable + executable section: {section['name']}")
            if metrics["entropy_bits_per_byte"] is not None and metrics["entropy_bits_per_byte"] >= 7.2:
                analysis_signals.append(
                    f"High-entropy section: {section['name']} ({metrics['entropy_bits_per_byte']:.2f} bits/byte); packing or compression is possible"
                )
            if section["name"].casefold() in {"upx0", "upx1", "themida", ".themida", "vmp0", "vmp1", ".vmp0", ".vmp1"}:
                analysis_signals.append(f"Known packer-style section name: {section['name']}")
            if raw_size and raw_offset < file_size and raw_offset + actual_size > raw_offset:
                raw_ranges.append((raw_offset, raw_offset + actual_size, section["name"]))

        raw_ranges.sort()
        for index, current in enumerate(raw_ranges):
            for previous in raw_ranges[:index]:
                if current[0] < previous[1] and previous[0] < current[1]:
                    section_anomalies.append(
                        f"Raw section ranges overlap: {previous[2]} and {current[2]}"
                    )
                    break

        overlay_offset = min(file_size, max_raw_end)
        overlay_size = max(0, file_size - overlay_offset)
        overlay_metrics = _range_metrics(path, overlay_offset, overlay_size, cancel_event) if overlay_size else {
            "sha256": None, "entropy_bits_per_byte": 0.0, "bytes": 0
        }
        cert_offset = cert_dir["address"] if cert_dir else 0  # PE certificate address is a file offset, not an RVA.
        cert_size = cert_dir["size"] if cert_dir else 0
        certificate = _certificate_table(path, cert_offset, cert_size, cancel_event)
        auth_status = _authenticode_status(path, bool(certificate.get("present")))
        debug_paths = _debug_paths(path, rva_to_offset, read_at, directories)
        # TLS callbacks are executed during process/thread initialization,
        # before the normal entry point. Record them as a review signal only.
        tls_dir = next((directory for directory in directories if directory["index"] == 9), None)
        tls_callbacks = []
        tls_parse_note = None
        tls_present = bool(tls_dir and tls_dir["address"] and tls_dir["size"])
        if tls_present:
            tls_offset = rva_to_offset(tls_dir["address"])
            tls_header_size = 40 if is_64 else 24
            tls_header = read_at(tls_offset, tls_header_size)
            if len(tls_header) < tls_header_size:
                tls_parse_note = "TLS directory is truncated or outside the file."
            else:
                callbacks_va = struct.unpack_from("<Q" if is_64 else "<I", tls_header,
                                                  24 if is_64 else 12)[0]
                if callbacks_va:
                    callbacks_rva = callbacks_va - image_base
                    callbacks_offset = rva_to_offset(callbacks_rva)
                    if callbacks_offset is None:
                        tls_parse_note = "TLS callback table is outside mapped file data."
                    else:
                        pointer_width = 8 if is_64 else 4
                        terminated = False
                        for callback_index in range(256):
                            callback_raw = read_at(callbacks_offset + callback_index * pointer_width,
                                                   pointer_width)
                            if len(callback_raw) != pointer_width:
                                break
                            callback_va = int.from_bytes(callback_raw, "little")
                            if callback_va == 0:
                                terminated = True
                                break
                            tls_callbacks.append(f"0x{callback_va:X}")
                        if not terminated and len(tls_callbacks) == 256:
                            tls_parse_note = "TLS callback list reached the 256-entry limit."
        rich = _rich_header(path, pe_offset)
        checksum_computed = _pe_checksum(path, optional_offset + 64, cancel_event)
        import_hash_parts = []
        for item in imported_names_for_hash:
            module, _, symbol = item.partition("!")
            if module:
                module = module.rsplit(".", 1)[0] if module.lower().endswith((".dll", ".ocx", ".sys")) else module
                import_hash_parts.append(f"{module.lower()}.{symbol.lower()}")
        # The conventional PE imphash preserves import order and hashes
        # lower-case module.function names with module extensions removed.
        # Ordinal imports need the frozen ordinal-name lookup used by common
        # tools; without it, do not claim a compatible imphash.
        imphash_input = ",".join(import_hash_parts).encode("utf-8", errors="replace")
        import_hash = (hashlib.md5(imphash_input).hexdigest()
                       if import_hash_parts and not ordinal_imports_present else None)
        import_fingerprint = (hashlib.sha256(imphash_input).hexdigest() if import_hash_parts else None)
        import_hash_note = (
            "Not calculated: ordinal imports require a compatibility lookup that is not bundled."
            if ordinal_imports_present else
            "Ordered lower-case module.function names; module extensions removed."
            if import_hash_parts else "No named imports found."
        )

        machine_type = (
            "Driver" if dll_flags.get("WDM driver") or file_flags.get("System file") or Path(path).suffix.lower() == ".sys" else
            "DLL" if file_flags.get("DLL") else
            "Application" if file_flags.get("Executable image") else
            "Object image"
        )
        timestamp_note = ""
        if timestamp and (timestamp < 315532800 or timestamp > 4102444800):
            timestamp_note = "COFF timestamp is outside the 1980–2100 range"
        if not timestamp:
            timestamp_note = "COFF timestamp is zero"
        if overlay_size:
            section_anomalies.append(f"Overlay data detected ({overlay_size:,} bytes)")
            analysis_signals.append(
                f"Overlay data follows the last PE section ({overlay_size:,} bytes); inspect before assuming it is malicious"
            )
        if auth_status.get("verified") is False and certificate.get("present"):
            section_anomalies.append("Embedded signature did not pass Windows trust verification")
            analysis_signals.append("Embedded Authenticode signature is not trusted by this Windows system")
        if timestamp_note:
            section_anomalies.append(timestamp_note)
            analysis_signals.append(timestamp_note)
        if not certificate.get("present"):
            analysis_signals.append("No embedded Authenticode certificate table")
        if not dll_flags.get("Dynamic base (ASLR)"):
            analysis_signals.append("ASLR is not enabled in the PE header")
        if not dll_flags.get("NX compatible (DEP)"):
            analysis_signals.append("DEP compatibility is not enabled in the PE header")
        if not entry_point:
            analysis_signals.append("PE entry point is zero")
        if tls_callbacks:
            analysis_signals.append("TLS callbacks are present and may run before the normal entry point")
        if tls_parse_note:
            analysis_signals.append(tls_parse_note)

        return {
            "format": "PE",
            "architecture": machine_names.get(machine, f"Unknown (0x{machine:04X})"),
            "program_type": machine_type,
            "machine": f"0x{machine:04X}",
            "bitness": 64 if is_64 else 32,
            "optional_header": "PE32+" if is_64 else "PE32",
            "linker_version": f"{optional[2]}.{optional[3]}",
            "timestamp_utc": (datetime.fromtimestamp(timestamp, timezone.utc).isoformat(timespec="seconds")
                              if timestamp and 0 <= timestamp <= 253402300799 else "Invalid / not set"),
            "timestamp_unix": timestamp,
            "link_time_utc": (datetime.fromtimestamp(timestamp, timezone.utc).isoformat(timespec="seconds")
                              if timestamp and 0 <= timestamp <= 253402300799 else "Invalid / not set"),
            "entry_point_rva": f"0x{entry_point:08X}",
            "image_base": f"0x{image_base:X}",
            "section_alignment": u32(32),
            "file_alignment": u32(36),
            "size_of_image": u32(56),
            "size_of_headers": u32(60),
            "checksum": f"0x{checksum:08X}",
            "computed_checksum": f"0x{checksum_computed:08X}",
            "checksum_matches": (checksum == checksum_computed) if checksum else None,
            "os_version": f"{u16(40)}.{u16(42)}",
            "image_version": f"{u16(44)}.{u16(46)}",
            "subsystem_version": f"{u16(48)}.{u16(50)}",
            "subsystem": subsystem_names.get(subsystem, f"Unknown ({subsystem})"),
            "file_characteristics": f"0x{characteristics:04X}",
            "file_flags": file_flags,
            "dll_characteristics": f"0x{dll_characteristics:04X}",
            "dll_flags": dll_flags,
            "large_address_aware": file_flags["Large Address Aware (LAA)"],
            "high_entropy_aslr": dll_flags["High entropy ASLR"],
            "aslr": dll_flags["Dynamic base (ASLR)"],
            "dep": dll_flags["NX compatible (DEP)"],
            "cfg": dll_flags["Control Flow Guard (CFG)"],
            "force_integrity": dll_flags["Force integrity"],
            "no_seh": dll_flags["No SEH"],
            "appcontainer": dll_flags["AppContainer"],
            "terminal_server_aware": dll_flags["Terminal Server aware"],
            "relocations_stripped": file_flags["Relocations stripped"],
            "managed_dotnet": bool(clr_dir and clr_dir["address"] and clr_dir["size"]),
            "certificate_table_present": bool(cert_dir and cert_dir["address"] and cert_dir["size"]),
            "certificate_table": cert_dir,
            "certificate_details": certificate,
            "authenticode": auth_status,
            "rich_header": rich,
            "import_hash_imphash": import_hash,
            "import_fingerprint_sha256": import_fingerprint,
            "import_hash_method": "Ordered PE import-name fingerprint",
            "import_hash_note": import_hash_note,
            "import_hash_truncated": imports_truncated or imported_symbol_count > len(imported_symbols),
            "export_hash_md5": export_hash_md5,
            "export_fingerprint_sha256": export_fingerprint_sha256,
            "tls_directory_present": tls_present,
            "tls_callbacks": tls_callbacks,
            "tls_callback_count": len(tls_callbacks),
            "tls_parse_note": tls_parse_note,
            "overlay_offset": overlay_offset,
            "overlay_size": overlay_size,
            "overlay_sha256": overlay_metrics["sha256"],
            "debug_paths": debug_paths,
            "section_signals": section_anomalies,
            "analysis_signals": sorted(set(analysis_signals), key=str.casefold),
            "sections": sections,
            "section_count": len(sections),
            "declared_section_count": section_count,
            "sections_truncated": section_count > len(sections),
            "data_directories": directories,
            "imported_dlls": sorted(set(dll_imports), key=str.casefold),
            "imported_symbol_count": imported_symbol_count,
            "imported_symbols": imported_symbols,
            "imports_truncated": imports_truncated or imported_symbol_count > len(imported_symbols),
            "exported_symbol_count": len(exports),
            "exported_names_declared": export_names_declared,
            "exported_symbols": exports[:3000],
            "exports_truncated": export_names_declared > min(len(exports), 3000),
            "version_info": _windows_version_info(path),
            "symbol_table_pointer": symbol_ptr,
            "symbol_count": symbol_count,
            "stack_reserve": struct.unpack_from("<Q" if is_64 else "<I", optional, 72 if is_64 else 72)[0],
            "stack_commit": struct.unpack_from("<Q" if is_64 else "<I", optional, 80 if is_64 else 76)[0],
            "heap_reserve": struct.unpack_from("<Q" if is_64 else "<I", optional, 88 if is_64 else 80)[0],
            "heap_commit": struct.unpack_from("<Q" if is_64 else "<I", optional, 96 if is_64 else 84)[0],
        }


def _read_range(path: str, offset: int, length: int, limit: int = 8 * 1024 * 1024) -> bytes:
    if offset < 0 or length <= 0 or length > limit:
        return b""
    try:
        size = os.path.getsize(path)
        if offset >= size:
            return b""
        with open(path, "rb") as handle:
            handle.seek(offset)
            return handle.read(min(length, size - offset, limit))
    except OSError:
        return b""


def _cstring(data: bytes, offset: int, limit: int = 4096) -> str:
    if offset < 0 or offset >= len(data):
        return ""
    value = data[offset:min(len(data), offset + limit)].split(b"\x00", 1)[0]
    return value.decode("utf-8", errors="replace")


def _parse_elf(path: str, cancel_event=None) -> Optional[dict]:
    """Parse bounded ELF headers, sections, symbols, dependencies and hardening."""
    file_size = os.path.getsize(path)
    with open(path, "rb") as handle:
        ident = handle.read(16)
        if len(ident) < 16 or ident[:4] != b"\x7fELF":
            return None
        elf_class, data = ident[4], ident[5]
        endian = "<" if data == 1 else ">" if data == 2 else None
        if endian is None or elf_class not in (1, 2):
            return {"format": "ELF", "parse_error": "Unsupported ELF class or byte order"}
        is_64 = elf_class == 2
        header_size = 64 if is_64 else 52
        header = _read_range(path, 0, header_size, 4096)
        if len(header) < header_size:
            return {"format": "ELF", "parse_error": "Truncated ELF header"}
        e_type, machine = struct.unpack_from(endian + "HH", header, 16)
        if is_64:
            entry, phoff, shoff = struct.unpack_from(endian + "QQQ", header, 24)
            flags = struct.unpack_from(endian + "I", header, 48)[0]
            ehsize, phentsize, phnum, shentsize, shnum, shstrndx = struct.unpack_from(endian + "HHHHHH", header, 52)
            ph_struct, sh_struct = "IIQQQQQQ", "IIQQQQIIQQ"
            sym_struct = "IBBHQQ"
            dyn_struct = "qQ"
        else:
            entry, phoff, shoff = struct.unpack_from(endian + "III", header, 24)
            flags = struct.unpack_from(endian + "I", header, 36)[0]
            ehsize, phentsize, phnum, shentsize, shnum, shstrndx = struct.unpack_from(endian + "HHHHHH", header, 40)
            ph_struct, sh_struct = "IIIIIIII", "IIIIIIIIII"
            sym_struct = "IIIBBH"
            dyn_struct = "iI"

        type_names = {0: "None", 1: "Relocatable", 2: "Executable", 3: "Shared object", 4: "Core"}
        machine_names = {3: "x86", 8: "MIPS", 20: "PowerPC", 21: "PowerPC64", 40: "ARM",
                         62: "x86-64", 183: "AArch64", 243: "RISC-V"}
        machine_names[3] = "x86"
        osabi_names = {0: "System V", 3: "Linux", 6: "Solaris", 9: "FreeBSD", 12: "OpenBSD"}
        type_name = type_names.get(e_type, f"Unknown ({e_type})")

        # Program headers: locate interpreter, GNU_STACK and GNU_RELRO.
        interpreters, stack_executable, has_gnu_stack, has_relro = [], None, False, False
        program_headers = []
        ph_size = struct.calcsize(endian + ph_struct)
        for index in range(min(phnum, 256)):
            if cancel_event is not None and cancel_event.is_set():
                raise AnalysisCancelled()
            raw = _read_range(path, phoff + index * phentsize, min(phentsize, ph_size), 4096)
            if len(raw) < ph_size:
                break
            values = struct.unpack(endian + ph_struct, raw[:ph_size])
            if is_64:
                p_type, p_flags, p_offset, p_vaddr, _paddr, p_filesz, p_memsz, p_align = values
            else:
                p_type, p_offset, p_vaddr, _paddr, p_filesz, p_memsz, p_flags, p_align = values
            program_headers.append({"type": p_type, "offset": p_offset, "virtual_address": p_vaddr,
                                    "file_size": p_filesz, "memory_size": p_memsz, "flags": p_flags,
                                    "alignment": p_align})
            if p_type == 3 and p_filesz:
                text = _read_range(path, p_offset, min(p_filesz, 4096), 4096).split(b"\x00", 1)[0]
                if text:
                    interpreters.append(text.decode("utf-8", errors="replace"))
            elif p_type == 0x6474E551:
                has_gnu_stack = True
                stack_executable = bool(p_flags & 1)
            elif p_type == 0x6474E552:
                has_relro = True

        # Read section headers with strict limits and resolve section names.
        sections_raw = []
        sh_size = struct.calcsize(endian + sh_struct)
        for index in range(min(shnum, 96)):
            if cancel_event is not None and cancel_event.is_set():
                raise AnalysisCancelled()
            raw = _read_range(path, shoff + index * shentsize, min(shentsize, sh_size), 4096)
            if len(raw) < sh_size:
                break
            values = struct.unpack(endian + sh_struct, raw[:sh_size])
            if is_64:
                name_idx, sh_type, sh_flags, address, offset, size, link, info, alignment, entsize = values
            else:
                name_idx, sh_type, sh_flags, address, offset, size, link, info, alignment, entsize = values
            sections_raw.append({"index": index, "name_index": name_idx, "type": sh_type, "flags": sh_flags,
                                 "address": address, "offset": offset, "size": size, "link": link,
                                 "info": info, "alignment": alignment, "entry_size": entsize})
        names_raw = b""
        if 0 <= shstrndx < len(sections_raw):
            shstr = sections_raw[shstrndx]
            names_raw = _read_range(path, shstr["offset"], shstr["size"], 8 * 1024 * 1024)
        sections = []
        section_names = {}
        elf_section_signals = []
        elf_analysis_signals = []
        section_types = {0: "NULL", 1: "PROGBITS", 2: "SYMTAB", 3: "STRTAB", 4: "RELA",
                         5: "HASH", 6: "DYNAMIC", 7: "NOTE", 8: "NOBITS", 9: "REL",
                         11: "DYNSYM", 14: "INIT_ARRAY", 15: "FINI_ARRAY", 16: "PREINIT_ARRAY",
                         17: "GROUP", 18: "SYMTAB_SHNDX"}
        for item in sections_raw:
            name = _cstring(names_raw, item["name_index"]) if names_raw else f"section_{item['index']}"
            if not name:
                name = f"section_{item['index']}"
            section_names[item["index"]] = name
            if item["type"] == 8:  # SHT_NOBITS has no file-backed bytes.
                metrics = {"sha256": "Not stored in file", "entropy_bits_per_byte": None, "bytes": 0}
            else:
                if cancel_event is not None and cancel_event.is_set():
                    raise AnalysisCancelled()
                metrics = _range_metrics(path, item["offset"], item["size"], cancel_event)
            flags = item["flags"]
            access = "R" if flags & 2 else "-"
            access += "W" if flags & 1 else "-"
            access += "X" if flags & 4 else "-"
            if metrics["bytes"] < item["size"] and item["type"] != 8:
                elf_section_signals.append(f"Section {name} extends beyond the available file data")
            if metrics["entropy_bits_per_byte"] is not None and metrics["entropy_bits_per_byte"] >= 7.2:
                elf_analysis_signals.append(
                    f"High-entropy section: {name} ({metrics['entropy_bits_per_byte']:.2f} bits/byte); packing or compression is possible"
                )
            sections.append({
                "name": name, "type": section_types.get(item["type"], f"Type {item['type']}"),
                "virtual_address": f"0x{item['address']:X}", "raw_offset": item["offset"],
                "raw_size": item["size"] if item["type"] != 8 else 0,
                "virtual_size": item["size"], "access": access,
                "entropy_bits_per_byte": metrics["entropy_bits_per_byte"],
                "sha256": metrics["sha256"], "alignment": item["alignment"],
                "section_flags": f"0x{flags:X}",
            })

        # Resolve dynamic string table and DT_NEEDED / RPATH / RUNPATH.
        needed, rpaths, bind_now = [], [], False
        dynamic_flags_1 = 0
        soname = None
        for item in sections_raw:
            if item["type"] != 6 or item["link"] >= len(sections_raw):
                continue
            strings_section = sections_raw[item["link"]]
            strings = _read_range(path, strings_section["offset"], strings_section["size"], 16 * 1024 * 1024)
            entry_size = item["entry_size"] or struct.calcsize(endian + dyn_struct)
            if entry_size < struct.calcsize(endian + dyn_struct):
                continue
            raw_dynamic = _read_range(path, item["offset"], min(item["size"], entry_size * 100000), 32 * 1024 * 1024)
            for pos in range(0, len(raw_dynamic) - entry_size + 1, entry_size):
                tag, value = struct.unpack_from(endian + dyn_struct, raw_dynamic, pos)
                if tag == 0:
                    break
                if tag == 1:
                    name = _cstring(strings, value)
                    if name:
                        needed.append(name)
                elif tag in (15, 29):
                    name = _cstring(strings, value)
                    if name:
                        rpaths.extend(name.split(":"))
                elif tag == 24 or (tag == 30 and value & 8):
                    bind_now = True
                elif tag == 14:  # DT_SONAME
                    soname = _cstring(strings, value)
                elif tag == 0x6FFFFFFB:  # DT_FLAGS_1
                    dynamic_flags_1 = value
                    if value & 1:  # DF_1_NOW
                        bind_now = True

        # Extract undefined and exported dynamic symbols, bounded to 50k records.
        imported, exported, parsed_symbols = set(), set(), 0
        for item in sections_raw:
            if item["type"] not in (2, 11) or item["link"] >= len(sections_raw):
                continue
            strings_section = sections_raw[item["link"]]
            strings = _read_range(path, strings_section["offset"], strings_section["size"], 16 * 1024 * 1024)
            default_size = struct.calcsize(endian + sym_struct)
            entry_size = item["entry_size"] or default_size
            if entry_size < default_size:
                continue
            count = min(item["size"] // entry_size, 50000 - parsed_symbols)
            raw_symbols = _read_range(path, item["offset"], count * entry_size, 32 * 1024 * 1024)
            for pos in range(0, len(raw_symbols) - entry_size + 1, entry_size):
                values = struct.unpack_from(endian + sym_struct, raw_symbols, pos)
                if is_64:
                    name_idx, info, _other, shndx, _value, _size = values
                else:
                    name_idx, _value, _size, info, _other, shndx = values
                name = _cstring(strings, name_idx)
                if not name:
                    continue
                binding = info >> 4
                if shndx == 0:
                    imported.add(name)
                elif binding in (1, 2):
                    exported.add(name)
                parsed_symbols += 1
                if parsed_symbols >= 50000:
                    break
            if parsed_symbols >= 50000:
                break

        # GNU build ID note, if present.
        build_id = None
        for item in sections_raw:
            if section_names.get(item["index"], "") == ".note.gnu.build-id" or item["type"] == 7:
                notes = _read_range(path, item["offset"], min(item["size"], 1024 * 1024), 1024 * 1024)
                cursor = 0
                while cursor + 12 <= len(notes):
                    namesz, descsz, note_type = struct.unpack_from(endian + "III", notes, cursor)
                    cursor += 12
                    name = notes[cursor:cursor + namesz].rstrip(b"\x00")
                    cursor = (cursor + namesz + 3) & ~3
                    desc = notes[cursor:cursor + descsz]
                    cursor = (cursor + descsz + 3) & ~3
                    if name == b"GNU" and note_type == 3 and desc:
                        build_id = desc.hex()
                        break
                if build_id:
                    break

        # ET_DYN also describes shared libraries. A PIE executable normally
        # has PT_INTERP or carries DF_1_PIE in DT_FLAGS_1.
        is_pie = e_type == 3 and (bool(interpreters) or bool(dynamic_flags_1 & 0x08000000))
        wx_sections = [item["name"] for item in sections if "W" in item["access"] and "X" in item["access"]]
        signals = []
        if not is_pie and e_type in (2, 3):
            signals.append("ELF is not marked as PIE (position-independent executable hardening)")
        if stack_executable:
            signals.append("GNU_STACK requests an executable stack")
        if not has_gnu_stack:
            signals.append("No GNU_STACK program header; stack execution policy is not explicit")
        if wx_sections:
            signals.append("Writable/executable ELF sections: " + ", ".join(wx_sections[:12]))
            elf_section_signals.extend(f"Writable/executable section: {name}" for name in wx_sections)
        if not has_relro:
            signals.append("GNU_RELRO segment is absent")
        elif not bind_now:
            signals.append("Partial RELRO: GNU_RELRO is present but immediate symbol binding was not identified")
        if rpaths:
            signals.append("ELF RPATH/RUNPATH entries are present; review their target directories")

        return {
            "format": "ELF", "class": "ELF64" if is_64 else "ELF32",
            "byte_order": "Little-endian" if data == 1 else "Big-endian",
            "os_abi": osabi_names.get(ident[7], f"Unknown ({ident[7]})"), "abi_version": ident[8],
            "type": type_name, "program_type": "PIE executable" if is_pie else type_name,
            "architecture": machine_names.get(machine, f"Unknown ({machine})"),
            "machine": f"0x{machine:04X}", "bitness": 64 if is_64 else 32,
            "entry_point": f"0x{entry:X}", "entry_point_rva": f"0x{entry:X}",
            "header_flags": f"0x{flags:X}", "elf_flags": f"0x{flags:X}",
            "program_header_offset": phoff, "section_header_offset": shoff,
            "program_header_count": phnum, "section_header_count": shnum,
            "program_header_entry_size": phentsize, "section_header_entry_size": shentsize,
            "declared_section_count": shnum, "section_count": len(sections),
            "sections_truncated": shnum > len(sections), "sections": sections,
            "interpreter": sorted(set(interpreters)), "needed_libraries": sorted(set(needed)), "soname": soname,
            "imported_dlls": sorted(set(needed)), "imported_symbols": sorted(imported)[:3000],
            "exported_symbols": sorted(exported)[:3000], "imported_symbol_count": len(imported),
            "exported_symbol_count": len(exported), "imports_truncated": len(imported) > 3000 or parsed_symbols >= 50000,
            "exports_truncated": len(exported) > 3000 or parsed_symbols >= 50000,
            "symbol_count": parsed_symbols, "symbols_truncated": parsed_symbols >= 50000,
            "rpath": sorted(set(rpaths)), "dynamic_flags_1": f"0x{dynamic_flags_1:X}",
            "pie": is_pie, "relro": has_relro,
            "full_relro": has_relro and bind_now, "nx_stack": (not stack_executable) if has_gnu_stack else None,
            "gnu_stack_present": has_gnu_stack, "gnu_relro_present": has_relro,
            "build_id": build_id, "section_signals": [f"Writable/executable section: {name}" for name in wx_sections],
            "analysis_signals": signals, "program_headers": program_headers[:256],
        }


def _parse_macho_thin(path: str, base_offset: int = 0, slice_size: Optional[int] = None,
                      cancel_event=None) -> Optional[dict]:
    file_size = os.path.getsize(path)
    if slice_size is None:
        slice_size = file_size - base_offset

    def read_at(offset, length, limit=8 * 1024 * 1024):
        if offset < 0 or length < 0 or offset + length > slice_size or length > limit:
            return b""
        return _read_range(path, base_offset + offset, length, limit)

    magic = read_at(0, 4, 4)
    signatures = {
        b"\xfe\xed\xfa\xce": (False, ">"), b"\xce\xfa\xed\xfe": (False, "<"),
        b"\xfe\xed\xfa\xcf": (True, ">"), b"\xcf\xfa\xed\xfe": (True, "<"),
    }
    spec = signatures.get(magic)
    if not spec:
        return None
    is_64, endian = spec
    header_size = 32 if is_64 else 28
    header = read_at(0, header_size, 256)
    if len(header) < header_size:
        return {"format": "Mach-O", "parse_error": "Truncated Mach-O header"}
    if is_64:
        _magic, cpu, subtype, filetype, ncmds, sizeofcmds, flags, _reserved = struct.unpack(endian + "IiiIIIII", header)
    else:
        _magic, cpu, subtype, filetype, ncmds, sizeofcmds, flags = struct.unpack(endian + "IiiIIII", header)
    cpu_names = {7: "x86", 0x01000007: "x86-64", 12: "ARM", 0x0100000C: "ARM64",
                 18: "PowerPC", 0x01000012: "PowerPC64"}
    type_names = {1: "Object", 2: "Executable", 6: "Dynamic library", 8: "Bundle",
                  9: "Dynamic library stub", 10: "dSYM companion"}
    flag_names = {
        0x1: "No undefined references", 0x4: "Dynamically linked", 0x80: "Two-level namespace",
        0x200000: "Position independent executable (PIE)", 0x20000: "Allows executable stack",
        0x01000000: "No heap execution", 0x02000000: "Application extension safe",
    }
    flags_decoded = [name for mask, name in flag_names.items() if flags & mask]
    sections, dylibs, rpaths, signals = [], [], [], []
    declared_section_count = 0
    segments = []
    dylib_identity = None
    uuid = None
    source_version = None
    entry_point_offset = None
    entry_point_stack_size = None
    symtab = None
    code_signature = None
    build_version = None
    min_version = None
    load_commands = []
    cursor = header_size
    command_bytes = min(sizeofcmds, max(0, slice_size - header_size), 16 * 1024 * 1024)
    for index in range(min(ncmds, 4096)):
        if cancel_event is not None and cancel_event.is_set():
            raise AnalysisCancelled()
        base = read_at(cursor, 8, 8)
        if len(base) != 8:
            break
        command, cmdsize = struct.unpack(endian + "II", base)
        if cmdsize < 8 or cursor + cmdsize > header_size + command_bytes:
            break
        raw = read_at(cursor, cmdsize, 1024 * 1024)
        if len(raw) != cmdsize:
            break
        command_name = {
            0x1: "LC_SEGMENT", 0x19: "LC_SEGMENT_64", 0x2: "LC_SYMTAB",
            0xC: "LC_LOAD_DYLIB", 0xD: "LC_ID_DYLIB", 0x18 | 0x80000000: "LC_LOAD_WEAK_DYLIB",
            0x1F | 0x80000000: "LC_REEXPORT_DYLIB", 0x23 | 0x80000000: "LC_LOAD_UPWARD_DYLIB",
            0x1C | 0x80000000: "LC_RPATH", 0x1D: "LC_CODE_SIGNATURE", 0x32: "LC_BUILD_VERSION",
            0x24: "LC_VERSION_MIN_MACOSX", 0x25: "LC_VERSION_MIN_IPHONEOS",
            0x28 | 0x80000000: "LC_MAIN", 0x1B: "LC_UUID", 0x2A: "LC_SOURCE_VERSION",
            0xE: "LC_LOAD_DYLINKER", 0xF: "LC_ID_DYLINKER",
        }.get(command, f"LC_0x{command:X}")
        load_commands.append(command_name)
        if command in (0xC, 0x18 | 0x80000000, 0x1F | 0x80000000, 0x23 | 0x80000000):
            if cmdsize >= 24:
                name_offset = struct.unpack_from(endian + "I", raw, 8)[0]
                name = _cstring(raw, name_offset, 4096)
                if name:
                    dylibs.append(name)
        elif command == 0xD and cmdsize >= 24:
            name_offset = struct.unpack_from(endian + "I", raw, 8)[0]
            dylib_identity = _cstring(raw, name_offset, 4096) or None
        elif command in (0xE, 0xF) and cmdsize >= 12:
            name_offset = struct.unpack_from(endian + "I", raw, 8)[0]
            load_path = _cstring(raw, name_offset, 4096)
            if load_path:
                dylibs.append(load_path)
        elif command == 0x1B and cmdsize >= 24:
            uuid = raw[8:24].hex().upper()
        elif command == 0x2A and cmdsize >= 16:
            source_version = struct.unpack_from(endian + "Q", raw, 8)[0]
        elif command == (0x1C | 0x80000000):
            if cmdsize >= 12:
                name_offset = struct.unpack_from(endian + "I", raw, 8)[0]
                name = _cstring(raw, name_offset, 4096)
                if name:
                    rpaths.append(name)
        elif command == (0x28 | 0x80000000) and cmdsize >= 24:
            entry_point_offset, entry_point_stack_size = struct.unpack_from(endian + "QQ", raw, 8)
        elif command == 0x2 and cmdsize >= 24:
            symoff, nsyms, stroff, strsize = struct.unpack_from(endian + "IIII", raw, 8)
            symtab = (symoff, nsyms, stroff, strsize)
        elif command == 0x1D and cmdsize >= 16:
            dataoff, datasize = struct.unpack_from(endian + "II", raw, 8)
            if datasize and dataoff + datasize <= slice_size:
                metrics = _range_metrics(path, base_offset + dataoff, datasize, cancel_event)
            else:
                metrics = {"sha256": None, "bytes": 0}
            code_signature = {"offset": dataoff, "size": datasize,
                              "sha256": metrics["sha256"], "bytes_hashed": metrics["bytes"],
                              "truncated": metrics["bytes"] < datasize, "available": metrics["bytes"] == datasize and datasize > 0}
        elif command == 0x32 and cmdsize >= 24:
            platform_id, minos, sdk, ntools = struct.unpack_from(endian + "IIII", raw, 8)
            build_version = {"platform": platform_id, "minimum_os": _macho_version(minos),
                             "sdk": _macho_version(sdk), "tools": ntools}
        elif command in (0x24, 0x25) and cmdsize >= 16:
            version, sdk = struct.unpack_from(endian + "II", raw, 8)
            min_version = {"minimum_os": _macho_version(version), "sdk": _macho_version(sdk)}
        elif command in (0x1, 0x19):
            is_segment_64 = command == 0x19
            if is_segment_64 and cmdsize >= 72:
                segname = raw[8:24].split(b"\x00", 1)[0].decode("ascii", errors="replace")
                vmaddr, vmsize, fileoff, filesize = struct.unpack_from(endian + "QQQQ", raw, 24)
                maxprot, initprot, nsects = struct.unpack_from(endian + "III", raw, 56)
                segments.append({"name": segname, "vmaddr": vmaddr, "vmsize": vmsize,
                                 "fileoff": fileoff, "filesize": filesize, "maxprot": maxprot,
                                 "initprot": initprot})
                section_size, section_format = 80, "16s16sQQIIIIIIII"
                sections_start = 72
            elif not is_segment_64 and cmdsize >= 56:
                segname = raw[8:24].split(b"\x00", 1)[0].decode("ascii", errors="replace")
                vmaddr, vmsize, fileoff, filesize = struct.unpack_from(endian + "IIII", raw, 24)
                maxprot, initprot, nsects = struct.unpack_from(endian + "III", raw, 40)
                segments.append({"name": segname, "vmaddr": vmaddr, "vmsize": vmsize,
                                 "fileoff": fileoff, "filesize": filesize, "maxprot": maxprot,
                                 "initprot": initprot})
                section_size, section_format = 68, "16s16sIIIIIIIII"
                sections_start = 56
            else:
                nsects, sections_start = 0, cmdsize
                segname, maxprot, initprot = "", 0, 0
            declared_section_count += nsects
            for section_index in range(min(nsects, max(0, 96 - len(sections)))):
                position = sections_start + section_index * section_size
                if position + section_size > cmdsize:
                    break
                values = struct.unpack_from(endian + section_format, raw, position)
                sectname = values[0].split(b"\x00", 1)[0].decode("ascii", errors="replace")
                section_seg = values[1].split(b"\x00", 1)[0].decode("ascii", errors="replace")
                if is_segment_64:
                    address, size, offset, align = values[2:6]
                    sec_flags = values[8]
                else:
                    address, size, offset, align = values[2:6]
                    sec_flags = values[8]
                if offset and size and offset + size <= slice_size:
                    metrics = _range_metrics(path, base_offset + offset, size, cancel_event)
                else:
                    metrics = {"sha256": "Not stored in file", "entropy_bits_per_byte": None}
                access = "R" if initprot & 1 else "-"
                access += "W" if initprot & 2 else "-"
                access += "X" if initprot & 4 else "-"
                if metrics.get("entropy_bits_per_byte") is not None and metrics["entropy_bits_per_byte"] >= 7.2:
                    signals.append(
                        f"High-entropy section: {section_seg},{sectname} ({metrics['entropy_bits_per_byte']:.2f} bits/byte); packing or compression is possible"
                    )
                sections.append({"name": f"{section_seg},{sectname}", "segment": section_seg,
                                 "virtual_address": f"0x{address:X}", "raw_offset": offset,
                                 "raw_size": size, "virtual_size": size, "access": access,
                                 "entropy_bits_per_byte": metrics.get("entropy_bits_per_byte"),
                                 "sha256": metrics.get("sha256"), "alignment": align,
                                 "section_flags": f"0x{sec_flags:X}"})
        cursor += cmdsize

    imports, exports = set(), set()
    symbol_count = 0
    if symtab:
        symoff, nsyms, stroff, strsize = symtab
        strings = read_at(stroff, min(strsize, 16 * 1024 * 1024), 16 * 1024 * 1024)
        entry_size = 16 if is_64 else 12
        count = min(nsyms, 50000)
        raw_symbols = read_at(symoff, min(count * entry_size, 32 * 1024 * 1024), 32 * 1024 * 1024)
        for index in range(min(count, len(raw_symbols) // entry_size)):
            if cancel_event is not None and cancel_event.is_set():
                raise AnalysisCancelled()
            pos = index * entry_size
            if is_64:
                name_index, n_type, _sect, _desc, _value = struct.unpack_from(endian + "IBBHQ", raw_symbols, pos)
            else:
                name_index, n_type, _sect, _desc, _value = struct.unpack_from(endian + "IBBHI", raw_symbols, pos)
            name = _cstring(strings, name_index)
            if not name:
                continue
            external = bool(n_type & 0x01)
            symbol_type = n_type & 0x0E
            if external and symbol_type == 0:
                imports.add(name)
            elif external and symbol_type in (0x0E, 0x0A):
                exports.add(name)
            symbol_count += 1

    filetype_names = {1: "Object", 2: "Executable", 6: "Dynamic library", 8: "Bundle"}
    entry_point = None
    if entry_point_offset is not None:
        for segment in segments:
            if segment["fileoff"] <= entry_point_offset < segment["fileoff"] + segment["filesize"]:
                entry_point = segment["vmaddr"] + (entry_point_offset - segment["fileoff"])
                break
    flags_dict = {name: bool(flags & mask) for mask, name in flag_names.items()}
    wx_sections = [section["name"] for section in sections if "W" in section["access"] and "X" in section["access"]]
    if flags & 0x20000:
        signals.append("Mach-O header permits an executable stack")
    if wx_sections:
        signals.append("Writable/executable Mach-O sections: " + ", ".join(wx_sections[:12]))
    if not flags & 0x200000:
        signals.append("Mach-O PIE flag is not set")
    if not code_signature:
        signals.append("No LC_CODE_SIGNATURE load command")
    if code_signature and not code_signature.get("available"):
        signals.append("LC_CODE_SIGNATURE data could not be fully fingerprinted")
    if rpaths:
        signals.append("Mach-O RPATH entries are present; review their target directories")
    platform_names = {1: "macOS", 2: "iOS", 3: "tvOS", 4: "watchOS", 5: "bridgeOS",
                      6: "Mac Catalyst", 7: "iOS Simulator", 8: "tvOS Simulator",
                      9: "watchOS Simulator", 10: "DriverKit", 11: "visionOS"}
    if build_version:
        build_version["platform_name"] = platform_names.get(build_version["platform"],
                                                            f"Unknown platform ({build_version['platform']})")
    return {
        "format": "Mach-O", "architecture": cpu_names.get(cpu, f"CPU 0x{cpu & 0xFFFFFFFF:08X}"),
        "machine": f"0x{cpu & 0xFFFFFFFF:08X}", "cpu_subtype": f"0x{subtype & 0xFFFFFFFF:08X}",
        "bitness": 64 if is_64 else 32, "program_type": filetype_names.get(filetype, f"Type {filetype}"),
        "file_type": filetype_names.get(filetype, f"Unknown ({filetype})"),
        "entry_point": (f"0x{entry_point:X}" if entry_point is not None else
                        f"File offset 0x{entry_point_offset:X}" if entry_point_offset is not None else "Not present"),
        "entry_point_file_offset": entry_point_offset, "entry_point_stack_size": entry_point_stack_size,
        "header_flags": f"0x{flags:08X}", "mach_flags": flags_dict, "mach_flag_names": flags_decoded,
        "load_command_count": ncmds, "load_commands": load_commands[:512],
        "minimum_os": build_version or min_version, "build_version": build_version,
        "dylib_identity": dylib_identity, "uuid": uuid, "source_version": source_version,
        "dependencies": sorted(set(dylibs)), "imported_dlls": sorted(set(dylibs)),
        "imported_symbols": sorted(imports)[:3000], "exported_symbols": sorted(exports)[:3000],
        "imported_symbol_count": len(imports), "exported_symbol_count": len(exports),
        "imports_truncated": len(imports) > 3000 or (symtab[1] > 50000 if symtab else False),
        "exports_truncated": len(exports) > 3000 or (symtab[1] > 50000 if symtab else False),
        "symbol_count": symbol_count, "rpath": sorted(set(rpaths)), "code_signature": code_signature,
        "segments": segments[:256], "segment_count": len(segments), "segments_truncated": len(segments) > 256,
        "sections": sections[:96], "section_count": len(sections),
        "declared_section_count": declared_section_count, "sections_truncated": declared_section_count > len(sections),
        "load_commands_truncated": ncmds > len(load_commands),
        "section_signals": [f"Writable/executable section: {name}" for name in wx_sections],
        "analysis_signals": signals, "slice_size": slice_size, "slice_offset": base_offset,
    }


def _macho_version(value: int) -> str:
    return f"{(value >> 16) & 0xFFFF}.{(value >> 8) & 0xFF}.{value & 0xFF}"


def _parse_macho(path: str, cancel_event=None) -> Optional[dict]:
    with open(path, "rb") as handle:
        magic = handle.read(4)
    thin = {b"\xfe\xed\xfa\xce", b"\xce\xfa\xed\xfe", b"\xfe\xed\xfa\xcf", b"\xcf\xfa\xed\xfe"}
    if magic in thin:
        return _parse_macho_thin(path, cancel_event=cancel_event)
    if magic == b"\xca\xfe\xba\xbe":
        fat_probe = _read_range(path, 4, 4, 4)
        fat_count = struct.unpack(">I", fat_probe)[0] if len(fat_probe) == 4 else 0
        if not 0 < fat_count <= 32:
            return None  # Java class files share this four-byte prefix.
    fat_specs = {
        b"\xca\xfe\xba\xbe": (False, ">"), b"\xbe\xba\xfe\xca": (False, "<"),
        b"\xca\xfe\xba\xbf": (True, ">"), b"\xbf\xba\xfe\xca": (True, "<"),
    }
    spec = fat_specs.get(magic)
    if not spec:
        return None
    is_64, endian = spec
    header = _read_range(path, 0, 8, 8)
    if len(header) != 8:
        return {"format": "Universal Mach-O", "parse_error": "Truncated universal header"}
    count = struct.unpack_from(endian + "I", header, 4)[0]
    if not 0 < count <= 64:
        return None
    arch_size = 32 if is_64 else 20
    raw_arches = _read_range(path, 8, min(count * arch_size, 64 * arch_size), 64 * arch_size)
    architectures = []
    for index in range(min(count, len(raw_arches) // arch_size)):
        pos = index * arch_size
        if is_64:
            cpu, subtype, offset, size, align, _reserved = struct.unpack_from(endian + "iiQQII", raw_arches, pos)
        else:
            cpu, subtype, offset, size, align = struct.unpack_from(endian + "iiIII", raw_arches, pos)
        architectures.append({"cpu_type": f"0x{cpu & 0xFFFFFFFF:08X}",
                              "cpu_subtype": f"0x{subtype & 0xFFFFFFFF:08X}",
                              "offset": offset, "size": size, "alignment": align})
    total_size = os.path.getsize(path)
    valid = [item for item in architectures if item["offset"] < total_size
             and 0 < item["size"] <= total_size - item["offset"]]
    if not valid:
        return {"format": "Universal Mach-O", "parse_error": "No valid architecture slices"}
    primary = _parse_macho_thin(path, valid[0]["offset"], valid[0]["size"], cancel_event)
    if not primary:
        return {"format": "Universal Mach-O", "architectures": architectures,
                "slice_count": len(architectures), "parse_error": "Could not parse the first architecture slice"}
    primary.update({"format": "Universal Mach-O", "architectures": architectures,
                    "slice_count": len(architectures), "primary_slice": valid[0]})
    return primary


def _parse_zip(path: str, cancel_event=None) -> Optional[dict]:
    try:
        if cancel_event is not None and cancel_event.is_set():
            raise AnalysisCancelled()
        if not zipfile.is_zipfile(path):
            return None
        with zipfile.ZipFile(path, "r") as archive:
            entries = archive.infolist()
            if cancel_event is not None and cancel_event.is_set():
                raise AnalysisCancelled()
            total = sum(item.file_size for item in entries)
            compressed = sum(item.compress_size for item in entries)
            return {
                "format": "ZIP", "entry_count": len(entries),
                "file_count": sum(not item.is_dir() for item in entries),
                "directory_count": sum(item.is_dir() for item in entries),
                "uncompressed_bytes": total, "compressed_bytes": compressed,
                "compression_ratio": round((compressed / total) * 100, 2) if total else 0.0,
                "encrypted_entry_count": sum(bool(item.flag_bits & 1) for item in entries),
                "entries": [
                    {"name": item.filename, "size": item.file_size,
                     "compressed_size": item.compress_size, "crc32": f"0x{item.CRC:08X}",
                     "method": "Deflate" if item.compress_type == zipfile.ZIP_DEFLATED else
                               "Stored" if item.compress_type == zipfile.ZIP_STORED else str(item.compress_type)}
                    for item in entries[:1000]
                ],
                "entries_truncated": len(entries) > 1000,
            }
    except (OSError, zipfile.BadZipFile, RuntimeError):
        return {"format": "ZIP", "parse_error": "Archive directory could not be read"}


def inspect_format(path: str, cancel_event=None) -> dict:
    for parser in (_parse_pe, _parse_elf, _parse_zip, _parse_macho):
        if cancel_event is not None and cancel_event.is_set():
            raise AnalysisCancelled()
        try:
            result = parser(path, cancel_event)
            if result:
                return _add_signature_assessment(path, result)
        except (OSError, ValueError, struct.error, OverflowError):
            continue
    signature = _signature(path)
    guessed, encoding = mimetypes.guess_type(path)
    return _add_signature_assessment(path, {
        "format": "Generic",
        "signature": signature,
        "mime_type": guessed or "Unknown",
        "mime_encoding": encoding or "Not applicable",
    })


def _add_signature_assessment(path: str, data: dict) -> dict:
    """Compare a filename extension with the detected binary signature.

    This is a consistency check, not a safety verdict: many valid files use
    custom extensions, and a matching extension does not prove authenticity.
    """
    extension = Path(path).suffix.lower()
    format_name = data.get("format", "Generic")
    signature = data.get("signature", "")
    groups = {
        "PE": {".exe", ".dll", ".sys", ".ocx", ".scr", ".cpl", ".efi"},
        "PDB": {".pdb"}, "Unix ar archive": {".a", ".lib", ".deb"},
        "DICOM": {".dcm", ".dicom"}, "WIM": {".wim"}, "VHD": {".vhd"},
        "QCOW2": {".qcow", ".qcow2"}, "SWF": {".swf"}, "PEM": {".pem", ".key", ".crt", ".cer"},
        "ELF": {".elf", ".so", ".o", ".bin"},
        "Mach-O": {".dylib", ".app", ".bundle", ".o"},
        "Universal Mach-O": {".dylib", ".app", ".bundle", ".o"},
        "ZIP": {".zip", ".jar", ".apk", ".docx", ".xlsx", ".pptx", ".whl", ".vsix"},
        "PDF": {".pdf"}, "PNG": {".png"}, "JPEG": {".jpg", ".jpeg"}, "GIF": {".gif"},
        "BMP": {".bmp", ".dib"}, "TIFF": {".tif", ".tiff"}, "Icon": {".ico", ".cur"},
        "Photoshop": {".psd"}, "OpenType": {".otf"}, "TrueType": {".ttf"},
        "WOFF": {".woff"}, "WOFF2": {".woff2"}, "Java class": {".class"},
        "DEX": {".dex"},
        "RAR": {".rar"}, "7-Zip": {".7z"}, "GZip": {".gz", ".tgz"},
        "BZip2": {".bz2", ".tbz", ".tbz2"}, "XZ": {".xz", ".txz"},
        "Zstandard": {".zst", ".zstd"}, "LZIP": {".lz"}, "LZ4": {".lz4"},
        "SQLite": {".db", ".sqlite", ".sqlite3"}, "Cabinet": {".cab"},
        "OLE": {".doc", ".xls", ".ppt", ".msi", ".ole"},
        "FLAC": {".flac"}, "MP3": {".mp3"}, "Ogg": {".ogg", ".oga", ".ogv"},
        "WAVE": {".wav"}, "WebP": {".webp"}, "AVI": {".avi"},
        "MP4": {".mp4", ".m4v", ".mov", ".m4a", ".3gp"},
        "WebAssembly": {".wasm"},
    }
    if format_name == "Generic":
        signature_map = (
            ("PDF document", "PDF"), ("PNG image", "PNG"), ("JPEG image", "JPEG"),
            ("Program Database", "PDB"), ("ar archive", "Unix ar archive"),
            ("DICOM", "DICOM"), ("Imaging (WIM)", "WIM"), ("hard disk (VHD)", "VHD"),
            ("QCOW2", "QCOW2"), ("Shockwave Flash", "SWF"), ("PEM text", "PEM"),
            ("GIF image", "GIF"), ("RAR archive", "RAR"), ("7-Zip archive", "7-Zip"),
            ("GZip stream", "GZip"), ("BZip2 stream", "BZip2"),
            ("XZ compressed stream", "XZ"), ("Zstandard stream", "Zstandard"),
            ("LZIP archive", "LZIP"), ("LZ4 frame", "LZ4"),
            ("SQLite database", "SQLite"), ("Microsoft Cabinet", "Cabinet"),
            ("Compound File Binary", "OLE"), ("FLAC audio", "FLAC"),
            ("MP3 audio", "MP3"), ("Ogg media", "Ogg"),
            ("WAVE audio", "WAVE"), ("WebP image", "WebP"),
            ("AVI video", "AVI"), ("ISO Base Media", "MP4"),
            ("WebAssembly", "WebAssembly"), ("BMP image", "BMP"),
            ("TIFF image", "TIFF"), ("Windows icon", "Icon"),
            ("Photoshop document", "Photoshop"), ("OpenType font", "OpenType"),
            ("TrueType font", "TrueType"), ("WOFF2 font", "WOFF2"),
            ("WOFF font", "WOFF"), ("Java class file", "Java class"),
            ("Android DEX", "DEX"),
        )
        format_name = next((family for marker, family in signature_map if marker in signature), format_name)
    expected = groups.get(format_name)
    if expected is not None and extension:
        matches = extension in expected
        data["extension_matches_signature"] = matches
        data["signature_extension_note"] = (
            "Extension matches detected signature" if matches else
            f"Extension {extension} does not match detected {format_name} signature"
        )
    else:
        data["extension_matches_signature"] = None
        data["signature_extension_note"] = "No extension rule for this signature"
    return data


def _scan_stats() -> ScanStats:
    return ScanStats(
        hashes={
            "MD5": hashlib.md5(),
            "SHA-1": hashlib.sha1(),
            "SHA-256": hashlib.sha256(),
            "SHA-512": hashlib.sha512(),
            "SHA3-256": hashlib.sha3_256(),
            "SHA3-512": hashlib.sha3_512(),
            "BLAKE2b": hashlib.blake2b(),
            "BLAKE2b-256": hashlib.blake2b(digest_size=32),
        },
        byte_count=0,
        zero_bytes=0,
        printable_bytes=0,
        frequencies=collections.Counter(),
        crc32=0,
    )


def _update_stats(stats: ScanStats, data: bytes):
    if not data:
        return
    for digest in stats.hashes.values():
        digest.update(data)
    stats.crc32 = zlib.crc32(data, stats.crc32)
    stats.byte_count += len(data)
    stats.zero_bytes += data.count(0)
    stats.printable_bytes += len(data.translate(None, PRINTABLE_DELETE))
    stats.frequencies.update(data)


def _finish_stats(stats: ScanStats) -> dict:
    return {
        "hashes": {**{name: digest.hexdigest() for name, digest in stats.hashes.items()},
                   "CRC32": f"{stats.crc32 & 0xFFFFFFFF:08x}"},
        "bytes_hashed": stats.byte_count,
        "entropy_bits_per_byte": round(stats.entropy, 5),
        "zero_bytes": stats.zero_bytes,
        "printable_ascii_percent": round((stats.printable_bytes / stats.byte_count) * 100, 3) if stats.byte_count else 0.0,
    }


def _same_file_state(before: os.stat_result, after: os.stat_result) -> bool:
    """Detect content-timestamp changes and path replacement during a scan."""
    same_times = (
        getattr(before, "st_mtime_ns", int(before.st_mtime * 1e9)) ==
        getattr(after, "st_mtime_ns", int(after.st_mtime * 1e9)) and
        getattr(before, "st_ctime_ns", int(before.st_ctime * 1e9)) ==
        getattr(after, "st_ctime_ns", int(after.st_ctime * 1e9))
    )
    same_identity = all(
        not hasattr(before, field) or getattr(before, field) == getattr(after, field)
        for field in ("st_dev", "st_ino")
    )
    return before.st_size == after.st_size and same_times and same_identity


def analyze_pair(
    path_a: str,
    path_b: str,
    database_path: str,
    cancel_event,
    progress: Callable[[int, str], None],
) -> dict:
    """Compare two files exactly while keeping RAM use bounded.

    A read-only memory map is attempted first. The comparison itself is done in
    fixed-size blocks, and difference ranges are indexed in SQLite rather than
    retained in Python lists. This keeps even highly fragmented diffs manageable.
    """
    path_a = os.path.abspath(path_a)
    path_b = os.path.abspath(path_b)
    if not os.path.isfile(path_a) or not os.path.isfile(path_b):
        raise FileNotFoundError("Both paths must point to existing files.")

    os.makedirs(os.path.dirname(os.path.abspath(database_path)), exist_ok=True)
    if os.path.exists(database_path):
        os.remove(database_path)

    before_a = os.stat(path_a)
    before_b = os.stat(path_b)
    size_a, size_b = before_a.st_size, before_b.st_size
    if size_a == 0 or size_b == 0:
        raise ValueError("Empty files are not supported. Select two non-empty files.")
    total_size = max(size_a, size_b)
    stats_a, stats_b = _scan_stats(), _scan_stats()
    range_count = changed_bytes = added_bytes = removed_bytes = 0
    active_kind = None
    active_start = 0
    active_length = 0

    connection = sqlite3.connect(database_path)
    connection.execute("PRAGMA journal_mode=OFF")
    connection.execute("PRAGMA synchronous=OFF")
    connection.execute("CREATE TABLE diff_ranges (id INTEGER PRIMARY KEY, start_offset INTEGER NOT NULL, length INTEGER NOT NULL, kind TEXT NOT NULL)")

    def flush_run():
        nonlocal active_kind, active_start, active_length
        nonlocal range_count, changed_bytes, added_bytes, removed_bytes
        if active_kind is None or active_length <= 0:
            active_kind, active_length = None, 0
            return
        connection.execute(
            "INSERT INTO diff_ranges(start_offset, length, kind) VALUES (?, ?, ?)",
            (active_start, active_length, active_kind),
        )
        range_count += 1
        if active_kind == "changed":
            changed_bytes += active_length
        elif active_kind == "added":
            added_bytes += active_length
        elif active_kind == "removed":
            removed_bytes += active_length
        active_kind, active_length = None, 0

    reader_a = reader_b = None
    try:
        progress(0, "Opening files")
        reader_a = FileReader(path_a)
        reader_b = FileReader(path_b)
        if reader_a.size != size_a or reader_b.size != size_b:
            raise RuntimeError("A file changed before comparison could start.")
        if cancel_event.is_set():
            raise AnalysisCancelled()

        for offset in range(0, total_size, CHUNK_SIZE):
            if cancel_event.is_set():
                raise AnalysisCancelled()
            data_a = reader_a.read(offset, CHUNK_SIZE)
            data_b = reader_b.read(offset, CHUNK_SIZE)
            _update_stats(stats_a, data_a)
            _update_stats(stats_b, data_b)
            common = min(len(data_a), len(data_b))

            # Equal blocks are skipped by the C-level bytes comparison. Python
            # only walks individual offsets inside blocks that actually differ.
            same_common = (data_a == data_b) if len(data_a) == len(data_b) else (data_a[:common] == data_b[:common])
            if not same_common:
                for index in range(common):
                    if data_a[index] != data_b[index]:
                        if active_kind != "changed":
                            if active_kind is not None:
                                flush_run()
                            active_kind = "changed"
                            active_start = offset + index
                        active_length += 1
                    elif active_kind is not None:
                        flush_run()
            else:
                # An entirely equal block terminates a difference run from the
                # previous block; otherwise separate ranges would be merged.
                flush_run()

            if len(data_a) > common:
                if active_kind != "removed":
                    if active_kind is not None:
                        flush_run()
                    active_kind = "removed"
                    active_start = offset + common
                active_length += len(data_a) - common
            elif len(data_b) > common:
                if active_kind != "added":
                    if active_kind is not None:
                        flush_run()
                    active_kind = "added"
                    active_start = offset + common
                active_length += len(data_b) - common

            done = min(offset + CHUNK_SIZE, total_size)
            percent = int((done / total_size) * 88) if total_size else 88
            progress(percent, f"Comparing bytes · {_format_size(done)} / {_format_size(total_size)}")

        flush_run()
        connection.commit()
        connection.execute("CREATE INDEX idx_diff_start ON diff_ranges(start_offset)")
        connection.commit()
        if cancel_event.is_set():
            raise AnalysisCancelled()
        progress(90, "Reading file structures")
        format_a = inspect_format(path_a, cancel_event)
        format_b = inspect_format(path_b, cancel_event)
        if cancel_event.is_set():
            raise AnalysisCancelled()
        progress(92, "Extracting strings")
        strings_a = _extract_strings(path_a, cancel_event, progress, 92, 93)
        strings_b = _extract_strings(path_b, cancel_event, progress, 93, 94)
        if cancel_event.is_set():
            raise AnalysisCancelled()
        progress(95, "Collecting filesystem metadata")
        after_a, after_b = os.stat(path_a), os.stat(path_b)
        meta_a, meta_b = _metadata(path_a, before_a), _metadata(path_b, before_b)
        for metadata, format_data in ((meta_a, format_a), (meta_b, format_b)):
            metadata["extension_matches_signature"] = format_data.get("extension_matches_signature")
            metadata["signature_extension_note"] = format_data.get("signature_extension_note")
        scan_a, scan_b = _finish_stats(stats_a), _finish_stats(stats_b)
        meta_a["entropy_bits_per_byte"] = scan_a["entropy_bits_per_byte"]
        meta_b["entropy_bits_per_byte"] = scan_b["entropy_bits_per_byte"]
        meta_a["changed_during_analysis"] = not _same_file_state(before_a, after_a)
        meta_b["changed_during_analysis"] = not _same_file_state(before_b, after_b)

        same_size = size_a == size_b
        same_hash = scan_a["hashes"]["SHA-256"] == scan_b["hashes"]["SHA-256"]
        identical = same_size and range_count == 0 and same_hash
        result = {
            "app": "Hexcomp",
            "schema_version": 2,
            "analyzed_at": datetime.now().astimezone().isoformat(timespec="seconds"),
            "runtime": {"python": platform.python_version(), "platform": platform.platform(), "chunk_size": CHUNK_SIZE,
                        "memory_mapped_a": reader_a.mapping is not None, "memory_mapped_b": reader_b.mapping is not None},
            "files": {
                "A": {"path": path_a, "metadata": meta_a, "scan": scan_a, "format": format_a, "strings": strings_a},
                "B": {"path": path_b, "metadata": meta_b, "scan": scan_b, "format": format_b, "strings": strings_b},
            },
            "summary": {
                "identical": identical,
                "same_size": same_size,
                "same_sha256": same_hash,
                "size_delta_bytes": size_b - size_a,
                "different_byte_positions": changed_bytes,
                "bytes_added_in_b": added_bytes,
                "bytes_removed_from_a": removed_bytes,
                "total_difference_bytes": changed_bytes + added_bytes + removed_bytes,
                "difference_ranges": range_count,
                "format_matches": format_a.get("format") == format_b.get("format"),
                "files_changed_during_analysis": meta_a["changed_during_analysis"] or meta_b["changed_during_analysis"],
            },
            "difference_database": database_path,
        }
        progress(100, "Comparison complete")
        return result
    except Exception:
        connection.close()
        try:
            os.remove(database_path)
        except OSError:
            pass
        raise
    finally:
        if reader_a is not None:
            reader_a.close()
        if reader_b is not None:
            reader_b.close()
        try:
            connection.close()
        except Exception:
            pass
