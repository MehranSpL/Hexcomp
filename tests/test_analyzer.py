import os
import struct
import sys
import tempfile
import threading
import unittest
import sqlite3
from contextlib import closing
from pathlib import Path

PROJECT_PARENT = Path(__file__).resolve().parents[1]
if str(PROJECT_PARENT) not in sys.path:
    sys.path.insert(0, str(PROJECT_PARENT))

from hexcomp.analyzer import AnalysisCancelled, analyze_pair, inspect_format


class AnalyzerTests(unittest.TestCase):
    def run_pair(self, a: bytes, b: bytes):
        temp = tempfile.TemporaryDirectory()
        base = Path(temp.name)
        pa, pb, db = base / "a.bin", base / "b.bin", base / "diff.sqlite"
        pa.write_bytes(a)
        pb.write_bytes(b)
        progress = []
        result = analyze_pair(str(pa), str(pb), str(db), threading.Event(),
                              lambda percent, message: progress.append((percent, message)))
        return temp, result, db, progress

    def test_empty_files_rejected(self):
        with tempfile.TemporaryDirectory() as td:
            pa, pb, db = Path(td) / "a", Path(td) / "b", Path(td) / "diff.sqlite"
            pa.write_bytes(b"")
            pb.write_bytes(b"valid")
            with self.assertRaisesRegex(ValueError, "Empty files"):
                analyze_pair(str(pa), str(pb), str(db), threading.Event(), lambda *_: None)

    def test_identical_nonempty(self):
        temp, result, db, progress = self.run_pair(b"same content", b"same content")
        try:
            self.assertTrue(result["summary"]["identical"])
            self.assertEqual(result["summary"]["difference_ranges"], 0)
            self.assertEqual(result["files"]["A"]["scan"]["bytes_hashed"], 12)
            self.assertEqual(progress[-1][0], 100)
        finally:
            temp.cleanup()

    def test_changed_bytes_and_added_tail(self):
        temp, result, db, _ = self.run_pair(b"abcdef", b"abXdefghi")
        try:
            summary = result["summary"]
            self.assertFalse(summary["identical"])
            self.assertEqual(summary["different_byte_positions"], 1)
            self.assertEqual(summary["bytes_added_in_b"], 3)
            self.assertEqual(summary["bytes_removed_from_a"], 0)
            self.assertEqual(summary["difference_ranges"], 2)
        finally:
            temp.cleanup()

    def test_removed_tail(self):
        temp, result, db, _ = self.run_pair(b"abcdefghi", b"abcdef")
        try:
            summary = result["summary"]
            self.assertEqual(summary["bytes_removed_from_a"], 3)
            self.assertEqual(summary["bytes_added_in_b"], 0)
            self.assertEqual(summary["different_byte_positions"], 0)
        finally:
            temp.cleanup()

    def test_run_crosses_chunk_boundary(self):
        from hexcomp.analyzer import CHUNK_SIZE
        a = b"A" * (CHUNK_SIZE - 3) + b"123456789" + b"Z"
        b = b"A" * (CHUNK_SIZE - 3) + b"abcdefghi" + b"Z"
        temp, result, db, _ = self.run_pair(a, b)
        try:
            self.assertEqual(result["summary"]["difference_ranges"], 1)
            self.assertEqual(result["summary"]["different_byte_positions"], 9)
        finally:
            temp.cleanup()


    def test_equal_block_separates_difference_ranges(self):
        from hexcomp.analyzer import CHUNK_SIZE
        a = b"A" * CHUNK_SIZE + b"X" + b"B" * CHUNK_SIZE + b"C"
        b = b"A" * CHUNK_SIZE + b"Y" + b"B" * CHUNK_SIZE + b"D"
        temp, result, db, _ = self.run_pair(a, b)
        try:
            self.assertEqual(result["summary"]["difference_ranges"], 2)
            self.assertEqual(result["summary"]["different_byte_positions"], 2)
        finally:
            temp.cleanup()

    def test_pe_checksum_matches_reference_when_field_crosses_chunk_boundary(self):
        from hexcomp.analyzer import CHUNK_SIZE, _pe_checksum

        data = bytearray((index * 37 + 11) & 0xFF for index in range(CHUNK_SIZE + 19))
        checksum_offset = CHUNK_SIZE - 1
        data[checksum_offset:checksum_offset + 4] = b"\x12\x34\x56\x78"
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "checksum.bin"
            path.write_bytes(data)
            reference = bytearray(data)
            reference[checksum_offset:checksum_offset + 4] = b"\x00" * 4
            total = 0
            for offset in range(0, len(reference), 2):
                low = reference[offset]
                high = reference[offset + 1] if offset + 1 < len(reference) else 0
                total += low | (high << 8)
                total = (total & 0xFFFF) + (total >> 16)
            total = (total & 0xFFFF) + (total >> 16)
            total = (total & 0xFFFF) + (total >> 16)
            expected = (total + len(reference)) & 0xFFFFFFFF
            self.assertEqual(_pe_checksum(str(path), checksum_offset), expected)

    def test_hashes_and_metadata(self):
        temp, result, db, _ = self.run_pair(b"hello", b"hello")
        try:
            a = result["files"]["A"]["scan"]["hashes"]
            b = result["files"]["B"]["scan"]["hashes"]
            self.assertEqual(a["SHA-256"], b["SHA-256"])
            self.assertIn("BLAKE2b", a)
            self.assertIn("BLAKE2b-256", a)
            self.assertIn("SHA-512", a)
            self.assertIn("SHA3-256", a)
            self.assertIn("SHA3-512", a)
            self.assertIn("CRC32", a)
            self.assertEqual(a["CRC32"], "3610a686")
            self.assertEqual(result["files"]["A"]["metadata"]["size_bytes"], 5)
            self.assertEqual(result["files"]["A"]["metadata"]["first_16_bytes"], "68 65 6C 6C 6F")
            self.assertEqual(result["files"]["A"]["metadata"]["folder"], str(Path(temp.name)))
        finally:
            temp.cleanup()


    def test_pe_imphash_and_ordinal_import_fingerprint(self):
        import hashlib

        def make_import_pe(ordinal=False, dll_name="KERNEL32.dll", tls=False, export=False):
            data = bytearray(0x400)
            data[:2] = b"MZ"
            struct.pack_into("<I", data, 0x3C, 0x80)
            data[0x80:0x84] = b"PE\x00\x00"
            struct.pack_into("<HHIIIHH", data, 0x84,
                             0x014C, 1, 1700000000, 0, 0, 224, 0x0102)
            optional = 0x98
            struct.pack_into("<H", data, optional, 0x010B)
            struct.pack_into("<I", data, optional + 16, 0x1000)
            struct.pack_into("<I", data, optional + 28, 0x400000)
            struct.pack_into("<I", data, optional + 32, 0x1000)
            struct.pack_into("<I", data, optional + 36, 0x200)
            struct.pack_into("<I", data, optional + 56, 0x2000)
            struct.pack_into("<I", data, optional + 60, 0x200)
            struct.pack_into("<H", data, optional + 68, 3)
            struct.pack_into("<I", data, optional + 92, 16)
            struct.pack_into("<II", data, optional + 104, 0x1100, 40)
            if export:
                struct.pack_into("<II", data, optional + 96, 0x11A0, 40)
            if tls:
                struct.pack_into("<II", data, optional + 96 + 9 * 8, 0x11C0, 24)
            section = 0x178
            data[section:section + 8] = b".idata\x00\x00"
            struct.pack_into("<IIII", data, section + 8, 0x200, 0x1000, 0x200, 0x200)
            struct.pack_into("<I", data, section + 36, 0xC0000040)
            # IMAGE_IMPORT_DESCRIPTOR and its terminating null descriptor.
            struct.pack_into("<IIIII", data, 0x300, 0x1140, 0, 0, 0x1128, 0x1160)
            data[0x328:0x328 + len(dll_name) + 1] = dll_name.encode() + b"\x00"
            if ordinal:
                thunk = 0x80000007
            else:
                thunk = 0x1180
            struct.pack_into("<II", data, 0x340, thunk, 0)
            import_name = b"\x00\x00CreateFileW\x00"
            data[0x380:0x380 + len(import_name)] = import_name
            if export:
                struct.pack_into("<IIHHIIIIIII", data, 0x3A0,
                                 0, 1700000000, 0, 0, 0x10A0, 1, 1, 1,
                                 0x11D0, 0x11D4, 0x11D8)
                export_dll_name = b"sample.dll\x00"
                data[0x2A0:0x2A0 + len(export_dll_name)] = export_dll_name
                struct.pack_into("<III", data, 0x3D0, 0x1080, 0x11E0, 0)
                export_name = b"_DllGetClassObj\x00"
                data[0x3E0:0x3E0 + len(export_name)] = export_name
            if tls:
                struct.pack_into("<IIIIII", data, 0x3C0, 0, 0, 0, 0x4011E0, 0, 0)
                struct.pack_into("<II", data, 0x3E0, 0x401080, 0)
            return data

        with tempfile.TemporaryDirectory() as td:
            named = Path(td) / "named.exe"
            named.write_bytes(make_import_pe())
            named_info = inspect_format(str(named))
            expected = hashlib.md5(b"kernel32.createfilew").hexdigest()
            self.assertEqual(named_info["import_hash_imphash"], expected)
            self.assertEqual(named_info["import_fingerprint_sha256"], hashlib.sha256(b"kernel32.createfilew").hexdigest())

            ordinal = Path(td) / "ordinal.exe"
            ordinal.write_bytes(make_import_pe(ordinal=True))
            ordinal_info = inspect_format(str(ordinal))
            self.assertIsNone(ordinal_info["import_hash_imphash"])
            self.assertIsNotNone(ordinal_info["import_fingerprint_sha256"])
            self.assertIn("ordinal imports", ordinal_info["import_hash_note"].lower())

            sys_import = Path(td) / "sys.exe"
            sys_import.write_bytes(make_import_pe(dll_name="MYDRIVER.sys"))
            sys_info = inspect_format(str(sys_import))
            expected_sys = hashlib.md5(b"mydriver.createfilew").hexdigest()
            self.assertEqual(sys_info["import_hash_imphash"], expected_sys)

            exported = Path(td) / "exported.exe"
            exported.write_bytes(make_import_pe(export=True))
            exported_info = inspect_format(str(exported))
            expected_export = hashlib.md5(b"_dllgetclassobj").hexdigest()
            self.assertEqual(exported_info["export_hash_md5"], expected_export)
            self.assertEqual(exported_info["export_fingerprint_sha256"], hashlib.sha256(b"_dllgetclassobj").hexdigest())

            with_tls = Path(td) / "tls.exe"
            with_tls.write_bytes(make_import_pe(tls=True))
            tls_info = inspect_format(str(with_tls))
            self.assertTrue(tls_info["tls_directory_present"])
            self.assertEqual(tls_info["tls_callbacks"], ["0x401080"])
            self.assertTrue(any("TLS callbacks" in signal for signal in tls_info["analysis_signals"]))

    def test_pre_cancelled_analysis(self):
        with tempfile.TemporaryDirectory() as td:
            pa, pb, db = Path(td) / "a", Path(td) / "b", Path(td) / "diff.sqlite"
            pa.write_bytes(b"a")
            pb.write_bytes(b"b")
            cancel = threading.Event()
            cancel.set()
            with self.assertRaises(AnalysisCancelled):
                analyze_pair(str(pa), str(pb), str(db), cancel, lambda *_: None)
            self.assertFalse(db.exists())

    def test_pe_large_address_aware_flag(self):
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "sample.exe"
            data = bytearray(0x400)
            data[:2] = b"MZ"
            struct.pack_into("<I", data, 0x3C, 0x80)
            data[0x80:0x84] = b"PE\x00\x00"
            struct.pack_into("<HHIIIHH", data, 0x84,
                             0x014C, 1, 1700000000, 0, 0, 224, 0x0122)
            optional = 0x98
            struct.pack_into("<H", data, optional, 0x010B)
            data[optional + 2] = 14
            data[optional + 3] = 0
            struct.pack_into("<I", data, optional + 16, 0x1000)
            struct.pack_into("<I", data, optional + 28, 0x400000)
            struct.pack_into("<I", data, optional + 32, 0x1000)
            struct.pack_into("<I", data, optional + 36, 0x200)
            struct.pack_into("<I", data, optional + 56, 0x2000)
            struct.pack_into("<I", data, optional + 60, 0x200)
            struct.pack_into("<H", data, optional + 68, 3)
            struct.pack_into("<H", data, optional + 70, 0xD5E0)
            struct.pack_into("<I", data, optional + 92, 16)
            section = 0x178
            data[section:section + 8] = b".text\x00\x00\x00"
            struct.pack_into("<IIII", data, section + 8, 0x100, 0x1000, 0x200, 0x200)
            struct.pack_into("<I", data, section + 36, 0x60000020)
            path.write_bytes(data)
            details = inspect_format(str(path))
            self.assertEqual(details["format"], "PE")
            self.assertTrue(details["large_address_aware"])
            self.assertTrue(details["aslr"])
            self.assertTrue(details["dep"])
            self.assertTrue(details["high_entropy_aslr"])
            self.assertTrue(details["force_integrity"])
            self.assertTrue(details["no_seh"])
            self.assertTrue(details["appcontainer"])
            self.assertTrue(details["cfg"])
            self.assertTrue(details["terminal_server_aware"])
            self.assertEqual(details["section_count"], 1)
            self.assertEqual(details["sections"][0]["sha256"], __import__("hashlib").sha256(data[0x200:0x400]).hexdigest())
            self.assertEqual(details["sections"][0]["entropy_bits_per_byte"], 0.0)
            self.assertIsNone(details["import_hash_imphash"])


    def test_random_pairs_against_reference(self):
        import random
        rng = random.Random(20261231)
        for _ in range(20):
            a = rng.randbytes(rng.randrange(1, 180))
            b = rng.randbytes(rng.randrange(1, 180))
            temp, result, db, _ = self.run_pair(a, b)
            try:
                expected_changed = sum(x != y for x, y in zip(a, b))
                expected_added = max(0, len(b) - len(a))
                expected_removed = max(0, len(a) - len(b))
                self.assertEqual(result["summary"]["different_byte_positions"], expected_changed)
                self.assertEqual(result["summary"]["bytes_added_in_b"], expected_added)
                self.assertEqual(result["summary"]["bytes_removed_from_a"], expected_removed)
                with closing(sqlite3.connect(db)) as connection:
                    ranges = connection.execute(
                        "SELECT start_offset, length, kind FROM diff_ranges ORDER BY start_offset"
                    ).fetchall()
                rebuilt = []
                for start, length, kind in ranges:
                    rebuilt.extend((start + index, kind) for index in range(length))
                actual_changed = [offset for offset, kind in rebuilt if kind == "changed"]
                expected_offsets = [i for i, (x, y) in enumerate(zip(a, b)) if x != y]
                self.assertEqual(actual_changed, expected_offsets)
            finally:
                temp.cleanup()

    def test_cancelled_format_inspection_stops_before_parsing(self):
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "sample.bin"
            path.write_bytes(b"not empty")
            cancel = threading.Event()
            cancel.set()
            with self.assertRaises(AnalysisCancelled):
                inspect_format(str(path), cancel)

    def test_zip_inspection(self):
        import zipfile
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "test.zip"
            with zipfile.ZipFile(path, "w") as archive:
                archive.writestr("hello.txt", "hello")
            details = inspect_format(str(path))
            self.assertEqual(details["format"], "ZIP")
            self.assertEqual(details["file_count"], 1)


    def test_string_extraction_and_difference(self):
        from hexcomp.analyzer import _extract_strings
        with tempfile.TemporaryDirectory() as td:
            pa = Path(td) / "strings.bin"
            pa.write_bytes(b"\x00ASCII added phrase\x00" + "UTF sixteen sample".encode("utf-16le"))
            data = _extract_strings(str(pa))
            values = {(item["encoding"], item["value"]) for item in data["items"]}
            self.assertIn(("ASCII", "ASCII added phrase"), values)
            self.assertTrue(any(encoding == "UTF-16LE" and value.endswith("UTF sixteen sample") for encoding, value in values))
            self.assertFalse(data["truncated"])



    def test_string_extraction_across_chunk_boundary(self):
        from hexcomp.analyzer import CHUNK_SIZE, _extract_strings
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "split.bin"
            phrase = "Boundary phrase crosses the block"
            path.write_bytes(b"\x00" * (CHUNK_SIZE - 5) + phrase.encode("utf-16le"))
            result = _extract_strings(str(path))
            matches = [item for item in result["items"] if item["value"] == phrase]
            self.assertEqual(len(matches), 1)
            self.assertEqual(matches[0]["encoding"], "UTF-16LE")
            self.assertEqual(matches[0]["offset"], CHUNK_SIZE - 5)
            self.assertFalse(result["truncated"])

    def test_signature_extension_mismatch_is_reported(self):
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "not_really_an_exe.exe"
            path.write_bytes(b"\x7fELF" + b"\x00" * 80)
            details = inspect_format(str(path))
            self.assertEqual(details["format"], "ELF")
            self.assertFalse(details["extension_matches_signature"])
            self.assertIn("does not match", details["signature_extension_note"])


    def test_java_class_is_not_misidentified_as_fat_macho(self):
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "Sample.class"
            path.write_bytes(b"\xCA\xFE\xBA\xBE" + struct.pack(">HH", 0, 61) + b"\x00" * 32)
            details = inspect_format(str(path))
            self.assertEqual(details["format"], "Generic")
            self.assertEqual(details["signature"], "Java class file")
            self.assertTrue(details["extension_matches_signature"])

    def test_utf16be_strings_are_collected(self):
        from hexcomp.analyzer import _extract_strings
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "be.bin"
            path.write_bytes(b"\x00\x00" + "UTF sixteen big endian".encode("utf-16be"))
            result = _extract_strings(str(path))
            found = {(item["encoding"], item["value"]) for item in result["items"]}
            self.assertIn(("UTF-16BE", "UTF sixteen big endian"), found)

    def test_utf16be_string_crosses_chunk_boundary(self):
        from hexcomp.analyzer import CHUNK_SIZE, _extract_strings
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "be_split.bin"
            phrase = "Big endian text crosses block boundary"
            start = CHUNK_SIZE - 4
            path.write_bytes(b"\x00" * start + phrase.encode("utf-16be"))
            result = _extract_strings(str(path))
            matches = [item for item in result["items"] if item["value"] == phrase]
            self.assertEqual(len(matches), 1)
            self.assertEqual(matches[0]["encoding"], "UTF-16BE")
            self.assertEqual(matches[0]["offset"], start)

    def test_magic_signature_recognition(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "mystery.bin"
            p.write_bytes(b"\x7fELF" + b"\x00" * 80)
            info = inspect_format(str(p))
            self.assertEqual(info["format"], "ELF")

    def test_result_contains_string_inventory(self):
        temp, result, _db, _progress = self.run_pair(b"string_from_A", b"string_from_B")
        try:
            a = {(item["encoding"], item["value"]) for item in result["files"]["A"]["strings"]["items"]}
            b = {(item["encoding"], item["value"]) for item in result["files"]["B"]["strings"]["items"]}
            self.assertIn(("ASCII", "string_from_A"), a)
            self.assertIn(("ASCII", "string_from_B"), b)
            self.assertNotEqual(a, b)
        finally:
            temp.cleanup()

    def test_elf_headers_sections_dependencies_symbols_and_hardening(self):
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "sample.elf"
            data = bytearray(0x800)
            data[:16] = b"\x7fELF" + bytes((2, 1, 1, 0, 0)) + b"\x00" * 7
            struct.pack_into("<HHIQQQIHHHHHH", data, 16,
                             3, 62, 1, 0x1000, 64, 0x500, 0,
                             64, 56, 2, 64, 7, 1)
            # PT_GNU_STACK (RW, non-executable) and PT_GNU_RELRO.
            struct.pack_into("<IIQQQQQQ", data, 64,
                             0x6474E551, 6, 0, 0, 0, 0, 0, 16)
            struct.pack_into("<IIQQQQQQ", data, 120,
                             0x6474E552, 4, 0, 0, 0, 0x80, 0x80, 8)
            shstr = b"\x00.shstrtab\x00.text\x00.dynstr\x00.dynsym\x00.dynamic\x00.note.gnu.build-id\x00"
            data[0x200:0x200 + len(shstr)] = shstr
            dynstr = b"\x00libc.so.6\x00puts\x00exported_fn\x00"
            data[0x320:0x320 + len(dynstr)] = dynstr
            data[0x300:0x310] = b"\x90\x90\x90\xC3" + b"\x00" * 12
            # Null symbol, undefined puts import and defined exported_fn.
            data[0x380:0x398] = b"\x00" * 24
            struct.pack_into("<IBBHQQ", data, 0x398, 11, 0x12, 0, 0, 0, 0)
            struct.pack_into("<IBBHQQ", data, 0x3B0, 16, 0x12, 0, 2, 0x1000, 4)
            struct.pack_into("<qQ", data, 0x3E0, 1, 1)  # DT_NEEDED
            struct.pack_into("<qQ", data, 0x3F0, 24, 0)  # DT_BIND_NOW
            struct.pack_into("<qQ", data, 0x400, 0x6FFFFFFB, 0x08000000)  # DT_FLAGS_1 / DF_1_PIE
            struct.pack_into("<qQ", data, 0x410, 0, 0)   # DT_NULL
            note = struct.pack("<III", 4, 8, 3) + b"GNU\x00" + b"BUILDID!"
            data[0x420:0x420 + len(note)] = note
            sh = 0x500
            # SHT_NULL
            struct.pack_into("<IIQQQQIIQQ", data, sh, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0)
            # .shstrtab
            struct.pack_into("<IIQQQQIIQQ", data, sh + 64, 1, 3, 0, 0, 0x200, len(shstr), 0, 0, 1, 0)
            # .text
            struct.pack_into("<IIQQQQIIQQ", data, sh + 128, 11, 1, 6, 0x1000, 0x300, 16, 0, 0, 16, 0)
            # .dynstr
            struct.pack_into("<IIQQQQIIQQ", data, sh + 192, 17, 3, 2, 0, 0x320, len(dynstr), 0, 0, 1, 0)
            # .dynsym
            struct.pack_into("<IIQQQQIIQQ", data, sh + 256, 25, 11, 2, 0, 0x380, 72, 3, 1, 8, 24)
            # .dynamic
            struct.pack_into("<IIQQQQIIQQ", data, sh + 320, 33, 6, 3, 0, 0x3E0, 64, 3, 0, 8, 16)
            # .note.gnu.build-id
            struct.pack_into("<IIQQQQIIQQ", data, sh + 384, 42, 7, 2, 0, 0x420, len(note), 0, 0, 4, 0)
            path.write_bytes(data)
            details = inspect_format(str(path))
            self.assertEqual(details["format"], "ELF")
            self.assertEqual(details["architecture"], "x86-64")
            self.assertTrue(details["pie"])
            self.assertTrue(details["full_relro"])
            self.assertTrue(details["nx_stack"])
            self.assertEqual(details["needed_libraries"], ["libc.so.6"])
            self.assertIn("puts", details["imported_symbols"])
            self.assertIn("exported_fn", details["exported_symbols"])
            self.assertEqual(details["build_id"], b"BUILDID!".hex())
            text_section = next(item for item in details["sections"] if item["name"] == ".text")
            self.assertEqual(text_section["sha256"], __import__("hashlib").sha256(data[0x300:0x310]).hexdigest())

    def test_elf_shared_object_is_not_assumed_to_be_pie(self):
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "library.so"
            data = bytearray(64)
            data[:16] = b"\x7fELF" + bytes((2, 1, 1, 0, 0)) + b"\x00" * 7
            struct.pack_into("<HHIQQQIHHHHHH", data, 16,
                             3, 62, 1, 0, 0, 0, 0, 64, 56, 0, 64, 0, 0)
            path.write_bytes(data)
            details = inspect_format(str(path))
            self.assertEqual(details["format"], "ELF")
            self.assertFalse(details["pie"])
            self.assertEqual(details["program_type"], "Shared object")

    def test_macho_headers_sections_dependencies_and_symbols(self):
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "sample.dylib"
            data = bytearray(0x500)
            libname = b"/usr/lib/libSystem.B.dylib\x00"
            dylib_cmd_size = (24 + len(libname) + 3) & ~3
            segment_cmd_size = 72 + 80
            symtab_offset = 32 + segment_cmd_size + dylib_cmd_size
            sizeofcmds = segment_cmd_size + dylib_cmd_size + 24 + 24 + 16
            struct.pack_into("<IiiIIIII", data, 0,
                             0xFEEDFACF, 0x01000007, 3, 6, 5, sizeofcmds, 0x200000, 0)
            # LC_SEGMENT_64 with one __TEXT,__text section.
            struct.pack_into("<II16sQQQQIIII", data, 32,
                             0x19, segment_cmd_size, b"__TEXT", 0x100000000, 0x1000,
                             0, len(data), 7, 5, 1, 0)
            struct.pack_into("<16s16sQQIIIIIIII", data, 32 + 72,
                             b"__text", b"__TEXT", 0x100000200, 8, 0x200, 4,
                             0, 0, 0, 0, 0, 0)
            cursor = 32 + segment_cmd_size
            struct.pack_into("<IIIIII", data, cursor, 0x0C, dylib_cmd_size, 24, 0, 0x10000, 0x10000)
            data[cursor + 24:cursor + 24 + len(libname)] = libname
            cursor += dylib_cmd_size
            # LC_MAIN maps an entry file offset through the __TEXT segment.
            struct.pack_into("<IIQQ", data, cursor, 0x80000028, 24, 0x200, 0x4000)
            cursor += 24
            strings = b"\x00_puts\x00_exported_fn\x00"
            struct.pack_into("<IIIIII", data, cursor, 0x2, 24, 0x300, 2, 0x330, len(strings))
            cursor += 24
            struct.pack_into("<IIII", data, cursor, 0x1D, 16, 0x400, 16)
            data[0x400:0x410] = b"SIGNATURE-BLOB!!"
            data[0x200:0x208] = b"TEXTDATA"
            struct.pack_into("<IBBHQ", data, 0x300, 1, 0x01, 0, 0, 0)  # undefined external import
            struct.pack_into("<IBBHQ", data, 0x310, 7, 0x0F, 1, 0, 0x100000200)  # defined export
            data[0x330:0x330 + len(strings)] = strings
            path.write_bytes(data)
            details = inspect_format(str(path))
            self.assertEqual(details["format"], "Mach-O")
            self.assertEqual(details["architecture"], "x86-64")
            self.assertEqual(details["program_type"], "Dynamic library")
            self.assertTrue(details["mach_flags"]["Position independent executable (PIE)"])
            self.assertEqual(details["entry_point"], "0x100000200")
            self.assertIn("/usr/lib/libSystem.B.dylib", details["dependencies"])
            self.assertTrue(details["code_signature"]["available"])
            self.assertEqual(details["code_signature"]["sha256"], __import__("hashlib").sha256(b"SIGNATURE-BLOB!!").hexdigest())
            self.assertIn("_puts", details["imported_symbols"])
            self.assertIn("_exported_fn", details["exported_symbols"])
            self.assertEqual(details["sections"][0]["sha256"], __import__("hashlib").sha256(b"TEXTDATA").hexdigest())

    def test_universal_macho_slices_are_listed(self):
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "universal.bin"
            thin = bytearray(64)
            struct.pack_into("<IiiIIIII", thin, 0, 0xFEEDFACF, 0x01000007, 3, 2, 0, 0, 0x200000, 0)
            offset = 0x100
            data = bytearray(offset + len(thin))
            struct.pack_into(">II", data, 0, 0xCAFEBABE, 1)
            struct.pack_into(">iiIII", data, 8, 0x01000007, 3, offset, len(thin), 4)
            data[offset:] = thin
            path.write_bytes(data)
            details = inspect_format(str(path))
            self.assertEqual(details["format"], "Universal Mach-O")
            self.assertEqual(details["slice_count"], 1)
            self.assertEqual(details["architecture"], "x86-64")


if __name__ == "__main__":
    unittest.main()
