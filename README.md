# Hexcomp

**Hexcomp is a desktop application for comparing files byte-for-byte and inspecting executable structure.** It presents hashes, filesystem metadata, embedded strings, executable headers, sections, imports and exports, and indexed byte differences in a PySide6 interface.

The application is intended for software inspection, build comparison, file verification and reverse-engineering triage. It does not execute the files being inspected.

## Features

### File comparison

- Exact, position-based comparison with changed, added and removed byte ranges.
- MD5, SHA-1, SHA-256, SHA-512, SHA3-256, SHA3-512, BLAKE2b-512, BLAKE2b-256 and CRC32 digests.
- Reference-hash matching in the Hashes window.
- File name, path, size, available timestamps, permissions, Windows attributes, first 16 bytes, detected file signature and byte entropy.
- Printable ASCII, UTF-16LE and UTF-16BE string extraction, with first-match offsets and added, removed or moved status.
- JSON analysis reports and CSV exports of byte-difference ranges.

### Executable inspection

For formats with supported parsers, Hexcomp compares executable headers and structural information rather than treating the file as an undifferentiated byte array.

**Windows PE — EXE, DLL, SYS and related images**

- Architecture, PE type, machine, linker version, COFF timestamp, subsystem, entry point and image base.
- Stored and calculated PE checksum.
- LAA, ASLR, high-entropy ASLR, DEP, Control Flow Guard, force integrity, No SEH, AppContainer, Terminal Server awareness and relocation flags.
- Imports, exports, import fingerprints, Rich header data, TLS callbacks and debug paths.
- Section information, overlay size and SHA-256, data directories and structural indicators.
- VERSIONINFO strings, when available through Windows, and Authenticode trust results through Windows `WinVerifyTrust`.

**ELF — Linux and Unix-like executable formats**

- ELF class, byte order, ABI, machine, file type and entry point.
- Program headers, load segments, interpreter, dynamic dependencies, RPATH/RUNPATH and dynamic symbols.
- GNU build ID, PIE, RELRO and executable-stack indicators.

**Mach-O — macOS executable formats**

- CPU architecture, file type, load commands, segments and sections.
- Symbols, dynamic-library dependencies, RPATH entries, entry point, minimum OS/build platform, UUID and header flags.
- Code-signature blob information and fingerprints.
- Universal binaries list their valid architecture slices; the first valid slice is inspected in detail.

### Comparison interface

The results are separated into eight windows: **Hashes**, **Metadata**, **Version info**, **Program flags**, **Sections**, **Imports / exports**, **Strings** and **Changed bytes**. Comparison tables provide search, a Differences only filter and highlighted changes. The byte viewer includes previous/next change navigation, page navigation, offset jumping and hexadecimal previews for both files.

Files can be selected through separate file dialogs or dragged onto the file panels. Analysis runs in a background thread, reports its current stage and can be cancelled. The interface includes keyboard shortcuts (`Ctrl+1` through `Ctrl+8`), fade transitions and system notification beeps.

## File-format identification

In addition to PE, ELF, Mach-O and ZIP inspection, Hexcomp recognizes common signatures for formats including PDF, PNG, JPEG, GIF, BMP, TIFF, WebP, RIFF media, MP4-family containers, RAR, 7-Zip, GZip, BZip2, XZ, Zstandard, LZIP, LZ4, SQLite, CAB, OLE, PDB, DICOM, WIM, VHD, QCOW2, SWF, PEM, WebAssembly, Android DEX, Java class files, common font formats, Unix ar archives, Ogg, FLAC and MP3.

For recognized formats without a dedicated structural parser, Hexcomp still provides hashes, metadata, signature identification, strings and byte comparison. ZIP files also receive a central-directory inventory.

## How analysis works

- Input files are opened read-only. Hexcomp attempts read-only memory mapping and falls back to bounded file reads when mapping is unavailable.
- Hashing, entropy calculation and byte comparison run in fixed-size blocks; the application does not intentionally read both complete files into Python memory.
- Difference ranges are stored in a temporary SQLite index and loaded into the byte viewer page by page.
- The application checks file metadata before and after the scan for changes. For consistent results, compare stable copies that are not being modified by another process.
- Temporary comparison data is kept outside the source directory and removed when the application closes.

## Requirements

- Python 3.10 or newer.
- PySide6 6.x.
- Windows 10 or 11 for the Windows-specific version-resource and Authenticode checks.

The source application can also run on Linux and macOS with a compatible Python and PySide6 installation. Platform-specific checks remain unavailable when their operating-system APIs are not present.

## Run from source

On Windows, double-click `run.bat`. It creates a local virtual environment, installs the runtime dependency and starts the application.

To run manually on Windows:

```powershell
py -3 -m venv .venv
.venv\Scripts\python.exe -m pip install -r requirements.txt
.venv\Scripts\python.exe -m hexcomp.main
```

On Linux or macOS:

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
python -m hexcomp.main
```

## Build a single-file Windows executable

The recommended build method is the included PyInstaller spec. On a Windows machine with Python installed, run:

```bat
build_exe.bat
```

The resulting executable is:

```text
dist\Hexcomp.exe
```

The build script installs the runtime and PyInstaller requirements into `.venv`, then builds the application as a windowed, one-file executable. Build the Windows executable on Windows; PyInstaller does not cross-compile a Windows executable from Linux or macOS.

### Build with auto-py-to-exe

`auto-py-to-exe` is an optional graphical alternative. Run `open_auto_py_to_exe.bat`, then use these settings:

| Setting | Value |
| --- | --- |
| Script | `main.py` in the repository root |
| Onefile | One File |
| Console Window | Window Based |
| Additional arguments | `--collect-all PySide6` |
| Output directory | `dist` |

A PyInstaller one-file application extracts its bundled files to a temporary directory when it starts. The destination computer must allow the application to write to its Windows temporary directory. The executable can otherwise be copied independently of the source tree; no separate asset directory is required.

## Tests

Run the analyzer regression tests from the repository root:

```bash
python -m unittest discover -s tests -v
```

The test suite covers byte-range accounting, identical and randomized file pairs, block-boundary behavior, hashing and metadata, signature/extension mismatches, PE flags and fingerprints, ELF and Mach-O parsing, universal Mach-O slices, ZIP inspection, cancellation and string extraction across read boundaries.

## Limits and interpretation

- **Position-based comparison:** bytes are compared at matching offsets. An insertion can therefore cause later content to appear different even when that content is otherwise unchanged. The byte viewer identifies this comparison model.
- **Empty files:** comparisons involving an empty file are rejected.
- **String collection:** extraction is limited to 2,000 unique strings per file and 4,096 characters per string. Reaching the limit marks that file's string results as incomplete. Extraction is heuristic; it is not a complete Unicode or resource extractor.
- **Table display:** comparison tables display at most 3,000 rows. The byte-difference view is paginated in groups of 100 ranges and retains the indexed ranges for the session.
- **Executable parser bounds:** parsers limit the number of sections, headers, symbols, imports, exports and other structures they retain. The interface reports truncation where applicable. Universal Mach-O binaries list their slices but inspect only the first valid slice in detail.
- **ZIP inventory:** up to 1,000 archive entries are retained for display. Hexcomp reads archive directory metadata; it does not extract archive contents.
- **Filesystem metadata:** timestamp and attribute availability depends on the operating system and filesystem. A field that is not provided by the platform is shown as unavailable.
- **File mutation:** the application checks file metadata before and after analysis, but this is not snapshot isolation. Use stable copies for high-confidence comparisons.
- **Hashes:** a digest match confirms equality with the supplied digest, not that the source of that digest is trustworthy. MD5, SHA-1 and CRC32 are provided for compatibility and identification; they should not be used as modern collision-resistant authenticity checks.
- **Signatures:** a detected file signature or matching extension does not establish that a file is genuine or safe. An extension/signature mismatch is an investigative lead, not a malware verdict.
- **Authenticode:** trust verification is available only on Windows through `WinVerifyTrust` and follows the local Windows trust configuration. Revocation checks are not requested. A certificate table being present does not mean the signature is trusted.
- **Mach-O signatures:** code-signature data is structurally inspected and fingerprinted; Hexcomp does not verify Apple's code-signing trust chain.
- **Not a malware scanner:** Hexcomp does not execute, disassemble or decompile files, scan with antivirus engines, or evaluate YARA rules.

## Repository layout

```text
Hexcomp/
├── hexcomp/
│   ├── __init__.py
│   ├── analyzer.py             # Hashing, binary comparison and format parsers
│   ├── main.py                 # Python package entry point
│   └── ui.py                   # PySide6 desktop interface
├── tests/
│   └── test_analyzer.py        # Analyzer regression tests
├── .gitignore
├── Hexcomp.spec                # PyInstaller one-file build specification
├── README.md
├── build_exe.bat               # Recommended Windows build
├── main.py                     # PyInstaller / auto-py-to-exe entry point
├── open_auto_py_to_exe.bat     # Optional GUI builder launcher
├── requirements.txt            # Runtime dependencies
├── requirements-build.txt      # PyInstaller build dependencies
└── run.bat                     # Windows source launcher
```

## License

Hexcomp is free and open-source software licensed under the **GNU General Public License v3.0 (GPL-3.0)**.

You may use, study, modify, and redistribute the software in accordance with the terms and conditions of the license. Any distributed modified version must retain the applicable copyright notices and be licensed under GPL-3.0.

See the [LICENSE](LICENSE) file for the full license text.