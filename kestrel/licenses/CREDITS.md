# Third-party projects used by Kestrel

Kestrel credits the following projects and their authors/contributors. Backend
output remains best-effort. Project names identify upstream software; they do
not imply endorsement of Kestrel. License texts, copyright notices and bundled
dependency notices remain applicable to their respective components.

| Project and authors | Use | Upstream license / notices |
| --- | --- | --- |
| [Python / Python Software Foundation](https://www.python.org/) | Application runtime | PSF License and included third-party notices; runtime LICENSE.txt |
| [Qt, PySide6 and Shiboken / The Qt Company and contributors](https://www.qt.io/qt-for-python) | Desktop GUI, images, SVG, multimedia | LGPL/GPL/commercial options vary by module; retain the license texts supplied by the actual distribution |
| [Pillow / Alex Clark and contributors; original PIL by Fredrik Lundh](https://github.com/python-pillow/Pillow) | Image inspection and metadata | MIT-CMU and included codec notices |
| [js-beautify / Einar Lielmanis, Liam Newman and contributors](https://github.com/beautifier/js-beautify) | JavaScript/TypeScript presentation formatting | MIT; js-beautify-LICENSE.txt |
| [pefile / Ero Carrera and contributors](https://github.com/erocarrera/pefile) | PE headers and resources | MIT |
| [Capstone / Nguyen Anh Quynh and contributors](https://github.com/capstone-engine/capstone) | Native instruction decoding | BSD-style LICENSE.TXT and included notices |
| [Detect It Easy / horsicq and contributors](https://github.com/horsicq/Detect-It-Easy) | Optional compiler, packer and protector signatures | MIT; Detect-It-Easy-LICENSE.txt; upstream binary dependencies retain separate notices |
| [unluac / tehtmi, with portions by Thomas Klaeger](https://sourceforge.net/projects/unluac/) | Optional Lua source recovery | MIT; unluac-LICENSE.txt |
| [Ghidra / National Security Agency and contributors](https://github.com/NationalSecurityAgency/ghidra) | Optional external native decompiler and control-flow analysis | Apache-2.0; Ghidra-LICENSE.txt; the downloaded distribution also includes separate licenses and GPL components |
| [CFR / Lee Benfield and contributors](https://github.com/leibnitz27/cfr) | Optional external JVM decompiler | MIT; CFR-LICENSE.txt |
| [ILSpy / AlphaSierraPapa, the ILSpy team and contributors](https://github.com/icsharpcode/ILSpy) | Optional external .NET C# / CIL decompiler | MIT; ILSpy-LICENSE.txt |
| [pycdc / zrax and contributors](https://github.com/zrax/pycdc) | Optional external Python decompiler | GPL-3.0; pycdc-LICENSE.txt; binary is not bundled in this release |
| [Model Context Protocol Python SDK / Anthropic and contributors](https://github.com/modelcontextprotocol/python-sdk) | Optional agent MCP server | MIT; installed distribution notices |
| [PyInstaller / PyInstaller development team](https://github.com/pyinstaller/pyinstaller) | Release bundling and optional edited-Python EXE builds | GPL with the bootloader distribution exception; installed distribution COPYING.txt |
| [Microsoft .NET / .NET Foundation and contributors](https://github.com/dotnet/runtime) | Installer runtime and GUI | MIT and runtime THIRD-PARTY-NOTICES.TXT |

Python runtime dependencies include libraries used by the MCP SDK and the
packaging runtime. A release's `third_party_licenses` directory records installed
distribution names, versions, metadata and available license/notice files.
Optional Ghidra, CFR, ILSpy and pycdc are invoked as separate static-analysis
tools; they are not implementations written by Kestrel.

Qt libraries are dynamically loaded from the shared runtime. The upstream source
and build instructions are available from https://code.qt.io/ and
https://code.qt.io/pyside/pyside-setup.git/ . Refer to the exact module and version
notices in the distribution. Kestrel does not prohibit replacing those libraries
with compatible builds or debugging such replacements.

Kestrel's own code is licensed under Apache License 2.0, Copyright 2026 Nexaridev.
The full terms are in the root LICENSE; attribution is in NOTICE. Third-party
components retain their separate terms listed above.

Node.js, Next.js, Electron ASAR and ECMA-426 source maps are input formats/frameworks inspected by Kestrel. Their format documentation is credited to the Node.js project, Vercel/Next.js contributors, Electron contributors and Ecma TC39. Kestrel does not bundle the Node.js/Next.js runtimes or claim their implementations as its own.

JADX (https://github.com/skylot/jadx), Apache License 2.0, is an optional external tool for Android Java recovery and Smali disassembly. Its distribution includes the Android smali project.

Network Hound includes separately licensed Python (PSF License), sqlmap (GPLv2), XSStrike (GPLv3), subfinder and naabu (MIT). Original licenses and Python dependency metadata are retained in tools/network. DBHound is supplied by the Kestrel project owner and adapted for a bundled Python runtime. Nmap is not redistributed and uses its official installer.
