# Network Hound

The Windows package includes a private Python 3.12 runtime, DBHound, sqlmap, XSStrike, subfinder and naabu under tools/network. Nmap uses the official external installer. Third-party licenses stay with their distributions. Sources and hashes are pinned in scripts/network-tools.lock.json. Build with scripts/build_network_tools.py before packaging.

Workspace command: `hound http://127.0.0.1:8080 --authorized`. Additional DBHound arguments are forwarded without a shell. Enable optional activities with `--with-subdomains`, `--with-passive`, `--with-downloads`. UI provides the same switches. All original DBHound modules remain available. DBHound was adapted to preserve a supplied port and scheme and skip terminal initialization for background output. The original user file is unchanged.

Network jobs run asynchronously. Live output is a bounded tail of a complete output.log stored with reports and session.json in the Kestrel user-data network-sessions directory. Stop terminates the process tree on Windows.

The installer supports an offline release ZIP and SHA256SUMS.txt beside KestrelSetup.exe. Otherwise it obtains the latest GitHub release. Its normal package manifest verifies the bundled tools too. No scan is performed by the installer.

Validation: private interpreter runs DBHound help, sqlmap version, XSStrike help; subfinder/naabu versions. Packaged GUI discovers five tools and executes the supplied DBHound headers module against a loopback fixture with six requests. Live output/session selection verified. C# installer self-tests passed. Nmap and broad vulnerability scans were not exercised.

## 0.2.5 launcher

Network Hound now launches independent Windows consoles. DBHound opens its original interactive menu. `hound` in Workspace opens the same menu; `hound URL --authorized [original DBHound options]` forwards arguments in a native console. Native consoles remain independent of Kestrel after launch. No subprocess shell interpolation is used for target arguments. The launcher writes a per-console launch.json; this mode does not capture live output. Original native tool output remains in its own terminal and DBHound saves reports under its session directory.

The network.confirmLaunch, network.keepConsoleOpen, network.showHelp, network.consoleText, network.showUnavailable and network.showDescriptions preferences control new launches and the launcher page.
