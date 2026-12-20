# Changelog

## 1.0.0 (20 December 2026)

- First release for VMware Security Advisory VMSA-2026-0012.1 (Broadcom, 17 December 2026, updated 18 December 2026).
- Fixed builds for ESX 8.0 / 9.0 / 9.1, vCenter 8.0 / 9.0 / 9.1, Workstation 26H2, Fusion 26H2 and Remote Console 13.1.2.
- Modes: this computer (Workstation, Fusion, Remote Console and .vmx exposure settings), `-Target` (anonymous vSphere
  `RetrieveServiceContent`), `-InventoryCsv`, `-AboutXml`, `-LogPath` (build banners and your own `-IocFile`).
- 33 offline tests (`tests/run-tests.ps1`), run on PowerShell 7.5 on Linux. Windows PowerShell 5.1, the Windows registry
  path and macOS are covered by the GitHub Actions workflow but were not run before release.
