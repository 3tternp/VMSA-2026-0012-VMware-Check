# VMSA-2026-0012 VMware Check

Read-only self-check for **VMware Security Advisory VMSA-2026-0012** (Broadcom, 17 December 2026, updated
18 December 2026 as VMSA-2026-0012.1): 13 CVEs in VMware ESX, vCenter, Workstation, Fusion and Remote Console.
Four of them can lead to code execution on the host:

| CVE | Component | CVSS | Products | Needs |
|---|---|---|---|---|
| CVE-2026-149556 | SVGA heap out-of-bounds access (VM escape) | 9.3 | ESX, Workstation, Fusion | Local admin in a VM with 3D graphics |
| CVE-2026-149557 | 9PFS shared folders heap overflow | 9.3 | Workstation, Fusion | Local admin in a VM with 9PFS shared folders (off by default) |
| CVE-2026-149558 | VMXNET3 out-of-bounds write | 9.3 | Workstation, Fusion (not ESX) | Local admin in a VM with a VMXNET3 adapter |
| CVE-2026-149568 | Out-of-bounds write | 8.8 | Workstation, Fusion, Remote Console | User opens a crafted link |

vCenter is affected by CVE-2026-149565 (SMB backup command injection, 8.8), CVE-2026-149566 (authenticated sendmail
command injection, 7.2) and CVE-2026-149567 (unauthenticated SSRF in the API Gateway, 7.2). Broadcom lists **no
workarounds**, reports **no exploitation**, and has published **no indicators of compromise**.

Published by Vairav Technology Security Pvt. Ltd. with advisory **VTS-SA-2026-1220-VMSA202612**.

## What it checks

| Mode | What it reads | Network |
|---|---|---|
| (default) this computer | Workstation / Remote Console (Windows installed programs, Linux `/etc/vmware/config`), Fusion / Remote Console (macOS `Info.plist`), and every `.vmx` in the usual VM folders for 3D graphics, shared folders and VMXNET3 | None |
| `-Target host1,host2` | ESX hosts and vCenter servers: one anonymous `RetrieveServiceContent` SOAP call to `https://<host>/sdk` (the call every vSphere client makes before login) returns product, version and build | HTTPS to the targets only |
| `-InventoryCsv file.csv` | PowerCLI or CMDB export with `Name, Version, Build` (and optional `Product`) | None |
| `-AboutXml file.xml` | Saved `RetrieveServiceContent` answers | None |
| `-LogPath dir/or/file` | Exported syslog, SIEM or vCenter logs (`.gz` too): VMware build banners such as `VMware ESXi 8.0.3 build-24674464`, plus indicators you add with `-IocFile` | None |

It never logs in, changes nothing, and stores no credentials.

### Fixed builds used

| Product / branch | Fixed release | Build |
|---|---|---|
| ESX 9.1.x | ESXi-9.1.2.0-25946735 | 25946735 |
| ESX 9.0.x | ESXi-9.0.2.0200-25953133 | 25953133 |
| ESX 8.0 (and VCF 5.x) | ESXi80U3m-25926933 | 25926933 |
| vCenter 9.1.x | 9.1.2.0100 | 26005978 |
| vCenter 9.0.x | 9.0.2.0400 | 26013648 |
| vCenter 8.0 (and VCF 5.x) | 8.0 U3n (8.0.3.01300) | 26005925 |
| Workstation 26H1, 26H1u1 | 26H2 | 25993741 |
| Fusion 26H1, 26H1u1 | 26H2 | 25993742 |
| Remote Console 13.x | 13.1.2 | 25886003 |

ESX and vCenter older than 8.0 are past End of General Support; Broadcom says to presume they are affected (FAQ
questions 39 and 40), and the script reports them as HIGH. The ESX fixed builds are the same builds as VMSA-2026-0011,
so hosts patched for that advisory are already fixed; **vCenter 8.0 U3m and 9.1.2 from VMSA-2026-0011 still need this
update**. Telco Cloud Platform / Infrastructure: follow Broadcom KB 467817 (not checked by the script).

## Use

```powershell
git clone https://github.com/3tternp/VMSA-2026-0012-VMware-Check.git
cd VMSA-2026-0012-VMware-Check

# 1) Admin PC or jump host (Windows, as Administrator): Workstation, Remote Console, local VMs
powershell -ExecutionPolicy Bypass -File .\VMSA-2026-0012-Check.ps1 -OutDir C:\IR\vmsa

# 2) ESX hosts and vCenter (self-signed certificates are common on management networks)
pwsh ./VMSA-2026-0012-Check.ps1 -Target esx01.corp.local,esx02.corp.local,vcsa.corp.local -SkipCertificateCheck -OutDir ./report

# 3) Offline from PowerCLI
Get-VMHost | Select-Object Name,Version,Build | Export-Csv hosts.csv -NoTypeInformation
pwsh ./VMSA-2026-0012-Check.ps1 -InventoryCsv ./hosts.csv

# 4) Exported logs (syslog / SIEM)
pwsh ./VMSA-2026-0012-Check.ps1 -LogPath ./export/esx-syslog ./export/vpxd.log.gz
```

`-VmPath` points the `.vmx` scan at other folders. `-NoLocal` skips this computer. `-ShowAll` also lists fixed
products and VMs without exposure settings. `-RootPath` and `-Platform` read an offline copy of a disk (used by the tests).

### Results and exit codes

| Level | Meaning |
|---|---|
| CRITICAL | ESX, Workstation or Fusion below the fixed build (VM escape / host code execution) |
| HIGH | vCenter or Remote Console below the fixed build; product older than 8.0 (presume affected); a line matched your `-IocFile` |
| MEDIUM | Version could not be read; target not reachable; VM settings the flaws need, on an unpatched Workstation or Fusion |
| INFO | Fixed build; newer branch; nothing installed |

Exit codes: `0` nothing affected found (not proof that nothing is affected), `2` medium findings, `3` high or critical, `4` error.
With `-OutDir`: `findings.csv`, `products.csv`, `summary.json`.

### 3D graphics on ESX virtual machines

The `.vmx` scan covers Workstation and Fusion. For VMs on ESX (CVE-2026-149556), Broadcom's FAQ gives this read-only
PowerCLI query; patch the hosts that run these VMs first:

```powershell
Get-VM | Where-Object {
    $config = $_.ExtensionData.Config
    ($config.Hardware.Device | Where-Object { $_ -is [VMware.Vim.VirtualMachineVideoCard] -and $_.Enable3DSupport }) -or
    ($config.ExtraConfig | Where-Object { $_.Key -eq "mks.enable3d" -and $_.Value -eq "TRUE" })
} | Select-Object Name, PowerState, VMHost
```

## Indicators of compromise

Broadcom has published none for VMSA-2026-0012, and none of the 13 CVEs is in CISA's Known Exploited Vulnerabilities
catalog (checked 20 December 2026, catalog 2026.12.18). The script therefore ships **no built-in IOCs**. If indicators are
published later, put them in a text file and pass `-IocFile`:

```
# type,value,note    (types: ip, domain, url, sha256, sha1, md5, string; defanged values are accepted)
ip,203.0.113.77,Example from your threat feed
domain,bad.example.net,Example
```

## Limits

- Version checks only: the script does not test for the flaws and cannot see a compromise.
- `-Target` needs HTTPS (443) to each host; the vCenter build is the one reported by the vSphere API (same as the
  Summary tab and the release notes).
- On Linux, Remote Console's version is read with `vmrc --version`; if that fails it is reported as MEDIUM (check Help > About).
- CVE-2026-149557 needs the 9PFS shared-folder mode, which is off by default; the script reports any configured shared
  folders and cannot tell 9PFS from the default mode.
- Tested offline (33 tests) on PowerShell 7.5 on Linux. Windows PowerShell 5.1, the Windows registry path and macOS run
  in the GitHub Actions workflow; run it on one machine first.

## References

- Broadcom VMSA-2026-0012: https://support.broadcom.com/web/ecx/support-content-notification/-/external/content/SecurityAdvisories/0/39937
- Broadcom VMSA-2026-0012 Questions & Answers: https://github.com/vmware/vcf-security-and-compliance-guidelines/tree/main/security-advisories/vmsa-2026-0012
- The Hacker News (18 Dec 2026): https://thehackernews.com/2026/12/four-critical-vmware-flaws-could-enable.html

## Licence

MIT. Provided as is, without warranty. Review the script before running it and follow your change policy.
