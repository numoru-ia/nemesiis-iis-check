# nemesiis-iis-check

A **read-only** PowerShell check for **CVE-2026-142748 ("NemesIIS")**: a pre-authentication remote code
execution flaw in **Microsoft IIS with ASP.NET on .NET Framework**, fixed by Microsoft on
**December 8, 2026** and exploited in the wild since December 9.

- Microsoft rates it **Critical, CVSS 9.8**, marks it **Exploited: Yes** and says
  *".NET 5+ and .NET Core are not impacted"*
  ([Security Update Guide](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-142748)).
- CISA added it to the Known Exploited Vulnerabilities catalog on 2026-12-09, with a federal due date
  of 2026-12-12 ([KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog)).

On each Windows server with IIS, the script:

1. **Takes an inventory:** OS build, .NET Framework 4.x release, IIS sites and application pools.
2. **Checks the patch:** looks for the December .NET Framework update Microsoft lists for that OS and
   framework (`data/advisory.json`). It flags Windows Server 2012 / 2012 R2, which are not in Microsoft's
   update table and get no fix.
3. **Reviews web.config files:** missing or old `httpRuntime targetFramework` (legacy path handling),
   `UseLegacyPathHandling=true`, unusual extensions mapped to the page handler (such as `.q7x`) and
   explicit `machineKey` values to rotate.
4. **Looks for public indicators:** keyed web shells, files and folders dropped in `C:\Windows\Temp` and
   `C:\ProgramData`, scheduled task names, suspicious child processes of `w3wp.exe` and request shapes in
   IIS and HTTPERR logs. These come from Huntress, Field Effect and Talos.
5. **Writes a report:** `findings.csv` and `report.md`. It exits with `2` if there is anything of high
   severity.

It **changes nothing**: no updates, no deletions, no configuration. It never sends data anywhere.

Article (Spanish, English, Portuguese): <https://numoru.com/en/contributions/nemesiis-iis-que-revisar>

## Quick start

In an elevated PowerShell (Windows PowerShell 5.1 or PowerShell 7) on the server:

```powershell
git clone https://github.com/numoru-ia/nemesiis-iis-check
cd nemesiis-iis-check
.\Invoke-NemesIISCheck.ps1 -OutDir C:\nemesiis-report            # since 2026-12-08, last 14 days of logs
.\Invoke-NemesIISCheck.ps1 -OutDir C:\nemesiis-report -LogDays 30 -Since 2026-12-01
```

| Exit code | Meaning |
|---|---|
| `0` | No high-severity findings |
| `2` | At least one high-severity finding: missing update, unpatched OS or an indicator |
| `1` | The check itself failed |

## How to read the report

- **`patch` high:** install the .NET Framework update for that OS and framework (the KB is in the
  finding) and **restart the server**. Microsoft says restarting IIS or recycling app pools is not
  enough. The .NET update installs separately from the Windows cumulative update.
- **`file`, `task` or `process` high:** treat the server as possibly compromised.
  - Isolate it and preserve evidence before touching anything.
  - Follow `CHECKLIST.md`.
  - Huntress and Field Effect recommend rebuilding from a known-good image when an intrusion is
    confirmed.
- **`log` medium:** these requests are worth a look. They are not proof of an attack. Status codes do not
  separate success from failure: Huntress saw successful exploitation with both 200 and 500.
- **A clean report is not a clean server.** Attackers fake timestamps, hide files and, per Field Effect,
  even disable the exploit path so a compromised server looks patched. Check the patch state, not how
  the server answers to a probe.

## Limits

- **KB detection:** it uses `Get-HotFix`. If an update is installed but not listed there, the finding
  tells you to confirm in Windows Update or the Microsoft Update Catalog.
- **Server builds only:** the patch table in `data/advisory.json` covers Windows Server 2016, 2019,
  2022 and 2025, copied from Microsoft's affected-product table on 2026-12-16. Other builds get a medium
  finding that sends you to the Security Update Guide.
- **Indicators expire:** they are public indicators as of 2026-12-16 and attackers change them. The log
  checks are hunting heuristics: they do not reproduce or test the exploit.
- **No machine-key verdict:** it cannot tell whether a machine key was stolen. Rotate the key on any server
  that was exposed before the patch. The update does not invalidate stolen keys.
- **Related IIS flaws are not checked:** CVE-2026-145705 ("IIS2Bleed", HTTP.sys) and CVE-2026-105519
  (out-of-band, December 10).

## Development

```powershell
Install-Module Pester -MinimumVersion 5.5.0 -Scope CurrentUser
Invoke-Pester -Path tests -Output Detailed
```

The checks live in `src/NemesIISCheck.psm1`. The pure functions are tested on Linux and Windows, under
PowerShell 7 and Windows PowerShell 5.1. CI also runs the script read-only on a Windows runner. Test
fixtures are fictitious.

## Sources

- Microsoft, Security Update Guide, CVE-2026-142748:
  <https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-142748>
- CISA, Known Exploited Vulnerabilities Catalog: <https://www.cisa.gov/known-exploited-vulnerabilities-catalog>
- Searchlight Cyber, advisory <https://www.slcyber.io/research/nemesiis> and writeup
  <https://www.slcyber.io/research/nemesiis-writeup>
- Huntress: <https://www.huntress.com/blog/nemesiis-exploitation-iis-aspnet>
- Field Effect: <https://fieldeffect.com/blog/mass-exploitation-nemesiis-cve-2026-142748>
- Cisco Talos: <https://blog.talosintelligence.com/cve-2026-142748-nemesiis-exploitation/>
- Tenable FAQ: <https://www.tenable.com/blog/cve-2026-142748-nemesiis-faq-remote-code-execution-in-microsoft-iis-asp-net-framework>

## License

Apache 2.0. See `LICENSE` and `NOTICE`.
