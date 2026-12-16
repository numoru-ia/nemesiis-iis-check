# NemesIIS checklist (CVE-2026-142748)

Each step says where it comes from. Write down what you find on each server.

## 1. Inventory (day 1)

- [ ] List every Windows server and workstation running IIS, with its .NET Framework version and
      whether it publishes ASP.NET (Web Forms, MVC or Web API on .NET Framework) to the internet or to
      partners. Include Exchange Server and SharePoint Server: OpenAI reports that the flaw was in
      software they share.
- [ ] Run `Invoke-NemesIISCheck.ps1` on each one and keep `report.md`.

## 2. Patch (day 1)

- [ ] Install the **.NET Framework** update of December 8, 2026 for each OS and framework (KB per
      server in the report and in the Microsoft Security Update Guide). It is separate from the Windows
      cumulative update.
- [ ] **Restart the server.** Microsoft says restarting IIS or recycling application pools is not
      enough (via Tenable).
- [ ] Also install the December Windows cumulative update. It fixes CVE-2026-145705 (IIS2Bleed), which
      Huntress says can leak the ASP.NET machine key. Then install the out-of-band update for
      CVE-2026-105519.
- [ ] **Windows Server 2012 / 2012 R2:** Microsoft lists no update. Take them off the internet (VPN or
      allow-list), rebuild critical services on a supported OS and plan the migration. Huntress reports
      ransomware only on 2012 R2 hosts.
- [ ] While you patch: set `httpRuntime targetFramework` to 4.6.2 or later or, if you cannot,
      `Switch.System.IO.UseLegacyPathHandling=false`. This is Microsoft's 11-Dec guidance, reported by
      Tenable; it does not work for apps on .NET 2.0–3.5. Also use your WAF vendor's rules, which must
      inspect the full URI. Neither replaces the update.

## 3. Hunt (day 2, from December 8)

- [ ] IIS and HTTPERR logs:
  - very long paths;
  - Unicode quote look-alikes or line separators;
  - multi-dot segments;
  - paths to `Windows/WinSxS/.../default.aspx` (Talos, Huntress).
- [ ] Children of `w3wp.exe`: `cmd.exe`, `powershell.exe`, `whoami.exe`, `hostname.exe`, `MSBuild.exe`,
      `certutil.exe` (Talos, Huntress, Field Effect).
- [ ] Web folders: `_vti_<6 hex>.aspx` in `aspnet_client`, `system_web`, `Config` or `App_Start`
      (Huntress). Unexpected `.aspx`, `.ashx` or `.q7x` files, and extensions registered in
      `web.config` (Field Effect).
- [ ] `C:\Windows\Temp` and `C:\ProgramData`: tools and staging files, `DeviceHealth_<id>` folders
      (Huntress, Field Effect).
- [ ] Scheduled tasks: names posing as Microsoft or Edge updates, and MSBuild under
      `\Microsoft\Windows\DeviceHealth\`. Tasks may delete themselves, so check creation and deletion
      events (Field Effect).
- [ ] If auditing was on: Security event 4663 for `w3wp.exe` reading `default.aspx` under WinSxS
      (Huntress, Field Effect).

## 4. Contain and clean (day 3)

- [ ] Any server with signs of code execution:
  - isolate it and preserve evidence;
  - rebuild it from a known-good image;
  - don't clean it in place (Huntress, Field Effect).
- [ ] **Rotate the ASP.NET machine keys** (including auto-generated ones) and the secrets in
      `web.config` of every server exposed before the patch, including those restored from backup.
      The update does not invalidate stolen keys (Huntress, Blackpoint via Tenable). Invalidate
      sessions.
- [ ] Verify the patch state from the inside, not by probing the site: Field Effect saw attackers
      disable the exploit path so a compromised server looks patched.

## 5. After

- [ ] An emergency patch lane (24–72 h) for anything in the CISA KEV catalog that touches internet-facing
      systems.
- [ ] A living inventory of .NET Framework applications and a migration plan for the critical ones to
      ASP.NET Core on .NET 8 or later.
