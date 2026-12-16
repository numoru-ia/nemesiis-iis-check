# NemesIISCheck: read-only checks for CVE-2026-142748 ("NemesIIS") on Windows servers running IIS with
# ASP.NET (.NET Framework). Nothing in this module changes the system: it reads the registry, files,
# scheduled tasks, processes and logs, and returns findings.
#
# The pure functions (Test-*, Get-*Finding*, Resolve-*) take text or objects and are unit-tested on any
# OS. The collectors (Get-Host*) only run on Windows.

Set-StrictMode -Version Latest

$script:Sources = @{
    Msrc      = 'https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-142748'
    Huntress  = 'https://www.huntress.com/blog/nemesiis-exploitation-iis-aspnet'
    Talos     = 'https://blog.talosintelligence.com/cve-2026-142748-nemesiis-exploitation/'
    FieldEff  = 'https://fieldeffect.com/blog/mass-exploitation-nemesiis-cve-2026-142748'
    Tenable   = 'https://www.tenable.com/blog/cve-2026-142748-nemesiis-faq-remote-code-execution-in-microsoft-iis-asp-net-framework'
}

function New-Finding {
    param(
        [Parameter(Mandatory)][ValidateSet('patch', 'config', 'file', 'task', 'process', 'log', 'inventory')][string]$Category,
        [Parameter(Mandatory)][ValidateSet('high', 'medium', 'info')][string]$Severity,
        [Parameter(Mandatory)][string]$Item,
        [Parameter(Mandatory)][string]$Detail,
        [string]$Source = ''
    )
    [pscustomobject]@{ Category = $Category; Severity = $Severity; Item = $Item; Detail = $Detail; Source = $Source }
}

# --- .NET Framework version -------------------------------------------------------------------------

function Resolve-FrameworkVersion {
    # Maps the 'Release' DWORD of HKLM\SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full to a version.
    param([Parameter(Mandatory)][int]$Release)
    if ($Release -ge 533320) { return '4.8.1' }
    if ($Release -ge 528040) { return '4.8' }
    if ($Release -ge 461808) { return '4.7.2' }
    if ($Release -ge 461308) { return '4.7.1' }
    if ($Release -ge 460798) { return '4.7' }
    if ($Release -ge 394802) { return '4.6.2' }
    return 'older than 4.6.2'
}

# --- Patch status -----------------------------------------------------------------------------------

function Get-PatchFinding {
    # Decides the patch status from the OS build, the .NET 4.x Release value and the installed KB list,
    # using data/advisory.json (Microsoft's affected-product table).
    param(
        [Parameter(Mandatory)][int]$OsBuild,
        [Parameter(Mandatory)][int]$Release,
        [string[]]$InstalledKbs = @(),
        [Parameter(Mandatory)]$Advisory
    )
    $unpatched = $Advisory.unpatched | Where-Object { $_.build -eq $OsBuild }
    if ($unpatched) {
        return New-Finding -Category patch -Severity high -Item $unpatched.name `
            -Detail 'Not in Microsoft''s update table for CVE-2026-142748: there is no fix. Take it off the internet or put it behind a VPN, and plan the migration.' `
            -Source $script:Sources.Msrc
    }
    $server = $Advisory.servers | Where-Object { $_.build -eq $OsBuild }
    if (-not $server) {
        return New-Finding -Category patch -Severity medium -Item "OS build $OsBuild" `
            -Detail 'Build not in this tool''s server table. Look it up in the Microsoft Security Update Guide.' `
            -Source $script:Sources.Msrc
    }
    $row = $server.updates | Where-Object { $Release -ge $_.min -and $Release -le $_.max } | Select-Object -First 1
    $fw = Resolve-FrameworkVersion -Release $Release
    if (-not $row) {
        return New-Finding -Category patch -Severity medium -Item "$($server.name), .NET $fw" `
            -Detail 'This .NET Framework version has no row for this OS in the table. Confirm the right update in the Security Update Guide.' `
            -Source $script:Sources.Msrc
    }
    $kbs = @($InstalledKbs | ForEach-Object { $_.ToUpperInvariant() })
    if ($kbs -contains $row.kb.ToUpperInvariant()) {
        return New-Finding -Category patch -Severity info -Item "$($server.name), .NET $fw" `
            -Detail "$($row.kb) is installed. Make sure the server was restarted afterwards: restarting IIS or recycling app pools is not enough." `
            -Source $script:Sources.Msrc
    }
    New-Finding -Category patch -Severity high -Item "$($server.name), .NET $fw" `
        -Detail "$($row.kb) was not found in the installed updates. The .NET Framework update installs separately from the Windows cumulative update. Confirm in Windows Update or the Microsoft Update Catalog." `
        -Source $script:Sources.Msrc
}

# --- web.config -------------------------------------------------------------------------------------

function Get-WebConfigFinding {
    # Reads one web.config (as text) and returns findings. Path is only used in messages.
    param([Parameter(Mandatory)][AllowEmptyString()][string]$Text, [Parameter(Mandatory)][string]$Path)
    $out = @()
    try { [xml]$xml = $Text } catch {
        return , (New-Finding -Category config -Severity medium -Item $Path -Detail 'web.config does not parse as XML; review it by hand.')
    }
    $sw = $xml.SelectSingleNode('/configuration/system.web')
    if ($sw) {
        $rt = $sw.SelectSingleNode('httpRuntime')
        $target = if ($rt) { $rt.GetAttribute('targetFramework') } else { '' }
        if ([string]::IsNullOrWhiteSpace($target)) {
            $out += New-Finding -Category config -Severity medium -Item $Path `
                -Detail 'No httpRuntime targetFramework: the application may use legacy path handling. Microsoft''s 11-Dec guidance is to target 4.6.2 or later (reported by Tenable; Bitdefender found the switch alone had no effect without a declared target).' `
                -Source $script:Sources.Tenable
        } else {
            $v = $null
            if ([version]::TryParse(($target -replace '[^0-9.]', ''), [ref]$v) -and $v -lt [version]'4.6.2') {
                $out += New-Finding -Category config -Severity medium -Item $Path `
                    -Detail "httpRuntime targetFramework=$target (below 4.6.2): legacy path handling is on by default." `
                    -Source $script:Sources.Tenable
            }
        }
        $mk = $sw.SelectSingleNode('machineKey')
        if ($mk -and ($mk.GetAttribute('validationKey') -or $mk.GetAttribute('decryptionKey'))) {
            $out += New-Finding -Category config -Severity info -Item $Path `
                -Detail 'Explicit machineKey: if this server was exposed before the patch, rotate it. The update does not invalidate stolen keys.' `
                -Source $script:Sources.Huntress
        }
        foreach ($bp in @($sw.SelectNodes('compilation/buildProviders/add'))) {
            $ext = $bp.GetAttribute('extension')
            if ($ext -and $ext -notmatch '^\.(aspx|ascx|ashx|asmx|master|svc|xamlx|cshtml|vbhtml|resx|resources|wsdl|xsd|map|edmx|js|cs|vb)$') {
                $out += New-Finding -Category config -Severity high -Item $Path `
                    -Detail "Build provider for unusual extension '$ext'. Field Effect saw web shells with a .q7x extension registered in web.config to run as ASP.NET pages." `
                    -Source $script:Sources.FieldEff
            }
        }
    }
    foreach ($add in @($xml.SelectNodes('//handlers/add | //httpHandlers/add'))) {
        $p = $add.GetAttribute('path')
        if ($p -match '\.q7x' -or ($p -match '^\*\.[a-z0-9]{2,5}$' -and $p -notmatch '\.(aspx|ascx|ashx|asmx|axd|svc|xamlx|cshtml|vbhtml|html?|php|cgi|rem|soap)$')) {
            $out += New-Finding -Category config -Severity high -Item $Path `
                -Detail "Handler mapped to '$p'. Check that your team added it; unusual extensions mapped to the page handler are a web-shell trick." `
                -Source $script:Sources.FieldEff
        }
    }
    if ($Text -match 'Switch\.System\.IO\.UseLegacyPathHandling\s*=\s*true') {
        $out += New-Finding -Category config -Severity medium -Item $Path `
            -Detail 'Switch.System.IO.UseLegacyPathHandling=true is set explicitly.' -Source $script:Sources.Tenable
    }
    $out
}

# --- Files ------------------------------------------------------------------------------------------

$script:WebShellFolders = 'aspnet_client', 'system_web', 'Config', 'App_Start'

function Test-WebFile {
    # A file under a web root. Returns a finding or nothing.
    param([Parameter(Mandatory)][string]$RelativePath, [Parameter(Mandatory)][datetime]$LastWrite, [Parameter(Mandatory)][datetime]$Since)
    $name = Split-Path -Leaf $RelativePath
    if ($name -match '^_vti_[0-9a-f]{6}\.aspx$') {
        return New-Finding -Category file -Severity high -Item $RelativePath -Detail 'Name matches the keyed web shells Huntress reports (_vti_<6 hex>.aspx).' -Source $script:Sources.Huntress
    }
    if ($name -match '\.q7x$') {
        return New-Finding -Category file -Severity high -Item $RelativePath -Detail '.q7x file: Field Effect reports web shells with this extension.' -Source $script:Sources.FieldEff
    }
    $parts = $RelativePath -split '[\\/]'
    $inWatched = @($parts | Where-Object { $script:WebShellFolders -contains $_ }).Count -gt 0
    if ($name -match '\.(aspx|ashx|asmx|ascx)$' -and $inWatched -and $LastWrite -ge $Since) {
        return New-Finding -Category file -Severity high -Item $RelativePath `
            -Detail "Page written on $($LastWrite.ToString('yyyy-MM-dd HH:mm')) in a folder where Huntress found web shells. Timestamps can be faked: also look at older files there." `
            -Source $script:Sources.Huntress
    }
    if ($name -match '\.(aspx|ashx)$' -and $LastWrite -ge $Since) {
        return New-Finding -Category file -Severity medium -Item $RelativePath -Detail "Page changed on $($LastWrite.ToString('yyyy-MM-dd HH:mm')), after the patch date. Confirm it was a deployment." -Source $script:Sources.Huntress
    }
}

function Test-DropFile {
    # A file under C:\Windows\Temp or C:\ProgramData. Returns a finding or nothing.
    param([Parameter(Mandatory)][string]$FullPath, [Parameter(Mandatory)][datetime]$LastWrite, [Parameter(Mandatory)][datetime]$Since)
    if ($LastWrite -lt $Since) { return }
    $name = Split-Path -Leaf $FullPath
    $known = '^(o_[A-Za-z0-9]{6}\.txt|gp\.exe|b\.dat|svc\.exe|p\.ps1|s\.b64|winsvc\.exe|svchost\.exe(_\d+)?(\.b64)?|KB\d+\.tmp)$'
    if ($name -match $known) {
        return New-Finding -Category file -Severity high -Item $FullPath -Detail 'File name reported by Huntress or Field Effect in NemesIIS intrusions.' -Source $script:Sources.Huntress
    }
    if ($FullPath -match '\\ProgramData\\(DeviceHealth_[^\\]+|netsvc)(\\|$)') {
        return New-Finding -Category file -Severity high -Item $FullPath -Detail 'Folder name reported in NemesIIS intrusions (DeviceHealth_<id> before ransomware, netsvc miner).' -Source $script:Sources.Huntress
    }
    if ($name -match '\.(b64|bin)$') {
        return New-Finding -Category file -Severity medium -Item $FullPath -Detail 'Encoded or binary blob written after the patch date.' -Source $script:Sources.FieldEff
    }
}

# --- Scheduled tasks --------------------------------------------------------------------------------

function Test-TaskInfo {
    param([Parameter(Mandatory)][string]$TaskPath, [Parameter(Mandatory)][string]$TaskName, [string]$Execute = '', [string]$Arguments = '')
    $full = "$TaskPath$TaskName"
    if ($TaskName -match '^(MicrosoftEdgeUpdateTask[0-9a-fA-F]{4}|WinComponent|WinUpdate|WinWatchdog|npp_\d+|UpdateIntegrity)$') {
        return New-Finding -Category task -Severity high -Item $full -Detail "Task name reported in NemesIIS intrusions. Action: $Execute $Arguments" -Source $script:Sources.FieldEff
    }
    if ($TaskPath -like '\Microsoft\Windows\DeviceHealth\*' -and $Execute -match 'msbuild') {
        return New-Finding -Category task -Severity high -Item $full -Detail 'MSBuild under \Microsoft\Windows\DeviceHealth\: reported before ransomware in NemesIIS intrusions.' -Source $script:Sources.FieldEff
    }
    if ($Execute -match '(?i)\\ProgramData\\Microsoft\\Windows Defender\\Platform\\') { return }
    if ("$Execute $Arguments" -match '\\(Windows\\Temp|ProgramData)\\' -and $Execute -match '(msbuild|certutil|powershell|pwsh|cmd|rundll32|\.exe)') {
        return New-Finding -Category task -Severity medium -Item $full -Detail "Runs something from Temp or ProgramData: $Execute $Arguments" -Source $script:Sources.FieldEff
    }
}

# --- Processes --------------------------------------------------------------------------------------

function Test-W3wpChild {
    param([Parameter(Mandatory)][string]$Name, [string]$CommandLine = '')
    switch -Regex ($Name) {
        '^(cmd|powershell|pwsh|whoami|hostname|certutil|msbuild|rundll32)\.exe$' {
            return New-Finding -Category process -Severity high -Item $Name -Detail "Running now as a child of w3wp.exe: $CommandLine" -Source $script:Sources.Talos
        }
        '^vbc\.exe$' {
            return New-Finding -Category process -Severity info -Item $Name -Detail 'vbc.exe under w3wp.exe is normal page compilation, but Huntress saw it in exploitation. Correlate with the logs.' -Source $script:Sources.Huntress
        }
    }
}

# --- Logs -------------------------------------------------------------------------------------------

function Test-RequestPath {
    # Hunting heuristics for IIS / HTTPERR request paths, taken from Talos and Huntress. They point at
    # requests worth a look, not at proof of compromise. Returns the reasons that matched.
    param([Parameter(Mandatory)][AllowEmptyString()][string]$Path)
    $why = @()
    if ($Path.Length -ge 250) { $why += "long path ($($Path.Length) chars)" }
    if ($Path -match '(?i)%E2%80%9[89CD]|%EF%BC%82|[\u2018\u2019\u201C\u201D\uFF02]') { $why += 'Unicode quote look-alike' }
    if ($Path -match '(?i)%E2%80%A[89]|[\u2028\u2029]') { $why += 'Unicode line separator' }
    if ($Path -match '(^|[/\\])\.{3,}([/\\]|$)') { $why += 'multi-dot segment' }
    if ($Path -match '(?i)winsxs') { $why += 'WinSxS in path' }
    if ($Path -match '\((S|X)\([^)]{40,}\)\)') { $why += 'long cookieless token' }
    $why
}

function Get-W3cLogFinding {
    # Parses W3C log lines (IIS or HTTPERR) and returns findings for matching requests.
    param([Parameter(Mandatory)][AllowEmptyCollection()][string[]]$Lines, [Parameter(Mandatory)][string]$LogName, [int]$Max = 200)
    $fields = @(); $out = @()
    foreach ($line in $Lines) {
        if ($line -like '#Fields:*') { $fields = ($line.Substring(8).Trim()) -split ' '; continue }
        if ($line.StartsWith('#') -or -not $line.Trim()) { continue }
        $vals = $line -split ' '
        $get = { param($n) $i = [array]::IndexOf($fields, $n); if ($i -ge 0 -and $i -lt $vals.Count) { $vals[$i] } else { '' } }
        $stem = & $get 'cs-uri-stem'; if (-not $stem) { $stem = & $get 'cs-uri' }
        $query = & $get 'cs-uri-query'
        $target = if ($query -and $query -ne '-') { "${stem}?${query}" } else { $stem }
        $why = @(Test-RequestPath -Path $target)
        if ($why.Count -gt 0) {
            $when = "$(& $get 'date') $(& $get 'time')"
            $status = & $get 'sc-status'
            $out += New-Finding -Category log -Severity medium -Item "$LogName $when" `
                -Detail ("{0}; status {1}; client {2}. Status codes do not tell success from failure (Huntress saw both 200 and 500)." -f ($why -join ', '), $status, (& $get 'c-ip')) `
                -Source $script:Sources.Huntress
            if ($out.Count -ge $Max) { break }
        }
    }
    $out
}

# --- Report -----------------------------------------------------------------------------------------

function ConvertTo-MarkdownReport {
    param([Parameter(Mandatory)][AllowEmptyCollection()][object[]]$Findings, [Parameter(Mandatory)][string]$HostName, [Parameter(Mandatory)][datetime]$Since)
    $order = @{ high = 0; medium = 1; info = 2 }
    $sorted = @($Findings | Sort-Object { $order[$_.Severity] }, Category)
    $n = @{ high = @($sorted | Where-Object Severity -eq 'high').Count; medium = @($sorted | Where-Object Severity -eq 'medium').Count }
    $md = @("# NemesIIS check: $HostName", '',
        "Generated $((Get-Date).ToString('yyyy-MM-dd HH:mm')) · looking at changes since $($Since.ToString('yyyy-MM-dd')) · read-only, nothing was changed.", '',
        "**$($n.high) high, $($n.medium) medium.** A clean report is not proof of a clean server: attackers can hide files and fake timestamps.", '',
        '| Severity | Category | Item | Detail |', '|---|---|---|---|')
    foreach ($f in $sorted) {
        $md += '| {0} | {1} | {2} | {3} |' -f $f.Severity, $f.Category, ($f.Item -replace '\|', '\|'), ($f.Detail -replace '\|', '\|')
    }
    $md -join "`n"
}

# --- Collectors (Windows only) ----------------------------------------------------------------------

function Get-HostFinding {
    param([datetime]$Since = '2026-12-08', [int]$LogDays = 14, [switch]$SkipLogs, [string]$AdvisoryPath)
    if ($PSVersionTable.PSEdition -eq 'Core' -and -not $IsWindows) { throw 'The collectors only run on Windows.' }
    $adv = Get-Content -Raw -Path $AdvisoryPath | ConvertFrom-Json
    $f = @()

    $os = Get-CimInstance Win32_OperatingSystem
    $ndp = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full' -ErrorAction SilentlyContinue
    $release = if ($ndp) { [int]$ndp.Release } else { 0 }
    $kbs = @(Get-HotFix -ErrorAction SilentlyContinue | ForEach-Object HotFixID)
    $f += New-Finding -Category inventory -Severity info -Item $os.Caption -Detail "Build $($os.BuildNumber); .NET 4.x release $release ($(Resolve-FrameworkVersion -Release $release)); $($kbs.Count) updates listed by Get-HotFix."
    $f += Get-PatchFinding -OsBuild ([int]$os.BuildNumber) -Release $release -InstalledKbs $kbs -Advisory $adv

    $roots = @()
    if (Get-Module -ListAvailable -Name WebAdministration) {
        Import-Module WebAdministration -ErrorAction SilentlyContinue
        foreach ($s in @(Get-Website)) {
            $p = [Environment]::ExpandEnvironmentVariables($s.physicalPath)
            $roots += $p
            $f += New-Finding -Category inventory -Severity info -Item "site $($s.name)" -Detail "state $($s.state); path $p; app pool $($s.applicationPool)"
        }
        foreach ($a in @(Get-ChildItem IIS:\AppPools -ErrorAction SilentlyContinue)) {
            $f += New-Finding -Category inventory -Severity info -Item "app pool $($a.Name)" -Detail "runtime '$($a.managedRuntimeVersion)', identity $($a.processModel.identityType)"
        }
    } else {
        $roots += "$env:SystemDrive\inetpub\wwwroot"
        $f += New-Finding -Category inventory -Severity info -Item 'IIS' -Detail 'WebAdministration module not found; scanning only the default web root.'
    }

    foreach ($root in ($roots | Where-Object { $_ -and (Test-Path $_) } | Sort-Object -Unique)) {
        foreach ($file in Get-ChildItem -Path $root -Recurse -File -Force -ErrorAction SilentlyContinue) {
            $rel = $file.FullName.Substring($root.Length).TrimStart('\')
            if ($file.Name -ieq 'web.config') {
                $f += Get-WebConfigFinding -Text (Get-Content -Raw -LiteralPath $file.FullName) -Path $file.FullName
            }
            $r = Test-WebFile -RelativePath "$root\$rel" -LastWrite $file.LastWriteTime -Since $Since
            if ($r) { $f += $r }
        }
    }

    foreach ($dir in "$env:SystemRoot\Temp", $env:ProgramData) {
        foreach ($item in Get-ChildItem -Path $dir -Force -ErrorAction SilentlyContinue) {
            $r = Test-DropFile -FullPath $item.FullName -LastWrite $item.LastWriteTime -Since $Since
            if ($r) { $f += $r }
        }
    }

    foreach ($t in @(Get-ScheduledTask -ErrorAction SilentlyContinue)) {
        $act = @($t.Actions)[0]
        $exe = if ($act -and $act.PSObject.Properties['Execute']) { [string]$act.Execute } else { '' }
        $arg = if ($act -and $act.PSObject.Properties['Arguments']) { [string]$act.Arguments } else { '' }
        $r = Test-TaskInfo -TaskPath $t.TaskPath -TaskName $t.TaskName -Execute $exe -Arguments $arg
        if ($r) { $f += $r }
    }

    $w3wp = @(Get-CimInstance Win32_Process -Filter "Name='w3wp.exe'" | ForEach-Object ProcessId)
    if ($w3wp.Count) {
        foreach ($p in @(Get-CimInstance Win32_Process | Where-Object { $w3wp -contains $_.ParentProcessId })) {
            $r = Test-W3wpChild -Name $p.Name -CommandLine ([string]$p.CommandLine)
            if ($r) { $f += $r }
        }
    }

    if (-not $SkipLogs) {
        $cut = (Get-Date).AddDays(-$LogDays)
        $logs = @(Get-ChildItem "$env:SystemDrive\inetpub\logs\LogFiles\W3SVC*\*.log" -ErrorAction SilentlyContinue) +
                @(Get-ChildItem "$env:SystemRoot\System32\LogFiles\HTTPERR\*.log" -ErrorAction SilentlyContinue)
        foreach ($log in ($logs | Where-Object LastWriteTime -ge $cut)) {
            $f += Get-W3cLogFinding -Lines (Get-Content -LiteralPath $log.FullName -ErrorAction SilentlyContinue) -LogName $log.Name
        }
    }
    $f
}

Export-ModuleMember -Function Resolve-FrameworkVersion, Get-PatchFinding, Get-WebConfigFinding, Test-WebFile, Test-DropFile,
    Test-TaskInfo, Test-W3wpChild, Test-RequestPath, Get-W3cLogFinding, ConvertTo-MarkdownReport, Get-HostFinding, New-Finding
