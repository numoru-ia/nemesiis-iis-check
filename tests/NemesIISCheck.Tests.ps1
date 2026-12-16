BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '../src/NemesIISCheck.psm1') -Force
    $adv = Get-Content -Raw (Join-Path $PSScriptRoot '../data/advisory.json') | ConvertFrom-Json
    $since = [datetime]'2026-12-08'
    $fx = Join-Path $PSScriptRoot 'fixtures'
}

Describe 'Resolve-FrameworkVersion' {
    It 'maps release values' {
        Resolve-FrameworkVersion -Release 533320 | Should -Be '4.8.1'
        Resolve-FrameworkVersion -Release 528449 | Should -Be '4.8'
        Resolve-FrameworkVersion -Release 461814 | Should -Be '4.7.2'
        Resolve-FrameworkVersion -Release 394802 | Should -Be '4.6.2'
        Resolve-FrameworkVersion -Release 393295 | Should -Be 'older than 4.6.2'
    }
}

Describe 'Get-PatchFinding' {
    It 'flags Windows Server 2012 R2 as having no update' {
        $f = Get-PatchFinding -OsBuild 9600 -Release 528049 -Advisory $adv
        $f.Severity | Should -Be 'high'
        $f.Detail | Should -Match 'no fix'
    }
    It 'flags a missing KB on Server 2022 with 4.8.1' {
        $f = Get-PatchFinding -OsBuild 20348 -Release 533320 -InstalledKbs @('KB5000001') -Advisory $adv
        $f.Severity | Should -Be 'high'
        $f.Detail | Should -Match 'KB5137284'
    }
    It 'accepts the right KB on Server 2019 with 4.8' {
        $f = Get-PatchFinding -OsBuild 17763 -Release 528049 -InstalledKbs @('kb5137289') -Advisory $adv
        $f.Severity | Should -Be 'info'
    }
    It 'picks the 4.6.2-4.7.2 row on Server 2016' {
        $f = Get-PatchFinding -OsBuild 14393 -Release 461814 -InstalledKbs @() -Advisory $adv
        $f.Detail | Should -Match 'KB5134786'
    }
    It 'is medium for an unknown build' {
        (Get-PatchFinding -OsBuild 12345 -Release 528049 -Advisory $adv).Severity | Should -Be 'medium'
    }
}

Describe 'Get-WebConfigFinding' {
    It 'finds the risky settings in the legacy fixture' {
        $f = @(Get-WebConfigFinding -Text (Get-Content -Raw "$fx/web.legacy.config") -Path 'web.legacy.config')
        @($f | Where-Object Detail -match 'No httpRuntime targetFramework').Count | Should -Be 1
        @($f | Where-Object Detail -match "unusual extension '.q7x'").Count | Should -Be 1
        @($f | Where-Object Detail -match "Handler mapped to '\*\.q7x'").Count | Should -Be 1
        @($f | Where-Object Detail -match 'UseLegacyPathHandling=true').Count | Should -Be 1
        @($f | Where-Object Detail -match 'machineKey').Count | Should -Be 1
    }
    It 'finds nothing in the modern fixture' {
        @(Get-WebConfigFinding -Text (Get-Content -Raw "$fx/web.modern.config") -Path 'web.modern.config').Count | Should -Be 0
    }
    It 'flags a target below 4.6.2' {
        $t = '<configuration><system.web><httpRuntime targetFramework="4.5" /></system.web></configuration>'
        (Get-WebConfigFinding -Text $t -Path 'x').Detail | Should -Match 'below 4.6.2'
    }
    It 'reports unparseable XML' {
        (Get-WebConfigFinding -Text '<configuration>' -Path 'x').Severity | Should -Be 'medium'
    }
}

Describe 'Test-WebFile' {
    It 'flags keyed _vti_ shells regardless of date' {
        (Test-WebFile -RelativePath 'C:\inetpub\wwwroot\aspnet_client\_vti_a1b2c3.aspx' -LastWrite '2008-01-01' -Since $since).Severity | Should -Be 'high'
    }
    It 'flags .q7x files' {
        (Test-WebFile -RelativePath 'site\x.q7x' -LastWrite '2026-12-01' -Since $since).Severity | Should -Be 'high'
    }
    It 'flags recent pages in watched folders as high and elsewhere as medium' {
        (Test-WebFile -RelativePath 'site\App_Start\a.aspx' -LastWrite '2026-12-09' -Since $since).Severity | Should -Be 'high'
        (Test-WebFile -RelativePath 'site\pages\a.aspx' -LastWrite '2026-12-09' -Since $since).Severity | Should -Be 'medium'
    }
    It 'ignores old ordinary pages' {
        Test-WebFile -RelativePath 'site\pages\a.aspx' -LastWrite '2026-11-01' -Since $since | Should -BeNullOrEmpty
    }
}

Describe 'Test-DropFile' {
    It 'flags known names after the patch date' {
        (Test-DropFile -FullPath 'C:\Windows\Temp\o_Ab12Cd.txt' -LastWrite '2026-12-10' -Since $since).Severity | Should -Be 'high'
        (Test-DropFile -FullPath 'C:\ProgramData\DeviceHealth_123' -LastWrite '2026-12-10' -Since $since).Severity | Should -Be 'high'
        (Test-DropFile -FullPath 'C:\Windows\Temp\blob.b64' -LastWrite '2026-12-10' -Since $since).Severity | Should -Be 'medium'
    }
    It 'ignores files older than the patch date and ordinary names' {
        Test-DropFile -FullPath 'C:\Windows\Temp\gp.exe' -LastWrite '2026-12-01' -Since $since | Should -BeNullOrEmpty
        Test-DropFile -FullPath 'C:\Windows\Temp\setup.log' -LastWrite '2026-12-10' -Since $since | Should -BeNullOrEmpty
    }
}

Describe 'Test-TaskInfo' {
    It 'flags reported task names but not the real Edge tasks' {
        (Test-TaskInfo -TaskPath '\' -TaskName 'MicrosoftEdgeUpdateTask1a2b').Severity | Should -Be 'high'
        Test-TaskInfo -TaskPath '\' -TaskName 'MicrosoftEdgeUpdateTaskMachineCore' -Execute 'C:\Program Files (x86)\Microsoft\EdgeUpdate\MicrosoftEdgeUpdate.exe' | Should -BeNullOrEmpty
    }
    It 'flags MSBuild under DeviceHealth and binaries in Temp' {
        (Test-TaskInfo -TaskPath '\Microsoft\Windows\DeviceHealth\' -TaskName 'Sync' -Execute 'C:\Windows\Microsoft.NET\Framework64\v4.0.30319\MSBuild.exe').Severity | Should -Be 'high'
        (Test-TaskInfo -TaskPath '\' -TaskName 'Helper' -Execute 'C:\ProgramData\x.exe').Severity | Should -Be 'medium'
    }
    It 'ignores the Defender platform tasks' {
        Test-TaskInfo -TaskPath '\Microsoft\Windows\Windows Defender\' -TaskName 'Windows Defender Cleanup' -Execute 'C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.26100.4-0\MpCmdRun.exe' -Arguments '-IdleTask' | Should -BeNullOrEmpty
    }
}

Describe 'Test-W3wpChild' {
    It 'is high for shells and info for vbc' {
        (Test-W3wpChild -Name 'cmd.exe').Severity | Should -Be 'high'
        (Test-W3wpChild -Name 'vbc.exe').Severity | Should -Be 'info'
        Test-W3wpChild -Name 'conhost.exe' | Should -BeNullOrEmpty
    }
}

Describe 'Get-W3cLogFinding' {
    It 'flags only the suspicious lines of the fixture' {
        $f = @(Get-W3cLogFinding -Lines (Get-Content "$fx/u_ex261210.log") -LogName 'u_ex261210.log')
        $f.Count | Should -Be 2
        $f[0].Detail | Should -Match 'multi-dot segment'
        $f[0].Detail | Should -Match 'WinSxS'
        $f[1].Detail | Should -Match 'quote look-alike'
        $f[1].Detail | Should -Match 'line separator'
        $f[1].Detail | Should -Match 'status 500'
    }
    It 'flags long paths' {
        @(Test-RequestPath -Path ('/' + ('a' * 260))) | Should -Contain 'long path (261 chars)'
    }
}

Describe 'ConvertTo-MarkdownReport' {
    It 'sorts high first and counts' {
        $fs = @(
            (New-Finding -Category log -Severity medium -Item 'b' -Detail 'm'),
            (New-Finding -Category patch -Severity high -Item 'a' -Detail 'h|pipe')
        )
        $md = ConvertTo-MarkdownReport -Findings $fs -HostName 'TEST' -Since $since
        $md | Should -Match '\*\*1 high, 1 medium\.\*\*'
        ($md -split "`n" | Where-Object { $_ -like '| high*' }) | Should -Match 'h\\\|pipe'
        $md.IndexOf('| high') | Should -BeLessThan $md.IndexOf('| medium')
    }
}
