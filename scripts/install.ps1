#requires -Version 5.1
[CmdletBinding(PositionalBinding = $false)]
param(
    [string]$Version = 'latest',
    [string]$InstallDir,
    [switch]$Run,
    [Alias('h')][switch]$Help
)

$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)
$OutputEncoding = [Console]::OutputEncoding

function Get-NikVpnArchitecture {
    if ([Environment]::OSVersion.Platform -ne [PlatformID]::Win32NT) { return -1 }
    # IsWow64Process2 identifies ARM64 even when PowerShell itself is emulated.
    if (-not ('NikVpnInstaller.Native' -as [type])) {
        Add-Type -TypeDefinition @'
using System;
using System.ComponentModel;
using System.Runtime.InteropServices;
namespace NikVpnInstaller {
    public static class Native {
        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        static extern bool IsWow64Process2(IntPtr process, out ushort processMachine, out ushort nativeMachine);
        [DllImport("kernel32.dll")]
        static extern void GetNativeSystemInfo(IntPtr info);
        public static int Architecture() {
            try {
                ushort process, native;
                if (!IsWow64Process2(new IntPtr(-1), out process, out native))
                    throw new Win32Exception(Marshal.GetLastWin32Error());
                return native == 0x8664 ? 9 : native == 0xaa64 ? 12 : 0;
            } catch (EntryPointNotFoundException) {
                // Older Windows predates ARM64 and IsWow64Process2.
                IntPtr info = Marshal.AllocHGlobal(64);
                try { GetNativeSystemInfo(info); return Marshal.ReadInt16(info); }
                finally { Marshal.FreeHGlobal(info); }
            }
        }
    }
}
'@
    }
    return [NikVpnInstaller.Native]::Architecture()
}

function Assert-NikVpnTag([string]$Tag) {
    if ($Tag -cnotmatch '\A[A-Za-z0-9][A-Za-z0-9._-]{0,79}\z') {
        throw 'Invalid -Version tag; use a release tag such as v0.1.0, or latest.'
    }
}

function Assert-NikVpnNoReparse([string]$Path) {
    for ($cursor = $Path; $cursor; $cursor = [IO.Path]::GetDirectoryName($cursor)) {
        $item = Get-Item -LiteralPath $cursor -Force -ErrorAction SilentlyContinue
        if ($item -and ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
            throw "Reparse points are not allowed in installer paths: $cursor"
        }
    }
}

function Get-NikVpnLocalPath([string]$Path) {
    $full = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Path).TrimEnd('\')
    if ($full -notmatch '\A[A-Za-z]:\\.+' -or $full.Length -gt 180) {
        throw 'Use a local directory path (not a drive root or network share), at most 180 characters.'
    }
    foreach ($part in $full.Substring(3).Split('\')) {
        if ($part -match '[\x00-\x1f:*?"<>|]' -or $part -match '[. ]$' -or
            $part -match '\A(?i:CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])(?:\.|$)') {
            throw "Unsafe directory name: $part"
        }
    }
    Assert-NikVpnNoReparse $full
    return $full
}

function Set-NikVpnPrivateDirectoryAcl([string]$Path) {
    $sid = [Security.Principal.WindowsIdentity]::GetCurrent().User
    $acl = [Security.AccessControl.DirectorySecurity]::new()
    $acl.SetAccessRuleProtection($true, $false)
    $acl.SetOwner($sid)
    $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new(
        $sid, 'FullControl', 'ContainerInherit, ObjectInherit', 'None', 'Allow'))
    # Set-Acl can demand SeSecurityPrivilege on an already protected directory
    # in Windows PowerShell 5.1. These APIs update only our DACL/owner changes.
    if ($PSVersionTable.PSVersion.Major -le 5) { [IO.Directory]::SetAccessControl($Path, $acl) }
    else {
        Add-Type -AssemblyName System.IO.FileSystem.AccessControl
        [IO.FileSystemAclExtensions]::SetAccessControl([IO.DirectoryInfo]::new($Path), $acl)
    }
}

function New-NikVpnPrivateDirectory([string]$Path) {
    $null = New-Item -ItemType Directory -Path $Path
    try {
        Set-NikVpnPrivateDirectoryAcl $Path
        return $Path
    } catch { [IO.Directory]::Delete($Path, $true); throw }
}

function Save-NikVpnHttps([string]$Uri, [string]$Destination, [long]$Limit) {
    $next = [Uri]$Uri
    $clock = [Diagnostics.Stopwatch]::StartNew()
    for ($redirects = 0; $redirects -le 8; $redirects++) {
        if ($next.Scheme -ne 'https' -or $next.UserInfo -or $next.Port -ne 443 -or
            $next.Host -notin @('github.com', 'api.github.com', 'release-assets.githubusercontent.com',
                'objects.githubusercontent.com', 'github-releases.githubusercontent.com')) {
            throw 'Download requires HTTPS on a GitHub release host; unsafe redirect refused.'
        }
        if ($clock.Elapsed.TotalSeconds -gt 300) { throw 'Download time limit exceeded.' }
        $request = [Net.HttpWebRequest]::Create($next)
        $request.AllowAutoRedirect = $false
        $request.Timeout = 30000
        $request.ReadWriteTimeout = 15000
        $request.UserAgent = 'nikvpn-war-per-user-installer/1'
        $response = $null; $inputStream = $null; $outputStream = $null
        try {
            $response = $request.GetResponse()
            $status = [int]$response.StatusCode
            if ($status -in @(301, 302, 303, 307, 308)) {
                if (-not $response.Headers['Location']) { throw 'Redirect has no Location.' }
                $next = [Uri]::new($next, $response.Headers['Location'])
                continue
            }
            if ($status -ne 200 -or $response.ContentLength -gt $Limit) { throw 'Download response rejected (status or size).' }
            $inputStream = $response.GetResponseStream()
            $outputStream = [IO.File]::Open($Destination, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None)
            $buffer = [byte[]]::new(65536)
            [long]$count = 0
            while (($read = $inputStream.Read($buffer, 0, $buffer.Length)) -gt 0) {
                $count += $read
                if ($count -gt $Limit -or $clock.Elapsed.TotalSeconds -gt 300) { throw 'Download size/time limit exceeded.' }
                $outputStream.Write($buffer, 0, $read)
            }
            return
        } finally {
            if ($outputStream) { $outputStream.Dispose() }
            if ($inputStream) { $inputStream.Dispose() }
            if ($response) { $response.Dispose() }
        }
    }
    throw 'Too many download redirects.'
}

function Get-NikVpnArchiveHash([string]$Manifest, [string]$Asset) {
    if ((Get-Item -LiteralPath $Manifest).Length -gt 1MB) { throw 'SHA256SUMS is too large.' }
    $names = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    $expected = $null
    foreach ($line in [IO.File]::ReadAllLines($Manifest, [Text.UTF8Encoding]::new($false, $true))) {
        if ($line.Length -eq 0) { continue }
        if ($line -cnotmatch '\A([A-Fa-f0-9]{64}) [ *]([A-Za-z0-9][A-Za-z0-9._-]{0,160})\z') {
            throw 'Invalid SHA256SUMS line; expected SHA256 and an exact asset basename.'
        }
        $digest = $Matches[1]; $name = $Matches[2]
        if (-not $names.Add($name)) { throw "Ambiguous SHA256SUMS: duplicate asset $name" }
        if ($name -ceq $Asset) { $expected = $digest }
    }
    if (-not $expected) { throw "SHA256SUMS has no exact entry for $Asset" }
    return $expected
}

function Get-NikVpnZipPlan($Archive, [string]$Root, [string]$Executable) {
    if ($Archive.Entries.Count -eq 0 -or $Archive.Entries.Count -gt 4096) { throw 'ZIP entry count rejected.' }
    $seen = [Collections.Generic.Dictionary[string,bool]]::new([StringComparer]::OrdinalIgnoreCase)
    $plan = [Collections.Generic.List[object]]::new()
    [long]$total = 0
    $hasExecutable = $false
    foreach ($entry in $Archive.Entries) {
        $name = $entry.FullName
        [uint32]$attributes = $entry.ExternalAttributes -band 0xffffffffL
        $type = ($attributes -shr 16) -band 0xf000
        if (($type -notin @(0, 0x4000, 0x8000)) -or ($attributes -band 0x400)) { throw "ZIP symlink/special entry rejected: $name" }
        if ($name.Contains('\') -or $name.StartsWith('/') -or $name -match '[\x00-\x1f:*?"<>|]') { throw "Unsafe ZIP path: $name" }
        $directory = $name.EndsWith('/')
        $key = $name.TrimEnd('/')
        foreach ($part in $key.Split('/')) {
            if (-not $part -or $part -in @('.', '..') -or $part -match '[. ]$' -or
                $part -match '\A(?i:CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])(?:\.|$)') { throw "Unsafe ZIP path: $name" }
        }
        if ($seen.ContainsKey($key)) { throw "Duplicate ZIP path: $name" }
        $seen.Add($key, $directory)
        if (($directory -and ($entry.Length -ne 0 -or $type -eq 0x8000)) -or
            (-not $directory -and $type -eq 0x4000)) { throw "Inconsistent ZIP entry: $name" }
        if ($key -ceq $Root -and $directory) { continue }
        if (-not $name.StartsWith($Root + '/', [StringComparison]::Ordinal)) { throw "Unexpected ZIP root: $name" }
        $relative = $key.Substring($Root.Length + 1).Replace('/', '\')
        $total += $entry.Length
        if ($entry.Length -gt 256MB -or $total -gt 512MB -or $relative.Length -gt 180) { throw 'ZIP expanded size/path limit exceeded.' }
        if ($relative -ceq $Executable -and -not $directory -and $entry.Length -gt 0) { $hasExecutable = $true }
        $plan.Add([pscustomobject]@{ Entry = $entry; Relative = $relative; Directory = $directory })
    }
    # Check ancestor collisions after seeing all entries, independent of ZIP order.
    foreach ($item in $plan) {
        $parent = [IO.Path]::GetDirectoryName($item.Entry.FullName.Replace('/', '\'))
        while ($parent) {
            $key = $parent.Replace('\', '/')
            if ($seen.ContainsKey($key) -and -not $seen[$key]) { throw "ZIP file/directory collision: $key" }
            $parent = [IO.Path]::GetDirectoryName($parent)
        }
    }
    if (-not $hasExecutable) { throw "ZIP is missing $Executable" }
    return $plan.ToArray()
}

function Expand-NikVpnZip($Plan, [string]$Stage) {
    foreach ($item in $Plan) {
        $target = Join-Path $Stage $item.Relative
        if ($target.Length -gt 240) { throw 'Install path is too long for Windows PowerShell 5.1.' }
        if ($item.Directory) { $null = [IO.Directory]::CreateDirectory($target); continue }
        $null = [IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($target))
        $inputStream = $null; $outputStream = $null
        try {
            $inputStream = $item.Entry.Open()
            $outputStream = [IO.File]::Open($target, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None)
            $buffer = [byte[]]::new(65536); [long]$count = 0
            while (($read = $inputStream.Read($buffer, 0, $buffer.Length)) -gt 0) {
                $count += $read
                if ($count -gt $item.Entry.Length) { throw 'ZIP expanded beyond its declared size.' }
                $outputStream.Write($buffer, 0, $read)
            }
            if ($count -ne $item.Entry.Length) { throw 'ZIP entry is truncated.' }
        } finally {
            if ($outputStream) { $outputStream.Dispose() }
            if ($inputStream) { $inputStream.Dispose() }
        }
    }
}

function Write-NikVpnNewFile([string]$Path, [byte[]]$Bytes) {
    $file = [IO.File]::Open($Path, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None)
    $written = $false
    try { $file.Write($Bytes, 0, $Bytes.Length); $file.Flush($true); $written = $true }
    finally {
        $file.Dispose()
        if (-not $written) { [IO.File]::Delete($Path) }
    }
}

function Get-NikVpnInstallationState([string]$Directory, [string]$Marker, [byte[]]$LauncherBytes, [bool]$OwnLock = $false) {
    Assert-NikVpnNoReparse $Directory
    $markerPath = Join-Path $Directory '.nikvpn-war-install'
    $launcherPath = Join-Path $Directory 'start-nikvpn-war.ps1'
    $pointerPath = Join-Path $Directory '.nikvpn-war-current'
    $versionsDir = Join-Path $Directory 'versions'
    foreach ($path in @($markerPath, $versionsDir, $launcherPath, $pointerPath)) { Assert-NikVpnNoReparse $path }
    if (Test-Path -LiteralPath $Directory) {
        if (-not [IO.Directory]::Exists($Directory)) { throw 'InstallDir is not a directory.' }
        $entries = @(Get-ChildItem -LiteralPath $Directory -Force | Where-Object { -not ($OwnLock -and $_.Name -ceq '.nikvpn-war-install.lock') })
        if ($entries.Count -gt 0 -and (-not [IO.File]::Exists($markerPath) -or
            (Get-Item -LiteralPath $markerPath).Length -gt 128 -or
            [IO.File]::ReadAllText($markerPath) -cne $Marker)) { throw 'InstallDir contains unfamiliar files; choose an empty directory.' }
    }
    if ((Test-Path -LiteralPath $versionsDir) -and -not [IO.Directory]::Exists($versionsDir)) { throw 'versions is not a directory.' }
    if (Test-Path -LiteralPath $launcherPath) {
        if (-not [IO.File]::Exists($launcherPath) -or (Get-Item -LiteralPath $launcherPath).Length -gt 8192 -or
            [Convert]::ToBase64String([IO.File]::ReadAllBytes($launcherPath)) -cne [Convert]::ToBase64String($LauncherBytes)) { throw 'Launcher was changed or is unfamiliar; refusing to overwrite it.' }
    }
    $pointer = $null
    if (Test-Path -LiteralPath $pointerPath) {
        if (-not [IO.File]::Exists($pointerPath) -or (Get-Item -LiteralPath $pointerPath).Length -gt 256) { throw 'Unfamiliar installation pointer.' }
        $pointer = [IO.File]::ReadAllText($pointerPath)
        if ($pointer -cnotmatch '\A[A-Za-z0-9][A-Za-z0-9._-]{0,79}-[a-f0-9]{12}-[a-f0-9]{32}\r\n\z') { throw 'Unfamiliar installation pointer.' }
        $previousDir = Join-Path $versionsDir $pointer.Trim()
        Assert-NikVpnNoReparse $previousDir
        if (-not [IO.Directory]::Exists($previousDir)) { throw 'Previous installation directory is missing.' }
    }
    return [pscustomobject]@{ Pointer = $pointer }
}

if ($Help) {
    Write-Host @'
نصب شخصی nikvpn-war برای Windows x64 — PowerShell 5.1+
  .\install.ps1 [-Version v0.1.0 | latest] [-InstallDir "C:\My Apps\nikvpn-war"] [-Run]
  .\install.ps1 -Help
پیش‌فرض: %LOCALAPPDATA%\Programs\nikvpn-war
داده‌های پایدار: %LOCALAPPDATA%\nikvpn-war\data
'@
    return
}

$temp = $null; $stage = $null; $pointerTemp = $null; $lock = $null; $archive = $null
$oldTls = [Net.ServicePointManager]::SecurityProtocol
try {
    Assert-NikVpnTag $Version
    if ($PSBoundParameters.ContainsKey('InstallDir') -and [string]::IsNullOrWhiteSpace($InstallDir)) { throw 'Invalid empty -InstallDir.' }
    $architecture = Get-NikVpnArchitecture
    if ($architecture -eq 12) { throw 'Windows ARM64 is not natively supported by this amd64 installer; emulation installation is not implemented.' }
    if ($architecture -ne 9) { throw 'This installer requires native Windows x64 (amd64).' }
    if ([string]::IsNullOrWhiteSpace($env:LOCALAPPDATA)) { throw 'LOCALAPPDATA is not set.' }
    $localData = Get-NikVpnLocalPath $env:LOCALAPPDATA
    if (-not $InstallDir) { $InstallDir = Join-Path $localData 'Programs\nikvpn-war' }
    $InstallDir = Get-NikVpnLocalPath $InstallDir
    $dataDir = Get-NikVpnLocalPath (Join-Path $localData 'nikvpn-war\data')
    $versionsDir = Join-Path $InstallDir 'versions'
    $markerPath = Join-Path $InstallDir '.nikvpn-war-install'
    $pointerPath = Join-Path $InstallDir '.nikvpn-war-current'
    $launcherPath = Join-Path $InstallDir 'start-nikvpn-war.ps1'
    $marker = "nikvpn-war per-user installer v1`r`n"
    $quotedData = $dataDir.Replace("'", "''")
    # The launcher is immutable across updates; only an owned pointer is replaced.
    $launcher = @"
# nikvpn-war per-user launcher v1
`$ErrorActionPreference = 'Stop'
`$slot = [IO.File]::ReadAllText((Join-Path `$PSScriptRoot '.nikvpn-war-current')).Trim()
if (`$slot -cnotmatch '\A[A-Za-z0-9][A-Za-z0-9._-]{0,79}-[a-f0-9]{12}-[a-f0-9]{32}\z') { throw 'Invalid installation pointer.' }
`$exe = Join-Path (Join-Path (Join-Path `$PSScriptRoot 'versions') `$slot) 'nikvpn-war-windows-amd64.exe'
& `$exe serve --listen '127.0.0.1:8787' --proxy-listen '127.0.0.1:10870' --data '$quotedData' --open
exit `$LASTEXITCODE
"@
    $utf8 = [Text.UTF8Encoding]::new($false, $true)
    $launcherBytes = [byte[]](@(0xef, 0xbb, 0xbf) + $utf8.GetBytes($launcher + "`r`n"))
    $previousPointer = (Get-NikVpnInstallationState $InstallDir $marker $launcherBytes).Pointer

    $tempParent = Get-NikVpnLocalPath ([IO.Path]::GetTempPath())
    $temp = New-NikVpnPrivateDirectory (Join-Path $tempParent ('nikvpn-war-install-' + [Guid]::NewGuid().ToString('N')))
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
    $repository = 'https://github.com/nikvpn-iran/nikvpn-war'
    if ($Version -ieq 'latest') {
        $metadata = Join-Path $temp 'release.json'
        Save-NikVpnHttps 'https://api.github.com/repos/nikvpn-iran/nikvpn-war/releases/latest' $metadata 1MB
        $release = [IO.File]::ReadAllText($metadata, $utf8) | ConvertFrom-Json
        if ($release.tag_name -isnot [string]) { throw 'Latest release has no tag_name.' }
        $Version = $release.tag_name
        Assert-NikVpnTag $Version
    }
    $asset = 'nikvpn-war-windows-amd64.zip'
    $base = "$repository/releases/download/$Version"
    $zipPath = Join-Path $temp $asset
    $manifest = Join-Path $temp 'SHA256SUMS'
    Write-Host "دریافت نسخه $Version از nikvpn-iran/nikvpn-war ..."
    Save-NikVpnHttps "$base/SHA256SUMS" $manifest 1MB
    Save-NikVpnHttps "$base/$asset" $zipPath 256MB
    $expected = Get-NikVpnArchiveHash $manifest $asset
    $actual = (Get-FileHash -LiteralPath $zipPath -Algorithm SHA256).Hash
    if ($actual -ine $expected) { throw 'SHA256 mismatch; archive was not installed.' }
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $archive = [IO.Compression.ZipFile]::OpenRead($zipPath)
    $plan = @(Get-NikVpnZipPlan $archive 'nikvpn-war-windows-amd64' 'nikvpn-war-windows-amd64.exe')
    $slot = "$Version-$($actual.Substring(0, 12).ToLowerInvariant())-$([Guid]::NewGuid().ToString('N'))"
    $destination = Join-Path $versionsDir $slot
    $stagePath = Join-Path $InstallDir ('.stage-' + [Guid]::NewGuid().ToString('N'))
    foreach ($item in $plan) {
        if ((Join-Path $destination $item.Relative).Length -gt 240 -or (Join-Path $stagePath $item.Relative).Length -gt 240) {
            throw 'Install path is too long for Windows PowerShell 5.1; choose a shorter -InstallDir.'
        }
    }

    # Nothing in InstallDir is written until the checksum and every ZIP entry pass.
    $null = Get-NikVpnInstallationState $InstallDir $marker $launcherBytes
    $null = [IO.Directory]::CreateDirectory($InstallDir)
    $lockPath = Join-Path $InstallDir '.nikvpn-war-install.lock'
    $lock = [IO.File]::Open($lockPath, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None)
    $currentState = Get-NikVpnInstallationState $InstallDir $marker $launcherBytes $true
    if ($currentState.Pointer -cne $previousPointer) { throw 'Installation changed during download; please run the installer again.' }
    Set-NikVpnPrivateDirectoryAcl $InstallDir
    if (-not [IO.File]::Exists($markerPath)) { Write-NikVpnNewFile $markerPath $utf8.GetBytes($marker) }
    if (-not [IO.File]::Exists($launcherPath)) { Write-NikVpnNewFile $launcherPath $launcherBytes }
    $null = [IO.Directory]::CreateDirectory($versionsDir)
    $stage = New-NikVpnPrivateDirectory $stagePath
    Expand-NikVpnZip $plan $stage
    [IO.Directory]::Move($stage, $destination)
    $stage = $null
    $newPointerPath = Join-Path $InstallDir ('.current-' + [Guid]::NewGuid().ToString('N'))
    Write-NikVpnNewFile $newPointerPath $utf8.GetBytes($slot + "`r`n")
    $pointerTemp = $newPointerPath
    Assert-NikVpnNoReparse $pointerPath
    if ($null -ne $previousPointer) {
        if ([IO.File]::ReadAllText($pointerPath) -cne $previousPointer) { throw 'Installation pointer changed during install; refusing to replace it.' }
        [IO.File]::Replace($pointerTemp, $pointerPath, [NullString]::Value)
    } else { [IO.File]::Move($pointerTemp, $pointerPath) }
    $pointerTemp = $null
    Write-Host "نصب انجام شد: $Version"
    Write-Host "داده‌های پایدار: $dataDir"
    Write-Host 'برای اجرا در PowerShell، این دستور را وارد کنید:'
    Write-Host ('powershell.exe -NoProfile -ExecutionPolicy Bypass -File {0}' -f ("'" + $launcherPath.Replace("'", "''") + "'"))
    Write-Host 'پس از شروع برنامه: http://127.0.0.1:8787 — توقف برنامه: Ctrl+C در پنجره آن'
    if ($Run) {
        $shell = Join-Path $PSHOME 'powershell.exe'
        if (-not [IO.File]::Exists($shell)) { $shell = Join-Path $PSHOME 'pwsh.exe' }
        $null = Start-Process -FilePath $shell -ArgumentList ('-NoProfile -ExecutionPolicy Bypass -File "{0}"' -f $launcherPath) -WorkingDirectory $InstallDir
    }
} catch {
    throw ('نصب متوقف شد: ' + $_.Exception.Message)
} finally {
    [Net.ServicePointManager]::SecurityProtocol = $oldTls
    if ($archive) { $archive.Dispose() }
    if ($lock) { $lock.Dispose(); [IO.File]::Delete($lockPath) }
    if ($pointerTemp -and [IO.File]::Exists($pointerTemp)) { [IO.File]::Delete($pointerTemp) }
    if ($stage -and [IO.Directory]::Exists($stage)) { [IO.Directory]::Delete($stage, $true) }
    if ($temp -and [IO.Directory]::Exists($temp)) { [IO.Directory]::Delete($temp, $true) }
}
