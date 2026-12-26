# MCP-Guard One-Line Installer for Windows (PowerShell 5.1+ and PowerShell 7+)
# Usage:
#   irm https://raw.githubusercontent.com/saintose1/mcp-guard/main/install.ps1 | iex
#
# Optional environment variables:
#   $env:MCP_GUARD_VERSION     = "latest" (or e.g. "v0.4.0")
#   $env:MCP_GUARD_INSTALL_DIR = "$env:LOCALAPPDATA\Programs\MCP-Guard"
#   $env:MCP_GUARD_NO_TRAY     = "1"  (skip installing mcp-guard-tray.exe)

& {
    Set-StrictMode -Version Latest
    $ErrorActionPreference = 'Stop'
    $ProgressPreference = 'SilentlyContinue'

    # Ensure TLS 1.2 is enabled on Windows PowerShell 5.1
    try {
        [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
    } catch {
        # PowerShell 7+ manages TLS automatically
    }

    $repo = 'saintose1/mcp-guard'
    $headers = @{ 'User-Agent' = 'mcp-guard-installer' }

    $requestedVersion = if ($env:MCP_GUARD_VERSION) { $env:MCP_GUARD_VERSION.Trim() } else { 'latest' }
    $installDir = if ($env:MCP_GUARD_INSTALL_DIR) {
        $env:MCP_GUARD_INSTALL_DIR.Trim()
    } else {
        Join-Path $env:LOCALAPPDATA 'Programs\MCP-Guard'
    }
    $skipTray = ($env:MCP_GUARD_NO_TRAY -eq '1') -or ($env:MCP_GUARD_NO_TRAY -ieq 'true')

    if ($requestedVersion -ieq 'latest') {
        Write-Host 'Resolving latest MCP-Guard release from GitHub...'
        $release = Invoke-RestMethod -Uri "https://api.github.com/repos/$repo/releases/latest" -Headers $headers
        if (-not $release -or -not $release.tag_name) {
            throw 'Unable to determine latest MCP-Guard release tag from GitHub API.'
        }
        $tag = [string]$release.tag_name
    } else {
        $tag = if ($requestedVersion.StartsWith('v')) { $requestedVersion } else { "v$requestedVersion" }
    }

    if ($tag -notmatch '^v[0-9]+\.[0-9]+\.[0-9]+([.-][0-9A-Za-z._-]+)?$') {
        throw "Invalid release version tag '$tag'."
    }

    $baseUrl = "https://github.com/$repo/releases/download/$tag"
    $assets = @(
        @{ Remote = 'mcp-guard-windows-amd64.exe'; Local = 'mcp-guard.exe' }
    )
    if (-not $skipTray) {
        $assets += @{ Remote = 'mcp-guard-tray-windows-amd64.exe'; Local = 'mcp-guard-tray.exe' }
    }

    $tempDir = Join-Path ([System.IO.Path]::GetTempPath()) ("mcp-guard-install-" + [Guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $tempDir -Force | Out-Null

    try {
        $sumsPath = Join-Path $tempDir 'SHA256SUMS.txt'
        Write-Host "Downloading SHA256SUMS.txt ($tag)..."
        Invoke-WebRequest -Uri "$baseUrl/SHA256SUMS.txt" -OutFile $sumsPath -Headers $headers -UseBasicParsing

        $expectedHashes = @{}
        foreach ($line in (Get-Content -Path $sumsPath)) {
            $trimmed = $line.Trim()
            if ($trimmed -match '^([0-9a-fA-F]{64})\s+\*?(.+)$') {
                $expectedHashes[$Matches[2].Trim()] = $Matches[1].ToLowerInvariant()
            }
        }
        if ($expectedHashes.Count -eq 0) {
            throw 'SHA256SUMS.txt contained no valid SHA-256 entries.'
        }

        $verifiedFiles = @()
        foreach ($asset in $assets) {
            $remoteName = $asset.Remote
            if (-not $expectedHashes.ContainsKey($remoteName)) {
                throw "SHA256SUMS.txt does not contain a checksum entry for '$remoteName'."
            }

            $dlPath = Join-Path $tempDir $remoteName
            Write-Host "Downloading $remoteName ($tag)..."
            Invoke-WebRequest -Uri "$baseUrl/$remoteName" -OutFile $dlPath -Headers $headers -UseBasicParsing

            $actualHash = (Get-FileHash -Path $dlPath -Algorithm SHA256).Hash.ToLowerInvariant()
            $expectedHash = $expectedHashes[$remoteName]
            if ($actualHash -ne $expectedHash) {
                throw "SHA-256 verification failed for '$remoteName'! Expected $expectedHash, got $actualHash. Aborting without installing."
            }
            Write-Host "  Verified SHA-256: $actualHash"
            $verifiedFiles += @{ TempPath = $dlPath; TargetName = $asset.Local }
        }

        if (-not (Test-Path -LiteralPath $installDir)) {
            New-Item -ItemType Directory -Path $installDir -Force | Out-Null
        }

        foreach ($item in $verifiedFiles) {
            $destPath = Join-Path $installDir $item.TargetName
            Copy-Item -LiteralPath $item.TempPath -Destination $destPath -Force
        }

        # Idempotently add $installDir to the User PATH (no administrator rights required)
        $normalizedInstallDir = $installDir.TrimEnd('\', '/')
        $userPath = [Environment]::GetEnvironmentVariable('Path', 'User')
        $segments = @()
        if ($userPath) {
            $segments = $userPath -split ';' | Where-Object { $_.Trim() -ne '' }
        }

        $alreadyInPath = $false
        foreach ($seg in $segments) {
            if ($seg.Trim().TrimEnd('\', '/') -ieq $normalizedInstallDir) {
                $alreadyInPath = $true
                break
            }
        }

        if (-not $alreadyInPath) {
            $newUserPath = if ($segments.Count -gt 0) {
                ($segments -join ';') + ';' + $normalizedInstallDir
            } else {
                $normalizedInstallDir
            }
            [Environment]::SetEnvironmentVariable('Path', $newUserPath, 'User')
            Write-Host "Added '$normalizedInstallDir' to User PATH."
        }

        # Ensure current session can invoke mcp-guard immediately
        $sessionSegments = ($env:PATH -split ';') | Where-Object { $_.Trim() -ne '' }
        $inSession = $false
        foreach ($seg in $sessionSegments) {
            if ($seg.Trim().TrimEnd('\', '/') -ieq $normalizedInstallDir) {
                $inSession = $true
                break
            }
        }
        if (-not $inSession) {
            $env:PATH = "$normalizedInstallDir;$env:PATH"
        }

        $cliDest = Join-Path $installDir 'mcp-guard.exe'
        $installedVersion = (& $cliDest --version).Trim()

        Write-Host ''
        Write-Host "Installed $installedVersion to $installDir"
        Write-Host ''
        Write-Host 'Next steps:'
        Write-Host '  mcp-guard demo --dashboard   # Run the 5-attack Red-Team demo + Live Console'
        Write-Host '  mcp-guard status             # Inspect protection coverage across 6 AI harnesses'
        Write-Host '  mcp-guard bench              # Run the reproducible 50-case security & latency benchmark'
        if (-not $skipTray) {
            Write-Host "  mcp-guard-tray.exe           # Start silent Windows System Tray & native alerts"
        }
        Write-Host ''
    } finally {
        if (Test-Path -LiteralPath $tempDir) {
            Remove-Item -LiteralPath $tempDir -Recurse -Force -ErrorAction SilentlyContinue
        }
    }
}
