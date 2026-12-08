[CmdletBinding()]
param(
    [string]$FtpHost = '',
    [string]$FtpUser = '',
    [int]$FtpPort = 0,
    [string]$SourceDir = '',
    [string]$EnvFile = ''
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$repoRoot = Split-Path -Parent $PSScriptRoot
$docsSecretsEnv = Join-Path ([Environment]::GetFolderPath('MyDocuments')) 'Secrets\blindkey-ftp.env'
$repoEnv = Join-Path $repoRoot '.env'

$envFilePath = ''
if (-not [string]::IsNullOrWhiteSpace($EnvFile)) {
    $envFilePath = $EnvFile
} elseif (-not [string]::IsNullOrWhiteSpace($env:BLINDKEY_ENV_FILE)) {
    $envFilePath = $env:BLINDKEY_ENV_FILE.Trim()
} elseif (Test-Path -LiteralPath $docsSecretsEnv) {
    $envFilePath = $docsSecretsEnv
} elseif (Test-Path -LiteralPath $repoEnv) {
    $envFilePath = $repoEnv
}

if (-not [string]::IsNullOrWhiteSpace($envFilePath) -and (Test-Path -LiteralPath $envFilePath)) {
    foreach ($rawLine in Get-Content -LiteralPath $envFilePath) {
        $line = $rawLine.Trim()
        if ([string]::IsNullOrWhiteSpace($line) -or $line.StartsWith('#')) {
            continue
        }
        if ($line -match '^(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*)$') {
            $key = $matches[1]
            $val = $matches[2].Trim()
            if (
                ($val.StartsWith('"') -and $val.EndsWith('"') -and $val.Length -ge 2) -or
                ($val.StartsWith("'") -and $val.EndsWith("'") -and $val.Length -ge 2)
            ) {
                $val = $val.Substring(1, $val.Length - 2)
            }
            $existing = [Environment]::GetEnvironmentVariable($key, 'Process')
            if ([string]::IsNullOrEmpty($existing)) {
                [Environment]::SetEnvironmentVariable($key, $val, 'Process')
            }
        }
    }
}

if ([string]::IsNullOrWhiteSpace($FtpHost)) {
    if (-not [string]::IsNullOrWhiteSpace($env:BLINDKEY_FTP_HOST)) {
        $FtpHost = $env:BLINDKEY_FTP_HOST.Trim()
    } else {
        Write-Error "FTP host is required. Set BLINDKEY_FTP_HOST in your environment or .env file, or pass -FtpHost."
        exit 1
    }
}

if ([string]::IsNullOrWhiteSpace($FtpUser)) {
    if (-not [string]::IsNullOrWhiteSpace($env:BLINDKEY_FTP_USER)) {
        $FtpUser = $env:BLINDKEY_FTP_USER.Trim()
    } else {
        Write-Error "FTP username is required. Set BLINDKEY_FTP_USER in your environment or .env file, or pass -FtpUser."
        exit 1
    }
}

if ($FtpPort -le 0) {
    $parsedPort = 0
    if (-not [string]::IsNullOrWhiteSpace($env:BLINDKEY_FTP_PORT) -and [int]::TryParse($env:BLINDKEY_FTP_PORT, [ref]$parsedPort) -and $parsedPort -gt 0) {
        $FtpPort = $parsedPort
    } else {
        $FtpPort = 21
    }
}

if ([string]::IsNullOrWhiteSpace($SourceDir)) {
    $SourceDir = Join-Path $repoRoot 'demo'
} elseif (-not [System.IO.Path]::IsPathRooted($SourceDir)) {
    $SourceDir = Join-Path $repoRoot $SourceDir
}

if (-not (Test-Path -LiteralPath $SourceDir -PathType Container)) {
    Write-Error "Source directory not found: $SourceDir"
    exit 1
}

$resolvedSourceDir = (Resolve-Path -LiteralPath $SourceDir).Path
$files = @(Get-ChildItem -LiteralPath $resolvedSourceDir -File -Recurse)
if ($files.Count -eq 0) {
    Write-Error "No files found to deploy in: $resolvedSourceDir"
    exit 1
}

$parsedIp = $null
if (-not [System.Net.IPAddress]::TryParse($FtpHost, [ref]$parsedIp)) {
    $dnsResult = Resolve-DnsName -Name $FtpHost -ErrorAction SilentlyContinue
    if (-not $dnsResult) {
        Write-Host ""
        Write-Host "ERROR: '$FtpHost' does not resolve in DNS yet." -ForegroundColor Red
        Write-Host "Make sure your domain DNS is pointed to your web hosting server," -ForegroundColor Yellow
        Write-Host "or pass your cPanel server hostname directly:" -ForegroundColor Yellow
        Write-Host "  powershell -ExecutionPolicy Bypass -File scripts/deploy-demo.ps1 -FtpHost <your-cpanel-server-hostname>" -ForegroundColor Cyan
        exit 1
    }
}

$password = $env:BLINDKEY_FTP_PASSWORD
if ([string]::IsNullOrEmpty($password)) {
    $securePassword = Read-Host "FTP Password for $FtpUser" -AsSecureString
    $bstr = [IntPtr]::Zero
    try {
        $bstr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($securePassword)
        $password = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($bstr)
    } finally {
        if ($bstr -ne [IntPtr]::Zero) {
            [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr)
        }
    }
}

if ([string]::IsNullOrEmpty($password)) {
    Write-Error "FTP password cannot be empty."
    exit 1
}

function Escape-CurlConfigValue {
    param([string]$Value)
    return $Value.Replace('\', '\\').Replace('"', '\"')
}

$escapedUser = Escape-CurlConfigValue -Value $FtpUser
$escapedPass = Escape-CurlConfigValue -Value $password
$curlConfigLine = "user = `"${escapedUser}:${escapedPass}`""

try {
    Write-Host "Deploying $($files.Count) file(s) from '$resolvedSourceDir' to ftp://${FtpHost}:${FtpPort}/ ..."
    foreach ($file in $files) {
        $relPath = $file.FullName.Substring($resolvedSourceDir.Length).TrimStart('\', '/')
        $segments = $relPath -split '[\\/]'
        $encodedSegments = @()
        foreach ($seg in $segments) {
            $encodedSegments += [System.Uri]::EscapeDataString($seg)
        }
        $remotePath = $encodedSegments -join '/'
        $targetUrl = "ftp://${FtpHost}:${FtpPort}/${remotePath}"

        Write-Host "  Uploading $remotePath ..."
        $curlConfigLine | & curl.exe --fail --show-error --silent --ssl-reqd --ftp-create-dirs --upload-file $file.FullName --config - $targetUrl
        $exitCode = $LASTEXITCODE
        if ($exitCode -ne 0) {
            Write-Host ""
            Write-Host "Upload failed for '$remotePath' (curl exit code $exitCode)." -ForegroundColor Red
            if ($exitCode -eq 60) {
                Write-Host "Hint: TLS certificate verification failed for '$FtpHost'. Try passing your cPanel server hostname (from your cPanel browser URL bar) via -FtpHost." -ForegroundColor Yellow
            }
            exit $exitCode
        }
    }
} finally {
    $password = $null
    $escapedPass = $null
    $curlConfigLine = $null
}

Write-Host ""
Write-Host "Deploy complete!" -ForegroundColor Green
if (-not [string]::IsNullOrWhiteSpace($env:BLINDKEY_DEMO_URL)) {
    Write-Host "  Demo URL: $($env:BLINDKEY_DEMO_URL.Trim())"
}
