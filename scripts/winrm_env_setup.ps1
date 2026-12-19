#Requires -Version 5.1
#Requires -PSEdition Desktop
#Requires -RunAsAdministrator
<#
.SYNOPSIS
    Configures a disposable Windows lab host for winrm-cli integration smoke tests.

.DESCRIPTION
    Idempotently enables WinRM HTTP (5985) and HTTPS (5986) listeners, configures
    Basic, Negotiate (NTLM/Kerberos), Certificate, and CredSSP authentication,
    creates a self-signed TLS server certificate with proper SANs and Server Auth
    EKU, exports the certificate for Linux trust conversion, and configures scoped
    firewall rules (disabling overly broad built-in WinRM HTTP rules).

    WARNING: For isolated lab/test VMs only. Do NOT run on production hosts.

.PARAMETER TestUser
    Local administrator account to create/use for WinRM tests (default: winrmtest).

.PARAMETER RemoteAddress
    Allowed client IP/CIDR or firewall keyword (default: LocalSubnet).

.PARAMETER HostName
    Hostname/FQDN (or IP literal) to place in the TLS certificate SAN and HTTPS
    listener. Defaults to FQDN on domain-joined hosts, otherwise $env:COMPUTERNAME.

.PARAMETER CertOutPath
    Output path for the exported DER server certificate (default: C:\Temp\winrm-ca.cer).

.PARAMETER ClientCertPath
    Optional path to a client certificate (e.g. cert.cer from `winrm-cli gencert`)
    to import and map for `--auth cert` testing. Must use a UPN containing `@`
    (e.g. `--cn winrmtest@HOST`).

.PARAMETER AllowUnencrypted
    Enable WinRM AllowUnencrypted=true (only needed for Basic/NTLM over plain HTTP
    without `--encrypt`).

.PARAMETER SkipUser
    Skip creating/updating the local test account.

.PARAMETER ValidYears
    Validity period in years for the generated self-signed TLS cert (default: 1).

.EXAMPLE
    .\winrm_env_setup.ps1 -RemoteAddress 192.168.1.50 -AllowUnencrypted

.EXAMPLE
    .\winrm_env_setup.ps1 -RemoteAddress 192.168.1.50 -ClientCertPath C:\Temp\cert.cer
#>
[CmdletBinding()]
param(
    [string]$TestUser = 'winrmtest',
    [string]$RemoteAddress = 'LocalSubnet',
    [string]$HostName = '',
    [string]$CertOutPath = 'C:\Temp\winrm-ca.cer',
    [string]$ClientCertPath = '',
    [switch]$AllowUnencrypted,
    [switch]$SkipUser,
    [ValidateRange(1, 10)]
    [int]$ValidYears = 1
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

$serverCertFriendlyName = 'winrm-cli-test-server'

$cs = Get-CimInstance -ClassName Win32_ComputerSystem
if ([string]::IsNullOrWhiteSpace($HostName)) {
    if ($cs.PartOfDomain -and -not [string]::IsNullOrWhiteSpace($cs.Domain)) {
        $HostName = "$($cs.Name).$($cs.Domain)"
    } else {
        $HostName = $env:COMPUTERNAME
    }
}

Write-Host "==> Configuring WinRM test host '$HostName' (RemoteAddress=$RemoteAddress)" -ForegroundColor Cyan

# 0. Synchronize host clock (best-effort) so certificates & Kerberos stay time-valid
Write-Host '==> Synchronizing system clock' -ForegroundColor Cyan
Start-Service -Name W32Time -ErrorAction SilentlyContinue
$prevEAP = $ErrorActionPreference
$ErrorActionPreference = 'Continue'
try {
    $w32tmOut = w32tm /resync /force 2>&1 | Out-String
    if ($LASTEXITCODE -ne 0) {
        Write-Warning "w32tm /resync /force exited with $LASTEXITCODE ($($w32tmOut.Trim())). Verify clock manually if certificate checks fail."
    }
} finally {
    $ErrorActionPreference = $prevEAP
}
Write-Host "    Host UTC time: $((Get-Date).ToUniversalTime().ToString('u'))"

# 1. Local administrator test account (optional; SID-safe for localized/cloned Windows)
if (-not $SkipUser) {
    $existingUser = Get-LocalUser -Name $TestUser -ErrorAction SilentlyContinue
    if ($null -eq $existingUser) {
        $pw1 = Read-Host -AsSecureString "Enter password for new local admin '$TestUser'"
        $pw2 = Read-Host -AsSecureString "Confirm password for '$TestUser'"
        $ptr1 = [IntPtr]::Zero
        $ptr2 = [IntPtr]::Zero
        try {
            $ptr1 = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($pw1)
            $ptr2 = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($pw2)
            $b1 = [Runtime.InteropServices.Marshal]::PtrToStringAuto($ptr1)
            $b2 = [Runtime.InteropServices.Marshal]::PtrToStringAuto($ptr2)
            $passwordsMatch = ($b1 -ceq $b2)
        } finally {
            if ($ptr1 -ne [IntPtr]::Zero) { [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($ptr1) }
            if ($ptr2 -ne [IntPtr]::Zero) { [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($ptr2) }
        }
        if (-not $passwordsMatch) {
            throw "Passwords do not match for '$TestUser'."
        }
        try {
            New-LocalUser -Name $TestUser -Password $pw1 -PasswordNeverExpires -Description 'winrm-cli lab test account' | Out-Null
            Write-Host "    Created local user '$TestUser'."
        } catch {
            throw "Failed to create local user '$TestUser' (verify password meets Windows complexity policy): $_"
        }
    } else {
        Write-Host "    Local user '$TestUser' already exists; keeping existing password."
        Unlock-LocalUser -Name $TestUser -ErrorAction SilentlyContinue
    }

    $adminGroup = Get-LocalGroup -SID 'S-1-5-32-544'
    try {
        Add-LocalGroupMember -Group $adminGroup -Member $TestUser -ErrorAction Stop
        Write-Host "    Added '$TestUser' to '$($adminGroup.Name)'."
    } catch {
        if ($_.FullyQualifiedErrorId -like 'MemberExists*') {
            Write-Host "    '$TestUser' is already a member of '$($adminGroup.Name)'."
        } else {
            throw
        }
    }
}

# On workgroup hosts, UAC strips admin tokens over WinRM for non-built-in local admins.
if (-not $cs.PartOfDomain) {
    $uacKey = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'
    $regObj = Get-ItemProperty -Path $uacKey -Name LocalAccountTokenFilterPolicy -ErrorAction SilentlyContinue
    $curPolicy = $null
    if ($null -ne $regObj -and $null -ne $regObj.PSObject.Properties['LocalAccountTokenFilterPolicy']) {
        $curPolicy = $regObj.LocalAccountTokenFilterPolicy
    }
    if ($curPolicy -ne 1) {
        Write-Warning 'Setting LocalAccountTokenFilterPolicy=1 for workgroup WinRM admin access (lab VMs only).'
        Set-ItemProperty -Path $uacKey -Name LocalAccountTokenFilterPolicy -Value 1 -Type DWord
    }
}

# 2. Enable WinRM service, HTTP listener (5985), and auth providers
Write-Host '==> Enabling PSRemoting and WinRM authentication methods' -ForegroundColor Cyan
Enable-PSRemoting -Force -SkipNetworkProfileCheck | Out-Null
Set-Item -Path 'WSMan:\localhost\Service\Auth\Basic'       -Value $true
Set-Item -Path 'WSMan:\localhost\Service\Auth\Negotiate'   -Value $true
Set-Item -Path 'WSMan:\localhost\Service\Auth\Certificate' -Value $true

if ($AllowUnencrypted) {
    Write-Warning 'Enabling AllowUnencrypted=true (lab use only).'
    Set-Item -Path 'WSMan:\localhost\Service\AllowUnencrypted' -Value $true
} else {
    Set-Item -Path 'WSMan:\localhost\Service\AllowUnencrypted' -Value $false
}

# Enables CredSSP authentication on the WinRM service (server role)
Enable-WSManCredSSP -Role Server -Force | Out-Null

# 3. Collect DNS & IPv4 SANs (handling IP literals properly) and generate TLS server cert
Write-Host '==> Generating self-signed TLS server certificate' -ForegroundColor Cyan
$dnsNames = [System.Collections.Generic.List[string]]::new()
$ipList = [System.Collections.Generic.List[string]]::new()

[System.Net.IPAddress]$parsedHostIP = $null
if ([System.Net.IPAddress]::TryParse($HostName, [ref]$parsedHostIP)) {
    $ipList.Add($parsedHostIP.IPAddressToString)
} else {
    $dnsNames.Add($HostName)
}
if ($env:COMPUTERNAME -ne $HostName) {
    $dnsNames.Add($env:COMPUTERNAME)
}

$detectedIPs = @(
    Get-NetIPAddress -AddressFamily IPv4 |
        Where-Object {
            $_.InterfaceAlias -notmatch 'Loopback' -and
            $_.IPAddress -notlike '169.254.*' -and
            $_.AddressState -eq 'Preferred'
        } |
        Select-Object -ExpandProperty IPAddress -Unique
)
foreach ($ip in $detectedIPs) {
    $ipList.Add($ip)
}

$sanParts = [System.Collections.Generic.List[string]]::new()
foreach ($d in ($dnsNames | Select-Object -Unique)) {
    $sanParts.Add("DNS=$d")
}
foreach ($ip in ($ipList | Select-Object -Unique)) {
    $sanParts.Add("IPAddress=$ip")
}
$sanExt = "2.5.29.17={text}$($sanParts -join '&')"
$ekuExt = '2.5.29.37={text}1.3.6.1.5.5.7.3.1' # Server Authentication

# Note: do NOT pass -DnsName together with a custom 2.5.29.17 TextExtension.
$cert = New-SelfSignedCertificate `
    -Subject "CN=$HostName" `
    -FriendlyName $serverCertFriendlyName `
    -NotAfter (Get-Date).AddYears($ValidYears) `
    -KeyAlgorithm RSA `
    -KeyLength 2048 `
    -HashAlgorithm SHA256 `
    -TextExtension @($sanExt, $ekuExt) `
    -CertStoreLocation 'Cert:\LocalMachine\My'

Write-Host "    Created cert Thumbprint=$($cert.Thumbprint)"
Write-Host "    SANs: $($sanParts -join ', ')"

# 4. Recreate HTTPS listener (5986) cleanly with rollback on failure
Write-Host '==> Configuring WinRM HTTPS listener (TCP 5986)' -ForegroundColor Cyan
$existingHttps = @(
    Get-ChildItem -Path 'WSMan:\localhost\Listener' | Where-Object {
        $_.Keys -contains 'Transport=HTTPS'
    }
)
$prevHost = $null
$prevThumb = $null
if ($existingHttps.Count -gt 0) {
    $props = @(Get-ChildItem -Path $existingHttps[0].PSPath)
    $prevHost = ($props | Where-Object { $_.Name -eq 'Hostname' } | Select-Object -First 1 -ExpandProperty Value)
    $prevThumb = ($props | Where-Object { $_.Name -eq 'CertificateThumbprint' } | Select-Object -First 1 -ExpandProperty Value)
}

foreach ($listener in $existingHttps) {
    Remove-Item -Path $listener.PSPath -Recurse -Force
}

try {
    New-Item -Path 'WSMan:\localhost\Listener' `
        -Transport HTTPS `
        -Address '*' `
        -HostName $HostName `
        -CertificateThumbprint $cert.Thumbprint `
        -Force | Out-Null
} catch {
    if (-not [string]::IsNullOrWhiteSpace($prevThumb) -and -not [string]::IsNullOrWhiteSpace($prevHost)) {
        Write-Warning "HTTPS listener update failed; restoring previous listener ($prevHost / $prevThumb)."
        New-Item -Path 'WSMan:\localhost\Listener' `
            -Transport HTTPS `
            -Address '*' `
            -HostName $prevHost `
            -CertificateThumbprint $prevThumb `
            -Force | Out-Null
    }
    throw
}

# Clean up prior certs created by this script for the same CN after binding succeeds
$staleCerts = @(
    Get-ChildItem -Path 'Cert:\LocalMachine\My' | Where-Object {
        $_.FriendlyName -eq $serverCertFriendlyName -and
        $_.Subject -eq "CN=$HostName" -and
        $_.Thumbprint -ne $cert.Thumbprint
    }
)
foreach ($stale in $staleCerts) {
    Remove-Item -Path $stale.PSPath -Force
    Write-Host "    Removed stale cert Thumbprint=$($stale.Thumbprint)."
}

# Enable TLS client certificate negotiation on port 5986 for --auth cert
Write-Host '==> Enabling client certificate negotiation on HTTP.sys (port 5986)' -ForegroundColor Cyan
$sslInfo = netsh http show sslcert ipport=0.0.0.0:5986
$hashMatch  = $sslInfo | Select-String 'Certificate Hash\s*:\s*(\S+)'
$appIdMatch = $sslInfo | Select-String 'Application ID\s*:\s*(\S+)'
if ($null -eq $hashMatch -or $hashMatch.Matches.Count -eq 0 -or $null -eq $appIdMatch -or $appIdMatch.Matches.Count -eq 0) {
    throw 'Could not read Certificate Hash / Application ID for 0.0.0.0:5986 from netsh http show sslcert.'
}
$sslHash  = $hashMatch.Matches[0].Groups[1].Value
$sslAppId = $appIdMatch.Matches[0].Groups[1].Value
netsh http update sslcert ipport=0.0.0.0:5986 certhash=$sslHash appid=$sslAppId clientcertnegotiation=enable | Out-Null
if ($LASTEXITCODE -ne 0) {
    throw "netsh http update sslcert failed with exit code $LASTEXITCODE."
}
Write-Host '    Negotiate Client Certificate enabled on 0.0.0.0:5986.'

# 5. Export server certificate (DER) for Linux --cacert
$certDir = Split-Path -Path $CertOutPath -Parent
if (-not [string]::IsNullOrWhiteSpace($certDir) -and -not (Test-Path -LiteralPath $certDir)) {
    New-Item -ItemType Directory -Path $certDir -Force | Out-Null
}
Export-Certificate -Cert $cert -FilePath $CertOutPath -Force | Out-Null
Write-Host "    Exported server cert to '$CertOutPath'."

# 6. Disable overly broad built-in WinRM HTTP rules and apply scoped rules
Write-Host "==> Configuring inbound firewall rules (RemoteAddress=$RemoteAddress)" -ForegroundColor Cyan
$builtInHttp = @(Get-NetFirewallRule -Name 'WINRM-HTTP-In-TCP*' -ErrorAction SilentlyContinue)
foreach ($rule in $builtInHttp) {
    Disable-NetFirewallRule -Name $rule.Name | Out-Null
    Write-Host "    Disabled built-in rule '$($rule.Name)' (replaced by scoped rule)."
}

$rules = @(
    @{ Name = 'WinRM HTTPS Test'; Port = 5986 },
    @{ Name = 'WinRM HTTP Test';  Port = 5985 }
)
foreach ($r in $rules) {
    Get-NetFirewallRule -DisplayName $r.Name -ErrorAction SilentlyContinue | Remove-NetFirewallRule
    New-NetFirewallRule `
        -DisplayName $r.Name `
        -Direction Inbound `
        -Protocol TCP `
        -LocalPort $r.Port `
        -Action Allow `
        -RemoteAddress $RemoteAddress | Out-Null
}

# 7. Optional client certificate import & WS-Man mapping (--auth cert)
if (-not [string]::IsNullOrWhiteSpace($ClientCertPath)) {
    if (-not (Test-Path -LiteralPath $ClientCertPath -PathType Leaf)) {
        throw "Client certificate file not found: $ClientCertPath"
    }
    $resolvedClientCert = (Resolve-Path -LiteralPath $ClientCertPath).Path
    Write-Host "==> Importing and mapping client certificate '$resolvedClientCert'" -ForegroundColor Cyan

    # Validate certificate structure and UTC validity BEFORE importing into LocalMachine\Root.
    $probeCert = [System.Security.Cryptography.X509Certificates.X509Certificate2]::new($resolvedClientCert)
    try {
        $upn = $probeCert.GetNameInfo([System.Security.Cryptography.X509Certificates.X509NameType]::UpnName, $false)
        $cn  = $probeCert.GetNameInfo([System.Security.Cryptography.X509Certificates.X509NameType]::SimpleName, $false)
        $mappingSubject = if (-not [string]::IsNullOrWhiteSpace($upn)) { $upn } else { $cn }
        if ([string]::IsNullOrWhiteSpace($mappingSubject)) {
            throw "Could not determine UPN or CN subject from client certificate '$resolvedClientCert'."
        }
        if ($mappingSubject -notlike '*@*') {
            throw "Client certificate subject '$mappingSubject' must be a UPN containing '@' (regenerate with: winrm-cli gencert --cn $TestUser@$HostName)."
        }

        $nowUtc = (Get-Date).ToUniversalTime()
        if ($nowUtc -lt $probeCert.NotBefore.ToUniversalTime() -or $nowUtc -gt $probeCert.NotAfter.ToUniversalTime()) {
            throw "Client cert validity ($($probeCert.NotBefore.ToUniversalTime().ToString('u')) .. $($probeCert.NotAfter.ToUniversalTime().ToString('u'))) does not match host UTC time ($($nowUtc.ToString('u'))). Sync clocks (e.g. w32tm /resync /force) and rerun."
        }
    } finally {
        $probeCert.Dispose()
    }

    Write-Warning 'Importing a self-signed client cert into LocalMachine\Root grants system-wide trust to that key; lab VMs only.'
    $clientCert = Import-Certificate -FilePath $resolvedClientCert -CertStoreLocation 'Cert:\LocalMachine\Root'
    Import-Certificate -FilePath $resolvedClientCert -CertStoreLocation 'Cert:\LocalMachine\TrustedPeople' | Out-Null

    $existingMappings = @(
        Get-ChildItem -Path 'WSMan:\localhost\ClientCertificate' -ErrorAction SilentlyContinue | Where-Object {
            $_.Keys -contains "Issuer=$($clientCert.Thumbprint)" -and
            $_.Keys -contains "Subject=$mappingSubject"
        }
    )
    foreach ($m in $existingMappings) {
        Remove-Item -Path $m.PSPath -Recurse -Force
    }

    Write-Host "    Provide credentials for the local account mapped to client cert subject '$mappingSubject':"
    $cred = Get-Credential -UserName $TestUser -Message "Map client cert ($mappingSubject) to Windows account"
    New-Item -Path 'WSMan:\localhost\ClientCertificate' `
        -Subject $mappingSubject `
        -URI '*' `
        -Issuer $clientCert.Thumbprint `
        -Credential $cred `
        -Force | Out-Null
    Write-Host "    Mapped client cert thumbprint $($clientCert.Thumbprint) (Subject=$mappingSubject)."
}

# 8. Post-setup summary & Linux verification hints
Write-Host "`n==> WinRM listeners:" -ForegroundColor Green
Get-ChildItem -Path 'WSMan:\localhost\Listener' | Format-Table Name, Keys -AutoSize

Write-Host '==> Enabled WinRM firewall rules:' -ForegroundColor Green
Get-NetFirewallRule |
    Where-Object { $_.Enabled -eq 'True' -and ($_.Name -like 'WINRM*' -or $_.DisplayName -like 'WinRM*') } |
    ForEach-Object {
        $addr = (Get-NetFirewallAddressFilter -AssociatedNetFirewallRule $_).RemoteAddress -join ', '
        $port = (Get-NetFirewallPortFilter -AssociatedNetFirewallRule $_).LocalPort -join ', '
        [PSCustomObject]@{
            DisplayName   = $_.DisplayName
            LocalPort     = $port
            RemoteAddress = $addr
        }
    } | Format-Table -AutoSize

$listening5986 = Get-NetTCPConnection -LocalPort 5986 -State Listen -ErrorAction SilentlyContinue
if ($null -eq $listening5986) {
    Write-Warning 'TCP port 5986 is not currently in LISTEN state; inspect WinRM listener configuration.'
}

$certLeaf = Split-Path -Path $CertOutPath -Leaf
Write-Host '==> Next steps on Linux:' -ForegroundColor Green
Write-Host "  1. Copy '$CertOutPath' to Linux and convert DER -> PEM:"
Write-Host "     openssl x509 -inform DER -in $certLeaf -out test/winrm-ca.crt"
Write-Host '  2. Run diagnostic probe:'
Write-Host "     winrm-cli check --host $HostName --https --cacert test/winrm-ca.crt --auth ntlm --username $TestUser --ask-pass"
if ($detectedIPs.Count -gt 0) {
    Write-Host "  (Detected IPv4: $($detectedIPs -join ', '))"
}
