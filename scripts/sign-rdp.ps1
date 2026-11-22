# Signs a .rdp file without rdpsign.exe, so mstsc stops showing the "Unknown remote connection"
# warning once the certificate is trusted (Trusted Root plus the TrustedCertThumbprints policy).
#
# Format as produced by Microsoft's rdpsign.exe (see github.com/nfedera/rdpsign): the security
# relevant settings plus a signscope line, as UTF-16LE with a trailing NUL, signed as a detached
# SHA-256 PKCS#7 message; the signature is prefixed with a 12-byte header and Base64 encoded.
#
# Usage (Windows PowerShell; -ExecutionPolicy Bypass because Windows blocks .ps1 files by default):
#   powershell -ExecutionPolicy Bypass -File C:\Temp\sign-rdp.ps1 -Path C:\Temp\Safari.rdp
# The newest "CN=RDPete Publisher" certificate with a private key is used unless -Thumbprint is given.

param([string] $Path, [string] $Thumbprint)

function Sign-RdpFile {
    param([Parameter(Mandatory)] [string] $Path,
          [Parameter(Mandatory)] [System.Security.Cryptography.X509Certificates.X509Certificate2] $Cert)

    Add-Type -AssemblyName System.Security
    $secure = @(
        @('full address:s:', 'Full Address'), @('alternate full address:s:', 'Alternate Full Address'),
        @('pcb:s:', 'PCB'), @('use redirection server name:i:', 'Use Redirection Server Name'),
        @('server port:i:', 'Server Port'), @('negotiate security layer:i:', 'Negotiate Security Layer'),
        @('enablecredsspsupport:i:', 'EnableCredSspSupport'), @('disableconnectionsharing:i:', 'DisableConnectionSharing'),
        @('autoreconnection enabled:i:', 'AutoReconnection Enabled'), @('gatewayhostname:s:', 'GatewayHostname'),
        @('gatewayusagemethod:i:', 'GatewayUsageMethod'), @('gatewayprofileusagemethod:i:', 'GatewayProfileUsageMethod'),
        @('gatewaycredentialssource:i:', 'GatewayCredentialsSource'), @('support url:s:', 'Support URL'),
        @('promptcredentialonce:i:', 'PromptCredentialOnce'), @('require pre-authentication:i:', 'Require pre-authentication'),
        @('pre-authentication server address:s:', 'Pre-authentication server address'),
        @('alternate shell:s:', 'Alternate Shell'), @('shell working directory:s:', 'Shell Working Directory'),
        @('remoteapplicationprogram:s:', 'RemoteApplicationProgram'),
        @('remoteapplicationexpandworkingdir:s:', 'RemoteApplicationExpandWorkingdir'),
        @('remoteapplicationmode:i:', 'RemoteApplicationMode'), @('remoteapplicationguid:s:', 'RemoteApplicationGuid'),
        @('remoteapplicationname:s:', 'RemoteApplicationName'), @('remoteapplicationicon:s:', 'RemoteApplicationIcon'),
        @('remoteapplicationfile:s:', 'RemoteApplicationFile'),
        @('remoteapplicationfileextensions:s:', 'RemoteApplicationFileExtensions'),
        @('remoteapplicationcmdline:s:', 'RemoteApplicationCmdLine'),
        @('remoteapplicationexpandcmdline:s:', 'RemoteApplicationExpandCmdLine'),
        @('prompt for credentials:i:', 'Prompt For Credentials'), @('authentication level:i:', 'Authentication Level'),
        @('audiomode:i:', 'AudioMode'), @('redirectdrives:i:', 'RedirectDrives'), @('redirectprinters:i:', 'RedirectPrinters'),
        @('redirectcomports:i:', 'RedirectCOMPorts'), @('redirectsmartcards:i:', 'RedirectSmartCards'),
        @('redirectposdevices:i:', 'RedirectPOSDevices'), @('redirectclipboard:i:', 'RedirectClipboard'),
        @('devicestoredirect:s:', 'DevicesToRedirect'), @('drivestoredirect:s:', 'DrivesToRedirect'),
        @('loadbalanceinfo:s:', 'LoadBalanceInfo'), @('redirectdirectx:i:', 'RedirectDirectX'),
        @('rdgiskdcproxy:i:', 'RDGIsKDCProxy'), @('kdcproxyname:s:', 'KDCProxyName'),
        @('eventloguploadaddress:s:', 'EventLogUploadAddress')
    )

    # Existing signature lines are dropped; a missing alternate full address is pinned to the full
    # address so it cannot be added later without breaking the signature.
    $lines = @(Get-Content -LiteralPath $Path | ForEach-Object { $_.Trim() } |
               Where-Object { $_ -and $_ -notmatch '^(signature|signscope):s:' })
    $full = $lines | Where-Object { $_ -like 'full address:s:*' } | Select-Object -First 1
    if ($full -and -not ($lines | Where-Object { $_ -like 'alternate full address:s:*' })) {
        $lines += 'alternate full address:s:' + $full.Substring(15)
    }

    $signLines = @(); $signNames = @()
    foreach ($s in $secure) {
        foreach ($l in $lines) { if ($l.StartsWith($s[0])) { $signLines += $l; $signNames += $s[1] } }
    }
    if ($signNames.Count -eq 0) { throw "No signable settings found in $Path" }
    $scope = 'signscope:s:' + ($signNames -join ',')
    $message = ($signLines -join "`r`n") + "`r`n" + $scope + "`r`n" + [char]0

    $content = New-Object System.Security.Cryptography.Pkcs.ContentInfo -ArgumentList (, [Text.Encoding]::Unicode.GetBytes($message))
    $cms = New-Object System.Security.Cryptography.Pkcs.SignedCms -ArgumentList $content, $true
    $signer = New-Object System.Security.Cryptography.Pkcs.CmsSigner -ArgumentList $Cert
    $signer.DigestAlgorithm = New-Object System.Security.Cryptography.Oid -ArgumentList '2.16.840.1.101.3.4.2.1'
    $signer.IncludeOption = [System.Security.Cryptography.X509Certificates.X509IncludeOption]::EndCertOnly
    $cms.ComputeSignature($signer, $true)
    $sig = $cms.Encode()

    $blob = [byte[]]([BitConverter]::GetBytes([uint32]0x00010001) + [BitConverter]::GetBytes([uint32]1) +
                     [BitConverter]::GetBytes([uint32]$sig.Length) + $sig)
    $out = ($lines -join "`r`n") + "`r`n" + $scope + "`r`n" + 'signature:s:' + [Convert]::ToBase64String($blob) + "`r`n"
    [IO.File]::WriteAllText($Path, $out, [Text.Encoding]::Unicode)
    Write-Host "Signed $Path ($($signNames.Count) settings) with $($Cert.Subject)"
}

if ($Path) {
    $cert = Get-ChildItem Cert:\CurrentUser\My, Cert:\LocalMachine\My |
        Where-Object { $_.HasPrivateKey -and ($(if ($Thumbprint) { $_.Thumbprint -eq $Thumbprint } else { $_.Subject -eq 'CN=RDPete Publisher' })) } |
        Sort-Object NotBefore | Select-Object -Last 1
    if (-not $cert) { throw "No signing certificate found (looked for CN=RDPete Publisher with a private key)" }
    Sign-RdpFile -Path $Path -Cert $cert
    Write-Host "Certificate thumbprint (for TrustedCertThumbprints): $($cert.Thumbprint)"
}
