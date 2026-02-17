#Requires -Version 5.1
<#
.SYNOPSIS
    Internal SSL certificate helper for example.local
    Run this script directly on dc1.example.local (ExampleSubCA)

.DESCRIPTION
    Interactively builds a CSR, submits it to ExampleSubCA using the
    Webserver5y template, and saves the signed .cer, chain .cer, .key and .pfx to
    C:\Installs\Certs\<servername>\

.EXAMPLE
    .\New-InternalCert.ps1

.EXAMPLE
    .\New-InternalCert.ps1 -ServerName webserver01

.NOTES
    Author:  <author>
    Version: 1.0.0

    Changelog:
    1.0.0 - 2026-02-17 - Initial release
#>

[CmdletBinding()]
param(
    [Parameter(Mandatory = $false)]
    [string]$ServerName,

    [Parameter(Mandatory = $false)]
    [switch]$Help
)

# ---------------------------------------------------------------------------
# CONFIGURATION
# ---------------------------------------------------------------------------
$Config = @{
    Domain        = 'example.local'
    CertBaseDir   = 'C:\Certs'
    CAConfig      = 'dc1.example.local\ExampleSubCA'
    Template      = 'Webserver'

    Country       = 'PL'
    State         = 'Pomorskie'
    Locality      = 'Gdansk'
    Organization  = 'Example Organization'
    OrgUnit       = 'Dzial IT'
    Email         = 'admin@example.com'

    KeyLength     = 4096
    HashAlgorithm = 'SHA256'

    # Common name fragments used to locate CA certs in the store for chain building.
    # Adjust if your CA subject names differ.
    RootCAName    = 'ExampleCA'
    SubCAName     = 'ExampleSubCA'
}

# ---------------------------------------------------------------------------
# HELPERS
# ---------------------------------------------------------------------------
function Write-Header {
    Write-Host ""
    # Logo stored as UTF-8 bytes so the script file stays pure ASCII
    $logoBytes = [byte[]]@(
        32, 226, 150, 132, 226, 150, 132, 194, 183, 32, 226, 150, 132, 226, 150, 132,
        226, 150, 132, 32, 46, 226, 150, 132, 226, 150, 132, 226, 150, 132, 32, 32,
        226, 150, 132, 226, 150, 132, 226, 150, 132, 226, 150, 132, 226, 150, 132, 226,
        150, 170, 32, 32, 194, 183, 226, 150, 132, 226, 150, 132, 226, 150, 132, 226,
        150, 170, 32, 32, 32, 226, 150, 132, 226, 150, 132, 194, 183, 32, 32, 226,
        150, 132, 226, 150, 132, 226, 150, 132, 194, 183, 32, 226, 150, 132, 226, 150,
        132, 226, 150, 132, 226, 150, 132, 226, 150, 132, 226, 150, 132, 226, 150, 132,
        226, 150, 132, 32, 46, 13, 10, 226, 150, 144, 226, 150, 136, 32, 226, 150,
        140, 226, 150, 170, 226, 150, 128, 226, 150, 132, 46, 226, 150, 128, 194, 183,
        226, 150, 128, 226, 150, 132, 32, 226, 150, 136, 194, 183, 226, 128, 162, 226,
        150, 136, 226, 150, 136, 32, 32, 226, 150, 136, 226, 150, 136, 32, 226, 150,
        144, 226, 150, 132, 226, 150, 132, 194, 183, 226, 150, 136, 226, 150, 136, 32,
        226, 150, 144, 226, 150, 136, 32, 226, 150, 140, 226, 150, 170, 226, 150, 144,
        226, 150, 136, 32, 226, 150, 128, 226, 150, 136, 32, 226, 128, 162, 226, 150,
        136, 226, 150, 136, 32, 32, 226, 150, 128, 226, 150, 132, 46, 226, 150, 128,
        194, 183, 13, 10, 226, 150, 136, 226, 150, 136, 32, 226, 150, 132, 226, 150,
        132, 226, 150, 144, 226, 150, 128, 226, 150, 128, 226, 150, 170, 226, 150, 132,
        226, 150, 144, 226, 150, 128, 226, 150, 128, 226, 150, 132, 32, 32, 226, 150,
        144, 226, 150, 136, 46, 226, 150, 170, 226, 150, 144, 226, 150, 136, 194, 183,
        226, 150, 136, 226, 150, 136, 226, 150, 170, 32, 226, 150, 144, 226, 150, 136,
        194, 183, 226, 150, 136, 226, 150, 136, 32, 226, 150, 132, 226, 150, 132, 226,
        150, 132, 226, 150, 136, 226, 150, 128, 226, 150, 128, 226, 150, 136, 32, 32,
        226, 150, 144, 226, 150, 136, 46, 226, 150, 170, 226, 150, 144, 226, 150, 128,
        226, 150, 128, 226, 150, 170, 226, 150, 132, 13, 10, 226, 150, 144, 226, 150,
        136, 226, 150, 136, 226, 150, 136, 226, 150, 140, 226, 150, 144, 226, 150, 136,
        226, 150, 132, 226, 150, 132, 226, 150, 140, 226, 150, 144, 226, 150, 136, 226,
        128, 162, 226, 150, 136, 226, 150, 140, 32, 226, 150, 144, 226, 150, 136, 226,
        150, 140, 194, 183, 226, 150, 144, 226, 150, 136, 226, 150, 140, 226, 150, 136,
        226, 150, 136, 226, 150, 140, 46, 226, 150, 144, 226, 150, 136, 226, 150, 140,
        226, 150, 144, 226, 150, 136, 226, 150, 136, 226, 150, 136, 226, 150, 140, 226,
        150, 144, 226, 150, 136, 32, 226, 150, 170, 226, 150, 144, 226, 150, 140, 32,
        226, 150, 144, 226, 150, 136, 226, 150, 140, 194, 183, 226, 150, 144, 226, 150,
        136, 226, 150, 132, 226, 150, 132, 226, 150, 140, 13, 10, 194, 183, 226, 150,
        128, 226, 150, 128, 226, 150, 128, 32, 32, 226, 150, 128, 226, 150, 128, 226,
        150, 128, 32, 46, 226, 150, 128, 32, 32, 226, 150, 128, 32, 226, 150, 128,
        226, 150, 128, 226, 150, 128, 32, 226, 150, 128, 226, 150, 128, 226, 150, 128,
        226, 150, 128, 226, 150, 128, 226, 150, 128, 32, 226, 150, 128, 226, 150, 128,
        226, 150, 128, 194, 183, 226, 150, 128, 226, 150, 128, 226, 150, 128, 32, 32,
        226, 150, 128, 32, 32, 226, 150, 128, 32, 32, 226, 150, 128, 226, 150, 128,
        226, 150, 128, 32, 32, 226, 150, 128, 226, 150, 128, 226, 150, 128, 32, 13,
        10, 32, 226, 150, 132, 226, 150, 132, 226, 150, 132, 194, 183, 32, 46, 226,
        150, 132, 226, 150, 132, 32, 194, 183, 32, 46, 226, 150, 132, 226, 150, 132,
        32, 194, 183, 32, 226, 150, 170, 32, 32, 46, 226, 150, 132, 226, 150, 132,
        32, 194, 183, 32, 226, 150, 132, 226, 150, 132, 226, 150, 132, 226, 150, 132,
        226, 150, 132, 32, 226, 150, 132, 226, 150, 132, 226, 150, 132, 194, 183, 32,
        32, 226, 150, 144, 32, 226, 150, 132, 32, 226, 150, 132, 226, 150, 132, 226,
        150, 132, 226, 150, 132, 226, 150, 132, 32, 32, 32, 13, 10, 226, 150, 144,
        226, 150, 136, 32, 226, 150, 128, 226, 150, 136, 32, 226, 150, 144, 226, 150,
        136, 32, 226, 150, 128, 46, 32, 226, 150, 144, 226, 150, 136, 32, 226, 150,
        128, 46, 32, 226, 150, 136, 226, 150, 136, 32, 226, 150, 144, 226, 150, 136,
        32, 226, 150, 128, 46, 32, 226, 128, 162, 226, 150, 136, 226, 150, 136, 32,
        32, 226, 150, 144, 226, 150, 136, 32, 226, 150, 128, 226, 150, 136, 32, 226,
        128, 162, 226, 150, 136, 226, 150, 140, 226, 150, 144, 226, 150, 136, 226, 128,
        162, 226, 150, 136, 226, 150, 136, 32, 32, 32, 32, 32, 13, 10, 226, 150,
        132, 226, 150, 136, 226, 150, 128, 226, 150, 128, 226, 150, 136, 32, 226, 150,
        132, 226, 150, 128, 226, 150, 128, 226, 150, 128, 226, 150, 136, 226, 150, 132,
        226, 150, 132, 226, 150, 128, 226, 150, 128, 226, 150, 128, 226, 150, 136, 226,
        150, 132, 226, 150, 144, 226, 150, 136, 194, 183, 226, 150, 132, 226, 150, 128,
        226, 150, 128, 226, 150, 128, 226, 150, 136, 226, 150, 132, 32, 226, 150, 144,
        226, 150, 136, 46, 226, 150, 170, 226, 150, 132, 226, 150, 136, 226, 150, 128,
        226, 150, 128, 226, 150, 136, 32, 226, 150, 144, 226, 150, 136, 226, 150, 144,
        226, 150, 144, 226, 150, 140, 32, 226, 150, 144, 226, 150, 136, 46, 226, 150,
        170, 32, 32, 32, 13, 10, 226, 150, 144, 226, 150, 136, 32, 226, 150, 170,
        226, 150, 144, 226, 150, 140, 226, 150, 144, 226, 150, 136, 226, 150, 132, 226,
        150, 170, 226, 150, 144, 226, 150, 136, 226, 150, 144, 226, 150, 136, 226, 150,
        132, 226, 150, 170, 226, 150, 144, 226, 150, 136, 226, 150, 144, 226, 150, 136,
        226, 150, 140, 226, 150, 144, 226, 150, 136, 226, 150, 132, 226, 150, 170, 226,
        150, 144, 226, 150, 136, 32, 226, 150, 144, 226, 150, 136, 226, 150, 140, 194,
        183, 226, 150, 144, 226, 150, 136, 32, 226, 150, 170, 226, 150, 144, 226, 150,
        140, 226, 150, 136, 226, 150, 136, 226, 150, 144, 226, 150, 136, 226, 150, 140,
        32, 226, 150, 144, 226, 150, 136, 226, 150, 140, 194, 183, 32, 32, 32, 13,
        10, 32, 226, 150, 128, 32, 32, 226, 150, 128, 32, 32, 226, 150, 128, 226,
        150, 128, 226, 150, 128, 226, 150, 128, 32, 32, 226, 150, 128, 226, 150, 128,
        226, 150, 128, 226, 150, 128, 32, 226, 150, 128, 226, 150, 128, 226, 150, 128,
        32, 226, 150, 128, 226, 150, 128, 226, 150, 128, 226, 150, 128, 32, 32, 226,
        150, 128, 226, 150, 128, 226, 150, 128, 32, 32, 226, 150, 128, 32, 32, 226,
        150, 128, 32, 226, 150, 128, 226, 150, 128, 32, 226, 150, 136, 226, 150, 170,
        32, 226, 150, 128, 226, 150, 128, 226, 150, 128, 32, 32, 32, 32
    )
    $logo = [System.Text.Encoding]::UTF8.GetString($logoBytes)
    Write-Host $logo -ForegroundColor Cyan
    Write-Host ""
}

function Write-Usage {
    Write-Host "  Usage:" -ForegroundColor White
    Write-Host "    .\New-InternalCert.ps1"
    Write-Host "    .\New-InternalCert.ps1 -ServerName <hostname>"
    Write-Host ""
    Write-Host "  Examples:"
    Write-Host "    .\New-InternalCert.ps1 -ServerName webserver01"
    Write-Host "    .\New-InternalCert.ps1 -ServerName sql01"
    Write-Host ""
    Write-Host "  Output (C:\Installs\Certs\<name>\):"
    Write-Host "    <name>.inf          certreq configuration"
    Write-Host "    <name>.csr          certificate signing request"
    Write-Host "    <name>.cer          signed certificate (leaf only)"
    Write-Host "    <name>-chain.cer    full chain (cert + SubCA + Root CA)"
    Write-Host "    <name>.key          private key (PEM, PKCS#1 RSA)"
    Write-Host "    <name>.pfx          PKCS#12 with private key and full chain"
    Write-Host ""
    Write-Host "  CA      : " -NoNewline; Write-Host $Config.CAConfig -ForegroundColor Yellow
    Write-Host "  Template: " -NoNewline; Write-Host $Config.Template  -ForegroundColor Yellow
    Write-Host "  KeyLen  : " -NoNewline; Write-Host $Config.KeyLength  -ForegroundColor Yellow
    Write-Host ""
}

function Write-Step {
    param([string]$Message)
    Write-Host " >> " -ForegroundColor Cyan -NoNewline
    Write-Host $Message
}

function Write-Success {
    param([string]$Message)
    Write-Host " OK " -ForegroundColor Green -NoNewline
    Write-Host $Message
}

function Write-Warn {
    param([string]$Message)
    Write-Host " !! " -ForegroundColor Yellow -NoNewline
    Write-Host $Message
}

function Write-Fail {
    param([string]$Message)
    Write-Host " XX " -ForegroundColor Red -NoNewline
    Write-Host $Message
    exit 1
}

# ---------------------------------------------------------------------------
# STEP 1 - Server name and FQDN
# ---------------------------------------------------------------------------
function Get-TargetServerName {
    if (-not $ServerName) {
        Write-Host "  Server name (e.g. 'webserver01'): " -NoNewline
        $script:ServerName = (Read-Host).Trim().ToLower()
    }
    if ([string]::IsNullOrWhiteSpace($script:ServerName)) {
        Write-Fail "Server name cannot be empty."
    }
    $fqdn = "$($script:ServerName).$($Config.Domain)"
    Write-Success "FQDN: $fqdn"
    return @{ Short = $script:ServerName; FQDN = $fqdn }
}

# ---------------------------------------------------------------------------
# STEP 2 - Subject Alternative Names
# ---------------------------------------------------------------------------
function Get-SANEntries {
    param([string]$FQDN)

    $sans = [System.Collections.Generic.List[string]]::new()
    $sans.Add("dns=$FQDN")

    Write-Host ""
    Write-Host "  Add additional Subject Alternative Names? [y/N]: " -NoNewline
    $answer = (Read-Host).Trim().ToLower()

    if ($answer -eq 'y') {
        Write-Host ""
        Write-Step "Additional DNS names (empty line to finish):"
        while ($true) {
            Write-Host "    DNS: " -NoNewline
            $entry = (Read-Host).Trim()
            if ([string]::IsNullOrWhiteSpace($entry)) { break }
            $sans.Add("dns=$entry")
            Write-Success "Added DNS: $entry"
        }

        Write-Host ""
        Write-Step "IP addresses (empty line to finish):"
        while ($true) {
            Write-Host "    IP: " -NoNewline
            $entry = (Read-Host).Trim()
            if ([string]::IsNullOrWhiteSpace($entry)) { break }
            $parsed = [System.Net.IPAddress]::None
            if ([System.Net.IPAddress]::TryParse($entry, [ref]$parsed)) {
                $sans.Add("ipaddress=$entry")
                Write-Success "Added IP: $entry"
            } else {
                Write-Warn "'$entry' is not a valid IP address - skipped."
            }
        }
    }

    Write-Success "SANs: $($sans -join ', ')"
    return $sans
}

# ---------------------------------------------------------------------------
# STEP 3 - Build INF and generate CSR
# ---------------------------------------------------------------------------
function New-CertRequest {
    param(
        [string]$SrvName,
        [string]$FQDN,
        [System.Collections.Generic.List[string]]$SANs,
        [string]$CertDir
    )

    $infFile = Join-Path $CertDir "$SrvName.inf"
    $csrFile = Join-Path $CertDir "$SrvName.csr"

    $subject = "CN=$FQDN, OU=$($Config.OrgUnit), O=$($Config.Organization), L=$($Config.Locality), S=$($Config.State), C=$($Config.Country), E=$($Config.Email)"

    # Build INF as a list of strings to avoid here-string parser issues
    $inf = [System.Collections.Generic.List[string]]::new()
    $inf.Add('[Version]')
    $inf.Add('Signature = "$Windows NT$"')
    $inf.Add('')
    $inf.Add('[NewRequest]')
    $inf.Add("Subject               = `"$subject`"")
    $inf.Add("KeyLength             = $($Config.KeyLength)")
    $inf.Add('KeyAlgorithm          = RSA')
    $inf.Add("HashAlgorithm         = $($Config.HashAlgorithm)")
    $inf.Add('Exportable            = TRUE')
    $inf.Add('MachineKeySet         = TRUE')
    $inf.Add('RequestType           = PKCS10')
    $inf.Add('KeyUsage              = 0xa0')
    $inf.Add('SMIME                 = FALSE')
    $inf.Add('')
    $inf.Add('[EnhancedKeyUsageExtension]')
    $inf.Add('OID = 1.3.6.1.5.5.7.3.1 ; Server Authentication')
    $inf.Add('OID = 1.3.6.1.5.5.7.3.2 ; Client Authentication')
    $inf.Add('')
    $inf.Add('[Extensions]')
    $inf.Add('; Subject Alternative Names')
    # The literal {text} tag is required by certreq - stored in single quotes, safe from PS parser
    $sanHeader = '2.5.29.17 = "{text}"'
    $inf.Add($sanHeader)
    foreach ($san in $SANs) {
        $inf.Add("_continue_ = `"$san&`"")
    }
    $inf.Add('')
    $inf.Add('[RequestAttributes]')
    $inf.Add("CertificateTemplate = $($Config.Template)")

    Write-Step "Writing INF file..."
    Set-Content -Path $infFile -Value $inf -Encoding ASCII
    Write-Success "INF: $infFile"

    Write-Step "Generating CSR..."
    $out = & certreq -new -f $infFile $csrFile 2>&1
    if ($LASTEXITCODE -ne 0) {
        Write-Host $out
        Write-Fail "certreq -new failed (exit $LASTEXITCODE)"
    }
    Write-Success "CSR: $csrFile"
    return $csrFile
}

# ---------------------------------------------------------------------------
# STEP 4 - Submit to CA
# ---------------------------------------------------------------------------
function Submit-CertRequest {
    param(
        [string]$SrvName,
        [string]$CSRFile,
        [string]$CertDir
    )

    $cerFile = Join-Path $CertDir "$SrvName.cer"

    Write-Step "Submitting to $($Config.CAConfig)..."
    Write-Step "Template: $($Config.Template)"

    $out = & certreq -submit `
        -attrib "CertificateTemplate:$($Config.Template)" `
        -config $Config.CAConfig `
        $CSRFile `
        $cerFile `
        2>&1

    if ($LASTEXITCODE -ne 0) {
        Write-Host $out
        Write-Fail "certreq -submit failed (exit $LASTEXITCODE)"
    }

    Write-Success "Certificate issued: $cerFile"
    return $cerFile
}

# ---------------------------------------------------------------------------
# Helper - find a cert in a store by CN fragment
# ---------------------------------------------------------------------------
function Find-CertBySubject {
    param(
        [string]$SubjectFragment,
        [string]$StoreName,
        [string]$StoreLocation
    )

    $storeNameEnum     = [System.Security.Cryptography.X509Certificates.StoreName]$StoreName
    $storeLocationEnum = [System.Security.Cryptography.X509Certificates.StoreLocation]$StoreLocation
    $store = New-Object System.Security.Cryptography.X509Certificates.X509Store($storeNameEnum, $storeLocationEnum)
    $store.Open([System.Security.Cryptography.X509Certificates.OpenFlags]::ReadOnly)
    try {
        $match = $store.Certificates | Where-Object {
            $_.Subject -like "*$SubjectFragment*"
        } | Sort-Object NotAfter -Descending | Select-Object -First 1
        return $match
    }
    finally {
        $store.Close()
    }
}

# ---------------------------------------------------------------------------
# STEP 5 - Accept cert, export PFX with full chain, extract PEM key
# ---------------------------------------------------------------------------
function Export-KeyAsPem {
    param(
        [string]$SrvName,
        [string]$CerFile,
        [string]$CertDir
    )

    $pfxFile = Join-Path $CertDir "$SrvName.pfx"
    $keyFile = Join-Path $CertDir "$SrvName.key"

    Write-Host ""
    Write-Step "PFX export password:"
    $ss1 = Read-Host -AsSecureString "    Password"
    $ss2 = Read-Host -AsSecureString "    Confirm "

    $p1 = [Runtime.InteropServices.Marshal]::PtrToStringAuto(
              [Runtime.InteropServices.Marshal]::SecureStringToBSTR($ss1))
    $p2 = [Runtime.InteropServices.Marshal]::PtrToStringAuto(
              [Runtime.InteropServices.Marshal]::SecureStringToBSTR($ss2))

    if ($p1 -ne $p2)                          { Write-Fail "Passwords do not match." }
    if ([string]::IsNullOrWhiteSpace($p1))    { Write-Fail "Password cannot be empty." }

    # Accept cert into machine store - links it with the pending private key
    Write-Step "Accepting certificate into machine store..."
    $out = & certreq -accept -machine $CerFile 2>&1
    if ($LASTEXITCODE -ne 0) {
        Write-Host $out
        Write-Fail "certreq -accept failed (exit $LASTEXITCODE)"
    }
    Write-Success "Certificate accepted."

    # Locate the issued cert in My store by thumbprint
    Write-Step "Locating certificate with private key..."
    $certFromFile = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2 $CerFile
    $thumbprint   = $certFromFile.Thumbprint

    $myStore = New-Object System.Security.Cryptography.X509Certificates.X509Store(
        [System.Security.Cryptography.X509Certificates.StoreName]::My,
        "LocalMachine")
    $myStore.Open([System.Security.Cryptography.X509Certificates.OpenFlags]::ReadWrite)

    try {
        $issuedCert = $myStore.Certificates | Where-Object { $_.Thumbprint -eq $thumbprint }
        if (-not $issuedCert)               { Write-Fail "Certificate not found in store (thumbprint: $thumbprint)" }
        if (-not $issuedCert.HasPrivateKey) { Write-Fail "Certificate has no associated private key." }
        Write-Success "Found (thumbprint: $thumbprint)"

        # Locate SubCA cert from CA store
        Write-Step "Locating SubCA certificate ($($Config.SubCAName))..."
        $subCACert = Find-CertBySubject -SubjectFragment $Config.SubCAName `
            -StoreName "CertificateAuthority" `
            -StoreLocation "LocalMachine"
        if (-not $subCACert) {
            Write-Warn "SubCA cert not found in CA store - trying Root store..."
            $subCACert = Find-CertBySubject -SubjectFragment $Config.SubCAName `
                -StoreName "Root" `
                -StoreLocation "LocalMachine"
        }
        if ($subCACert) {
            Write-Success "SubCA: $($subCACert.Subject)"
        } else {
            Write-Warn "SubCA certificate not found - PFX chain may be incomplete."
        }

        # Locate Root CA cert from Root store
        Write-Step "Locating Root CA certificate ($($Config.RootCAName))..."
        $rootCACert = Find-CertBySubject -SubjectFragment $Config.RootCAName `
            -StoreName "Root" `
            -StoreLocation "LocalMachine"
        if ($rootCACert) {
            Write-Success "Root CA: $($rootCACert.Subject)"
        } else {
            Write-Warn "Root CA certificate not found - PFX chain may be incomplete."
        }

        # Build collection: issued cert first, then SubCA, then Root CA
        $collection = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2Collection
        $collection.Add($issuedCert) | Out-Null
        if ($subCACert)  { $collection.Add($subCACert)  | Out-Null }
        if ($rootCACert) { $collection.Add($rootCACert) | Out-Null }

        # Export PFX with full chain
        Write-Step "Exporting PFX with full chain..."
        $pfxBytes = $collection.Export(
            [System.Security.Cryptography.X509Certificates.X509ContentType]::Pfx, $p1)
        [System.IO.File]::WriteAllBytes($pfxFile, $pfxBytes)
        Write-Success "PFX (with chain): $pfxFile"

        # Extract private key as PKCS#1 PEM.
        # PS 5.1 / .NET 4.x does not have GetRSAPrivateKey() - use the legacy
        # $cert.PrivateKey property which returns RSACryptoServiceProvider directly.
        Write-Step "Extracting private key to PEM..."
        $pfxCert = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2(
            $pfxFile, $p1,
            [System.Security.Cryptography.X509Certificates.X509KeyStorageFlags]::Exportable)

        $csp = $pfxCert.PrivateKey
        if (-not $csp) { Write-Fail "Could not get private key from PFX." }
        $rsaParams = $csp.ExportParameters($true)

        # Build PKCS#1 RSAPrivateKey DER manually then wrap in PEM headers.
        # Helper: encode a byte array as a DER INTEGER element.
        function ConvertTo-DerInt {
            param([byte[]]$val)
            $i = 0
            while ($i -lt ($val.Length - 1) -and $val[$i] -eq 0) { $i++ }
            $val = $val[$i..($val.Length - 1)]
            if ($val[0] -band 0x80) { $val = @([byte]0x00) + $val }
            $n = $val.Length
            if ($n -lt 128)  { return [byte[]](@(0x02, [byte]$n) + $val) }
            elseif ($n -lt 256) { return [byte[]](@(0x02, 0x81, [byte]$n) + $val) }
            else { return [byte[]](@(0x02, 0x82, [byte]($n -shr 8), [byte]($n -band 0xFF)) + $val) }
        }
        function ConvertTo-DerLen {
            param([int]$n)
            if ($n -lt 128)     { return [byte[]]@([byte]$n) }
            elseif ($n -lt 256) { return [byte[]]@(0x81, [byte]$n) }
            else                { return [byte[]]@(0x82, [byte]($n -shr 8), [byte]($n -band 0xFF)) }
        }

        $inner  = [byte[]]@(0x02, 0x01, 0x00) `
                + (ConvertTo-DerInt $rsaParams.Modulus) `
                + (ConvertTo-DerInt $rsaParams.Exponent) `
                + (ConvertTo-DerInt $rsaParams.D) `
                + (ConvertTo-DerInt $rsaParams.P) `
                + (ConvertTo-DerInt $rsaParams.Q) `
                + (ConvertTo-DerInt $rsaParams.DP) `
                + (ConvertTo-DerInt $rsaParams.DQ) `
                + (ConvertTo-DerInt $rsaParams.InverseQ)
        $seq    = [byte[]](@(0x30) + (ConvertTo-DerLen $inner.Length) + $inner)

        $b64 = [Convert]::ToBase64String($seq, [Base64FormattingOptions]::InsertLineBreaks)
        $pem = "-----BEGIN RSA PRIVATE KEY-----" + [System.Environment]::NewLine `
             + $b64                              + [System.Environment]::NewLine `
             + "-----END RSA PRIVATE KEY-----"
        Set-Content -Path $keyFile -Value $pem -Encoding ASCII
        Write-Success "Key (PKCS#1 PEM): $keyFile"

        # Remove issued cert from machine store
        Write-Step "Removing issued certificate from machine store..."
        $myStore.Remove($issuedCert)
        Write-Success "Machine store cleaned up."
    }
    finally {
        $myStore.Close()
    }

    $p1 = $null
    $p2 = $null
    return $keyFile
}

# ---------------------------------------------------------------------------
# STEP 6 - Build chain .cer (PEM concatenation: cert + SubCA + Root CA)
# ---------------------------------------------------------------------------
function Export-ChainCer {
    param(
        [string]$SrvName,
        [string]$CerFile,
        [string]$CertDir
    )

    $chainFile = Join-Path $CertDir "$SrvName-chain.cer"
    $nl = [System.Environment]::NewLine

    Write-Step "Building certificate chain file..."

    # Load issued cert and convert to PEM
    $issuedCert  = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2 $CerFile
    $issuedB64   = [Convert]::ToBase64String($issuedCert.RawData, [Base64FormattingOptions]::InsertLineBreaks)
    $issuedPem   = "-----BEGIN CERTIFICATE-----" + $nl + $issuedB64 + $nl + "-----END CERTIFICATE-----"

    # Locate SubCA cert
    $subCACert = Find-CertBySubject -SubjectFragment $Config.SubCAName `
        -StoreName "CertificateAuthority" `
        -StoreLocation "LocalMachine"
    if (-not $subCACert) {
        $subCACert = Find-CertBySubject -SubjectFragment $Config.SubCAName `
            -StoreName "Root" `
            -StoreLocation "LocalMachine"
    }

    # Locate Root CA cert
    $rootCACert = Find-CertBySubject -SubjectFragment $Config.RootCAName `
        -StoreName "Root" `
        -StoreLocation "LocalMachine"

    # Concatenate: issued cert -> SubCA -> Root CA
    $chainParts = [System.Collections.Generic.List[string]]::new()
    $chainParts.Add($issuedPem)

    if ($subCACert) {
        $b64 = [Convert]::ToBase64String($subCACert.RawData, [Base64FormattingOptions]::InsertLineBreaks)
        $chainParts.Add("-----BEGIN CERTIFICATE-----" + $nl + $b64 + $nl + "-----END CERTIFICATE-----")
    } else {
        Write-Warn "SubCA cert not found - chain file will be incomplete."
    }

    if ($rootCACert) {
        $b64 = [Convert]::ToBase64String($rootCACert.RawData, [Base64FormattingOptions]::InsertLineBreaks)
        $chainParts.Add("-----BEGIN CERTIFICATE-----" + $nl + $b64 + $nl + "-----END CERTIFICATE-----")
    } else {
        Write-Warn "Root CA cert not found - chain file will be incomplete."
    }

    $chainContent = $chainParts -join $nl
    Set-Content -Path $chainFile -Value $chainContent -Encoding ASCII
    Write-Success "Chain CER: $chainFile"
    return $chainFile
}

# ---------------------------------------------------------------------------
# STEP 7 - Show certificate details
# ---------------------------------------------------------------------------
function Show-CertDetails {
    param([string]$CerFile)

    Write-Host ""
    Write-Step "Certificate details:"
    try {
        $cert = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2 $CerFile
        Write-Host "    Subject   : $($cert.Subject)"    -ForegroundColor White
        Write-Host "    Issuer    : $($cert.Issuer)"     -ForegroundColor White
        Write-Host "    Valid from: $($cert.NotBefore.ToString('yyyy-MM-dd'))" -ForegroundColor White
        Write-Host "    Valid to  : $($cert.NotAfter.ToString('yyyy-MM-dd'))"  -ForegroundColor White
        Write-Host "    Thumbprint: $($cert.Thumbprint)" -ForegroundColor White
        $sanExt = $cert.Extensions | Where-Object { $_.Oid.FriendlyName -eq 'Subject Alternative Name' }
        if ($sanExt) {
            Write-Host "    SANs      : $($sanExt.Format($false))" -ForegroundColor White
        }
    }
    catch {
        Write-Warn "Could not parse certificate: $_"
    }
}

# ---------------------------------------------------------------------------
# STEP 8 - Summary
# ---------------------------------------------------------------------------
function Show-Summary {
    param([string]$SrvName, [string]$FQDN, [string]$CertDir)

    Write-Host ""
    Write-Host "================================================" -ForegroundColor Green
    Write-Host "  Certificate issuance complete!" -ForegroundColor Green
    Write-Host "================================================" -ForegroundColor Green
    Write-Host ""
    Write-Host "  FQDN      : " -NoNewline; Write-Host $FQDN -ForegroundColor White
    Write-Host "  Directory : " -NoNewline; Write-Host $CertDir -ForegroundColor White
    Write-Host ""
    Write-Host "  Output files:" -ForegroundColor Gray
    Write-Host "    $SrvName.inf          - certreq config" -ForegroundColor Gray
    Write-Host "    $SrvName.csr          - certificate signing request" -ForegroundColor Gray
    Write-Host "    $SrvName.cer          - signed certificate (leaf only)" -ForegroundColor Gray
    Write-Host "    $SrvName-chain.cer    - full chain (cert + SubCA + Root CA)" -ForegroundColor Gray
    Write-Host "    $SrvName.key          - private key (PEM, PKCS#1 RSA)" -ForegroundColor Gray
    Write-Host "    $SrvName.pfx          - PKCS#12 with private key and full chain" -ForegroundColor Gray
    Write-Host ""
    Write-Warn "Copy .cer/.key or -chain.cer/.key to the target Linux server."
    Write-Warn "Keep .key and .pfx secure."
    Write-Host ""
}

# ---------------------------------------------------------------------------
# MAIN
# ---------------------------------------------------------------------------
if ($Help) {
    Write-Header
    Write-Usage
    exit 0
}

Write-Header

$info       = Get-TargetServerName
$serverName = $info.Short
$fqdn       = $info.FQDN

$certDir = Join-Path $Config.CertBaseDir $serverName
Write-Step "Output directory: $certDir"
New-Item -ItemType Directory -Path $certDir -Force | Out-Null
Write-Success "Directory ready."

Write-Host ""
$sans = Get-SANEntries -FQDN $fqdn

Write-Host ""
Write-Step "Generating private key and CSR..."
$csrFile = New-CertRequest -SrvName $serverName -FQDN $fqdn -SANs $sans -CertDir $certDir

Write-Host ""
$cerFile = Submit-CertRequest -SrvName $serverName -CSRFile $csrFile -CertDir $certDir

Write-Host ""
$keyFile   = Export-KeyAsPem  -SrvName $serverName -CerFile $cerFile -CertDir $certDir

Write-Host ""
$chainFile = Export-ChainCer  -SrvName $serverName -CerFile $cerFile -CertDir $certDir

Show-CertDetails -CerFile $cerFile

Show-Summary -SrvName $serverName -FQDN $fqdn -CertDir $certDir
