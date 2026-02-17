# Internal SSL Certificate Assistant

PowerShell script for automated internal SSL certificate generation using a Windows Enterprise Certificate Authority.

```
 ▄▄· ▄▄▄ .▄▄▄  ▄▄▄▄▄▪  ·▄▄▄▪   ▄▄·  ▄▄▄· ▄▄▄▄▄▄▄▄ .
▐█ ▌▪▀▄.▀·▀▄ █·•██  ██ ▐▄▄·██ ▐█ ▌▪▐█ ▀█ •██  ▀▄.▀·
██ ▄▄▐▀▀▪▄▐▀▀▄  ▐█.▪▐█·██▪ ▐█·██ ▄▄▄█▀▀█  ▐█.▪▐▀▀▪▄
▐███▌▐█▄▄▌▐█•█▌ ▐█▌·▐█▌██▌.▐█▌▐███▌▐█ ▪▐▌ ▐█▌·▐█▄▄▌
·▀▀▀  ▀▀▀ .▀  ▀ ▀▀▀ ▀▀▀▀▀▀ ▀▀▀·▀▀▀  ▀  ▀  ▀▀▀  ▀▀▀ 
 ▄▄▄· .▄▄ · .▄▄ · ▪  .▄▄ · ▄▄▄▄▄ ▄▄▄·  ▐ ▄ ▄▄▄▄▄   
▐█ ▀█ ▐█ ▀. ▐█ ▀. ██ ▐█ ▀. •██  ▐█ ▀█ •█▌▐█•██     
▄█▀▀█ ▄▀▀▀█▄▄▀▀▀█▄▐█·▄▀▀▀█▄ ▐█.▪▄█▀▀█ ▐█▐▐▌ ▐█.▪   
▐█ ▪▐▌▐█▄▪▐█▐█▄▪▐█▐█▌▐█▄▪▐█ ▐█▌·▐█ ▪▐▌██▐█▌ ▐█▌·   
 ▀  ▀  ▀▀▀▀  ▀▀▀▀ ▀▀▀ ▀▀▀▀  ▀▀▀  ▀  ▀ ▀▀ █▪ ▀▀▀    
```

## Features

- **Interactive CSR Generation** — prompts for server name and SANs (DNS, IP)
- **Automated CA Submission** — submits to your Enterprise CA with configurable template
- **Full Chain Export** — generates both single-cert and full-chain `.cer` files
- **Private Key Extraction** — exports PKCS#1 PEM key compatible with nginx/Apache
- **PFX with Chain** — creates password-protected PKCS#12 bundle with full trust chain
- **Pure PowerShell** — no OpenSSL dependency, works on Windows Server 2012 R2+

## Requirements

- **Windows Server** with access to an Enterprise Certificate Authority
- **PowerShell 5.1+** (built into Windows Server 2016+)
- **Permissions** to submit certificate requests to the CA
- **CA Template** configured for server authentication (e.g., `WebServer`, `Webserver5y`)

## Quick Start

1. **Download** `New-InternalCert.ps1` to your CA server (e.g., `C:\Scripts\`)

2. **Configure** the script — edit the `$Config` block at the top:

```powershell
$Config = @{
    Domain        = 'example.local'          # Your AD domain
    CertBaseDir   = 'C:\Certs'               # Output directory
    CAConfig      = 'dc1.example.local\ExampleSubCA'  # CA server\CA name
    Template      = 'Webserver'              # Certificate template name
    
    # Subject fields (adjust to your organization)
    Country       = 'US'
    State         = 'California'
    Locality      = 'San Francisco'
    Organization  = 'Example Organization'
    OrgUnit       = 'IT Department'
    Email         = 'admin@example.com'
    
    KeyLength     = 4096                     # RSA key size (2048 or 4096)
    HashAlgorithm = 'SHA256'
    
    # CA certificate names for chain building
    RootCAName    = 'ExampleCA'              # Root CA CN fragment
    SubCAName     = 'ExampleSubCA'           # Issuing CA CN fragment
}
```

3. **Run** the script:

```powershell
.\New-InternalCert.ps1
```

or with a pre-specified server name:

```powershell
.\New-InternalCert.ps1 -ServerName webserver01
```

## Configuration Guide

### Required Settings

| Setting | Description | Example |
|---------|-------------|---------|
| `Domain` | Your Active Directory domain | `company.local` |
| `CAConfig` | CA server FQDN and CA name | `ca.company.local\CompanySubCA` |
| `Template` | Certificate template configured on your CA | `WebServer`, `Webserver5y` |
| `CertBaseDir` | Where certificates will be saved | `C:\Certs`, `D:\Certificates` |

### Finding Your CA Configuration

**To find your CA name:**

```powershell
# On the CA server
certutil -config - -ping
```

**To list available templates:**

```powershell
certutil -CATemplates
```

**To verify template permissions:**

Ensure the account running the script has **Enroll** permissions on the certificate template via the Certification Authority MMC (`certsrv.msc`).

### Certificate Subject Fields

Customize these to match your organization's requirements:

```powershell
Country       = 'US'                    # ISO 3166-1 alpha-2 code
State         = 'California'            # Full state/province name
Locality      = 'San Francisco'         # City
Organization  = 'Example Corp'          # Legal entity name
OrgUnit       = 'IT Security'           # Department
Email         = 'pki@example.com'       # Contact email
```

### Chain Building

The script automatically locates your Root CA and Sub CA certificates from the Windows certificate stores to build the full chain. Update these if your CA naming differs:

```powershell
RootCAName = 'CompanyRootCA'      # Fragment from Root CA's CN
SubCAName  = 'CompanyIssuingCA'   # Fragment from Issuing CA's CN
```

**Troubleshooting:** If chain building fails, verify CA certs are present:

```powershell
# Check Root store
Get-ChildItem Cert:\LocalMachine\Root | Where-Object Subject -like "*CompanyRootCA*"

# Check Intermediate CA store
Get-ChildItem Cert:\LocalMachine\CA | Where-Object Subject -like "*CompanyIssuingCA*"
```

## Usage Examples

### Basic Certificate (single hostname)

```powershell
.\New-InternalCert.ps1
```

Prompts:
- Server name: `webserver01`
- Additional SANs: `N`

### Certificate with Multiple DNS Names

```powershell
.\New-InternalCert.ps1 -ServerName api
```

When prompted for SANs:
```
Add additional Subject Alternative Names? [y/N]: y

Additional DNS names:
  DNS: api.internal.company.local
  DNS: api-v2.company.local
  DNS: [press Enter to finish]

IP addresses:
  IP: [press Enter to skip]
```

### Certificate with IP SAN

Useful for IP-based services or load balancers:

```
Add additional Subject Alternative Names? [y/N]: y

Additional DNS names:
  DNS: [press Enter to skip]

IP addresses:
  IP: 10.0.1.50
  IP: [press Enter to finish]
```

### Display Help

```powershell
.\New-InternalCert.ps1 -Help
```

Shows usage information, output files, and current configuration.

## Output Files

All files are saved to `C:\Certs\<servername>\` (or your configured `CertBaseDir`):

| File | Description | Use Case |
|------|-------------|----------|
| `<name>.inf` | `certreq` configuration | Reference/audit trail |
| `<name>.csr` | Certificate Signing Request | Backup/resubmission if needed |
| `<name>.cer` | Signed certificate (leaf only) | Single cert deployment |
| `<name>-chain.cer` | Full certificate chain (PEM) | nginx `ssl_certificate`, Apache `SSLCertificateFile` |
| `<name>.key` | Private key (PKCS#1 RSA PEM) | nginx `ssl_certificate_key`, Apache `SSLCertificateKeyFile` |
| `<name>.pfx` | PKCS#12 with key + chain | Windows IIS, import to other systems |

## Deployment Examples

### nginx

```nginx
server {
    listen 443 ssl;
    server_name webserver01.company.local;
    
    ssl_certificate     /etc/nginx/ssl/webserver01-chain.cer;
    ssl_certificate_key /etc/nginx/ssl/webserver01.key;
    
    # ... rest of config
}
```

### Apache

```apache
<VirtualHost *:443>
    ServerName webserver01.company.local
    
    SSLEngine on
    SSLCertificateFile    /etc/httpd/ssl/webserver01-chain.cer
    SSLCertificateKeyFile /etc/httpd/ssl/webserver01.key
    
    # ... rest of config
</VirtualHost>
```

### Windows IIS

1. Copy `<name>.pfx` to the target server
2. Import via IIS Manager or PowerShell:

```powershell
$pfxPassword = Read-Host -AsSecureString "PFX Password"
Import-PfxCertificate -FilePath "C:\path\to\webserver01.pfx" `
    -CertStoreLocation Cert:\LocalMachine\My `
    -Password $pfxPassword
```

3. Bind to your site in IIS Manager

## Security Notes

- **Private Key Protection**: The `.key` and `.pfx` files contain the private key. Transfer them securely (e.g., via encrypted channels) and delete them from intermediate locations after deployment.
  
- **PFX Password**: The script prompts for a password when exporting the PFX. This password is used only during the export process and is not stored. Choose a strong password and store it securely (e.g., password manager, sealed envelope).

- **File Permissions**: On Linux systems, ensure private keys are readable only by root/service accounts:
  ```bash
  chmod 600 /etc/nginx/ssl/webserver01.key
  chown root:root /etc/nginx/ssl/webserver01.key
  ```

- **Certificate Cleanup**: The script removes the certificate from the Windows machine store after export to prevent accumulation. The issued certificate remains only in the output files.

## Troubleshooting

### "certreq -submit failed (exit code 2148073494)"

**Cause**: Insufficient permissions on the certificate template.

**Solution**: Grant your user account or the CA computer account **Enroll** permissions on the template via `certsrv.msc` → Certificate Templates → right-click template → Properties → Security.

### "SubCA certificate not found"

**Cause**: The script cannot locate your Subordinate CA certificate in the Windows certificate stores.

**Solution**: 
1. Verify the `SubCAName` config value matches part of your Sub CA's CN:
   ```powershell
   Get-ChildItem Cert:\LocalMachine\CA | Select Subject
   ```
2. Adjust `$Config.SubCAName` to match

### "Could not get private key from PFX"

**Cause**: The certificate was not properly linked with the private key during `certreq -accept`.

**Solution**: Ensure `Exportable = TRUE` and `MachineKeySet = TRUE` are set in the INF file (they are by default). Re-run the script with a fresh server name.

### "Method invocation failed... does not contain a method named 'GetRSAPrivateKey'"

**Cause**: PowerShell version older than 5.1 or .NET Framework version issue.

**Solution**: Update to PowerShell 5.1 or newer. On Windows Server 2012 R2, install [WMF 5.1](https://www.microsoft.com/en-us/download/details.aspx?id=54616).

## Advanced Configuration

### Custom Key Sizes

For compatibility with older systems (not recommended):

```powershell
KeyLength = 2048  # Default is 4096
```

### Custom Hash Algorithms

If your environment requires SHA-384 or SHA-512:

```powershell
HashAlgorithm = 'SHA384'  # or 'SHA512'
```

### Different Output Directory

Store certificates on a different drive:

```powershell
CertBaseDir = 'D:\PKI\Certificates'
```

### Template Attributes

If your template requires specific attributes, modify the `Submit-CertRequest` function's `certreq -submit` command to include additional `-attrib` values.

## Contributing

Contributions are welcome! Please ensure:

- Maintain PowerShell 5.1 compatibility
- Test on Windows Server 2012 R2, 2016, 2019, and 2022
- Update the version and changelog in the script header
- Keep the script as a single `.ps1` file (no external dependencies)

## Version History

See `.NOTES` section in the script header for the full changelog.

**Current Version:** 1.0.0 (2026-02-17)

## License

This script is provided as-is for internal use. Modify and distribute freely within your organization.

## Support

For issues or questions:

1. Check the [Troubleshooting](#troubleshooting) section
2. Review your CA server's Event Viewer logs (Application and Security)
3. Verify template configuration and permissions
4. Open an issue on this repository with:
   - Windows Server version
   - PowerShell version (`$PSVersionTable.PSVersion`)
   - Sanitized error messages
   - CA configuration (without sensitive details)

---

**Author:** `Marek Figielski`  
**Version:** 1.0.0
