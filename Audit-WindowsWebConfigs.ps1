<#
.SYNOPSIS
    Script de auditoría de seguridad para servidores Windows: análisis de permisos (ACL)
    y detección de credenciales/cadenas de conexión en texto plano en archivos de configuración.

.DESCRIPTION
    Inspecciona directorios de aplicaciones web (IIS, XAMPP, .NET, PHP, Node.js) para:
    1. Identificar archivos de configuración comunes (web.config, .env, appsettings.json, etc.).
    2. Analizar listas de control de acceso (ACL) para identificar permisos excesivos (ej. Everyone, BUILTIN\Users).
    3. Detectar la presencia de cadenas de conexión, contraseñas y claves API en texto plano (sin exponer valores sensibles).
    4. Generar un informe de postura de seguridad y recomendaciones de remediación.

.PARAMETER BasePath
    Ruta raíz a inspeccionar (por defecto: C:\inetpub).

.PARAMETER OutputCsv
    Ruta opcional para exportar los resultados a un archivo CSV.

.PARAMETER OutputJson
    Ruta opcional para exportar los resultados a un archivo JSON.

.EXAMPLE
    .\Audit-WindowsWebConfigs.ps1 -BasePath "C:\inetpub" -OutputCsv "C:\AuditReports\config_audit.csv"
    .\Audit-WindowsWebConfigs.ps1 -BasePath "C:\xampp\htdocs"
#>

[CmdletBinding()]
param(
    [Parameter(Mandatory = $false, Position = 0)]
    [ValidateNotNullOrEmpty()]
    [string]$BasePath = "C:\inetpub",

    [Parameter(Mandatory = $false)]
    [string]$OutputCsv,

    [Parameter(Mandatory = $false)]
    [string]$OutputJson
)

# Configuración de salida segura
$ErrorActionPreference = "SilentlyContinue"

Write-Host "==================================================================" -ForegroundColor Cyan
Write-Host " [AUDITORÍA DE CONFIGURACIONES Y PERMISOS ACL - WINDOWS]" -ForegroundColor Cyan
Write-Host " Fecha: $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')" -ForegroundColor Gray
Write-Host " Ruta base: $BasePath" -ForegroundColor Gray
Write-Host "==================================================================" -ForegroundColor Cyan

if (-not (Test-Path -Path $BasePath)) {
    Write-Error "La ruta especificada '$BasePath' no existe o no es accesible."
    exit 1
}

# 1. Patrones de nombres de archivos de configuración a buscar
$ConfigPatterns = @(
    "web.config",
    "web.*.config",
    "appsettings.json",
    "appsettings.*.json",
    ".env",
    ".env.*",
    "wp-config.php",
    "config.php",
    "configuration.php",
    "database.php",
    "settings.php",
    "*.ini",
    "*.config",
    "connections.json",
    "secrets.json"
)

# 2. Expresiones regulares para detectar secretos/credenciales (análisis estático)
$SecretPatterns = @{
    "ConnectionString" = "(?i)(connectionstring|Data Source\s*=|Server\s*=.*Database\s*=|mongodb(\+srv)?://|postgres://|mysql://)"
    "DatabasePassword" = "(?i)(db_pass|db_password|database_password|pwd\s*=|password\s*=)"
    "ApiKey_Or_Secret"  = "(?i)(api[_-]?key|client[_-]?secret|jwt[_-]?secret|private[_-]?key|app[_-]?secret)"
    "PlainTextPassword"= "(?i)(<add\s+key=['""][^'""]*password[^'""]*['""]\s+value=['""][^'""]+['""])"
}

# 3. Identidades que representan riesgo si tienen permisos de lectura no controlados
$RiskyIdentities = @(
    "Everyone",
    "Todos",
    "BUILTIN\Users",
    "NT AUTHORITY\Authenticated Users",
    "Usuarios autenticados",
    "BUILTIN\Guests"
)

# Búsqueda de archivos
Write-Host "`n[*] Buscando archivos de configuración en '$BasePath'..." -ForegroundColor Yellow

$FoundFiles = @()
foreach ($pattern in $ConfigPatterns) {
    $matched = Get-ChildItem -Path $BasePath -Filter $pattern -Recurse -File -Force -ErrorAction SilentlyContinue
    if ($matched) {
        $FoundFiles += $matched
    }
}

# Eliminar duplicados si coinciden múltiples patrones
$UniqueFiles = $FoundFiles | Sort-Object FullName -Unique

if ($UniqueFiles.Count -eq 0) {
    Write-Host "[+] No se encontraron archivos de configuración coincidentes en la ruta especificada." -ForegroundColor Green
    exit 0
}

Write-Host "[+] Se encontraron $($UniqueFiles.Count) archivo(s) de configuración para auditar.`n" -ForegroundColor Green

$AuditResults = [System.Collections.Generic.List[PSCustomObject]]::new()

foreach ($file in $UniqueFiles) {
    $filePath = $file.FullName
    $matchedCategories = [System.Collections.Generic.List[string]]::new()
    $detectedKeys = [System.Collections.Generic.List[string]]::new()

    # --- A. Análisis de contenido (detección de patrones de secretos) ---
    try {
        $fileLines = Get-Content -LiteralPath $filePath -ErrorAction Stop
        $lineNum = 0

        foreach ($line in $fileLines) {
            $lineNum++
            foreach ($category in $SecretPatterns.Keys) {
                $regex = $SecretPatterns[$category]
                if ($line -match $regex) {
                    if (-not $matchedCategories.Contains($category)) {
                        $matchedCategories.Add($category)
                    }
                    # Extraer solo el nombre de clave/contexto (sin registrar el valor secreto)
                    $cleanKey = ($line -replace "^\s+", "").Substring(0, [System.Math]::Min(60, ($line -replace "^\s+", "").Length))
                    $detectedKeys.Add("L${lineNum}: $category")
                }
            }
        }
    }
    catch {
        $matchedCategories.Add("ReadError_FileLocked")
    }

    # --- B. Análisis de Permisos (ACL / DACL) ---
    $readersList = [System.Collections.Generic.List[string]]::new()
    $excessivePermissions = [System.Collections.Generic.List[string]]::new()
    $owner = "Unknown"

    try {
        $acl = Get-Acl -LiteralPath $filePath -ErrorAction Stop
        $owner = $acl.Owner

        foreach ($accessRule in $acl.Access) {
            $identity = $accessRule.IdentityReference.Value
            $rights = $accessRule.FileSystemRights.ToString()
            $type = $accessRule.AccessControlType.ToString()

            if ($type -eq "Allow") {
                # Registrar si tiene permiso de lectura o mayor
                if ($rights -match "(Read|FullControl|Modify|Write)") {
                    $entry = "$identity [$rights]"
                    if (-not $readersList.Contains($entry)) {
                        $readersList.Add($entry)
                    }

                    # Evaluar si la identidad es de acceso generalizado
                    foreach ($risky in $RiskyIdentities) {
                        if ($identity -like "*$risky*") {
                            $excessivePermissions.Add("$identity ($rights)")
                        }
                    }
                }
            }
        }
    }
    catch {
        $readersList.Add("AclReadError: $($_.Exception.Message)")
    }

    # --- C. Clasificación del Nivel de Riesgo ---
    $hasSecrets = ($matchedCategories.Count -gt 0 -and (-not $matchedCategories.Contains("ReadError_FileLocked")))
    $hasBroadAcl = ($excessivePermissions.Count -gt 0)

    $riskLevel = "INFO"
    $remediationNotes = "Permisos adecuados y sin patrones de credenciales detectados."

    if ($hasSecrets -and $hasBroadAcl) {
        $riskLevel = "CRÍTICO"
        $remediationNotes = "El archivo contiene cadenas/claves sensibles y permite lectura a identidades no restringidas ($($excessivePermissions -join ', ')). Restringir permisos con icacls y migrar a variables de entorno o Key Vault."
    }
    elseif ($hasSecrets -and (-not $hasBroadAcl)) {
        $riskLevel = "MEDIO"
        $remediationNotes = "El archivo contiene secretos pero las ACL están restringidas. Se recomienda cifrar la sección (ej. aspnet_regiis -pe) o usar variables de entorno del Application Pool."
    }
    elseif ((-not $hasSecrets) -and $hasBroadAcl) {
        $riskLevel = "BAJO"
        $remediationNotes = "Permisos amplios en archivo de configuración, aunque no se detectaron secretos en texto plano. Se recomienda limitar el acceso a SYSTEM, Administrators e IIS_IUSRS."
    }

    $record = [PSCustomObject]@{
        Archivo                = $filePath
        TamañoBytes            = $file.Length
        Propietario            = $owner
        ContieneSecretos       = $hasSecrets
        PatronesDetectados     = ($matchedCategories -join "; ")
        PermisosExcesivos      = ($excessivePermissions -join "; ")
        LectoresRegistrados    = ($readersList -join " | ")
        NivelRiesgo            = $riskLevel
        Recomendacion          = $remediationNotes
    }

    $AuditResults.Add($record)

    # Impresión en consola con colores según el nivel de riesgo
    $color = switch ($riskLevel) {
        "CRÍTICO" { "Red" }
        "MEDIO"   { "Yellow" }
        "BAJO"    { "Cyan" }
        default   { "Gray" }
    }

    Write-Host "[$riskLevel] $filePath" -ForegroundColor $color
    if ($hasSecrets) {
        Write-Host "    -> Patrones: $($matchedCategories -join ', ')" -ForegroundColor DarkYellow
    }
    if ($hasBroadAcl) {
        Write-Host "    -> Permisos excesivos: $($excessivePermissions -join ', ')" -ForegroundColor Red
    }
}

Write-Host "`n==================================================================" -ForegroundColor Cyan
Write-Host " RESUMEN DE LA AUDITORÍA" -ForegroundColor Cyan
Write-Host "==================================================================" -ForegroundColor Cyan

$critCount = ($AuditResults | Where-Object { $_.NivelRiesgo -eq "CRÍTICO" }).Count
$medCount  = ($AuditResults | Where-Object { $_.NivelRiesgo -eq "MEDIO" }).Count
$lowCount  = ($AuditResults | Where-Object { $_.NivelRiesgo -eq "BAJO" }).Count
$infoCount = ($AuditResults | Where-Object { $_.NivelRiesgo -eq "INFO" }).Count

Write-Host " Total archivos auditados: $($AuditResults.Count)"
Write-Host " Hallazgos Críticos: $critCount" -ForegroundColor $(if ($critCount -gt 0) { "Red" } else { "Green" })
Write-Host " Hallazgos Medios:   $medCount"  -ForegroundColor $(if ($medCount -gt 0) { "Yellow" } else { "Green" })
Write-Host " Hallazgos Bajos:    $lowCount"  -ForegroundColor "Cyan"
Write-Host " Informativos/OK:    $infoCount" -ForegroundColor "Gray"

# Exportar a CSV si se solicitó
if ($OutputCsv) {
    try {
        $AuditResults | Export-Csv -Path $OutputCsv -NoTypeInformation -Encoding UTF8
        Write-Host "`n[+] Reporte exportado exitosamente a CSV: $OutputCsv" -ForegroundColor Green
    }
    catch {
        Write-Error "No se pudo exportar a CSV: $($_.Exception.Message)"
    }
}

# Exportar a JSON si se solicitó
if ($OutputJson) {
    try {
        $AuditResults | ConvertTo-Json -Depth 4 | Set-Content -Path $OutputJson -Encoding UTF8
        Write-Host "`n[+] Reporte exportado exitosamente a JSON: $OutputJson" -ForegroundColor Green
    }
    catch {
        Write-Error "No se pudo exportar a JSON: $($_.Exception.Message)"
    }
}

Write-Host "`n[+] Auditoría finalizada." -ForegroundColor Green
