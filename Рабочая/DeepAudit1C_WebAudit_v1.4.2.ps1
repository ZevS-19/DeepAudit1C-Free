# DeepAudit 1C Web Audit 1.4.2 — Windows PowerShell 5.1
# Dot-source only from the DeepAudit core. No network requests or configuration writes.
function Read-WebAuditXml([string]$Path) {
    $settings = New-Object System.Xml.XmlReaderSettings
    $settings.DtdProcessing = [System.Xml.DtdProcessing]::Prohibit
    $settings.XmlResolver = $null
    $settings.MaxCharactersInDocument = 4194304
    $reader = [System.Xml.XmlReader]::Create($Path, $settings)
    try {
        $doc = New-Object System.Xml.XmlDocument
        $doc.XmlResolver = $null
        $doc.Load($reader)
        return ,$doc
    } finally { $reader.Dispose() }
}
# Local, bounded static configuration inventory; never executes Apache.
function Test-WebLocalPath([string]$Path) {
    $pathClock = [Diagnostics.Stopwatch]::StartNew()
    $script:Perf.web_path_checks++
    try {
        if ($Path -notmatch '^[A-Za-z]:[\\/]' -or $Path -match '[:].*[:]') { return $false }
        $full = [IO.Path]::GetFullPath($Path)
        $root = [IO.Path]::GetPathRoot($full)
        $drive = New-Object IO.DriveInfo ($root)
        if ($drive.DriveType -ne [IO.DriveType]::Fixed) { return $false }
        $ancestors = New-Object System.Collections.Stack
        while ($full) {
            $ancestors.Push($full)
            if ($full.TrimEnd('\') -eq $root.TrimEnd('\')) { break }
            $parent = [IO.Path]::GetDirectoryName($full.TrimEnd('\'))
            if (-not $parent -or $parent -eq $full) { return $false }
            $full = $parent
        }
        while ($ancestors.Count -gt 0) {
            $webPathErrors = @()
            $item = Get-Item -LiteralPath ($ancestors.Pop()) -Force -ErrorAction SilentlyContinue -ErrorVariable webPathErrors
            if (@($webPathErrors).Count -gt 0 -or $null -eq $item) { return $false }
            if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) { return $false }
        }
        return $true
    } catch { return $false }
    finally { $script:Perf.web_path_ms += $pathClock.Elapsed.TotalMilliseconds }
}
function Get-WebCertificateStatus([string]$Path,[string]$Base) {
    try {
        if ($Path -notmatch '^[A-Za-z]:[\\/]') {
            if ([IO.Path]::IsPathRooted($Path) -or $Path -match '[:$]') { return 'unresolved' }
            $Path=Join-Path $Base $Path
        }
        if ($Path -notmatch '\.(crt|cer|pem)$' -or -not (Test-WebLocalPath $Path)) { return 'unresolved' }
        if ((Get-Item -LiteralPath $Path -ErrorAction Stop).Length -gt 1048576) { return 'size limit' }
        $text=[IO.File]::ReadAllText($Path)
        $match=[regex]::Match($text,'-----BEGIN CERTIFICATE-----([A-Za-z0-9+/=\s]+)-----END CERTIFICATE-----')
        if (-not $match.Success) { return 'PEM not recognized' }
        $cert=[Security.Cryptography.X509Certificates.X509Certificate2]::new([Convert]::FromBase64String($match.Groups[1].Value))
        try {
            if ($cert.NotAfter -lt (Get-Date)) { return 'expired' }
            if ($cert.NotBefore -gt (Get-Date)) { return 'not yet valid' }
            if ($cert.NotAfter -lt (Get-Date).AddDays(30)) { return 'expires within 30 days' }
            return 'date valid'
        } finally { $cert.Dispose() }
    } catch { return 'unresolved' }
}
function Read-ApacheInventory([string]$Path, $State, [int]$Depth=0) {
    if ($Depth -gt 12 -or $State.Files -ge 128 -or $State.Clock.Elapsed.TotalSeconds -gt 30) { $State.Incomplete=$true; return }
    if (-not (Test-WebLocalPath $Path)) { $State.Incomplete=$true; return }
    $Path=[IO.Path]::GetFullPath($Path)
    if ($State.Seen.ContainsKey($Path)) { $State.Incomplete=$true; return }
    $State.Seen[$Path]=$true; $State.Files++
    try {
        $size=(Get-Item -LiteralPath $Path -ErrorAction Stop).Length
        if ($size -gt 4194304 -or ($State.Bytes+$size) -gt 16777216) { $State.Incomplete=$true; return }
        $State.Bytes += $size
        foreach ($line in (Get-Content -LiteralPath $Path -ErrorAction Stop)) {
            if ($State.Clock.Elapsed.TotalSeconds -gt 30) { $State.Incomplete=$true; break }
            if ($line -match '^\s*#|^\s*$') { continue }
            if ($line -match '\\\s*$|\$\{') { $State.Incomplete=$true; continue }
            if ($line -match '^\s*<VirtualHost\s+') {
                $State.Vhosts++; $State.Current = [pscustomobject]@{Id=$State.Vhosts; TLS='unspecified'; Auth='unspecified'; Require=0; Certificate='not checked'; CertExplicit=$false}
                $State.Contexts.Add($State.Current); continue
            }
            if ($line -match '^\s*</VirtualHost\s*>') { $State.Current=$null; continue }
            if ($null -ne $State.Current) {
                if ($line -match '^\s*SSLEngine\s+(on|off)\s*$') { $State.Current.TLS=$Matches[1].ToLowerInvariant() }
                if ($line -match '^\s*AuthType\s+(Basic|Digest|None|Negotiate)\s*$') { $State.Current.Auth=$Matches[1] }
                if ($line -match '^\s*Require\s+') { $State.Current.Require++ }
                if ($line -match '^\s*SSLCertificateFile\s+(?:"([^"]+)"|(\S+))\s*$') {
                    $certPath=if ($Matches[1]) {$Matches[1]} else {$Matches[2]}
                    $State.Current.CertExplicit=$true
                    $State.Current.Certificate=Get-WebCertificateStatus $certPath $State.Base
                }
            }
            if ($null -eq $State.Current) {
                if ($line -match '^\s*SSLEngine\s+(on|off)\s*$') { $State.GlobalTLS=$Matches[1].ToLowerInvariant() }
                if ($line -match '^\s*SSLCertificateFile\s+(?:"([^"]+)"|(\S+))\s*$') {
                    $cp=if ($Matches[1]) {$Matches[1]} else {$Matches[2]}
                    $State.GlobalCert=Get-WebCertificateStatus $cp $State.Base
                }
            }
            if ($line -match '^\s*<Directory\s+') { $State.Directories++; continue }
            if ($line -match '^\s*Listen\s+') { $State.Listen++; continue }
            if ($line -match '^\s*SSLEngine\s+on\s*$') { $State.Tls++; continue }
            if ($line -match '^\s*AuthType\s+Basic\s*$') { $State.Basic++; continue }
            if ($line -match '^\s*Require\s+') { $State.Require++; continue }
            if ($line -match '^\s*(ServerRoot|IncludeOptional|Include)\s+(?:"([^"]+)"|(\S+))\s*$') {
                $directive=$Matches[1]; if ($directive -eq 'Include') {$State.RequiredIncludes++} elseif ($directive -eq 'IncludeOptional') {$State.OptionalIncludes++}; $target=if ($Matches[2]) {$Matches[2]} else {$Matches[3]}
                if ($target -notmatch '^[A-Za-z]:[\\/]') { if ([IO.Path]::IsPathRooted($target) -or $target -match ':') { $State.Incomplete=$true; continue }; $target=Join-Path $State.Base $target }
                if ($directive -eq 'ServerRoot') { if (Test-WebLocalPath $target) {$State.Base=$target} else {$State.Incomplete=$true}; continue }
                if ($target -match '[*?]') {
                    $dir=Split-Path $target -Parent; $filter=Split-Path $target -Leaf
                    if (-not (Test-WebLocalPath $dir) -or $dir -match '[*?]') { $State.Incomplete=$true; continue }
                    $matchesFiles=@(Get-ChildItem -LiteralPath $dir -Filter $filter -File -ErrorAction Stop | Select-Object -First 129 | Sort-Object Name)
                    if ($matchesFiles.Count -gt 128 -or ($matchesFiles.Count -eq 0 -and $directive -eq 'Include')) {$State.Incomplete=$true}
                    foreach ($f in $matchesFiles) { Read-ApacheInventory $f.FullName $State ($Depth+1) }
                } elseif (Test-WebLocalPath $target) { Read-ApacheInventory $target $State ($Depth+1) }
                else { if ($directive -ne 'IncludeOptional') { $State.Incomplete=$true } }
                continue
            }
            if ($line -match '^\s*(?:DocumentRoot\s+|Alias\s+(?:"[^"]+"|\S+)\s+)(?:"([^"]+)"|(\S+))\s*$') {
                $candidate=if ($Matches[1]) {$Matches[1]} else {$Matches[2]}
                if ($candidate -match '^[A-Za-z]:[\\/]') { if ($State.Roots.Count -lt 500) {$State.Roots.Add([pscustomobject]@{Path=$candidate;Site=$null;App=$null;Kind='Apache'; Context=$State.Current; Instance=$State.Instance})} else {$State.Incomplete=$true} }
                else {$State.Incomplete=$true}
            }
        }
    } catch { $State.Incomplete=$true }
}

function Invoke-DeepAuditWeb {
    $roots = New-Object 'System.Collections.Generic.List[object]'
    $iis = $null
    $iisPath = Join-Path $env:windir 'System32\inetsrv\config\applicationHost.config'
    $services = @(Get-CimInstance Win32_Service -ErrorAction Stop)
    $iisService = @($services | Where-Object { $_.Name -eq 'W3SVC' })
    if ($iisService.Count -or (Test-Path -LiteralPath $iisPath)) {
        Add-Finding -Id WEB_IIS_DETECTED -Evidence 'IIS: служба или конфигурация обнаружена'
        try { $iis = Read-WebAuditXml $iisPath } catch {
            Add-NotChecked 'IIS configuration' 'Конфигурация недоступна или XML не прочитан' 'UnknownOrIncomplete'
        }
        if ($null -ne $iis) {
            foreach ($site in $iis.SelectNodes('/configuration/system.applicationHost/sites/site')) {
                foreach ($app in $site.SelectNodes('application')) {
                    foreach ($vd in $app.SelectNodes('virtualDirectory')) {
                        $path = [Environment]::ExpandEnvironmentVariables($vd.GetAttribute('physicalPath'))
                        $roots.Add([pscustomobject]@{Path=$path; Site=$site; App=$app; Kind='IIS'; Vd=$vd})
                    }
                }
            }
        }
    }
    $apache = @($services | Where-Object { $_.PathName -match '(?i)httpd\.exe' -or $_.Name -match '^Apache' })
    $inventories=@{}
    $instance=0
    foreach ($svc in $apache) {
        $instance++
        Add-Finding -Id WEB_APACHE_DETECTED -Evidence 'Apache: служба обнаружена'
        $m = [regex]::Match([string]$svc.PathName,'(?i)^\s*(?:"([^"]+httpd\.exe)"|([^\s]+httpd\.exe))')
        if (-not $m.Success) { continue }
        $exe = if ($m.Groups[1].Success) {$m.Groups[1].Value} else {$m.Groups[2].Value}
        $base = Split-Path (Split-Path $exe -Parent) -Parent
        $conf = Join-Path $base 'conf\httpd.conf'
        $custom = [regex]::Match([string]$svc.PathName,'(?:^|\s)-f\s+(?:"([^"]+)"|(\S+))')
        if ($custom.Success) { $conf = if ($custom.Groups[1].Success) {$custom.Groups[1].Value} else {$custom.Groups[2].Value}; if (-not [IO.Path]::IsPathRooted($conf)) {$conf=Join-Path $base $conf} }
        $inventory=@{GlobalTLS='unspecified';GlobalCert='not checked';RequiredIncludes=0;OptionalIncludes=0;Base=$base;Roots=$roots;Seen=@{};Instance=$instance;Current=$null;Contexts=(New-Object 'System.Collections.Generic.List[object]');Files=0;Bytes=0;Clock=[Diagnostics.Stopwatch]::StartNew();Incomplete=$false;Vhosts=0;Directories=0;Listen=0;Tls=0;Basic=0;Require=0}
        Read-ApacheInventory $conf $inventory
        $inventories[$instance]=$inventory
        foreach ($ctx in $inventory.Contexts) {
            if ($ctx.TLS -eq 'unspecified' -and $inventory.GlobalTLS -ne 'unspecified') { $ctx.TLS='global candidate: '+$inventory.GlobalTLS }
            if (-not $ctx.CertExplicit -and $inventory.GlobalCert -ne 'not checked') { $ctx.Certificate='global candidate: '+$inventory.GlobalCert }
        }
        Write-Host ("    Include={0}; IncludeOptional={1}" -f $inventory.RequiredIncludes,$inventory.OptionalIncludes)
        foreach ($ctx in $inventory.Contexts) {
            $script:WebAuditRows += [pscustomobject]@{Object="Apache $instance / VHost $($ctx.Id)";Context='textual block; last observed directives';TLS=$ctx.TLS;Auth=$ctx.Auth;Require=$ctx.Require;Certificate=$ctx.Certificate;Reason='static directives; inheritance candidates only'}
        }
        Write-Host ("    Apache: config files={0}; VirtualHost={1}; Directory={2}; Listen={3}; TLS on={4}; Basic={5}; Require={6}" -f $inventory.Files,$inventory.Vhosts,$inventory.Directories,$inventory.Listen,$inventory.Tls,$inventory.Basic,$inventory.Require)
        Add-Finding -Id WEB_APACHE_CONFIG -Evidence ("Files={0}; VirtualHost={1}; Directory={2}; Listen={3}; SSLEngine on={4}; AuthType Basic={5}; Require={6}" -f $inventory.Files,$inventory.Vhosts,$inventory.Directories,$inventory.Listen,$inventory.Tls,$inventory.Basic,$inventory.Require) -WhyTech 'Статические директивы; условия, наследование и активность не подтверждены.'
        if ($inventory.Incomplete) { Add-NotChecked 'Apache configuration inventory' 'Часть Include или директив не разрешена либо достигнут лимит' 'UnknownOrIncomplete' }
    }
    if ($apache.Count) { Add-NotChecked 'Apache effective configuration' 'Статическая инвентаризация выполнена; эффективные VirtualHost, TLS, auth, условия и наследование не подтверждены' 'NotImplemented' }
    if (-not $iisService.Count -and $null -eq $iis -and -not $apache.Count) { Add-NotChecked 'Web discovery' 'В доступных источниках веб-сервер не обнаружен; portable Apache не исключён' 'SourceLimitation'; return }
    $seen = @{}
    $index = 0
    $aclReadOk=0; $iisBindingsChecked=0; $iisAuthChecked=0
    $counts=@{Mapped=0;Global=0;Unmapped=0;VRD=0;Readable=0;ReadAcl=0;WriteAcl=0;WS=0;HTTP=0;OData=0;Credentials=0}
    foreach ($root in $roots) {
        if ($index -ge 500) { Add-NotChecked 'Web roots' 'Достигнут лимит 500 корней' 'UnknownOrIncomplete'; break }
        $index++
        if ($root.Path -notmatch '^[A-Za-z]:[\\/]') { Add-NotChecked 'Web root' 'Нелокальный или неразрешённый путь пропущен' 'IntentionallySkipped'; continue }
        try {
            if (-not (Test-WebLocalPath $root.Path)) { throw 'Unsafe root' }
            $item = Get-Item -LiteralPath $root.Path -ErrorAction Stop
            if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Reparse point' }
            $vrd = Join-Path $root.Path 'default.vrd'
            if (-not (Test-Path -LiteralPath $vrd -ErrorAction Stop)) { continue }
            $vi = Get-Item -LiteralPath $vrd -ErrorAction Stop
            if ($vi.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Reparse point' }
            if (-not (Test-WebLocalPath $vrd)) { throw 'Unsafe VRD' }
            $key=([IO.Path]::GetFullPath($vrd) + '|' + $root.Kind)
            if ($root.Kind -eq 'Apache' -and $seen.ContainsKey($key)) { continue }
            $seen[$key]=$true
            $doc = Read-WebAuditXml $vrd
            if ($doc.DocumentElement.LocalName -ne 'point') { Add-NotChecked 'VRD' 'Не распознан корневой элемент' 'FormatUnrecognized'; continue }
        } catch { Add-NotChecked 'Web root / VRD' 'Каталог или XML недоступен либо исключён из безопасного чтения' 'UnknownOrIncomplete'; continue }
        $ev = "Публикация #$($counts.VRD+1) ($($root.Kind))"
        $contextLabel='not mapped'; $tls='not resolved'; $auth='not resolved'; $cert='not resolved'; $reason='no matching configured root'
        if ($root.Kind -eq 'Apache') {
            $direct=@(); $global=@()
            foreach ($r in $roots) {
                if ($r.Kind -ne 'Apache') { continue }
                try { if ([IO.Path]::GetFullPath($r.Path).TrimEnd('\') -ne [IO.Path]::GetFullPath($root.Path).TrimEnd('\')) { continue } } catch { continue }
                if ($null -ne $r.Context) { $direct += "Apache $($r.Instance) / VHost $($r.Context.Id)" }
                elseif ($inventories.ContainsKey($r.Instance)) {
                    foreach ($ctx in $inventories[$r.Instance].Contexts) { $global += "Apache $($r.Instance) / VHost $($ctx.Id)" }
                    $global += "Apache $($r.Instance) / main server"
                }
            }
            $direct=@($direct | Sort-Object -Unique); $global=@($global | Sort-Object -Unique)
            if ($direct.Count) { $contextLabel=($direct -join ', '); $reason='explicit physical root; effective URL not verified'; $counts.Mapped++ }
            elseif ($global.Count) { $contextLabel='global candidates: '+($global -join ', '); $reason='global root; inheritance and overrides not verified'; $counts.Global++ }
            else { $counts.Unmapped++ }
            if ($direct.Count -eq 1 -and $global.Count -eq 0) {
                foreach ($r in $roots) {
                    if ($r.Kind -eq 'Apache' -and $null -ne $r.Context -and "Apache $($r.Instance) / VHost $($r.Context.Id)" -eq $direct[0]) { $tls=$r.Context.TLS; $cert=$r.Context.Certificate; break }
                }
            }
        } else { $contextLabel='IIS configured application'; $reason='physical root from applicationHost.config' }
        $script:WebAuditRows += [pscustomobject]@{Object=$ev;Context=$contextLabel;TLS=$tls;Auth=$auth;Require='n/a';Certificate=$cert;Reason=$reason}
        $counts.VRD++; Add-Finding -Id WEB_1C_PUBLICATION -Evidence $ev -WhyTech 'default.vrd с корневым элементом point; активность публикации не проверена.'
        if (-not $IsAdmin) { $counts.Readable++; Add-Finding -Id WEB_VRD_READABLE -Evidence $ev -Unreliable -WhyTech 'Чтение подтверждено для текущего токена; не для всех пользователей.' -Fix 'Проверить необходимость доступа к VRD.' }
        if ($doc.DocumentElement.GetAttribute('ib') -match '(?i)(?:^|;)\s*(?:Pwd|Password)\s*=\s*(?![;\s]|""(?:;|$)).+') { $counts.Credentials++; Add-Finding -Id WEB_VRD_CREDENTIALS -Evidence $ev -WhyTech 'Обнаружен непустой параметр пароля; значение не выводится.' -Fix 'Проверить необходимость хранения пароля и ограничить ACL.' }
        $aclClock = [Diagnostics.Stopwatch]::StartNew()
        $script:Perf.web_acl_checks++
        try {
            $read=$false; $write=$false
            foreach ($ace in (Get-Acl -LiteralPath $vrd -ErrorAction Stop).Access) {
                if ($ace.AccessControlType -ne 'Allow' -or (Get-IdentitySid $ace.IdentityReference) -notin $script:BroadAccessSids -or ($ace.PropagationFlags -band [Security.AccessControl.PropagationFlags]::InheritOnly)) { continue }
                $rights=[int64]$ace.FileSystemRights
                if ($rights -band 1) {$read=$true}
                if ($rights -band (2 -bor 4 -bor 16 -bor 256 -bor 65536 -bor 262144 -bor 524288)) {$write=$true}
            }
            $aclReadOk++
            if ($read) {$counts.ReadAcl++; Add-Finding -Id WEB_VRD_WIDE_ACL -Evidence $ev -Unreliable -WhyTech 'Широкий Allow ReadData; эффективные права не вычисляются.' -Fix 'Проверить необходимость чтения.'}
            if ($write) {$counts.WriteAcl++; Add-Finding -Id WEB_VRD_WIDE_WRITE -Evidence $ev -Unreliable -WhyTech 'Широкий Allow на изменение файла или ACL; Deny и эффективные права не вычисляются.' -Fix 'Проверить эффективные права и ограничить изменение.'}
        } catch { Add-NotChecked 'VRD ACL' 'ACL недоступен' 'PermissionDenied' }
        finally { $script:Perf.web_acl_ms += $aclClock.Elapsed.TotalMilliseconds }
        if ($doc.SelectNodes('//*[local-name()="ws"]').Count) { $counts.WS++; Add-Finding -Id WEB_WS_PUBLISHED -Evidence $ev }
        if ($doc.SelectNodes('//*[local-name()="httpServices"]').Count) { $counts.HTTP++; Add-Finding -Id WEB_HTTP_SERVICE -Evidence $ev }
        if ($doc.SelectNodes('//*[local-name()="standardOdata" and (@enable="true" or @enable="1")]').Count) { $counts.OData++; Add-Finding -Id WEB_ODATA_ENABLED -Evidence $ev }
        if ($root.Kind -ne 'IIS') { continue }
        $http = @($root.Site.SelectNodes('bindings/binding[@protocol="http"]')).Count -gt 0
        $https = @($root.Site.SelectNodes('bindings/binding[@protocol="https"]')).Count -gt 0
        $iisBindingsChecked++
        if ($http) { Add-Finding -Id WEB_HTTP_ENABLED -Evidence $ev -Unreliable -WhyTech 'HTTP binding сайта; redirect, SSL requirement и внешняя доступность не подтверждены.' -Fix 'Проверить обязательность HTTPS.' }
        if ($https) { Add-Finding -Id WEB_HTTPS_BINDING -Evidence $ev -WhyTech 'HTTPS binding сайта; успешный TLS handshake не проверялся.' }
        try {
            $siteName = $root.Site.GetAttribute('name')
            $appPath = $root.App.GetAttribute('path')
            $vdPath = $root.Vd.GetAttribute('path')
            Import-Module WebAdministration -ErrorAction Stop
            $loc = ($siteName + $appPath.TrimEnd('/') + $vdPath).TrimEnd('/')
            $basic = Get-WebConfigurationProperty -PSPath 'MACHINE/WEBROOT/APPHOST' -Location $loc -Filter 'system.webServer/security/authentication/basicAuthentication' -Name enabled -ErrorAction Stop
            $anon = Get-WebConfigurationProperty -PSPath 'MACHINE/WEBROOT/APPHOST' -Location $loc -Filter 'system.webServer/security/authentication/anonymousAuthentication' -Name enabled -ErrorAction Stop
            $ssl = Get-WebConfigurationProperty -PSPath 'MACHINE/WEBROOT/APPHOST' -Location $loc -Filter 'system.webServer/security/access' -Name sslFlags -ErrorAction Stop
            if ($anon.Value -is [bool] -and $basic.Value -is [bool] -and $null -ne $ssl.Value) { $iisAuthChecked++ }
            if ($anon.Value -eq $true) { Add-Finding -Id WEB_ANONYMOUS_AUTH -Evidence $ev -WhyTech 'Не означает отсутствие аутентификации 1С.' }
            if ($http -and $basic.Value -eq $true -and ([string]$ssl.Value -notmatch '\bSsl\b')) { Add-Finding -Id WEB_BASIC_NO_TLS -Evidence $ev -Unreliable -WhyTech 'На уровне приложения Basic включён, HTTP binding есть, SSL flag не обнаружен; redirect и proxy не проверены.' -Fix 'Проверить обязательный TLS для Basic.' }
        } catch { Add-NotChecked 'IIS authentication' 'Не удалось прочитать эффективные параметры приложения' 'UnknownOrIncomplete' }
        if ($https) { Add-NotChecked 'IIS TLS certificate' 'Сопоставление HTTP.sys/SNI/CCS и сертификатов не реализовано' 'NotImplemented' }
    }
    if ($counts.VRD -gt 0) {
        Set-BoundedRuleCoverage @('WEB_1C_PUBLICATION','WEB_VRD_CREDENTIALS','WEB_WS_PUBLISHED','WEB_HTTP_SERVICE','WEB_ODATA_ENABLED')
        if ($IsAdmin) { Set-RuleAssessment 'WEB_VRD_READABLE' 'Skipped' $false }
        else { Set-BoundedRuleCoverage @('WEB_VRD_READABLE') }
    }
    if ($aclReadOk -gt 0) { Set-BoundedRuleCoverage @('WEB_VRD_WIDE_ACL','WEB_VRD_WIDE_WRITE') }
    if ($iisBindingsChecked -gt 0) { Set-BoundedRuleCoverage @('WEB_HTTP_ENABLED','WEB_HTTPS_BINDING') }
    if ($iisAuthChecked -gt 0) { Set-BoundedRuleCoverage @('WEB_ANONYMOUS_AUTH','WEB_BASIC_NO_TLS') }
    if ($inventories.Count -gt 0) { Set-BoundedRuleCoverage @('WEB_APACHE_CONFIG') }
    if ($apache.Count -gt 0) { Set-BoundedRuleCoverage @('WEB_APACHE_DETECTED') }
    if ($iisService.Count -gt 0 -or $null -ne $iis) { Set-BoundedRuleCoverage @('WEB_IIS_DETECTED') }
    Write-Host ("    VRD={0}; readable (non-admin)={1}; wide read={2}; wide write={3}; credentials indicators={4}" -f $counts.VRD,$counts.Readable,$counts.ReadAcl,$counts.WriteAcl,$counts.Credentials)
    Write-Host ("    WS descriptors={0}; HTTP service descriptors={1}; OData enabled={2}" -f $counts.WS,$counts.HTTP,$counts.OData)
    Write-Host ("    Apache VRD correlation: explicit={0}; global candidates={1}; unmapped={2}" -f $counts.Mapped,$counts.Global,$counts.Unmapped)
    Write-Host '    Web inventory completed; see coverage limitations in report.'
    Add-NotChecked 'Web publication scope'  'Проверяются default.vrd в известных корнях; вложенные публикации, нестандартные дескрипторы и внешняя доступность не проверяются' 'SourceLimitation'
}
