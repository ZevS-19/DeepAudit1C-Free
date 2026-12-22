# DeepAudit 1C Windows Audit v1.1.1 — Windows PowerShell 5.1; local read-only.
# Only named policy values and allowlisted status properties. No credentials, events, probes or changes.
function Get-WinAuditProperty($Object,[string]$Name) {
    if ($null -ne $Object -and $null -ne $Object.PSObject.Properties[$Name]) { return $Object.PSObject.Properties[$Name].Value }
    return $null
}
function Get-WinAuditErrorStatus($Record) {
    $category = Get-WinAuditProperty $Record 'CategoryInfo'
    if ([string](Get-WinAuditProperty $category 'Category') -in @('PermissionDenied','SecurityError')) { return 'PermissionDenied' }
    $ex = Get-WinAuditProperty $Record 'Exception'
    for ($i=0; $null -ne $ex -and $i -lt 8; $i++) {
        if ($ex -is [UnauthorizedAccessException] -or $ex -is [System.Security.SecurityException] -or (Get-WinAuditProperty $ex 'HResult') -eq -2147024891) { return 'PermissionDenied' }
        $ex = Get-WinAuditProperty $ex 'InnerException'
    }
    return 'UnknownOrIncomplete'
}
function Add-WinAuditRow([string]$Area,[string]$Item,[string]$Value,[string]$State,[string]$Source,[string]$Note='') {
    $script:WindowsAuditRows += [pscustomobject]@{Area=$Area;Item=$Item;Value=$Value;State=$State;Source=$Source;Note=$Note}
}
function Get-WinAuditDword([string]$Path,[string]$Name,[switch]$CurrentUser) {
    $root=$null; $key=$null
    try {
        $hive=if ($CurrentUser) {[Microsoft.Win32.RegistryHive]::CurrentUser} else {[Microsoft.Win32.RegistryHive]::LocalMachine}
        $view=if ([Environment]::Is64BitOperatingSystem) {[Microsoft.Win32.RegistryView]::Registry64} else {[Microsoft.Win32.RegistryView]::Registry32}
        $root=[Microsoft.Win32.RegistryKey]::OpenBaseKey($hive,$view)
        $key=$root.OpenSubKey($Path,$false)
        if ($null -eq $key) { return [pscustomobject]@{State='NotSet';Value=$null;Text='Не задано'} }
        if ($Name -notin @($key.GetValueNames())) { return [pscustomobject]@{State='NotSet';Value=$null;Text='Не задано'} }
        if ($key.GetValueKind($Name) -ne [Microsoft.Win32.RegistryValueKind]::DWord) { return [pscustomobject]@{State='FormatUnrecognized';Value=$null;Text='Не DWORD'} }
        $value=[int64]$key.GetValue($Name)
        return [pscustomobject]@{State='Configured';Value=$value;Text=[string]$value}
    } catch { return [pscustomobject]@{State=(Get-WinAuditErrorStatus $_);Value=$null;Text='Не определено'} }
    finally { if ($null -ne $key) {$key.Dispose()}; if ($null -ne $root) {$root.Dispose()} }
}
function Add-WinAuditPolicy([string]$Area,[string]$Item,[string]$Path,[string]$Name,[string]$Note='', [switch]$CurrentUser) {
    $r=Get-WinAuditDword $Path $Name -CurrentUser:$CurrentUser
    $hive=if ($CurrentUser) {'HKCU'} else {'HKLM'}
    Add-WinAuditRow $Area $Item $r.Text $r.State "$hive\$Path / $Name" $Note
    if ($r.State -notin @('Configured','NotSet')) { Add-NotChecked "Windows: $Item" 'Значение политики не удалось прочитать или распознать; подробности скрыты' $r.State }
    return $r
}
function Add-WinAuditBooleanStatus([string]$Area,[string]$Item,$Object,[string]$Property,[string]$Source,[string]$Note='') {
    $v=Get-WinAuditProperty $Object $Property
    if ($v -is [bool]) { Add-WinAuditRow $Area $Item ([string]$v) 'ReportedStatus' $Source $Note }
    else { Add-WinAuditRow $Area $Item 'Не определено' 'UnknownOrIncomplete' $Source $Note; Add-NotChecked "Windows: $Area / $Item" 'Свойство не возвращено как Boolean' 'UnknownOrIncomplete' }
}
# Documented OS baseline, not a measurement of effective TLS. Exact server builds only.
# Microsoft Learn: protocols-in-tls-ssl--schannel-ssp- (table checked 2026-12-04).
function Get-WinAuditBaseline {
    try {
        $os = Get-CimInstance -ClassName Win32_OperatingSystem -OperationTimeoutSec 5 -ErrorAction Stop
        $build = [string](Get-WinAuditProperty $os 'BuildNumber')
        $productType = Get-WinAuditProperty $os 'ProductType'
        $version = [string](Get-WinAuditProperty $os 'Version')
        if ($productType -in @(2,3) -and $version -match '^10\.0\.') {
            switch ($build) {
                '14393' { return 'Windows Server 2016' }
                '17763' { return 'Windows Server 2019' }
                '20348' { return 'Windows Server 2022' }
            }
        }
    } catch { Add-NotChecked 'Windows: OS baseline' 'Не удалось определить применимость справочника умолчаний' (Get-WinAuditErrorStatus $_); return 'Unknown' }
    return 'Unknown'
}
function Get-WinAuditProtocolDefault([string]$Baseline,[string]$Protocol) {
    if ($Baseline -notin @('Windows Server 2016','Windows Server 2019','Windows Server 2022')) { return 'Unknown' }
    switch ($Protocol) {
        'SSL 2.0' { return 'Unsupported' }
        'SSL 3.0' { return 'Disabled' }
        'TLS 1.0' { return 'Enabled' }
        'TLS 1.1' { return 'Enabled' }
        'TLS 1.2' { return 'Enabled' }
        'TLS 1.3' { if ($Baseline -eq 'Windows Server 2022') { return 'Enabled' }; return 'Unsupported' }
    }
    return 'Unknown'
}
function Resolve-WinAuditProtocol($Enabled,$DisabledByDefault,[string]$BaselineDefault) {
    # Never substitute a default for failed/malformed reads. Both values are preserved.
    if ($Enabled.State -notin @('Configured','NotSet') -or $DisabledByDefault.State -notin @('Configured','NotSet')) { return 'UnknownOrIncomplete' }
    if (($Enabled.State -eq 'Configured' -and $Enabled.Value -notin @(0,1)) -or ($DisabledByDefault.State -eq 'Configured' -and $DisabledByDefault.Value -notin @(0,1))) { return 'FormatUnrecognized' }
    if ($BaselineDefault -eq 'Unsupported') { return 'Unsupported' }
    if ($Enabled.State -eq 'Configured') {
        if ($Enabled.Value -eq 0) { return 'ExplicitDisabled' }
        return 'ExplicitEnabled'
    }
    if ($DisabledByDefault.State -eq 'Configured') { return 'PartialOverride' }
    if ($BaselineDefault -eq 'Enabled') { return 'DefaultEnabled' }
    if ($BaselineDefault -eq 'Disabled') { return 'DefaultDisabled' }
    return 'DefaultUnknown'
}
function Invoke-WinAuditSchannel {
    $explicitLegacy=@(); $defaultLegacy=@(); $unknown=0; $base='SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols'
    $baseline=$script:WinAuditBaseline
    foreach ($protocol in @('SSL 2.0','SSL 3.0','TLS 1.0','TLS 1.1','TLS 1.2','TLS 1.3')) {
        foreach ($role in @('Server','Client')) {
            $path="$base\$protocol\$role"
            $en=Get-WinAuditDword $path 'Enabled'
            $def=Get-WinAuditDword $path 'DisabledByDefault'
            $default=Get-WinAuditProtocolDefault $baseline $protocol
            $result=Resolve-WinAuditProtocol $en $def $default
            $text=switch ($result) {
                'Unsupported' { 'Не поддерживается по справочнику ОС' }
                'ExplicitDisabled' { 'Явно отключён (настройка)' }
                'ExplicitEnabled' { 'Явно разрешён (настройка)' }
                'DefaultEnabled' { 'Разрешён по умолчанию (оценка)' }
                'DefaultDisabled' { 'Отключён по умолчанию (оценка)' }
                'PartialOverride' { 'Частичная настройка; итог не определён' }
                default { 'Не определено' }
            }
            Add-WinAuditRow 'SCHANNEL' "$protocol $role" $text $result 'SCHANNEL / Microsoft OS defaults' "Enabled=$($en.Text) [$($en.State)]; DisabledByDefault=$($def.Text) [$($def.State)]; baseline=$baseline/$default. Не проверено фактическое согласование."
            foreach ($r in @($en,$def)) {
                if ($r.State -notin @('Configured','NotSet')) { Add-NotChecked "Windows: SCHANNEL $protocol $role" 'Значение реестра недоступно или имеет неподдерживаемый тип' $r.State }
            }
            if ($result -eq 'FormatUnrecognized') { Add-NotChecked "Windows: SCHANNEL $protocol $role" 'Некорректное или неподдерживаемое значение DWORD' 'FormatUnrecognized' }
            if ($result -in @('UnknownOrIncomplete','FormatUnrecognized','DefaultUnknown','PartialOverride')) { $unknown++ }
            if ($protocol -in @('SSL 2.0','SSL 3.0','TLS 1.0','TLS 1.1')) {
                if ($result -eq 'ExplicitEnabled') { $explicitLegacy += "$protocol $role" }
                if ($result -eq 'DefaultEnabled') { $defaultLegacy += "$protocol $role" }
            }
        }
    }
    if ($explicitLegacy.Count -gt 0) {
        Add-Finding -Id 'WIN_LEGACY_TLS_CONFIGURED' -Unreliable -Evidence ('Enabled=1: '+($explicitLegacy -join '; ')) `
            -WhyTech 'Явная настройка разрешает устаревшие протоколы SCHANNEL. Условия приложений, поддержка ОС и согласование не подтверждены.' `
            -Fix 'Проверить совместимость приложений и согласовать отключение устаревших протоколов в окно обслуживания.'
    }
    if ($defaultLegacy.Count -gt 0) {
        Add-Finding -Id 'WIN_LEGACY_TLS_DEFAULT_ENABLED' -Unreliable -Evidence ("Справочник $baseline; обе настройки отсутствуют: "+($defaultLegacy -join '; ')) `
            -WhyBusiness 'Устаревшие протоколы могут оставаться доступными приложениям Windows; требуется проверка совместимости и фактического использования.' `
            -WhyTech 'Оценка по документированному умолчанию ОС, не сетевой тест и не подтверждение эффективной конфигурации.' `
            -Fix 'В рамках согласованного аудита проверить фактическое применение TLS и спланировать безопасное обновление настроек.'
    }
    if ($unknown -lt 12) {
        Set-RuleCondition 'WIN_LEGACY_TLS_CONFIGURED' ($explicitLegacy.Count -gt 0) ($unknown -eq 0)
        Set-RuleCondition 'WIN_LEGACY_TLS_DEFAULT_ENABLED' ($defaultLegacy.Count -gt 0) ($unknown -eq 0)
    }
    Write-Host "    SCHANNEL: baseline=$baseline; legacy explicit=$($explicitLegacy.Count); legacy default=$($defaultLegacy.Count); unresolved=$unknown; pairs=12"
    Add-NotChecked 'Windows: SCHANNEL effective protocols' 'Справочные умолчания применяются только к распознанным ОС. Фактические TLS-сеансы, шифры, настройки приложений и сторонние TLS-стеки не проверяются.' 'SourceLimitation'
}
function Invoke-WinAuditCredentials {
    $lsa='SYSTEM\CurrentControlSet\Control\Lsa'
    $lm=Add-WinAuditPolicy 'Credentials' 'LmCompatibilityLevel' $lsa 'LmCompatibilityLevel' '0–2 допускают отправку LM/NTLMv1; 3–5 отправляют NTLMv2; отсутствие значения не трактуется как 0.'
    if ($lm.State -eq 'Configured' -and $lm.Value -ge 0 -and $lm.Value -le 2) {
        Add-Finding -Id 'WIN_NTLM_LEGACY_CONFIGURED' -Evidence "LmCompatibilityLevel=$($lm.Value)" -WhyTech 'Явная локальная настройка допускает устаревшие ответы LM/NTLM. Фактическое использование не измеряется.' -Fix 'Согласовать переход на NTLMv2 и проверить совместимость приложений и устройств; не отключать NTLM без инвентаризации.'
    }
    if ($lm.State -eq 'NotSet') { Set-RuleCondition 'WIN_NTLM_LEGACY_CONFIGURED' $false $true }
    elseif ($lm.State -eq 'Configured' -and $lm.Value -in @(0,1,2,3,4,5)) { Set-RuleCondition 'WIN_NTLM_LEGACY_CONFIGURED' ($lm.Value -in @(0,1,2)) $true }
    elseif ($lm.State -eq 'PermissionDenied') { Set-RuleAssessment 'WIN_NTLM_LEGACY_CONFIGURED' 'PermissionDenied' $false }
    $wd=Add-WinAuditPolicy 'Credentials' 'WDigest UseLogonCredential' 'SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest' 'UseLogonCredential' '1 — явно разрешено кэширование учётных данных WDigest; фактическое содержимое памяти не проверяется.'
    $wdSummary=$wd.Text
    if ($wd.State -eq 'NotSet' -and $script:WinAuditBaseline -ne 'Unknown') {
        $wdSummary='Default 0 (reference)'
        Add-WinAuditRow 'Credentials' 'WDigest baseline interpretation' 'Кэширование отключено по умолчанию (оценка)' 'DefaultDisabled' 'Microsoft Security Advisory 2871997' 'UseLogonCredential отсутствует; не проверяет содержимое памяти или текущие сеансы.'
    }
    if ($wd.State -eq 'Configured' -and $wd.Value -eq 1) {
        Add-Finding -Id 'WIN_WDIGEST_CREDENTIAL_CACHE' -Evidence 'WDigest UseLogonCredential=1' -WhyTech 'Явная настройка WDigest допускает хранение повторно используемых учётных данных в памяти.' -Fix 'Согласовать отключение UseLogonCredential и проверить требования приложений; проверить необходимость перезагрузки.'
    }
    if ($wd.State -eq 'NotSet') { Set-RuleCondition 'WIN_WDIGEST_CREDENTIAL_CACHE' $false $true }
    elseif ($wd.State -eq 'Configured' -and $wd.Value -in @(0,1)) { Set-RuleCondition 'WIN_WDIGEST_CREDENTIAL_CACHE' ($wd.Value -eq 1) $true }
    elseif ($wd.State -eq 'PermissionDenied') { Set-RuleAssessment 'WIN_WDIGEST_CREDENTIAL_CACHE' 'PermissionDenied' $false }
    $ppl=Add-WinAuditPolicy 'Credentials' 'LSASS RunAsPPL' $lsa 'RunAsPPL' '0 — явная настройка отключения; 1/2 — настройка защиты; не доказательство текущего состояния LSASS, UEFI lock или результата перезагрузки.'
    $null=Add-WinAuditPolicy 'Credentials' 'LSASS RunAsPPL (policy)' 'SOFTWARE\Policies\Microsoft\Windows\System' 'RunAsPPL' 'Политика; поддержка зависит от ОС. Эффективность не вычисляется.'
    if ($ppl.State -eq 'Configured' -and $ppl.Value -eq 0) {
        Add-Finding -Id 'WIN_LSA_PPL_CONFIG_DISABLED' -Unreliable -Evidence 'RunAsPPL=0 (local registry)' -WhyTech 'Локальная настройка защиты LSA явно отключена; текущий режим процесса и UEFI lock не проверены.' -Fix 'Проверить фактическую защиту LSA и совместимость пакетов аутентификации; согласовать усиление.'
    }
    if ($ppl.State -eq 'NotSet') { Set-RuleCondition 'WIN_LSA_PPL_CONFIG_DISABLED' $false $true }
    elseif ($ppl.State -eq 'Configured' -and $ppl.Value -in @(0,1,2)) { Set-RuleCondition 'WIN_LSA_PPL_CONFIG_DISABLED' ($ppl.Value -eq 0) $true }
    elseif ($ppl.State -eq 'PermissionDenied') { Set-RuleAssessment 'WIN_LSA_PPL_CONFIG_DISABLED' 'PermissionDenied' $false }
    $cg=Add-WinAuditPolicy 'Credentials' 'Credential Guard LsaCfgFlags' $lsa 'LsaCfgFlags' 'Настройка 0/1/2; не фактическое состояние.'
    $null=Add-WinAuditPolicy 'Credentials' 'Credential Guard LsaCfgFlags (policy)' 'SOFTWARE\Policies\Microsoft\Windows\DeviceGuard' 'LsaCfgFlags' 'Настроенная политика; приоритеты и UEFI lock не вычисляются.'
    $null=Add-WinAuditPolicy 'Credentials' 'VBS (policy)' 'SOFTWARE\Policies\Microsoft\Windows\DeviceGuard' 'EnableVirtualizationBasedSecurity' 'Настроенная политика VBS.'
    $cgStatus='Не определено'
    try {
        $dg=Get-CimInstance -Namespace 'root\Microsoft\Windows\DeviceGuard' -ClassName Win32_DeviceGuard -OperationTimeoutSec 5 -ErrorAction Stop
        $running=Get-WinAuditProperty $dg 'SecurityServicesRunning'
        $configured=Get-WinAuditProperty $dg 'SecurityServicesConfigured'
        $vbs=Get-WinAuditProperty $dg 'VirtualizationBasedSecurityStatus'
        if ($null -ne $running) {
            $cgStatus=if (1 -in @($running)) {'Running'} else {'Not reported running'}
            Add-WinAuditRow 'Credentials' 'Credential Guard runtime' $cgStatus 'ReportedStatus' 'Win32_DeviceGuard.SecurityServicesRunning' '1 = Credential Guard; данные CIM, не проверка содержимого памяти.'
        } else { Add-WinAuditRow 'Credentials' 'Credential Guard runtime' 'Не определено' 'UnknownOrIncomplete' 'Win32_DeviceGuard' 'Свойство не возвращено'; Add-NotChecked 'Windows: Credential Guard runtime' 'Нет данных SecurityServicesRunning' 'UnknownOrIncomplete' }
        if ($null -ne $configured) { Add-WinAuditRow 'Credentials' 'Credential Guard configured (CIM)' $(if (1 -in @($configured)) {'Configured'} else {'Not reported configured'}) 'ReportedStatus' 'Win32_DeviceGuard.SecurityServicesConfigured' 'Настройка по данным провайдера.' }
        else { Add-WinAuditRow 'Credentials' 'Credential Guard configured (CIM)' 'Не определено' 'UnknownOrIncomplete' 'Win32_DeviceGuard' 'Свойство не возвращено' }
        if ($null -ne $vbs -and $vbs -in @(0,1,2)) { Add-WinAuditRow 'Credentials' 'VBS runtime' ([string]$vbs) 'ReportedStatus' 'Win32_DeviceGuard.VirtualizationBasedSecurityStatus' '0=не включена; 1=включена, не запущена; 2=запущена.' }
        else { Add-WinAuditRow 'Credentials' 'VBS runtime' 'Не определено' 'UnknownOrIncomplete' 'Win32_DeviceGuard' 'Свойство отсутствует или неизвестно' }
    } catch {
        $status=Get-WinAuditErrorStatus $_
        Add-WinAuditRow 'Credentials' 'Credential Guard / VBS runtime' 'Не определено' $status 'Win32_DeviceGuard' 'Провайдер отсутствует или недоступен.'
        Add-NotChecked 'Windows: DeviceGuard' 'Провайдер CIM не вернул статус; доступность и поддержка ОС не подтверждены.' $status
    }
    Write-Host "    Credentials: LM=$($lm.Text); WDigest=$wdSummary; RunAsPPL=$($ppl.Text); Credential Guard=$cgStatus"
    Add-NotChecked 'Windows: credential protection scope' 'Не проверяются память LSASS, текущий уровень защиты процесса, фактическое использование NTLM, UEFI lock и результирующая доменная политика.' 'SourceLimitation'
}
function Invoke-WinAuditPolicies {
    $ps='SOFTWARE\Policies\Microsoft\Windows\PowerShell'
    $sbl=Add-WinAuditPolicy 'PowerShell' 'Script Block Logging (machine)' "$ps\ScriptBlockLogging" 'EnableScriptBlockLogging' 'Политика Windows PowerShell; фактическое поступление событий не проверяется.'
    $null=Add-WinAuditPolicy 'PowerShell' 'Script Block Logging (current user)' "$ps\ScriptBlockLogging" 'EnableScriptBlockLogging' 'Только текущий профиль.' -CurrentUser
    $ml=Add-WinAuditPolicy 'PowerShell' 'Module Logging (machine)' "$ps\ModuleLogging" 'EnableModuleLogging' 'Перечень модулей и фактические события не проверяются.'
    $null=Add-WinAuditPolicy 'PowerShell' 'Module Logging (current user)' "$ps\ModuleLogging" 'EnableModuleLogging' 'Только текущий профиль.' -CurrentUser
    $uac='SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'
    $null=Add-WinAuditPolicy 'UAC / Installer' 'EnableLUA' $uac 'EnableLUA' 'Существующее правило UAC_DISABLED выполняется ядром.'
    $null=Add-WinAuditPolicy 'UAC / Installer' 'ConsentPromptBehaviorAdmin' $uac 'ConsentPromptBehaviorAdmin' 'Настроенное поведение запроса повышения прав.'
    $null=Add-WinAuditPolicy 'UAC / Installer' 'PromptOnSecureDesktop' $uac 'PromptOnSecureDesktop' 'Настроенное использование защищённого рабочего стола.'
    $aie='SOFTWARE\Policies\Microsoft\Windows\Installer'
    $null=Add-WinAuditPolicy 'UAC / Installer' 'AlwaysInstallElevated (machine)' $aie 'AlwaysInstallElevated' 'Существующее правило выполняется ядром.'
    $null=Add-WinAuditPolicy 'UAC / Installer' 'AlwaysInstallElevated (current user)' $aie 'AlwaysInstallElevated' 'Только текущий профиль; другие пользователи не проверяются.' -CurrentUser
    $laps=Add-WinAuditPolicy 'LAPS' 'Windows LAPS BackupDirectory (GPO)' 'SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\LAPS' 'BackupDirectory' '0=disabled; 1=Entra ID; 2=AD; наличие политики не подтверждает ротацию.'
    $null=Add-WinAuditPolicy 'LAPS' 'Windows LAPS BackupDirectory (CSP)' 'SOFTWARE\Microsoft\Policies\LAPS' 'BackupDirectory' 'Настройка CSP; фактическая регистрация и приоритеты не вычисляются.'
    $null=Add-WinAuditPolicy 'LAPS' 'Windows LAPS BackupDirectory (local)' 'SOFTWARE\Microsoft\Windows\CurrentVersion\LAPS\Config' 'BackupDirectory' 'Локальная конфигурация.'
    $old=Add-WinAuditPolicy 'LAPS' 'Legacy LAPS AdmPwdEnabled' 'SOFTWARE\Policies\Microsoft Services\AdmPwd' 'AdmPwdEnabled' 'Признак старой политики, не подтверждение резервирования или ротации.'
    Write-Host "    Policy: ScriptBlockLogging=$($sbl.Text); ModuleLogging=$($ml.Text); LAPS GPO=$($laps.Text); legacy=$($old.Text)"
    Add-NotChecked 'Windows: policy scope' 'Не вычисляются результирующие GPO/MDM, все профили пользователей, факт журналирования PowerShell и успешность ротации LAPS; пароли LAPS не запрашиваются.' 'SourceLimitation'
}
function Invoke-WinAuditSmbDefender {
    try {
        $server=Get-SmbServerConfiguration -ErrorAction Stop
        foreach ($name in @('EnableSMB1Protocol','EnableSMB2Protocol','RequireSecuritySignature','EncryptData')) {
            Add-WinAuditBooleanStatus 'SMB' "Server $name" $server $name 'Get-SmbServerConfiguration' 'Параметр конфигурации сервера; действующие SMB-сеансы не проверяются.'
        }
    } catch { $status=Get-WinAuditErrorStatus $_; Add-WinAuditRow 'SMB' 'Server configuration' 'Не определено' $status 'Get-SmbServerConfiguration'; Add-NotChecked 'Windows: SMB server' 'Конфигурация SMB сервера недоступна' $status }
    try {
        $client=Get-SmbClientConfiguration -ErrorAction Stop
        Add-WinAuditBooleanStatus 'SMB' 'Client RequireSecuritySignature' $client 'RequireSecuritySignature' 'Get-SmbClientConfiguration' 'Настройка исходящих SMB-подключений; отдельна от серверной подписи.'
        $sign=Get-WinAuditProperty $client 'RequireSecuritySignature'
        if ($sign -is [bool]) { Set-RuleCondition 'WIN_SMB_CLIENT_SIGNING_NOT_REQUIRED' (-not $sign) $true }
        if ($sign -is [bool] -and -not $sign) {
            Add-Finding -Id 'WIN_SMB_CLIENT_SIGNING_NOT_REQUIRED' -Evidence 'SMB client RequireSecuritySignature=False' -WhyTech 'Клиент SMB не требует подпись для всех соединений; подпись конкретных сеансов и удалённая политика не проверяются.' -Fix 'Проверить совместимость исходящих SMB-подключений и согласовать обязательную подпись.'
        }
    } catch { $status=Get-WinAuditErrorStatus $_; Add-WinAuditRow 'SMB' 'Client configuration' 'Не определено' $status 'Get-SmbClientConfiguration'; Add-NotChecked 'Windows: SMB client' 'Конфигурация SMB клиента недоступна' $status }
    try {
        $mp=Get-MpComputerStatus -ErrorAction Stop
        foreach ($name in @('AntivirusEnabled','RealTimeProtectionEnabled','BehaviorMonitorEnabled','IoavProtectionEnabled','NISEnabled','IsTamperProtected')) {
            Add-WinAuditBooleanStatus 'Defender' $name $mp $name 'Get-MpComputerStatus' 'Статус провайдера Defender; отсутствие или False не доказывают отсутствие альтернативной AV/EDR.'
        }
        $mode=Get-WinAuditProperty $mp 'AMRunningMode'
        if ($mode -in @('Normal','Passive Mode','EDR Block Mode','SxS Passive Mode')) { Add-WinAuditRow 'Defender' 'AMRunningMode' ([string]$mode) 'ReportedStatus' 'Get-MpComputerStatus' }
        else { Add-WinAuditRow 'Defender' 'AMRunningMode' 'Не определено' 'UnknownOrIncomplete' 'Get-MpComputerStatus' 'Нет распознанного режима.' }
    } catch { $status=Get-WinAuditErrorStatus $_; Add-WinAuditRow 'Defender' 'Extended status' 'Не определено' $status 'Get-MpComputerStatus'; Add-NotChecked 'Windows: Defender status' 'Расширенный статус Defender недоступен' $status }
    Add-NotChecked 'Windows: SMB / Defender scope' 'Не оцениваются фактические SMB-сеансы, ASR, облачные настройки Defender, статус сторонней EDR и эффективные исключения; базовые правила SMB/AV остаются в ядре.' 'SourceLimitation'
}
function Invoke-DeepAuditWindows {
    $script:WinAuditBaseline=Get-WinAuditBaseline
    foreach ($check in @('Invoke-WinAuditSchannel','Invoke-WinAuditCredentials','Invoke-WinAuditPolicies','Invoke-WinAuditSmbDefender')) {
        try { & $check } catch {
            Add-WinAuditRow 'Module' $check 'Не завершено' 'RuntimeError' 'Windows Audit' 'Подробности скрыты; остальные проверки продолжаются.'
            Add-NotChecked "Windows: $check" 'Внутренняя ошибка подблока; подробности скрыты' 'RuntimeError'
        }
    }
    $rows=@($script:WindowsAuditRows)
    $summary=@($rows | Group-Object State | Sort-Object Name | ForEach-Object {"$($_.Name)=$($_.Count)"})
    Write-Host "    Windows Hardening: rows=$($rows.Count); $($summary -join '; ')"
    Write-Host '    Windows inventory completed; see coverage limitations in report.'
}
