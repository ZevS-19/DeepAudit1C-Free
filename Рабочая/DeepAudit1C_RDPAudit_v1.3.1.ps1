# DeepAudit 1C RDP Audit v1.3.1 — Windows PowerShell 5.1, local read-only.
# No login attempts, network probes, settings changes, raw event messages or identities.
function Get-RdpProperty($Object,[string]$Name) {
    if ($null -ne $Object -and $null -ne $Object.PSObject.Properties[$Name]) { return $Object.PSObject.Properties[$Name].Value }
    return $null
}

function Get-RdpObjectProperty($Object,[string]$Name) {
    if ($null -eq $Object) { return $null }
    $prop = $Object.PSObject.Properties[$Name]
    if ($null -ne $prop) { return $prop.Value }
    return $null
}
function Get-RdpErrorId($Object) {
    $id = Get-RdpObjectProperty $Object 'FullyQualifiedErrorId'
    if ($null -ne $id) { return [string]$id }
    if ($Object -is [System.Management.Automation.ErrorRecord]) {
        try { return [string]$Object.FullyQualifiedErrorId } catch {}
    }
    return ''
}
function Add-RdpRow([string]$Item,[string]$Value,[string]$Source,[string]$Note='') {
    $script:RdpAuditRows += [pscustomobject]@{Item=$Item; Value=$Value; Source=$Source; Note=$Note}
}
function Add-RdpUnavailable([string]$Item,[string]$Source,[string]$Reason='Источник недоступен или значение не распознано',[string]$Status='UnknownOrIncomplete') {
    Add-RdpRow $Item 'Не определено' $Source $Reason
    Add-NotChecked "RDP: $Item" $Reason $Status
}
function Get-RdpRegistry([string]$Path) {
    try { return (Get-ItemProperty -LiteralPath $Path -ErrorAction Stop) } catch { return $null }
}
function Get-RdpSetting($Wmi,$Policy,$Local,[string]$WmiName,[string]$RegistryName) {
    $value = Get-RdpProperty $Wmi $WmiName
    if ($null -ne $value) { return [pscustomobject]@{Value=$value; Source='TerminalServices CIM'; Reported=$true} }
    $value = Get-RdpProperty $Policy $RegistryName
    if ($null -ne $value) { return [pscustomobject]@{Value=$value; Source='Registry policy'; Reported=$false} }
    $value = Get-RdpProperty $Local $RegistryName
    return [pscustomobject]@{Value=$value; Source='Registry listener'; Reported=$false}
}
function Get-RdpPortMatch($Filter,[int]$Port) {
    $protocol = [string](Get-RdpProperty $Filter 'Protocol')
    if ($protocol -notin @('TCP','6','UDP','17','Any','256')) { return 'none' }
    $match = 'none'
    foreach ($entry in @(Get-RdpProperty $Filter 'LocalPort')) {
        foreach ($part in ([string]$entry -split ',')) {
            $p = $part.Trim()
            if ($p -eq 'Any' -or $p -eq '*') { $match='any' }
            elseif ($p -match '^\d{1,5}$' -and [int]$p -eq $Port) { return 'explicit' }
            elseif ($p -match '^(\d{1,5})-(\d{1,5})$') {
                if ($Port -ge [int]$Matches[1] -and $Port -le [int]$Matches[2]) { return 'explicit' }
            } elseif ($p -and $p -notmatch '^\d{1,5}$' -and $match -eq 'none') { $match='dynamic' }
        }
    }
    return $match
}
function Invoke-RdpFirewall([int]$Port,[string]$RdpState) {
    $activeProfiles=@(); $activeKnown=$false
    try {
        $connections=@(Get-NetConnectionProfile -ErrorAction Stop)
        $activeProfiles=@($connections | ForEach-Object {
            switch ([string](Get-RdpProperty $_ 'NetworkCategory')) {
                'DomainAuthenticated' {'Domain'} 'Private' {'Private'} 'Public' {'Public'}
            }
        } | Sort-Object -Unique)
        $activeKnown=($activeProfiles.Count -gt 0)
        if ($activeKnown) {
            Add-RdpRow 'Firewall: network categories' ($activeProfiles -join ', ') 'Get-NetConnectionProfile' 'Наблюдаемые категории подключений; не полный расчёт WFP или всех интерфейсов'
            Write-Host "    Network categories: $($activeProfiles -join ', ')"
        } else { Add-RdpUnavailable 'Firewall: network categories' 'Get-NetConnectionProfile' }
    } catch { Add-RdpUnavailable 'Firewall: network categories' 'Get-NetConnectionProfile' }
    $activeAllow=@()
    try {
        $profiles = @(Get-NetFirewallProfile -PolicyStore ActiveStore -ErrorAction Stop)
        foreach ($profile in $profiles) {
            $name = [string](Get-RdpProperty $profile 'Name')
            if ($name -notin @('Domain','Private','Public')) { continue }
            $enabled = [string](Get-RdpProperty $profile 'Enabled')
            $action = [string](Get-RdpProperty $profile 'DefaultInboundAction')
            $observed=if (-not $activeKnown) {'unknown'} elseif ($name -in $activeProfiles) {'yes'} else {'not observed'}
            Add-RdpRow "Firewall $name" "Enabled=$enabled; DefaultInbound=$action; NetworkCategoryObserved=$observed" 'ActiveStore / Get-NetConnectionProfile' 'Наблюдаемая категория не означает применимость ко всем интерфейсам; IPsec и правила не вычислены'
            if ($observed -eq 'yes' -and $enabled -eq 'True' -and $action -eq 'Allow') { $activeAllow += $name }
            Write-Host "    Firewall ${name}: enabled=$enabled; inbound=$action; observed=$observed"
        }
        if ($profiles.Count -eq 0) { Add-NotChecked 'RDP: Firewall profiles' 'Нет данных профилей' 'UnknownOrIncomplete' }
    } catch { Add-RdpUnavailable 'Firewall profiles' 'ActiveStore' }
    if ($RdpState -eq 'enabled' -and $activeAllow.Count -gt 0) {
        Add-Finding -Id 'RDP_FIREWALL_DEFAULT_ALLOW' -Evidence ('Observed categories with enabled Firewall / DefaultInboundAction=Allow: ' + ($activeAllow -join ', ')) -Unreliable `
            -WhyTech 'В наблюдаемой сетевой категории входящая политика по умолчанию разрешающая. Блокирующие правила, исключённые интерфейсы, IPsec и внешние ACL могут менять достижимость.' `
            -Fix 'Совместно с администратором проверить политику и возможность перехода на запрет по умолчанию с необходимыми исключениями; не менять настройки на действующем RDS без плана отката.'
    }
    $tcpCandidates=0; $udpCandidates=0; $otherProtocol=0; $compatible=0; $notMatched=0; $uncertain=0; $activeCandidate=0; $inactiveCandidate=0; $unknownProfile=0
    $explicit=0; $allows=0; $blocks=0; $broad=0; $otherScope=0; $unknownScope=0; $wild=0; $dynamic=0; $partial=$false
    try {
        $fwRules = @(Get-NetFirewallRule -PolicyStore ActiveStore -Enabled True -Direction Inbound -ErrorAction Stop)
        # Single bulk provider request; only inspect explicit-port candidates in detail.
        $filters=New-Object 'System.Collections.Generic.List[object]'
        $filterErrors=@()
        try {
            $fwRules | Get-NetFirewallPortFilter -ErrorAction SilentlyContinue -ErrorVariable filterErrors | ForEach-Object {$filters.Add($_)}
        } catch {$partial=$true}
        if ($filterErrors.Count -gt 0) {$partial=$true}
        $candidates = @()
        foreach ($filter in $filters) {
            switch (Get-RdpPortMatch $filter $Port) {
                'explicit' {
                    $explicit++
                    switch ([string](Get-RdpProperty $filter 'Protocol')) {
                        {$_ -in @('TCP','6')} {$tcpCandidates++}
                        {$_ -in @('UDP','17')} {$udpCandidates++}
                        default {$otherProtocol++}
                    }
                    if ($candidates.Count -lt 64) { $candidates += $filter } else { $partial=$true }
                }
                'any' { $wild++ }
                'dynamic' { $dynamic++ }
            }
        }
        $clock=[Diagnostics.Stopwatch]::StartNew()
        foreach ($filter in $candidates) {
            if ($clock.Elapsed.TotalSeconds -ge 20) { $partial=$true; break }
            try {
                $related=@($filter | Get-NetFirewallRule -ErrorAction Stop)
                if ($related.Count -ne 1) { $partial=$true; continue }
                $rule=$related[0]
                if ([string]$rule.Direction -ne 'Inbound' -or [string]$rule.Enabled -ne 'True') { $partial=$true; continue }
                if ([string]$rule.Action -eq 'Block') { $blocks++; continue }
                if ([string]$rule.Action -ne 'Allow') { $partial=$true; continue }
                $allows++
                $addr=@($rule | Get-NetFirewallAddressFilter -ErrorAction Stop)
                $remote=@($addr | ForEach-Object { Get-RdpProperty $_ 'RemoteAddress' })
                if ($remote.Count -eq 0) { $unknownScope++; $partial=$true; continue }
                if (@($remote | Where-Object { [string]$_ -in @('Any','*','0.0.0.0/0','::/0') }).Count -gt 0) {
                    $broad++
                    # Scope checks are separate from the raw broad candidate count.
                    $ruleProfiles=@(([string](Get-RdpProperty $rule 'Profile') -split ',') | ForEach-Object {$_.Trim()})
                    if (-not $activeKnown -or $ruleProfiles.Count -eq 0 -or $ruleProfiles -contains '') { $unknownProfile++ }
                    elseif ($ruleProfiles -contains 'Any' -or @($ruleProfiles | Where-Object {$_ -in $activeProfiles}).Count -gt 0) { $activeCandidate++ }
                    elseif (@($ruleProfiles | Where-Object {$_ -notin @('Domain','Private','Public')}).Count -gt 0) { $unknownProfile++ }
                    else { $inactiveCandidate++ }
                    try {
                        $sf=@($rule | Get-NetFirewallServiceFilter -ErrorAction Stop)
                        $af=@($rule | Get-NetFirewallApplicationFilter -ErrorAction Stop)
                        $svcFilter=if ($sf.Count -eq 1) {[string](Get-RdpProperty $sf[0] 'Service')} else {''}
                        $program=if ($af.Count -eq 1) {[string](Get-RdpProperty $af[0] 'Program')} else {''}
                        $package=if ($af.Count -eq 1) {[string](Get-RdpProperty $af[0] 'Package')} else {''}
                        $programExpanded=[Environment]::ExpandEnvironmentVariables($program).Trim('"')
                        $svchost=Join-Path $env:SystemRoot 'System32\svchost.exe'
                        if ($svcFilter -and $svcFilter -notin @('Any','*','TermService')) { $notMatched++ }
                        elseif ($svcFilter -in @('Any','*','TermService') -and ($program -in @('Any','*') -or $programExpanded -eq $svchost) -and $package -in @('','Any','*')) { $compatible++ }
                        else { $uncertain++ }
                    } catch { $uncertain++; $partial=$true }
                } else { $otherScope++ }
            } catch { $partial=$true; $unknownScope++ }
        }
        Add-RdpRow 'Firewall: явные порты/диапазоны' "Candidates=$explicit; Allow=$allows; Block=$blocks; AllowAnyRemote=$broad; OtherScope=$otherScope; UnknownScope=$unknownScope; Partial=$partial" 'ActiveStore / inbound enabled' 'Кандидаты TCP/UDP; профиль, приложение, служба, IPsec, исключения и приоритеты не вычислены'
        Add-RdpRow 'Firewall: protocols' "TCP=$tcpCandidates; UDP=$udpCandidates; Any/other=$otherProtocol" 'ActiveStore' 'Число явных фильтров по протоколам, не число доступных портов'
        Add-RdpRow 'Firewall: broad candidate scope' "ServiceAppCompatible=$compatible; OtherService=$notMatched; Unresolved=$uncertain; ObservedCategory=$activeCandidate; CategoryNotObserved=$inactiveCandidate; CategoryUnknown=$unknownProfile" 'ActiveStore / connection profiles' 'Совместимость по службе и приложению отдельно от категории; не эффективные правила, исключения и другие фильтры не вычислены'
        Write-Host "    Firewall explicit protocols: TCP=$tcpCandidates; UDP=$udpCandidates; other=$otherProtocol"
        Write-Host "    Broad candidates: service/app compatible=$compatible; other service=$notMatched; unresolved=$uncertain; observed category=$activeCandidate; not observed=$inactiveCandidate; category unknown=$unknownProfile"
        Add-RdpRow 'Firewall: общие и динамические фильтры'  "AnyPort=$wild; DynamicPort=$dynamic" 'ActiveStore' 'Не разобраны по приложению/службе; могут влиять на RDP'
        if ($RdpState -eq 'enabled' -and $broad -gt 0) {
            Add-Finding -Id 'RDP_FIREWALL_ANY_REMOTE' -Evidence "AllowAnyRemote=$broad; configured port=$Port; service/app compatible=$compatible; other service=$notMatched; unresolved=$uncertain; observed category=$activeCandidate" -Unreliable `
                -WhyTech 'В активном наборе политик есть входящие разрешающие правила с совпадающим портом и широким RemoteAddress. Остальные условия, блокировки и фактическая достижимость не подтверждены.' `
                -Fix 'Проверить применимость правил к TermService и ограничить разрешённые источники согласованным VPN/административным сегментом.'
        }
        if ($RdpState -eq 'enabled') { Set-RuleCondition 'RDP_FIREWALL_ANY_REMOTE' ($broad -gt 0) (-not $partial) }
        if ($partial) { Add-NotChecked 'RDP: Firewall candidates' 'Часть кандидатов не прочитана либо достигнут лимит 64 объектов/20 секунд между запросами' 'UnknownOrIncomplete' }
        Write-Host "    Firewall: explicit=$explicit; allow=$allows; block=$blocks; allow-any-remote=$broad; any-port=$wild; dynamic=$dynamic; partial=$partial"
    } catch { Add-RdpUnavailable 'Firewall rules' 'ActiveStore'; Write-Host '    Firewall: unknown' }
    Add-NotChecked 'RDP: effective reachability' 'Не вычисляются итоговые Windows Firewall/IPsec ACL, внешние межсетевые экраны, NAT, VPN и MFA; сетевые подключения не выполняются' 'SourceLimitation'
}
# Inspect error category/exception chain, not localized error text.
function Test-RdpAccessDenied($Record) {
    if ($null -eq $Record) { return $false }
    $category = Get-RdpObjectProperty $Record 'CategoryInfo'
    if ($null -ne $category) {
        $categoryName = [string](Get-RdpObjectProperty $category 'Category')
        if ($categoryName -in @('PermissionDenied','SecurityError')) { return $true }
    }
    $ex = if ($Record -is [System.Management.Automation.ErrorRecord]) { $Record.Exception } else { Get-RdpObjectProperty $Record 'Exception' }
    if ($null -eq $ex) { $ex = $Record }
    while ($null -ne $ex) {
        $typeName = [string]$ex.GetType().FullName
        $hResult = Get-RdpObjectProperty $ex 'HResult'
        if ($typeName -in @('System.UnauthorizedAccessException','System.Security.SecurityException')) { return $true }
        if ($null -ne $hResult -and [int]$hResult -eq -2147024891) { return $true }
        $inner = Get-RdpObjectProperty $ex 'InnerException'
        if ($null -eq $inner -or $inner -eq $ex) { break }
        $ex = $inner
    }
    return $false
}
function Invoke-RdpEvents {
    $source='Security / 7 суток'; $queryErrors=@(); $items=@()
    $xpath="*[System[(EventID=4624 or EventID=4625) and TimeCreated[timediff(@SystemTime) <= 604800000]] and EventData[Data[@Name='LogonType']='10']]"
    try {
        # Single combined request, no elevation or retry on denial; retain delegated access.
        $items=@(Get-WinEvent -LogName Security -FilterXPath $xpath -MaxEvents 401 -ErrorAction SilentlyContinue -ErrorVariable queryErrors)
    } catch { $queryErrors=@($queryErrors)+@($_) }
    $failure=@($queryErrors | Where-Object { (Get-RdpErrorId $_) -notlike 'NoMatchingEventsFound*' })
    if ($failure.Count -gt 0) {
        $denied=@($failure | Where-Object {Test-RdpAccessDenied $_}).Count -gt 0
        $status=if ($denied) {'PermissionDenied'} else {'UnknownOrIncomplete'}
        $reason=if ($denied) {'Нет прав чтения Security Log текущим токеном; число событий неизвестно'} else {'Журнал или запрос недоступен; число событий неизвестно'}
        foreach ($id in @(4624,4625)) { Add-RdpRow "Security $id / LogonType 10" 'Не определено' $source $reason }
        Add-NotChecked 'RDP: Security Log' $reason $status
        Write-Host "    Security 4624/4625 / type 10: unknown ($status)"
        return
    }
    $limited=$items.Count -ge 401
    foreach ($id in @(4624,4625)) {
        $n=@($items | Where-Object {$_.Id -eq $id}).Count
        $value=if ($limited) {"$n (не менее; общий лимит)"} else {[string]$n}
        Add-RdpRow "Security $id / LogonType 10" $value $source 'Только доступные события RemoteInteractive; неполные журналы, NLA и другие типы входов не учтены'
        Write-Host "    Security $id / type 10 (7d): $value"
    }
    if ($limited) { Add-NotChecked 'RDP: Security sample' 'Достигнут общий лимит 401 события; количество каждого ID является нижней границей' 'UnknownOrIncomplete' }
}
function Invoke-DeepAuditRdp {
    $base='HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server'
    $ts=Get-RdpRegistry $base
    $local=Get-RdpRegistry "$base\WinStations\RDP-Tcp"
    $policy=Get-RdpRegistry 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services'
    $deny=Get-RdpProperty $policy 'fDenyTSConnections'
    $denySource='Registry policy'
    if ($null -eq $deny) { $deny=Get-RdpProperty $ts 'fDenyTSConnections'; $denySource='Registry local' }
    $enabledState='unknown'
    if ($null -ne $deny -and [string]$deny -eq '0') { $enabledState='enabled' }
    elseif ($null -ne $deny -and [string]$deny -eq '1') { $enabledState='disabled' }
    if ($enabledState -eq 'unknown') { Add-RdpUnavailable 'RDP state' $denySource } else { Add-RdpRow 'RDP state' $enabledState $denySource 'Конфигурация; фактическое прослушивание проверяется отдельно' }
    $serviceState='unknown'; $servicePid=$null
    try {
        $service=Get-CimInstance -ClassName Win32_Service -Filter "Name='TermService'" -OperationTimeoutSec 10 -ErrorAction Stop
        if ($null -eq $service) { Add-RdpUnavailable 'TermService' 'Win32_Service' 'Служба не найдена' 'NotApplicableOrNoProvider' }
        else { $serviceState=[string]$service.State; $servicePid=[int]$service.ProcessId; Add-RdpRow 'TermService' "$serviceState; start=$($service.StartMode)" 'Win32_Service' }
    } catch { Add-RdpUnavailable 'TermService' 'Win32_Service' }
    Write-Host "    RDP: $enabledState; TermService=$serviceState"
    if ($enabledState -eq 'disabled' -and $serviceState -eq 'Stopped') { Set-RuleGroupSkipped @('RDP_NLA_DISABLED','RDP_NATIVE_SECURITY_LAYER','RDP_LOW_ENCRYPTION','RDP_LISTEN_ALL','RDP_FIREWALL_DEFAULT_ALLOW','RDP_FIREWALL_ANY_REMOTE'); Write-Host '    RDP disabled and service stopped; detailed checks skipped'; Add-RdpRow 'Detailed checks' 'Пропущены' 'Scope' 'RDP отключён и служба остановлена'; Add-NotChecked 'RDP: detail' 'RDP отключён и служба остановлена; подробные проверки пропущены' 'IntentionallySkipped'; return }
    $port=0; $rawPort=Get-RdpProperty $local 'PortNumber'
    if ($null -eq $rawPort -or -not [int]::TryParse([string]$rawPort,[ref]$port) -or $port -lt 1 -or $port -gt 65535) { $port=0; Add-RdpUnavailable 'Configured port' 'Registry listener' } else { Add-RdpRow 'Configured port' ([string]$port) 'Registry listener' 'Не является проверкой доступности' }
    $general=$null; $session=$null
    try { $general=Get-CimInstance -Namespace 'root/cimv2/TerminalServices' -ClassName Win32_TSGeneralSetting -Filter "TerminalName='RDP-Tcp'" -OperationTimeoutSec 10 -ErrorAction Stop } catch {}
    if ($null -eq $general) { Add-NotChecked 'RDP: TerminalServices CIM' 'Провайдер общих настроек недоступен; используется реестр без подтверждения применения' 'SourceLimitation' }
    $nla=Get-RdpSetting $general $policy $local 'UserAuthenticationRequired' 'UserAuthentication'
    $layer=Get-RdpSetting $general $policy $local 'SecurityLayer' 'SecurityLayer'
    $enc=Get-RdpSetting $general $policy $local 'MinEncryptionLevel' 'MinEncryptionLevel'
    $nlaText=switch ([string]$nla.Value) { '0' {'off'} '1' {'on'} default {'unknown'} }
    $layerText=switch ([string]$layer.Value) { '0' {'Native RDP'} '1' {'Negotiate'} '2' {'TLS'} default {'unknown'} }
    $encText=switch ([string]$enc.Value) { '1' {'Low'} '2' {'Client compatible'} '3' {'High'} '4' {'FIPS'} default {'unknown'} }
    foreach ($r in @(@{Name='NLA';Text=$nlaText;Setting=$nla},@{Name='Security layer';Text=$layerText;Setting=$layer},@{Name='Minimum encryption';Text=$encText;Setting=$enc})) {
        if ($r.Text -eq 'unknown') { Add-RdpUnavailable $r.Name $r.Setting.Source } else { Add-RdpRow $r.Name $r.Text $r.Setting.Source 'Параметр настройки, не результат TLS handshake' }
    }
    Write-Host "    Configured port=$port; NLA=$nlaText; layer=$layerText; encryption=$encText"
    if ($enabledState -eq 'enabled') {
        if ($nlaText -ne 'unknown') { Set-RuleCondition 'RDP_NLA_DISABLED' ($nlaText -eq 'off') ([bool]$nla.Reported) }
        if ($layerText -ne 'unknown') { Set-RuleCondition 'RDP_NATIVE_SECURITY_LAYER' ($layerText -eq 'Native RDP') ([bool]$layer.Reported) }
        if ($encText -ne 'unknown') { Set-RuleCondition 'RDP_LOW_ENCRYPTION' ($encText -eq 'Low') ([bool]$enc.Reported) }
        Add-Finding -Id 'RDP_ENABLED' -Evidence "RDP configured enabled; port=$port; NLA=$nlaText" -WhyTech 'Источник конфигурации; фактический доступ зависит от службы, Firewall, сетевых ACL, VPN и прав пользователя.' -Fix 'Ограничить RDP доверенным сегментом, проверить NLA и MFA.'
        if ($nlaText -eq 'off') { Add-Finding -Id 'RDP_NLA_DISABLED' -Evidence "NLA=off; source=$($nla.Source)" -Unreliable:(-not $nla.Reported) -Fix 'Включить NLA после проверки совместимости и согласования.' }
        if ($layerText -eq 'Native RDP') { Add-Finding -Id 'RDP_NATIVE_SECURITY_LAYER' -Evidence "SecurityLayer=0; source=$($layer.Source)" -Unreliable:(-not $layer.Reported) -Fix 'Проверить возможность обязательного TLS и совместимость клиентов.' }
        if ($encText -eq 'Low') { Add-Finding -Id 'RDP_LOW_ENCRYPTION' -Evidence "MinEncryptionLevel=1; source=$($enc.Source)" -Unreliable -WhyTech 'Уровень шифрования native RDP; не доказывает слабость реально согласованного TLS.' -Fix 'Проверить настройки TLS и минимального шифрования RDP.' }
    }
    if ($port -gt 0) {
        try {
            $listeners=@(Get-NetTCPConnection -State Listen -ErrorAction Stop | Where-Object { $_.LocalPort -eq $port })
            $owned=@($listeners | Where-Object { $null -ne $servicePid -and $servicePid -gt 0 -and $_.OwningProcess -eq $servicePid })
            $any=@($owned | Where-Object { $_.LocalAddress -in @('0.0.0.0','::') }).Count
            $loop=@($owned | Where-Object { $_.LocalAddress -in @('127.0.0.1','::1') }).Count
            $specific=$owned.Count-$any-$loop
            Add-RdpRow 'TCP listener' "Port matches=$($listeners.Count); TermService PID=$($owned.Count); wildcard=$any; loopback=$loop; other=$specific" 'Get-NetTCPConnection' 'Совпадение PID (возможен общий svchost); не проверка сетевой достижимости'
            Write-Host "    TCP LISTEN: matches=$($listeners.Count); service-pid=$($owned.Count); wildcard=$any; local=$loop; other=$specific"
            if ($any -gt 0) { Add-Finding -Id 'RDP_LISTEN_ALL' -Evidence "Configured TCP port=$port; matching service PID wildcard sockets=$any" -WhyTech 'Локальная привязка процесса службы; возможен общий svchost. Это не подтверждает доступ из Интернета.' -Fix 'Проверить входящие правила и ограничения сети/VPN.' }
            if ($null -ne $servicePid -and $servicePid -gt 0) { Set-RuleCondition 'RDP_LISTEN_ALL' ($any -gt 0) ($listeners.Count -eq $owned.Count) }
            if ($listeners.Count -gt $owned.Count) { Add-NotChecked 'RDP: listener ownership' 'Часть совпадающих портов не сопоставлена с PID TermService' 'UnknownOrIncomplete' }
        } catch { Add-RdpUnavailable 'TCP listener' 'Get-NetTCPConnection' }
        Invoke-RdpFirewall $port $enabledState
    } else { Add-NotChecked 'RDP: TCP / Firewall' 'Порт неизвестен; сопоставление пропущено' 'UnknownOrIncomplete' }
    $localUsersBySid=@{}; $localUsersKnown=$false; $rdpMembers=$null; $adminMembers=$null; $snapshotDate=Get-Date
    try {
        foreach ($account in @(Get-LocalUser -ErrorAction Stop)) {
            $accountSid=[string](Get-RdpProperty $account 'SID')
            if ($accountSid) { $localUsersBySid[$accountSid]=$account }
        }
        $localUsersKnown=$true
    } catch { Add-NotChecked 'RDP: local account classification' 'Локальные SAM-учётки недоступны; состояние участников не установлено' 'UnknownOrIncomplete' }
    foreach ($g in @(@{Sid='S-1-5-32-555';Name='Remote Desktop Users'},@{Sid='S-1-5-32-544';Name='Administrators'})) {
        try {
            $members=@(Get-LocalGroupMember -SID ([Security.Principal.SecurityIdentifier]::new($g.Sid)) -ErrorAction Stop)
            if ($g.Sid -eq 'S-1-5-32-555') {$rdpMembers=$members} else {$adminMembers=$members}
            Add-RdpRow "Group $($g.Name)" ([string]$members.Count) 'Local group SID' 'Прямые участники, не эффективные права; вложенные группы и Deny logon не раскрыты'
            $enabledLocal=0; $disabledLocal=0; $staleLocal=0; $noLastLogon=0; $nested=0; $unresolved=0
            foreach ($member in $members) {
                $memberSid=[string](Get-RdpProperty $member 'SID')
                if ([string](Get-RdpProperty $member 'ObjectClass') -eq 'Group') { $nested++; continue }
                if (-not $localUsersKnown -or -not $memberSid -or -not $localUsersBySid.ContainsKey($memberSid)) { $unresolved++; continue }
                $localAccount=$localUsersBySid[$memberSid]
                $accountEnabled=Get-RdpProperty $localAccount 'Enabled'
                if ($accountEnabled -eq $false) { $disabledLocal++; continue }
                if ($accountEnabled -ne $true) { $unresolved++; continue }
                $enabledLocal++
                $lastLogon=Get-RdpProperty $localAccount 'LastLogon'
                if ($lastLogon -isnot [datetime] -or $lastLogon -gt $snapshotDate) { $noLastLogon++ }
                elseif ($lastLogon -lt $snapshotDate.AddDays(-90)) { $staleLocal++ }
            }
            $summary="EnabledLocal=$enabledLocal; DisabledLocal=$disabledLocal; EnabledLastLogonOver90d=$staleLocal; EnabledLastLogonUnknown=$noLastLogon; DirectGroups=$nested; OtherOrUnresolved=$unresolved"
            Add-RdpRow "Group $($g.Name): account inventory" $summary 'Direct members / local SAM SID match' 'LastLogon не специфичен для RDP; устаревшие и неизвестные даты — подмножества EnabledLocal; группы не разворачиваются'
            Write-Host "    $($g.Name): direct members=$($members.Count); $summary"
        } catch { Add-RdpUnavailable "Group $($g.Name)" 'Local group SID' }
    }
    if ($localUsersKnown) {
        $script:FreeAccountKinds=Get-FreeAccountKinds @($localUsersBySid.Values)
        if ($null -ne $rdpMembers) {$script:FreeRdpAccounts=Get-FreeRdpAccountSummary @($localUsersBySid.Values) $rdpMembers $adminMembers $snapshotDate $RdpAgeThresholds}
    }
    Add-NotChecked 'RDP: logon rights' 'SeRemoteInteractiveLogonRight и SeDenyRemoteInteractiveLogonRight, вложенные группы и доменная GPO не вычисляются' 'NotImplemented'
    $policyVariable=Get-Variable -Name FreePasswordPolicy -Scope Script -ErrorAction SilentlyContinue
    $policy=if ($policyVariable) {$policyVariable.Value} else {$null}
    if (-not $policy -or $null -eq $policy.lockout_threshold -or $policy.scope -eq 'DomainController') {
        Add-RdpUnavailable 'Account lockout' 'Shared password policy' 'Порог неизвестен или требуется отдельная доменная проверка.' 'UnknownOrIncomplete'
    } else {
        Add-RdpRow 'Account lockout threshold' ([string]$policy.lockout_threshold) 'Shared password policy' "$($policy.scope); 0 означает отсутствие блокировки; не отдельная политика RDP"
        Write-Host "    Local lockout threshold=$($policy.lockout_threshold)"
    }
    try { $session=Get-CimInstance -Namespace 'root/cimv2/TerminalServices' -ClassName Win32_TSSessionSetting -Filter "TerminalName='RDP-Tcp'" -OperationTimeoutSec 10 -ErrorAction Stop } catch {}
    foreach ($entry in @(@{W='ActiveSessionLimit';R='MaxConnectionTime';N='Active session limit'},@{W='IdleSessionLimit';R='MaxIdleTime';N='Idle session limit'},@{W='DisconnectedSessionLimit';R='MaxDisconnectionTime';N='Disconnected session limit'})) {
        # CIM session limits are milliseconds, as are corresponding registry values.
        $setting=Get-RdpSetting $session $policy $local $entry.W $entry.R
        $number=0L
        if ($null -eq $setting.Value -or -not [long]::TryParse([string]$setting.Value,[ref]$number) -or $number -lt 0 -or $number -ge 4294967295) { Add-RdpUnavailable $entry.N $setting.Source }
        else { $display=if ($number -eq 0) {'0 / unlimited configured'} else {"$([Math]::Round($number/60000,2)) min"}; Add-RdpRow $entry.N $display $setting.Source 'Настройка компьютера/слушателя; пользовательские политики не вычислены'; Write-Host "    $($entry.N): $display" }
    }
    Invoke-RdpEvents
    Add-NotChecked 'RDP: event scope' 'Только Security LogonType=10 за 7 суток, общий лимит 401 события двух ID; NLA-отказы других типов, полнота аудита и внешние журналы не проверены' 'SourceLimitation'
    Write-Host '    RDP inventory completed; see coverage limitations in report.'
}
