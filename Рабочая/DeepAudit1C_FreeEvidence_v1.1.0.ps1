# Free 4.11: read-only local evidence, fixed vocabulary for external reports.
function Get-FreeProperty($Object,[string]$Name) {
    if ($null -ne $Object -and $Object.PSObject.Properties[$Name]) { return $Object.$Name }
}
function Get-FreeBool($Object,[string]$Name) {
    $value=Get-FreeProperty $Object $Name
    if ($value -is [bool]) {return $value}
    return $null
}
function Get-FreeUacSummary($Policy) {
    $result=[ordered]@{}
    foreach ($name in @('EnableLUA','ConsentPromptBehaviorAdmin','ConsentPromptBehaviorUser','PromptOnSecureDesktop')) {
        $v=Get-FreeProperty $Policy $name
        $result[$name]=if ($v -is [int]) {$v} else {$null}
    }
    $result.behavior=if ($result.EnableLUA -eq 0) {'Disabled'} elseif ($result.EnableLUA -ne 1) {'Unknown'} elseif ($result.ConsentPromptBehaviorAdmin -eq 0) {'AdminNoPrompt'} elseif ($result.ConsentPromptBehaviorAdmin -in @(1,2) -and $result.PromptOnSecureDesktop -eq 1) {'AdminAlwaysPrompt'} elseif ($result.ConsentPromptBehaviorAdmin -in @(3,4,5)) {'AdminPolicyPrompt'} else {'Unknown'}
    return $result
}
function Get-FreeLogDirectoryStatus([string]$Path) {
    $result=[ordered]@{status='Unknown';files=0;bytes=0L}
    $seen=0
    $rootOpened=$false
    if ($Path -notmatch '^[A-Za-z]:[\\/]' -or -not (Get-DeepAuditLocalScanPath (Split-Path -Parent $Path))) {return $result}
    try {
        $item=Get-Item -LiteralPath $Path -Force -ErrorAction Stop
        if (-not $item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) { return $result }
        $rootOpened=$true
        $stack=New-Object 'System.Collections.Generic.Stack[string]'
        $stack.Push($item.FullName)
        $clock=[Diagnostics.Stopwatch]::StartNew()
        $seen=0
        while ($stack.Count -gt 0) {
            foreach ($child in Get-ChildItem -LiteralPath $stack.Pop() -Force -ErrorAction Stop) {
                if (++$seen -gt 10000 -or $clock.Elapsed.TotalSeconds -ge 5) { $result.status='Limited'; return $result }
                if ($child.Attributes -band [IO.FileAttributes]::ReparsePoint) { $result.status='Excluded'; return $result }
                if ($child.PSIsContainer) { $stack.Push($child.FullName); continue }
                $result.files++; $result.bytes += [long]$child.Length
            }
        }
        $result.status=if ($result.bytes -gt 0) {'NonEmpty'} else {'Empty'}
    } catch {
        $result.status=switch ([string]$_.CategoryInfo.Category) {
            'ObjectNotFound' { if ($rootOpened) {'OtherError'} else {'Missing'} }
            'PermissionDenied' {'AccessDenied'}
            'SecurityError' {'AccessDenied'}
            default {'OtherError'}
        }
    }
    return $result
}
function Get-FreeRdpAccountSummary($Users,$Members,$Admins,[datetime]$Now,[int[]]$Thresholds=@(90,180,365)) {
    $map=@{}
    foreach ($user in @($Users)) { if ($user.SID) { $map[$user.SID.Value]=$user } }
    $result=[ordered]@{enabled=0;disabled=0;nested=0;unresolved=0;age_first_days=$Thresholds[0];age_second_days=$Thresholds[1];age_third_days=$Thresholds[2];last_first=0;last_second=0;last_third=0;last_older=0;last_unknown=0; password_not_required=0;password_required_unknown=0;password_changed_30d=0;password_set_unknown=0;password_expired=0;password_expires_30d=0;password_expires_later=0;password_expiry_unknown=0;direct_admins=$null}
    $adminMap=@{}
    foreach ($admin in @($Admins)) { if ($admin.SID) { $adminMap[$admin.SID.Value]=$true } }
    if ($null -ne $Admins) { $result.direct_admins=0 }
    foreach ($member in @($Members)) {
        if ((Get-FreeProperty $member 'ObjectClass') -eq 'Group') {$result.nested++;continue}
        if (-not $member.SID -or -not $map.ContainsKey($member.SID.Value)) {$result.unresolved++;continue}
        $user=$map[$member.SID.Value]
        $enabled=Get-FreeProperty $user 'Enabled'
        if ($enabled -eq $false) {$result.disabled++;continue}
        if ($enabled -ne $true) {$result.unresolved++;continue}
        $result.enabled++
        if ($null -ne $result.direct_admins -and $adminMap.ContainsKey($member.SID.Value)) {$result.direct_admins++}
        $last=Get-FreeProperty $user 'LastLogon'
        if ($last -isnot [datetime] -or $last -gt $Now) {$result.last_unknown++}
        elseif (($Now-$last).TotalDays -le $Thresholds[0]) {$result.last_first++}
        elseif (($Now-$last).TotalDays -le $Thresholds[1]) {$result.last_second++}
        elseif (($Now-$last).TotalDays -le $Thresholds[2]) {$result.last_third++}
        else {$result.last_older++}
        $required=Get-FreeProperty $user 'PasswordRequired'
        if ($required -eq $false) {$result.password_not_required++} elseif ($null -eq $required) {$result.password_required_unknown++}
        $set=Get-FreeProperty $user 'PasswordLastSet'
        if ($set -isnot [datetime] -or $set -gt $Now) {$result.password_set_unknown++}
        elseif (($Now-$set).TotalDays -le 30) {$result.password_changed_30d++}
        $expires=Get-FreeProperty $user 'PasswordExpires'
        if ($expires -isnot [datetime]) {$result.password_expiry_unknown++}
        elseif ($expires -lt $Now) {$result.password_expired++}
        elseif (($expires-$Now).TotalDays -le 30) {$result.password_expires_30d++}
        else {$result.password_expires_later++}
    }
    return $result
}
function Get-FreeOsBaseline($Os,[datetime]$Now) {
    if (-not $Os -or $Os.Build -ne '20348' -or $null -eq $Os.UBR) { return $null }
    # Server 2022 monthly B releases. OOB releases are separate and do not increment the count.
    $months=@(
        @{month='2026-02';build=4773;kb='KB5075906';date='2026-02-10'},
        @{month='2026-03';build=4893;kb='KB5078766';date='2026-03-10'},
        @{month='2026-04';build=5020;kb='KB5082142';date='2026-04-14'},
        @{month='2026-05';build=5139},
        @{month='2026-06';build=5256},
        @{month='2026-07';build=5386},
        @{month='2026-08';build=5499},
        @{month='2026-09';build=5622},
        @{month='2026-10';build=5761},
        @{month='2026-11';build=5870},
        @{month='2026-12';build=6016;kb='KB5133464';date='2026-12-08'}
    )
    $known=@($months | Where-Object {$_.build -le $Os.UBR})
    $matched=if ($known.Count -gt 0) {$known[-1]} else {$null}
    $cycles=if ($matched -and $Os.UBR -le 6019) {@($months | Where-Object {$_.build -gt $Os.UBR}).Count} else {$null}
    $kb=if ($Os.LastHotfixKB -match '^KB\d+$') {$Os.LastHotfixKB} else {$null}
    $age=if ($Os.LastHotfixDate) {try { [int]($Now.Date-[datetime]::ParseExact($Os.LastHotfixDate,'yyyy-MM-dd',[cultureinfo]::InvariantCulture)).TotalDays } catch {$null}} else {$null}
    return [ordered]@{installed_build=[string]$Os.FullBuild;installed_lcu_kb=$(if ($matched -and $matched.build -eq $Os.UBR -and $matched.ContainsKey('kb')) {$matched.kb} else {$null});installed_qfe_kb=$kb;installed_qfe_date=$(if ($Os.LastHotfixDate) {$Os.LastHotfixDate} else {$null});days_since_qfe=$age;security_build='20348.6016';security_kb='KB5133464';security_release='2026-12-08';oob_build='20348.6019';oob_kb='KB5143584';oob_release='2026-12-10';monthly_cycles_behind=$cycles;matched_security_release=$(if ($matched -and $matched.ContainsKey('date')) {$matched.date} else {$null});support_end='2031-10-14';reference_date='2026-12-21';status=$(if ($Os.UBR -gt 6019) {'BeyondReference'} elseif ($Os.UBR -lt 6016) {'BehindReference'} else {'AtReference'})}
}
function Get-FreeStorageSummary($Disks,$Volumes,[string]$DiskSource,[string]$VolumeSource,[double[]]$Thresholds=@(80,90,95),[double]$WarningFreeGB=100,[double]$CriticalFreeGB=50) {
    $devices=@()
    foreach ($disk in @($Disks)) {
        $size=Get-FreeProperty $disk 'Size'
        $health=[string](Get-FreeProperty $disk 'HealthStatus')
        $health=switch ($health) {'0' {'Healthy'} '1' {'Warning'} '2' {'Unhealthy'} default {$health}}
        $bus=[string](Get-FreeProperty $disk 'BusType')
        $bus=switch ($bus) {'1' {'SCSI'} '3' {'ATA'} '6' {'Fibre Channel'} '7' {'USB'} '8' {'RAID'} '9' {'iSCSI'} '10' {'SAS'} '11' {'SATA'} '12' {'SD'} '13' {'MMC'} '14' {'Virtual'} '15' {'File Backed Virtual'} '16' {'Spaces'} '17' {'NVMe'} default {$bus}}
        if ($health -notin @('Healthy','Warning','Unhealthy','Degraded','Failed')) {$health='Unknown'}
        if ($bus -notin @('RAID','SATA','SAS','NVMe','USB','SCSI','ATA','SD','MMC','iSCSI','Fibre Channel','Virtual','File Backed Virtual','Spaces','SCM','UFS')) {$bus='Unknown'}
        $operational=@(Get-FreeProperty $disk 'OperationalStatus' | ForEach-Object {
            $value=switch ([string]$_) {'2' {'OK'} '3' {'Degraded'} '4' {'Stressed'} '5' {'Predictive Failure'} '6' {'Error'} '7' {'Non-Recoverable Error'} '12' {'No Contact'} '13' {'Lost Communication'} '53264' {'Online'} '53265' {'Not Ready'} '53267' {'Offline'} '53268' {'Failed'} default {[string]$_}}
            if ($value -in @('Online','Offline','OK','Degraded','Failed','Error','Predictive Failure','Warning','Not Ready','Lost Communication','No Contact','Stressed','Non-Recoverable Error')) {$value} else {'Unknown'}
        })
        if ($operational.Count -eq 0) {$operational=@('Unknown')}
        $devices += [ordered]@{ordinal=$devices.Count+1;bytes=$(if ($null -ne $size -and $size -gt 0) {[long]$size} else {$null});bus=$bus;health=$health;operational=$operational}
    }
    $volumeRows=@()
    foreach ($volume in @($Volumes)) {
        $role=[string](Get-FreeProperty $volume 'AuditRole')
        if ($role -notin @('System','Data','Service')) {$role=Get-FreeVolumeRole $volume $null}
        if ([string](Get-FreeProperty $volume 'DriveType') -notin @('Fixed','3') -and $role -ne 'Service') {continue}
        $size=Get-FreeProperty $volume 'Size'; $free=Get-FreeProperty $volume 'SizeRemaining'
        if ($null -eq $size -or $size -le 0) {$size=$null;$free=$null}
        if ($null -ne $free -and ($free -lt 0 -or $free -gt $size)) {$free=$null}
        $occupancy=Get-FreeVolumeOccupancy $size $free $role $Thresholds $WarningFreeGB $CriticalFreeGB
        $volumeRows += [ordered]@{ordinal=$volumeRows.Count+1;bytes=$size;free_bytes=$free;role=$role;used_percent=$occupancy.used_percent;status=$occupancy.status;space_severity=$occupancy.severity}
    }
    $bad=@($devices | Where-Object {$_.health -in @('Warning','Unhealthy','Degraded','Failed') -or @($_.operational | Where-Object {$_ -in @('Degraded','Failed','Error','Predictive Failure','Lost Communication','Offline','Stressed','Non-Recoverable Error','No Contact','Not Ready')}).Count -gt 0}).Count
    return [ordered]@{disk_source=$DiskSource;volume_source=$VolumeSource;logical_devices=$devices;volumes=$volumeRows;degraded_or_warning=$bad;physical_raid_members='Unknown';reliability_counters='Unknown';space_thresholds=$Thresholds;space_warning_free_gb=$WarningFreeGB;space_critical_free_gb=$CriticalFreeGB}
}
function Invoke-FreeStorageRead([double[]]$Thresholds=@(80,90,95),[double]$WarningFreeGB=100,[double]$CriticalFreeGB=50) {
    $job=$null
    try {
        $job=Start-Job -ScriptBlock {
            try { [pscustomobject]@{stage='disks';value=@(Get-Disk -ErrorAction Stop);status='Available'} } catch { [pscustomobject]@{stage='disks';value=@();status='Unknown'} }
            try {
                $volumes=@(Get-Volume -ErrorAction Stop | Select-Object DriveType,Size,SizeRemaining,DriveLetter,Path,UniqueId)
                [pscustomobject]@{stage='volumes';value=$volumes;status='Available'}
                try {
                    $parts=@(Get-Partition -ErrorAction Stop | Select-Object DriveLetter,AccessPaths,GptType,MbrType,IsBoot,IsSystem)
                    [pscustomobject]@{stage='partitions';value=$parts;status='Available'}
                } catch {}
            } catch { [pscustomobject]@{stage='volumes';value=@();status='Unknown'} }
            try {
                foreach ($disk in Get-PhysicalDisk -ErrorAction Stop) {
                    $rel=$null
                    try {$rel=Get-StorageReliabilityCounter -PhysicalDisk $disk -ErrorAction Stop} catch {}
                    [pscustomobject]@{stage='physical';value=[pscustomobject]@{Model=$disk.FriendlyName;BusType=[string]$disk.BusType;MediaType=[string]$disk.MediaType;Temperature=$rel.Temperature;Wear=$rel.Wear;ReadErrorsTotal=$rel.ReadErrorsTotal;WriteErrorsTotal=$rel.WriteErrorsTotal;PowerOnHours=$rel.PowerOnHours}}
                }
            } catch {}
        } -ErrorAction Stop
        $completed=Wait-Job -Job $job -Timeout 15
        $raw=@(Receive-Job -Job $job -ErrorAction SilentlyContinue)
        $disk=@($raw | Where-Object stage -eq 'disks')
        $volume=@($raw | Where-Object stage -eq 'volumes')
        $physical=@($raw | Where-Object stage -eq 'physical' | ForEach-Object {$_.value})
        $diskSource=if ($disk.Count -eq 1) {$disk[0].status} elseif ($completed) {'Unknown'} else {'Timeout'}
        $volSource=if ($volume.Count -eq 1) {$volume[0].status} elseif ($completed) {'Unknown'} else {'Timeout'}
        $diskRows=if ($disk.Count -eq 1) {@($disk[0].value)} else {@()}
        $volumeRows=if ($volume.Count -eq 1) {@($volume[0].value)} else {@()}
        $parts=@($raw | Where-Object stage -eq 'partitions' | ForEach-Object {$_.value})
        $localVolumes=@()
        $projected=@(foreach ($v in @($volumeRows | Where-Object {$_})) {
            $matching=@($parts | Where-Object {
                ($v.DriveLetter -and $_.DriveLetter -eq $v.DriveLetter) -or
                ($v.Path -and $v.Path -in @($_.AccessPaths)) -or ($v.UniqueId -and $v.UniqueId -in @($_.AccessPaths))
            })
            $role=Get-FreeVolumeRole $v $(if ($matching.Count -eq 1) {$matching[0]} else {$null})
            if ([string]$v.DriveType -notin @('Fixed','3') -and $role -ne 'Service') {continue}
            $localVolumes += [pscustomobject]@{ordinal=$localVolumes.Count+1;identifier=$(if ($v.DriveLetter) {"$($v.DriveLetter):"} else {$v.Path});role=$role}
            [pscustomobject]@{DriveType=$v.DriveType;Size=$v.Size;SizeRemaining=$v.SizeRemaining;AuditRole=$role}
        })
        $summary=Get-FreeStorageSummary @($diskRows | Where-Object {$_}) $projected $diskSource $volSource $Thresholds $WarningFreeGB $CriticalFreeGB
        if (@($physical | Where-Object {$null -ne $_.Temperature -or $null -ne $_.Wear -or $null -ne $_.ReadErrorsTotal -or $null -ne $_.WriteErrorsTotal -or $null -ne $_.PowerOnHours}).Count -gt 0) {$summary.reliability_counters='ReportedLocally'}
        return [pscustomobject]@{summary=$summary;local=$physical;local_volumes=$localVolumes}
    } catch {return [pscustomobject]@{summary=(Get-FreeStorageSummary @() @() 'Unknown' 'Unknown' $Thresholds $WarningFreeGB $CriticalFreeGB);local=@();local_volumes=@()}} finally {
        if ($job) { Remove-Job -Job $job -Force -ErrorAction SilentlyContinue }
    }
}
function Get-FreeScalarText($Value) {
    if ($null -eq $Value -or [string]::IsNullOrWhiteSpace([string]$Value)) {return 'Unknown'}
    return [string]$Value
}
function New-FreeMetricTable([string]$Title,$Values) {
    $sb=New-Object Text.StringBuilder
    [void]$sb.Append("<section class='card'><h2>$(HtmlEncode $Title)</h2><table><tbody>")
    $labels=@{EnableLUA='UAC · EnableLUA';ConsentPromptBehaviorAdmin='Поведение запроса для администратора';ConsentPromptBehaviorUser='Поведение запроса для обычного пользователя';PromptOnSecureDesktop='Защищённый рабочий стол';behavior='Режим UAC';enabled='Включено';disabled='Отключено';nested='Вложенные группы';unresolved='Не определены';last_first='Вход в первом интервале';last_second='Вход во втором интервале';last_third='Вход в третьем интервале';last_older='Вход давнее третьего порога';last_unknown='Дата входа неизвестна';password_not_required='Флаг необязательного пароля';password_required_unknown='Флаг пароля неизвестен';password_changed_30d='Пароль изменён за 30 дней';password_set_unknown='Дата изменения пароля неизвестна';password_expired='Дата истечения прошла';password_expires_30d='Истекает за 30 дней';password_expires_later='Истекает позднее';password_expiry_unknown='Дата истечения неизвестна';direct_admins='Включённые прямые администраторы в RDP';age_first_days='Первый порог, дней';age_second_days='Второй порог, дней';age_third_days='Третий порог, дней';defender_antivirus='Антивирус Defender';defender_realtime='Defender в реальном времени';defender_tamper='Tamper Protection';signature_age_hours='Возраст сигнатур, часов';third_party_registered='Сторонние регистрации AV';registration_source_known='Источник регистрации доступен';registered_products='Уникальные зарегистрированные продукты';known_third_party_running_services='Работающие службы известных сторонних AV';third_party_realtime='Фактическая активность сторонних AV';sense_service='Служба Sense';sense_onboarded='Локальный OnboardingState';ipban_service='Служба IPBan';wef_configured='WEF SubscriptionManager';filesystem_audit='Effective Audit File System';blank_password_remote_limit='Ограничение удалённого входа с пустым паролем';sacl_checked='SACL объектов прочитано';sacl_success='SACL: аудит успешных действий';sacl_failure='SACL: аудит неуспешных действий';sacl_unknown='SACL объектов недоступно';sacl_scope_limited='Достигнут лимит SACL';sacl_with_delete_or_acl_audit='SACL: удаление / изменение прав';builtin='Встроенные записи';known_sandbox='Известные записи песочницы';service_name_candidate='Признак служебного имени';other='Прочие записи';services='Совпадения служб';running='Работающие';automatic='Автозапуск';tasks='Совпадения задач';inbound_allow='Входящие Allow';inbound_block='Входящие Block';minimum_length='Минимальная длина';minimum_age_days='Минимальный возраст, дней';maximum_age_days='Максимальный возраст, дней';history_length='Длина истории паролей';lockout_threshold='Порог блокировки';lockout_duration_minutes='Длительность блокировки, минут';lockout_window_minutes='Окно наблюдения, минут';domain_joined='Членство в домене';cbs='CBS';windows_update='Windows Update';rename='Отложенные файловые операции';views_checked='Представлений реестра проверено';versions='Зарегистрированные ProgID';registry_views_read='Представления реестра SQL';registered_instances='Зарегистрированные экземпляры';versions_known='Версии определены';NonEmpty='Непустые';Empty='Пустые';Missing='Путь отсутствует';AccessDenied='Доступ запрещён';OtherError='Прочая ошибка';Limited='Прервано лимитом';Excluded='Исключено';Unknown='Не определено';checked='ACL прочитано';read_or_list='Allow чтение/перечисление';write_file='Allow запись файла';delete='Allow удаление';change_acl_or_owner='Allow изменение ACL/владельца';broad_deny_present='Присутствует широкая Deny'}
    foreach ($key in $Values.Keys) {
        $label=if ($labels.ContainsKey($key)) {$labels[$key]} else {$key}
        [void]$sb.Append("<tr><th>$(HtmlEncode $label)</th><td>$(HtmlEncode (Get-FreeScalarText $Values[$key]))</td></tr>")
    }
    [void]$sb.Append('</tbody></table></section>')
    return $sb.ToString()
}
function New-FreeStorageHtml($Storage) {
    $sb=New-Object Text.StringBuilder
    [void]$sb.Append("<section class='card'><h2>Состояние хранения · Windows</h2><p>Get-Disk: $($Storage.disk_source); Get-Volume: $($Storage.volume_source). Физические члены RAID, избыточность и контроллер: Unknown.</p>")
    $devices=@($Storage.logical_devices)
    if ($devices.Count -eq 0) {[void]$sb.Append('<p>Логические устройства: Unknown</p>')}
    else {
        $known=@($devices | Where-Object {$null -ne $_.bytes})
        $total=0L
        foreach ($d in $known) {$total += [long]$d.bytes}
        $colors=@('#317eac','#329c79','#d1690d','#9b79bd','#b08900','#64748b')
        $segments=@(foreach ($d in $known) { [pscustomobject]@{Value=$d.bytes;Color=$colors[($d.ordinal-1)%$colors.Count]} })
        [void]$sb.Append((New-FreeDonut $segments 'Распределение известной ёмкости логических устройств'))
        [void]$sb.Append("<p>Логических устройств: $($devices.Count); Healthy: $(@($devices | Where-Object health -eq 'Healthy').Count); предупреждения или отклонения: $($Storage.degraded_or_warning); Unknown: $(@($devices | Where-Object health -eq 'Unknown').Count).</p><div class='tablewrap'><table><thead><tr><th>Устройство</th><th>Ёмкость GB</th><th>Доля известной ёмкости</th><th>Шина / состояние Windows</th></tr></thead><tbody>")
        foreach ($d in $devices) {
            $capacity=if ($null -ne $d.bytes) {[math]::Round($d.bytes/1e9,2)} else {'Unknown'}
            $fraction=if ($d.bytes -and $total -gt 0) {[int][math]::Round(100*$d.bytes/$total)} else {$null}
            $bar=if ($null -ne $fraction) {"<progress value='$fraction' max='100'>$fraction %</progress> $fraction %"} else {'Unknown'}
            [void]$sb.Append("<tr><td>$($d.ordinal)</td><td>$capacity</td><td>$bar</td><td>$($d.bus) / $($d.health)</td></tr>")
        }
        [void]$sb.Append('</tbody></table></div>')
    }
    [void]$sb.Append('<h3>Тома</h3>')
    if (@($Storage.volumes).Count -eq 0) {[void]$sb.Append('<p>Данные томов: Unknown</p>')}
    [void]$sb.Append("<div class='volume-grid' style='display:grid;grid-template-columns:repeat(auto-fit,minmax(min(100%,240px),1fr));gap:12px'>")
    foreach ($v in @($Storage.volumes)) {
        $style=Get-FreeVolumeStyle $v.status
        $roleLabel=switch($v.role){'System'{'Системный'} 'Data'{'Рабочий / базовый раздел данных'} 'Service'{'Служебный'} default{'Назначение не установлено'}}
        [void]$sb.Append("<article class='volume-card' style='border:1px solid var(--border,#ccd2d9);padding:14px;border-radius:10px;min-width:0'><h3>Том $($v.ordinal)</h3><p class='muted'>$roleLabel</p>")
        if ($null -eq $v.used_percent) {
            [void]$sb.Append("<strong style='color:$($style.Color)'>Не проверено</strong><p>Ёмкость или свободное место неизвестны.</p></article>")
            continue
        }
        $used=$v.used_percent.ToString('0.0',[cultureinfo]::GetCultureInfo('ru-RU'))
        $segments=@([pscustomobject]@{Value=($v.bytes-$v.free_bytes);Color=$style.Color},[pscustomobject]@{Value=$v.free_bytes;Color='#d6dbe2'})
        [void]$sb.Append((New-FreeDonut $segments "Том $($v.ordinal): занято $used %" "$used%" 'занято'))
        [void]$sb.Append((New-FreeVolumeBar $v.used_percent $style.Color "Занято $used %"))
        [void]$sb.Append("<p><b style='border-left:5px solid $($style.Color);padding-left:8px'>$($style.Label)</b></p><p>Всего: $([math]::Round($v.bytes/1e9,2)) GB<br>Занято: $([math]::Round(($v.bytes-$v.free_bytes)/1e9,2)) GB<br><b>Свободно: $([math]::Round($v.free_bytes/1e9,2)) GB</b></p></article>")
    }
    [void]$sb.Append("</div><p class='muted'>Пороги заполненности: $($Storage.space_thresholds -join ' / ') %. Цвет занятого сегмента отражает заполненность, отдельный сигнал учитывает роль и свободные GB.</p>")
    [void]$sb.Append('<p>Метаданные логических устройств. Состояние физических накопителей RAID и надёжность резервного копирования требуют отдельной проверки.</p></section>')
    return $sb.ToString()
}

function Get-FreeBroadAclSignals($Acl,[bool]$Directory) {
    $allow=0L;$deny=0L
    foreach ($ace in $Acl.Access) {
        if (($ace.PropagationFlags -band [Security.AccessControl.PropagationFlags]::InheritOnly) -or (Get-IdentitySid $ace.IdentityReference) -notin $script:BroadAccessSids) {continue}
        $bits=[long]$ace.FileSystemRights
        if ($ace.AccessControlType -eq 'Allow') {$allow=$allow -bor $bits}
        elseif ($ace.AccessControlType -eq 'Deny') {$deny=$deny -bor $bits}
    }
    return [ordered]@{
        read_or_list=($allow -band 1) -ne 0
        create_files=$Directory -and ($allow -band 2) -ne 0
        create_directories=$Directory -and ($allow -band 4) -ne 0
        write_file=(-not $Directory) -and ($allow -band 6) -ne 0
        delete=($allow -band 65536) -ne 0
        delete_child=$Directory -and ($allow -band 64) -ne 0
        change_acl_or_owner=($allow -band 786432) -ne 0
        broad_deny_present=$deny -ne 0
    }
}
function Get-FreeRegistrySqlSnapshot {
    $rows=@();$viewsRead=0
    foreach ($view in @([Microsoft.Win32.RegistryView]::Registry64,[Microsoft.Win32.RegistryView]::Registry32)) {
        $base=$null;$key=$null
        try {
            $base=[Microsoft.Win32.RegistryKey]::OpenBaseKey([Microsoft.Win32.RegistryHive]::LocalMachine,$view)
            $key=$base.OpenSubKey('SOFTWARE\Microsoft\Microsoft SQL Server\Instance Names\SQL')
            if ($key) {
                foreach ($name in $key.GetValueNames()) {
                    $instance=[string]$key.GetValue($name)
                    if ($instance -notmatch '^MSSQL\d+\.[\w.-]+$') {continue}
                    $setup=$base.OpenSubKey("SOFTWARE\Microsoft\Microsoft SQL Server\$instance\Setup")
                    try {
                        $version=if ($setup) {$setup.GetValue('PatchLevel')} else {$null}
                        if (-not $version -and $setup) {$version=$setup.GetValue('Version')}
                        $edition=if ($setup) {[string]$setup.GetValue('Edition')} else {''}
                        $rows += [pscustomobject]@{Instance=$instance;Version=$version;Edition=$edition}
                    } finally {if ($setup) {$setup.Dispose()}}
                }
            }
            $legacy=$base.OpenSubKey('SOFTWARE\Microsoft\Microsoft SQL Server')
            try {
                if ($legacy) {
                    foreach ($instance in @($legacy.GetSubKeyNames() | Where-Object {$_ -match '^MSSQL\d+\.[\w.-]+$'})) {
                        if (@($rows | Where-Object Instance -eq $instance).Count -gt 0) {continue}
                        $setup=$base.OpenSubKey("SOFTWARE\Microsoft\Microsoft SQL Server\$instance\Setup")
                        $versionKey=$base.OpenSubKey("SOFTWARE\Microsoft\Microsoft SQL Server\$instance\MSSQLServer\CurrentVersion")
                        try {
                            $version=if ($setup) {$setup.GetValue('PatchLevel')} else {$null}
                            if (-not $version -and $setup) {$version=$setup.GetValue('Version')}
                            if (-not $version -and $versionKey) {$version=$versionKey.GetValue('CurrentVersion')}
                            $edition=if ($setup) {[string]$setup.GetValue('Edition')} else {''}
                            $rows += [pscustomobject]@{Instance=$instance;Version=$version;Edition=$edition}
                        } finally {if ($setup) {$setup.Dispose()};if ($versionKey) {$versionKey.Dispose()}}
                    }
                }
            } finally {if ($legacy) {$legacy.Dispose()}}
            $viewsRead++
        } catch {} finally {if ($key) {$key.Dispose()};if ($base) {$base.Dispose()}}
    }
    return [pscustomobject]@{rows=@($rows | Sort-Object Instance -Unique);views_read=$viewsRead}
}
function Get-FreeComConnectorSummary {
    $versions=@('V8','V81','V82','V83','V85')
    $found=@{};$checked=0
    foreach ($hive in @([Microsoft.Win32.RegistryHive]::LocalMachine,[Microsoft.Win32.RegistryHive]::CurrentUser)) {
        foreach ($view in @([Microsoft.Win32.RegistryView]::Registry64,[Microsoft.Win32.RegistryView]::Registry32)) {
            $base=$null
            try {
                $base=[Microsoft.Win32.RegistryKey]::OpenBaseKey($hive,$view)
                foreach ($version in $versions) {
                    $k=$base.OpenSubKey("SOFTWARE\Classes\$version.COMConnector\CLSID")
                    if ($k) {$found[$version]=$true;$k.Dispose()}
                }
                $checked++
            } catch {} finally {if ($base) {$base.Dispose()}}
        }
    }
    return [ordered]@{views_checked=$checked;versions=@($versions | Where-Object {$found.ContainsKey($_)})}
}
function Get-FreeProtectionAgentSummary($Services,$Tasks,$Rules,[bool]$ServicesKnown,[bool]$TasksKnown,[bool]$RulesKnown) {
    $pattern='(?i)IPBan|fail2ban|RdpGuard|Syspeace|RdpDefender'
    $result=[ordered]@{services=$null;running=$null;automatic=$null;tasks=$null;inbound_allow=$null;inbound_block=$null}
    if ($ServicesKnown) {
        $matches=@($Services | Where-Object {"$($_.Name) $($_.DisplayName)" -match $pattern})
        $result.services=$matches.Count
        $result.running=@($matches | Where-Object State -eq 'Running').Count
        $result.automatic=@($matches | Where-Object StartMode -in @('Auto','Automatic')).Count
    }
    if ($TasksKnown) {$result.tasks=@($Tasks | Where-Object {"$($_.TaskName) $($_.TaskPath)" -match $pattern}).Count}
    if ($RulesKnown) {
        $matched=@($Rules | Where-Object {"$($_.Name) $($_.DisplayName)" -match $pattern -and [string]$_.Direction -eq 'Inbound'})
        $result.inbound_allow=@($matched | Where-Object Action -eq 'Allow').Count
        $result.inbound_block=@($matched | Where-Object Action -eq 'Block').Count
    }
    return $result
}
function New-FreeRdpAgeHtml($Data) {
    if (-not $Data -or $Data.enabled -le 0) {return '<p>Агрегаты LastLogon: не определены или нет включённых участников.</p>'}
    $sb=New-Object Text.StringBuilder
    [void]$sb.Append("<h3>Возраст последнего входа · включённые участники ($($Data.enabled))</h3>")
    $rows=@(
        @("0–$($Data.age_first_days) дней",'last_first','#18834c'),
        @(">$($Data.age_first_days)–$($Data.age_second_days) дней",'last_second','#b68706'),
        @(">$($Data.age_second_days)–$($Data.age_third_days) дней",'last_third','#ce6814'),
        @(">$($Data.age_third_days) дней",'last_older','#b83242'),
        @('Дата неизвестна','last_unknown','#8793a1')
    )
    foreach ($item in $rows) {
        $n=$Data[$item[1]]
        $pct=100.0*$n/$Data.enabled
        $display=$pct.ToString('0.0',[cultureinfo]::GetCultureInfo('ru-RU'))
        [void]$sb.Append("<div style='margin:10px 0'><div style='display:flex;justify-content:space-between;gap:8px;flex-wrap:wrap'><span>$($item[0])</span><strong>$n · $display%</strong></div>")
        [void]$sb.Append((New-FreeVolumeBar $pct $item[2] "$($item[0]): $n, $display%"))
        [void]$sb.Append('</div>')
    }
    [void]$sb.Append("<p>Отключено: $($Data.disabled) (вне знаменателя). Вложенные группы: $($Data.nested); прочие/не определены: $($Data.unresolved). LastLogon — последний известный вход Windows. Давность служит основанием для ревизии по проектному контексту; цвета обозначают интервалы.</p>")
    return $sb.ToString()
}
function New-FreeRdpPasswordHtml($Data) {
    $sb=New-Object Text.StringBuilder
    [void]$sb.Append('<h3>Парольные метаданные включённых участников RDP</h3><div class="metrics">')
    $rows=[ordered]@{password_not_required='Флаг PasswordRequired=False';password_changed_30d='Изменён за 30 дней';password_set_unknown='Дата изменения неизвестна';password_required_unknown='Флаг неизвестен';direct_admins='Прямые администраторы в RDP';password_expired='Дата истечения прошла';password_expires_30d='Истекает за 30 дней';password_expires_later='Истекает позднее';password_expiry_unknown='Дата истечения неизвестна'}
    foreach($key in $rows.Keys) {[void]$sb.Append("<div class='metric'><b>$(HtmlEncode (Get-FreeScalarText $Data[$key]))</b><span>$($rows[$key])</span></div>")}
    [void]$sb.Append('</div><p class="muted">Флаг необязательного пароля не доказывает пустой пароль. Прошлая дата истечения не подтверждает невозможность конкретного входа.</p>')
    return $sb.ToString()
}
function New-FreeOsBaselineHtml($Data) {
    if (-not $Data) {return '<section class="card"><h2>Актуальность ОС</h2><p>Расширенный security baseline этой ветки — Unknown. Общий офлайн-справочник на 22.11.2026; отдельная сверка Server 2022 на 21.12.2026. Сопоставление доступно в основном разделе версий.</p></section>'}
    return "<section class='card'><h2>Актуальность Windows Server 2022</h2><div class='metrics'><div class='metric'><b>$(HtmlEncode (Get-FreeScalarText $Data.days_since_qfe))</b><span>дней с последней установки QFE</span></div><div class='metric'><b>$(HtmlEncode (Get-FreeScalarText $Data.monthly_cycles_behind))</b><span>месячных security-циклов отставания</span></div></div><table><thead><tr><th>Установлено</th><th>Security baseline</th></tr></thead><tbody><tr><td>$($Data.installed_build)<br>LCU для точной сборки (справочник Microsoft): $(HtmlEncode (Get-FreeScalarText $Data.installed_lcu_kb))<br>Последняя запись QFE (может быть SSU/LCU/другая): $(HtmlEncode (Get-FreeScalarText $Data.installed_qfe_kb))<br>Дата записи QFE: $(HtmlEncode (Get-FreeScalarText $Data.installed_qfe_date))</td><td>$($Data.security_build)<br>$($Data.security_kb)<br>Выпуск: $($Data.security_release)</td></tr></tbody></table><p>OOB: $($Data.oob_build) · $($Data.oob_kb) · $($Data.oob_release). Окончание расширенной поддержки: $($Data.support_end). Справочник проверен $($Data.reference_date). QFE не охватывает все способы установки; число циклов не равно числу пакетов. Статус: $($Data.status).</p></section>"
}

function New-FreeDonut([object[]]$Segments,[string]$Label,[string]$CenterValue='',[string]$CenterLabel='') {
    $known=@($Segments | Where-Object {$_.Value -gt 0})
    $total=0.0;foreach ($part in $known) {$total += [double]$part.Value}
    $sb=New-Object Text.StringBuilder
    $culture=[cultureinfo]::InvariantCulture
    $circ=2*[Math]::PI*61
    [void]$sb.Append("<svg class='free-donut' width='160' height='160' viewBox='0 0 160 160' role='img' aria-label='$(HtmlEncode $Label)' style='display:block;width:160px;height:160px;max-width:100%;flex-shrink:0'><title>$(HtmlEncode $Label)</title><circle cx='80' cy='80' r='61' stroke='#d6dbe2' stroke-width='22' fill='none'/>")
    $offset=0.0
    if ($total -gt 0) {
        foreach ($part in $known) {
            $arc=$circ*[double]$part.Value/$total
            $a=$arc.ToString('0.##########',$culture);$gap=([math]::Max(0,$circ-$arc)).ToString('0.##########',$culture);$o=(-$offset).ToString('0.##########',$culture)
            [void]$sb.Append("<circle cx='80' cy='80' r='61' fill='none' stroke='$($part.Color)' stroke-width='22' stroke-dasharray='$a $gap' stroke-dashoffset='$o' transform='rotate(-90 80 80)'/>")
            $offset+=$arc
        }
    }
    if ($CenterValue) {
        $font=if($CenterValue.Length -gt 6){19}else{27}
        [void]$sb.Append("<text x='80' y='78' text-anchor='middle' font-size='$font' font-weight='700' fill='currentColor'>$(HtmlEncode $CenterValue)</text><text x='80' y='98' text-anchor='middle' font-size='10' fill='currentColor'>$(HtmlEncode $CenterLabel)</text>")
    }
    [void]$sb.Append('</svg>')
    return $sb.ToString()
}
function Get-FreeAuditPolicyStatus([string]$SubcategoryGuid) {
    try {
        $lines=@(& auditpol.exe /get "/subcategory:$SubcategoryGuid" /r 2>$null)
        if ($LASTEXITCODE -ne 0) {return 'Unknown'}
        $line=@($lines | Where-Object {$_ -match [regex]::Escape($SubcategoryGuid)})
        if ($line.Count -ne 1 -or $line[0] -notmatch ',\s*"?([0-3])"?\s*$') {return 'Unknown'}
        return @( 'None','Success','Failure','SuccessAndFailure' )[[int]$Matches[1]]
    } catch {return 'Unknown'}
}


function Get-FreeAvInventory($Products,[bool]$Known,$Defender,$Services,[bool]$ServicesKnown) {
    $names=@($Products | ForEach-Object {Get-FreeProperty $_ 'displayName'} | Where-Object {$_} | Sort-Object -Unique)
    $third=@($names | Where-Object {$_ -notmatch '(?i)Microsoft Defender|Windows Defender'})
    $avServices=$null
    if ($ServicesKnown) {$avServices=@($Services | Where-Object {"$($_.Name) $($_.DisplayName)" -match '(?i)\bekrn\b|ESET|Kaspersky|Sophos|Bitdefender|Trend Micro|Symantec' -and $_.State -eq 'Running'}).Count}
    return [ordered]@{registration_source_known=$Known;registered_products=$(if ($Known) {$names.Count} else {$null});third_party_registered=$(if ($Known) {$third.Count} else {$null});known_third_party_running_services=$avServices;defender_antivirus=(Get-FreeBool $Defender 'AntivirusEnabled');defender_realtime=(Get-FreeBool $Defender 'RealTimeProtectionEnabled');defender_tamper=(Get-FreeBool $Defender 'IsTamperProtected');third_party_realtime='Unknown'}
}
function Get-FreeFixedScanRoots {
    return @([IO.DriveInfo]::GetDrives() | Where-Object DriveType -eq Fixed | Select-Object -ExpandProperty Name)
}
function Get-FreeAccountKinds($Users) {
    $result=[ordered]@{builtin=0;known_sandbox=0;service_name_candidate=0;other=0;unresolved=0}
    foreach ($u in @($Users)) {
        if (-not $u.SID) {$result.unresolved++;continue}
        if ($u.SID.Value -match '-(500|501|502|503|504)$') {$result.builtin++}
        elseif ($u.Name -match '(?i)^CodexSandbox(?:Offline|Online)$') {$result.known_sandbox++}
        elseif ($u.Name -match '(?i)^(svc|service|usr1cv|srv)') {$result.service_name_candidate++}
        else {$result.other++}
    }
    return $result
}

function Get-FreeStateField($Record,[string]$Name) {
    if ($Record -is [Collections.IDictionary]) {return $Record[$Name]}
    return (Get-FreeProperty $Record $Name)
}
function Test-FreeComparableHistory($Record,[bool]$Admin,[string]$Profile,[string]$DiskScope) {
    $oldAdmin=Get-FreeStateField $Record 'source_admin'
    if ($oldAdmin -eq $true -and -not $Admin) {return $false}
    if ([string]$Record.id -in @('BACKUP_EXPOSED','BACKUP_FOUND_RESTRICTED','FILEBASE_EXPOSED','FILEBASE_FOUND_RESTRICTED','SCAN_LIMIT_REACHED')) {
        return ((Get-FreeStateField $Record 'source_profile') -eq $Profile -and (Get-FreeStateField $Record 'source_scope') -eq $DiskScope)
    }
    return $true
}
function Get-FreeDiskScopeKey([object[]]$RootRows,[int]$Depth,[int]$MaxFiles,[int]$MaxSize) {
    $paths=@($RootRows | ForEach-Object {([string]$_.Root).ToUpperInvariant()} | Sort-Object -Unique)
    $text="$Depth|$MaxFiles|$MaxSize|"+($paths -join '|')
    $sha=[Security.Cryptography.SHA256]::Create()
    try {return [BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($text))).Replace('-','').ToLowerInvariant()} finally {$sha.Dispose()}
}


function Get-FreeServiceConfigRoots($Services) {
    $result=@()
    foreach ($service in @($Services | Where-Object {Test-IsOneCService $_})) {
        $name=[string]$service.StartName
        if (-not $name) {continue}
        if ($name.StartsWith('.\')) {$name="$env:COMPUTERNAME\$($name.Substring(2))"}
        try {
            $sid=if ($name -match '^(LocalSystem|SYSTEM|NT AUTHORITY\\SYSTEM)$') {'S-1-5-18'} else {([Security.Principal.NTAccount]::new($name)).Translate([Security.Principal.SecurityIdentifier]).Value}
            $profile=Get-ItemProperty -LiteralPath ("HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\"+$sid) -ErrorAction Stop
            $path=[Environment]::ExpandEnvironmentVariables([string]$profile.ProfileImagePath)
            if (Get-DeepAuditLocalScanPath $path) {$result+= Join-Path $path 'AppData\Local\1C\1cv8\conf';$result+=Join-Path $path 'AppData\Roaming\1C\1cv8\conf'}
        } catch {}
    }
    return @($result | Sort-Object -Unique)
}
function Get-FreePgConfigStatus([string]$Primary,$Text) {
    $pattern='(?im)^\s*password_encryption\s*=\s*[''"]?(md5|scram-sha-256)[''"]?\s*(?:#.*)?$'
    $assignments=[regex]::Matches([string]$Text,$pattern)
    $primaryValue=if ($assignments.Count -gt 0) {$assignments[$assignments.Count-1].Groups[1].Value.ToLowerInvariant()} else {'Unknown'}
    $override='Unknown';$overrideValue='Unknown'
    $parent=Split-Path -Parent $Primary
    if (Get-DeepAuditLocalScanPath $parent) {
        $auto=Join-Path $parent 'postgresql.auto.conf'
        try {
            $item=Get-Item -LiteralPath $auto -ErrorAction Stop
            if (Get-DeepAuditLocalScanPath $auto) {
                $read=Read-TextAuto $auto
                if ($read.Encoding -ne 'error') {
                    $assignments=[regex]::Matches([string]$read.Text,$pattern)
                    $override=if ($assignments.Count -gt 0) {'AssignmentFound'} else {'NoAssignment'}
                    if ($assignments.Count -gt 0) {$overrideValue=$assignments[$assignments.Count-1].Groups[1].Value.ToLowerInvariant()}
                }
            }
        } catch {if ($_.CategoryInfo.Category -eq 'ObjectNotFound') {$override='NotFound'}}
    }
    return [ordered]@{primary=$primaryValue;override_status=$override;override_value=$overrideValue;include_directive=[bool]($Text -match '(?im)^\s*include(?:_if_exists|_dir)?\s*=');runtime='Unknown'}
}
function Format-FreeVersionForExport($Value) {
    $text=[string]$Value
    if ($text -notmatch '^\d{1,5}(?:\.\d{1,5}){0,3}$') {return 'Unknown'}
    if ($text -match '^\d{1,3}(?:\.\d{1,3}){3}$') {return $text.Replace('.','·')}
    return $text
}


function Get-FreeRebootSignals {
    $result=[ordered]@{cbs=$null;windows_update=$null;rename=$null}
    try {$result.cbs=Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending' -ErrorAction Stop} catch {}
    try {$result.windows_update=Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired' -ErrorAction Stop} catch {}
    try {
        $sm=Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager' -ErrorAction Stop
        $result.rename=[bool](Get-FreeProperty $sm 'PendingFileRenameOperations')
    } catch {}
    return $result
}
function Get-FreeRebootAssessment($Signals) {
    $markers=@(foreach ($key in @('cbs','windows_update','rename')) {if ($Signals[$key] -eq $true) {$key}})
    return [ordered]@{detected=($markers.Count -gt 0);complete=(@($Signals.Values | Where-Object {$null -eq $_}).Count -eq 0);severity=$(if ($markers.Count -eq 1 -and $markers[0] -eq 'rename') {'Low'} elseif ($markers.Count -gt 0) {'Medium'} else {$null});markers=$markers}
}

# Read-only password policy projection shared by core and RDP.
function ConvertFrom-FreeNetAccounts([string[]]$Lines,[int]$ExitCode) {
    $values=[ordered]@{minimum_length=$null;minimum_age_days=$null;maximum_age_days=$null;history_length=$null;lockout_threshold=$null;lockout_duration_minutes=$null;lockout_window_minutes=$null}
    $states=[ordered]@{}
    foreach ($key in $values.Keys) {$states[$key]='Unknown'}
    $patterns=[ordered]@{
        minimum_length='^(minimum password length|минимальная длина пароля)$'
        minimum_age_days='^(minimum password age|минимальный срок действия пароля|минимальный возраст пароля)$'
        maximum_age_days='^(maximum password age|максимальный срок действия пароля|максимальный возраст пароля)$'
        history_length='^(length of password history(?: maintained)?|длина (?:сохраняемого )?журнала паролей|число сохраняемых паролей|количество сохраняемых паролей|длина истории паролей)$'
        lockout_threshold='^(lockout threshold|пороговое значение блокировки|порог блокировки)$'
        lockout_duration_minutes='^(lockout duration|продолжительность блокировки|длительность блокировки|срок блокировки)$'
        lockout_window_minutes='^(lockout observation window|интервал (?:наблюдения (?:за )?|сброса счетчика )?блокировк[а-я]*|окно наблюдения (?:за )?блокировк[а-я]*)$'
    }
    if ($ExitCode -ne 0) {return [ordered]@{values=$values;states=$states;status='CommandFailed';exit_code=$ExitCode}}
    foreach ($line in $Lines) {
        $split=([string]$line) -split ':',2
        if ($split.Count -ne 2) {continue}
        $label=($split[0].Trim() -replace '\s*\([^)]*\)\s*$','' -replace '\s+',' ').Trim()
        $raw=$split[1].Trim()
        foreach ($key in $patterns.Keys) {
            if ($label -notmatch $patterns[$key]) {continue}
            $number=0
            $state='Unknown';$value=$null
            if ($raw -match '^\d+$' -and [int]::TryParse($raw,[ref]$number)) {$value=$number;$state='Numeric'}
            elseif ($key -eq 'lockout_threshold' -and $raw -match '^нет$') {$value=0;$state='Never'}
            elseif ($key -eq 'history_length' -and $raw -match '^(none|нет|отсутствует)$') {$value=0;$state='None'}
            elseif ($key -in @('lockout_threshold','maximum_age_days','lockout_duration_minutes') -and $raw -match '^(never|никогда|неограниченно|без ограничений?)$') {$value=0;$state='Never'}
            if ($states[$key] -ne 'Unknown' -and ($values[$key] -ne $value -or $state -eq 'Unknown')) {$states[$key]='Conflict';$values[$key]=$null}
            elseif ($states[$key] -ne 'Conflict') {$states[$key]=$state;$values[$key]=$value}
            break
        }
    }
    $known=@($values.Keys | Where-Object {$null -ne $values[$_]}).Count
    return [ordered]@{values=$values;states=$states;status=$(if ($known -eq $values.Count) {'Complete'} elseif ($known -gt 0) {'Partial'} else {'Unrecognized'});exit_code=$ExitCode}
}
function Get-FreeNativePasswordPolicy {
    $values=[ordered]@{}
    $states=[ordered]@{}
    $status=[ordered]@{level0='Unknown';level3='Unknown'}
    try {
        if (-not ('DeepAuditFree.NetPolicyReader' -as [type])) {
            Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
namespace DeepAuditFree {
    public static class NetPolicyReader {
        [DllImport("Netapi32.dll", CharSet=CharSet.Unicode)]
        private static extern int NetUserModalsGet(string server, int level, out IntPtr buffer);
        [DllImport("Netapi32.dll")]
        private static extern int NetApiBufferFree(IntPtr buffer);
        public static uint[] Read(int level, int fields, out int result) {
            IntPtr buffer=IntPtr.Zero;
            try {
                result=NetUserModalsGet(null, level, out buffer);
                if (result != 0 || buffer == IntPtr.Zero) return null;
                uint[] values=new uint[fields];
                for(int i=0;i<fields;i++) values[i]=unchecked((uint)Marshal.ReadInt32(buffer,i*4));
                return values;
            } finally { if(buffer != IntPtr.Zero) NetApiBufferFree(buffer); }
        }
    }
}
'@ -ErrorAction Stop
        }
        foreach ($level in @(0,3)) {
            $code=0
            $raw=[DeepAuditFree.NetPolicyReader]::Read($level,$(if($level -eq 0){5}else{3}),[ref]$code)
            $status["level$level"]=if($code -eq 0 -and $raw){'Available'}elseif($code -eq 5){'AccessDenied'}else{'Unavailable'}
            if (-not $raw) {continue}
            $fields=if($level -eq 0){@(@('minimum_length',0,1),@('maximum_age_days',1,86400),@('minimum_age_days',2,86400),@('history_length',4,1))}else{@(@('lockout_duration_minutes',0,60),@('lockout_window_minutes',1,60),@('lockout_threshold',2,1))}
            foreach ($field in $fields) {
                $key=$field[0];$n=$raw[$field[1]]
                if ($n -eq [uint32]::MaxValue) {
                    if ($key -in @('maximum_age_days','lockout_duration_minutes')) {$values[$key]=0;$states[$key]='Never'}
                    continue
                }
                $values[$key]=[double]$n/$field[2]
                $states[$key]=if($n -eq 0 -and $key -eq 'lockout_threshold'){'Never'}elseif($n -eq 0 -and $key -eq 'history_length'){'None'}else{'Numeric'}
            }
        }
    } catch {}
    return [ordered]@{values=$values;states=$states;status=$status}
}
function Merge-FreePasswordPolicy($Net,$Native,$DomainJoined,$DomainRole) {
    $result=[ordered]@{}
    $states=[ordered]@{}
    $sources=[ordered]@{}
    foreach ($key in $Net.values.Keys) {
        $cli=$Net.values[$key];$api=$Native.values[$key]
        $result[$key]=$null;$states[$key]='Unknown';$sources[$key]='Unknown'
        if ($Net.states[$key] -eq 'Conflict' -or ($null -ne $cli -and $null -ne $api -and $cli -ne $api)) {$states[$key]='Conflict';continue}
        if ($null -ne $api) {$result[$key]=$api;$states[$key]=$Native.states[$key];$sources[$key]=if($null -ne $cli){'Both'}else{'NetUserModalsGet'}}
        elseif ($null -ne $cli) {$result[$key]=$cli;$states[$key]=$Net.states[$key];$sources[$key]='net accounts'}
    }
    $result.domain_joined=$DomainJoined
    $result.scope=if($DomainRole -in @(4,5)){'DomainController'}elseif($null -ne $DomainRole){'LocalSAM'}else{'LocalComputerDatabase'}
    $result.net_accounts_status=$Net.status
    $result.native_level0=$Native.status.level0
    $result.native_level3=$Native.status.level3
    $result.field_states=$states
    $result.field_sources=$sources
    return $result
}
function Get-FreePasswordPolicyIssues($Policy) {
    $issues=@()
    if ($null -ne $Policy.minimum_length -and $Policy.minimum_length -lt 8) {$issues+="Минимальная длина: $($Policy.minimum_length) (<8)"}
    if ($null -ne $Policy.history_length -and $Policy.history_length -eq 0) {$issues+='История паролей: 0 (не ведётся)'}
    if ($null -ne $Policy.lockout_threshold -and $Policy.lockout_threshold -eq 0) {$issues+='Порог блокировки: 0 (блокировка отключена)'}
    if ($null -ne $Policy.maximum_age_days -and $Policy.maximum_age_days -eq 0) {$issues+='Максимальный возраст: 0 (не истекает)'}
    return $issues
}
function New-FreePasswordPolicyHtml($Policy) {
    if (-not $Policy) {return '<section class="card"><h2>Парольная политика</h2><p>Unknown — данные недоступны.</p></section>'}
    $labels=[ordered]@{minimum_length='Минимальная длина';minimum_age_days='Минимальный возраст, дней';maximum_age_days='Максимальный возраст, дней';history_length='История паролей';lockout_threshold='Порог блокировки';lockout_duration_minutes='Длительность блокировки, мин';lockout_window_minutes='Окно наблюдения, мин'}
    $sb=New-Object Text.StringBuilder
    [void]$sb.Append("<section class='card'><h2>Парольная политика</h2><p>Область: $(HtmlEncode $Policy.scope); членство в домене: $(HtmlEncode (Get-FreeScalarText $Policy.domain_joined)). Источники: net accounts — $($Policy.net_accounts_status); NetUserModalsGet — $($Policy.native_level0) / $($Policy.native_level3).</p><div class='tablewrap'><table><thead><tr><th>Параметр</th><th>Значение</th><th>Источник</th></tr></thead><tbody>")
    foreach ($key in $labels.Keys) {
        $value=Get-FreeScalarText $Policy[$key]
        if ($Policy.field_states[$key] -eq 'Never') {$value='Never (0)'}
        if ($Policy.field_states[$key] -eq 'None') {$value='None (0)'}
        if ($Policy.field_states[$key] -eq 'Conflict') {$value='Unknown (расхождение источников)'}
        [void]$sb.Append("<tr><td>$($labels[$key])</td><td>$(HtmlEncode $value)</td><td>$($Policy.field_sources[$key])</td></tr>")
    }
    [void]$sb.Append('</tbody></table></div><p>Оценка относится к доступной политике базы учётных записей компьютера. Доменная и детализированная политика пользователей требуют отдельной проверки.</p></section>')
    return $sb.ToString()
}

function Get-FreeVolumeRole($Volume,$Partition,[string]$SystemDrive=$env:SystemDrive) {
    $letter=[string](Get-FreeProperty $Volume 'DriveLetter')
    $gptRaw=Get-FreeProperty $Partition 'GptType'
    $gpt=if ($gptRaw) {([string]$gptRaw).Trim('{}').ToLowerInvariant()} else {''}
    $mbr=[string](Get-FreeProperty $Partition 'MbrType')
    if ($gpt -in @('c12a7328-f81f-11d2-ba4b-00a0c93ec93b','de94bba4-06d1-4d40-a16a-bfd50179d6ac','e3c9e316-0b5c-4db8-817d-f92df00215ae') -or $mbr -match '^(39|0x27|EF|0xEF)$') {return 'Service'}
    if ($letter -and $SystemDrive -and ($letter.TrimEnd(':') -eq $SystemDrive.TrimEnd(':'))) {return 'System'}
    if ((Get-FreeProperty $Partition 'IsBoot') -eq $true) {return 'System'}
    if ((Get-FreeProperty $Partition 'IsSystem') -eq $true) {return 'Service'}
    if ($gpt -eq 'ebd0a0a2-b9e5-4433-87c0-68b6b72699c7' -or ($mbr -in @('7','0x07','IFS') -and $letter)) {return 'Data'}
    return 'Unknown'
}
function Get-FreeVolumeOccupancy($Size,$Free,[string]$Role,[double[]]$Thresholds=@(80,90,95),[double]$WarningFreeGB=100,[double]$CriticalFreeGB=50) {
    if ($null -eq $Size -or $null -eq $Free -or $Size -le 0 -or $Free -lt 0 -or $Free -gt $Size) {return [ordered]@{used_percent=$null;status='Unknown';severity=$null}}
    $pct=[decimal]100*([decimal]$Size-[decimal]$Free)/[decimal]$Size
    $state=if ($Role -eq 'Service') {'Service'} elseif ($pct -ge $Thresholds[2]) {'CriticalSpace'} elseif ($pct -ge $Thresholds[1]) {'LowSpace'} elseif ($pct -ge $Thresholds[0]) {'Elevated'} else {'Normal'}
    $severity=$null
    if ($Role -in @('System','Data')) {
        if ($pct -ge $Thresholds[2] -and $Free -le $CriticalFreeGB*1e9) {$severity='High'}
        elseif ($pct -ge $Thresholds[1] -and $Free -le $WarningFreeGB*1e9) {$severity='Medium'}
    }
    return [ordered]@{used_percent=[math]::Round($pct,6);status=$state;severity=$severity}
}
function Get-FreeVolumeStyle([string]$Status) {
    switch ($Status) {
        'Normal' {return @{Color='#18834c';Label='Норма'}}
        'Elevated' {return @{Color='#b68706';Label='Повышенная заполненность'}}
        'LowSpace' {return @{Color='#ce6814';Label='Мало места'}}
        'CriticalSpace' {return @{Color='#b83242';Label='Критически мало места'}}
        'Service' {return @{Color='#8793a1';Label='Служебный том'}}
        default {return @{Color='#8793a1';Label='Не проверено'}}
    }
}
function New-FreeVolumeBar([double]$Percent,[string]$Color,[string]$Label) {
    $pct=$Percent.ToString('0.######',[cultureinfo]::InvariantCulture)
    return "<div class='free-bar' role='img' aria-label='$(HtmlEncode $Label)' style='height:12px;border-radius:6px;background:#d6dbe2;overflow:hidden;width:100%;margin:7px 0'><div style='height:100%;width:$pct%;background:$Color'></div></div>"
}

