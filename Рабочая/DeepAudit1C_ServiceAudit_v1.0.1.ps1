# DeepAudit 1C Service & Remote Access Audit 1.0.1 — Windows PowerShell 5.1
# Passive metadata only. Never resolve a command by executing it, read file content,
# change ACL, start services/tasks, or connect to a remote endpoint.
function Get-ServiceAuditPathStatus([string]$Path) {
    try {
        if ($Path -notmatch '^[A-Za-z]:\\' -or $Path.Substring(2) -match '[:*?<>|"/]' -or $Path -match '(?:^|\\)\.{1,2}(?:\\|$)') { return 'Excluded' }
        $full=[IO.Path]::GetFullPath($Path)
        $root=[IO.Path]::GetPathRoot($full)
        $drive=New-Object IO.DriveInfo ($root)
        if ($drive.DriveType -ne [IO.DriveType]::Fixed) { return 'Excluded' }
        $parents=New-Object System.Collections.Stack
        $cur=$full.TrimEnd('\')
        if ($cur -eq $root.TrimEnd('\')) { $cur=$root }
        while ($true) {
            $parents.Push($cur)
            if ($cur.TrimEnd('\') -eq $root.TrimEnd('\')) { break }
            $cur=[IO.Path]::GetDirectoryName($cur)
            if (-not $cur) { return 'Excluded' }
        }
        while ($parents.Count -gt 0) {
            $pathErrors=@()
            $item=Get-Item -LiteralPath ([string]$parents.Pop()) -Force -ErrorAction SilentlyContinue -ErrorVariable pathErrors
            if ($null -eq $item -or @($pathErrors).Count -gt 0) { return 'Unknown' }
            if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) { return 'Excluded' }
            if ($parents.Count -gt 0 -and -not ($item.Attributes -band [IO.FileAttributes]::Directory)) { return 'Excluded' }
        }
        if ($item.Attributes -band [IO.FileAttributes]::Directory) { return 'Directory' }
        return 'File'
    } catch { return 'Unknown' }
}
function Get-ServiceAuditExecutable([string]$Command,[bool]$IsTask) {
    # Only explicit absolute paths. Unquoted service paths containing whitespace
    # are ambiguous; never try candidate executable names or search PATH.
    $text=$Command.Trim()
    if (-not $text) { return $null }
    $path=$null
    if ($IsTask) {
        if ($text -match '^"([^"]+)"$') { $path=$Matches[1] }
        elseif ($text -notmatch '"') { $path=$text }
    } elseif ($text -match '^"([^"]+)"(?:\s|$)') { $path=$Matches[1] }
    elseif ($text -match '^([^\s"]+\.exe)(?:\s|$)') { $path=$Matches[1] }
    if (-not $path -or $path -match '%' -or $path -notmatch '^[A-Za-z]:\\.+\.exe$') { return $null }
    if ($path.Substring(2) -match '[:*?<>|"/\x00-\x1f]' -or $path -match '(?:^|\\)\.{1,2}(?:\\|$)') { return $null }
    try { [void][IO.Path]::GetFullPath($path) } catch { return $null }
    if ($path -match '(?i)\\(?:cmd|powershell|pwsh|wscript|cscript|mshta|rundll32|regsvr32|svchost|msiexec)\.exe$') { return $null }
    return $path
}
function Get-ServiceAuditAclIndicator($Acl,[string]$Kind) {
    # Conservative broad-Allow minus broad-Deny indicator; NOT effective access.
    $answer=[pscustomobject]@{Known=$false; Wide=$false}
    $allow=0L; $deny=0L
    foreach ($ace in $acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])) {
        if ($ace.IdentityReference.Value -notin @('S-1-1-0','S-1-5-11','S-1-5-32-545')) { continue }
        if ($ace.PropagationFlags -band [Security.AccessControl.PropagationFlags]::InheritOnly) { continue }
        if ($Kind -eq 'Registry') { $bits=[long]$ace.RegistryRights }
        else { $bits=[long]$ace.FileSystemRights }
        if ($ace.AccessControlType -eq [Security.AccessControl.AccessControlType]::Allow) { $allow=$allow -bor $bits }
        elseif ($ace.AccessControlType -eq [Security.AccessControl.AccessControlType]::Deny) { $deny=$deny -bor $bits }
    }
    $bits=$allow -band (-bnot $deny)
    # File: WriteData/AppendData/Delete/WriteDac/WriteOwner.
    # Parent: DeleteChild/Delete/WriteDac/WriteOwner (not just AddFile).
    # Registry: SetValue/CreateSubKey/Delete/WriteDac/WriteOwner.
    $mask=switch ($Kind) { 'File' { 851974L } 'Directory' { 852032L } 'Registry' { 851974L } }
    $answer.Known=$true
    $answer.Wide=(($bits -band $mask) -ne 0)
    return $answer
}
function Get-ServiceAuditBroadAcl([string]$Path,[string]$Kind) {
    $answer=[pscustomobject]@{Known=$false; Wide=$false}
    $status=Get-ServiceAuditPathStatus $Path
    if (($Kind -eq 'File' -and $status -ne 'File') -or ($Kind -eq 'Directory' -and $status -ne 'Directory') -or $Kind -notin @('File','Directory')) { return $answer }
    try {
        $acl=Get-Acl -LiteralPath $Path -ErrorAction Stop
        return (Get-ServiceAuditAclIndicator $acl $Kind)
    } catch { return $answer }
}
function Get-ServiceAuditRegistryAcl([string]$Name) {
    # Local HKLM only. Open the literal service subkey with READ_CONTROL,
    # never write or enumerate values, and never resolve a PS provider path.
    $answer=[pscustomobject]@{Known=$false; Wide=$false; Status='Error'}
    if (-not $Name -or $Name -in @('.','..') -or $Name -match '[\\/\x00-\x1f]') { $answer.Status='Excluded'; return $answer }
    $baseKey=$null; $key=$null
    try {
        $view=if ([Environment]::Is64BitOperatingSystem) { [Microsoft.Win32.RegistryView]::Registry64 } else { [Microsoft.Win32.RegistryView]::Registry32 }
        $baseKey=[Microsoft.Win32.RegistryKey]::OpenBaseKey([Microsoft.Win32.RegistryHive]::LocalMachine,$view)
        $subKey='SYSTEM\CurrentControlSet\Services\'+$Name
        $key=$baseKey.OpenSubKey($subKey,[Microsoft.Win32.RegistryKeyPermissionCheck]::ReadSubTree,[Security.AccessControl.RegistryRights]::ReadPermissions)
        if ($null -eq $key) { $answer.Status='Missing'; return $answer }
        $acl=$key.GetAccessControl([Security.AccessControl.AccessControlSections]::Access)
        $result=Get-ServiceAuditAclIndicator $acl 'Registry'
        if ($result.Known) { $answer.Known=$true; $answer.Wide=$result.Wide; $answer.Status='Checked' }
    } catch {
        # PowerShell can wrap .NET exceptions. Do not copy exception messages.
        $ex=$_.Exception
        while ($null -ne $ex) {
            if ($ex -is [UnauthorizedAccessException] -or $ex -is [Security.SecurityException]) { $answer.Status='Denied'; break }
            $ex=$ex.InnerException
        }
    } finally {
        if ($null -ne $key) { $key.Dispose() }
        if ($null -ne $baseKey) { $baseKey.Dispose() }
    }
    return $answer
}
function Invoke-DeepAuditService {
    param([object[]]$Services=@(),[bool]$ServicesKnown=$false,[object[]]$Tasks=@(),[bool]$TasksKnown=$false,[object[]]$Software=@(),[bool]$SoftwareKnown=$false)
    $clock=[Diagnostics.Stopwatch]::StartNew()
    $stats=[ordered]@{
        services_selected=0; services_examined=0; service_binary_checked=0; service_binary_wide=0; service_parent_checked=0; service_parent_wide=0
        service_registry_checked=0; service_registry_wide=0; service_registry_missing=0; service_registry_denied=0; service_registry_errors=0; service_registry_not_attempted=0; service_registry_unchecked=0; task_actions_selected=0; task_actions_checked=0; task_actions_wide=0
        remote_service_matches=$null; remote_running_services=$null; remote_process_matches=$null; remote_software_matches=$null
        services_source_known=$ServicesKnown; tasks_source_known=$TasksKnown; software_source_known=$SoftwareKnown; partial=$false
    }
    $limit=$false; $incomplete=$false
    if (-not $ServicesKnown -or -not $TasksKnown -or -not $SoftwareKnown) { $incomplete=$true }
    $ra='TeamViewer|AnyDesk|RustDesk|Ammyy|Radmin|ScreenConnect|ConnectWise|LogMeIn|GoToMyPC|Supremo|RealVNC|TightVNC|UltraVNC|DWService|Remote Utilities|AeroAdmin|Remote Manipulator'
    if ($ServicesKnown) {
        $remote=@($Services | Where-Object { "$($_.Name) $($_.DisplayName)" -match $ra })
        $stats.remote_service_matches=[int]$remote.Count
        $stats.remote_running_services=[int]@($remote | Where-Object { $_.State -eq 'Running' }).Count
    }
    if ($SoftwareKnown) { $stats.remote_software_matches=[int]@($Software | Where-Object { $_.Name -match $ra }).Count }
    try {
        $processes=@(Get-Process -ErrorAction Stop)
        $stats.remote_process_matches=[int]@($processes | Where-Object { $_.ProcessName -match $ra } | Select-Object -ExpandProperty ProcessName -Unique).Count
    } catch { $incomplete=$true }
    if ($stats.remote_service_matches -gt 0 -or $stats.remote_process_matches -gt 0 -or $stats.remote_software_matches -gt 0) {
        Add-Finding -Id 'REMOTE_ACCESS_TOOL' -Unreliable -Evidence 'В доступных источниках обнаружены совпадения с перечнем средств удалённого управления.' -WhyTech 'Совпадение имени службы, процесса или программы; не доказательство активного удалённого соединения.' -Fix 'Согласовать назначение, владельца и настройки доступа; само наличие программы не является уязвимостью.'
    }
    $targets=@($Services | Where-Object { (Test-IsOneCService $_) -or $_.Name -match '^(pgsql|postgres|MSSQL|SQLSERVERAGENT|SQLAgent|SQLBrowser|SQLWriter|LicServer|Sentinel|hasplms)' })
    $stats.services_selected=[int]$targets.Count
    foreach ($svc in $targets) {
        if ($stats.services_examined -ge 64 -or $clock.Elapsed.TotalSeconds -ge 15) { $limit=$true; break }
        $stats.services_examined++
        $path=Get-ServiceAuditExecutable ([string]$svc.PathName) $false
        if ($path) {
            $acl=Get-ServiceAuditBroadAcl $path 'File'
            if ($acl.Known) { $stats.service_binary_checked++; if ($acl.Wide) { $stats.service_binary_wide++ } } else { $incomplete=$true }
            $parent=[IO.Path]::GetDirectoryName($path)
            if ($parent -and $clock.Elapsed.TotalSeconds -lt 15) {
                $acl=Get-ServiceAuditBroadAcl $parent 'Directory'
                if ($acl.Known) { $stats.service_parent_checked++; if ($acl.Wide) { $stats.service_parent_wide++ } } else { $incomplete=$true }
            } else { $incomplete=$true }
        } else { $incomplete=$true }
        if ($clock.Elapsed.TotalSeconds -ge 15) { $limit=$true; break }
        # Service registry key only, not the SCM service-object descriptor.
        $acl=Get-ServiceAuditRegistryAcl ([string]$svc.Name)
        switch ($acl.Status) {
            'Checked' { $stats.service_registry_checked++; if ($acl.Wide) { $stats.service_registry_wide++ } }
            'Missing' { $stats.service_registry_missing++ }
            'Denied' { $stats.service_registry_denied++ }
            'Excluded' { }
            default { $stats.service_registry_errors++ }
        }
    }
    # All selected services, including those skipped by the soft limit.
    $stats.service_registry_unchecked=[int]($stats.services_selected-$stats.service_registry_checked)
    $stats.service_registry_not_attempted=[int]($stats.service_registry_unchecked-$stats.service_registry_missing-$stats.service_registry_denied-$stats.service_registry_errors)
    $actionsSeen=0; $tasksSeen=0
    foreach ($task in $Tasks) {
        if ($limit -or $tasksSeen -ge 512 -or $actionsSeen -ge 1024 -or $clock.Elapsed.TotalSeconds -ge 15) { $limit=$true; break }
        $tasksSeen++
        if (-not $task.PSObject.Properties['Actions']) { $incomplete=$true; continue }
        foreach ($action in @($task.Actions)) {
            if ($actionsSeen -ge 1024 -or $stats.task_actions_selected -ge 128 -or $clock.Elapsed.TotalSeconds -ge 15) { $limit=$true; break }
            $actionsSeen++
            if ($null -eq $action) { $incomplete=$true; continue }
            $exe=if ($action.PSObject.Properties['Execute']) { [string]$action.Execute } else { '' }
            $argsText=if ($action.PSObject.Properties['Arguments']) { [string]$action.Arguments } else { '' }
            $taskLabel=if ($task.PSObject.Properties['TaskName']) { [string]$task.TaskName } else { '' }
            if ("$taskLabel $exe $argsText" -notmatch '(?i)(?:\b1[cс]\b|1cv8|1centerprise|1с:предприятие|postgres|pg_dump|pg_basebackup|sqlcmd|sqlserver|mssql|ragent|rphost|rmngr)') { continue }
            $stats.task_actions_selected++
            $path=Get-ServiceAuditExecutable $exe $true
            # No parsing of script arguments, relative working directories, COM actions.
            if (-not $path) { $incomplete=$true; continue }
            $acl=Get-ServiceAuditBroadAcl $path 'File'
            if ($acl.Known) { $stats.task_actions_checked++; if ($acl.Wide) { $stats.task_actions_wide++ } } else { $incomplete=$true }
        }
        if ($limit) { break }
    }
    $stats.partial=[bool]($limit -or $incomplete -or $stats.service_registry_unchecked -gt 0)
    if ($stats.service_binary_wide -gt 0) { Add-Finding -Id 'SVC_BINARY_WIDE_ACL' -Unreliable -Evidence ('Служб с широкими Allow ACE файла: {0}' -f $stats.service_binary_wide) -WhyTech 'Потенциальное изменение или удаление файла; эффективный доступ не вычислен.' -Fix 'Проверить эффективные права на файлы служб и согласовать ACL.' }
    if ($stats.service_parent_wide -gt 0) { Add-Finding -Id 'SVC_PARENT_WIDE_ACL' -Unreliable -Evidence ('Служб с широкими Allow ACE ближайшего каталога: {0}' -f $stats.service_parent_wide) -WhyTech 'Признаки прав удаления дочерних объектов или управления ACL; замена файла не доказана.' -Fix 'Проверить права на каталоги установки и наследование.' }
    if ($stats.service_registry_wide -gt 0) { Add-Finding -Id 'SVC_REGISTRY_WIDE_ACL' -Unreliable -Evidence ('Служб с широкими Allow ACE ключа реестра: {0}' -f $stats.service_registry_wide) -WhyTech 'ACL ключа конфигурации, не DACL объекта SCM.' -Fix 'Проверить эффективные разрешения ключей и объектов служб.' }
    if ($stats.task_actions_wide -gt 0) { Add-Finding -Id 'TASK_EXEC_WIDE_ACL' -Unreliable -Evidence ('Действий заданий с широкими Allow ACE файла: {0}' -f $stats.task_actions_wide) -WhyTech 'Потенциальное изменение или удаление явно указанного EXE; контекст запуска не проверен.' -Fix 'Проверить права на файлы и назначение заданий.' }
    Add-NotChecked 'Service Security Audit — границы' 'Только явные локальные EXE, ближайший каталог, ключ реестра и задания с признаками 1С/СУБД; SCM, эффективные ACL, скрипты в аргументах, неизвестные программы удалённого доступа не проверены.' 'SourceLimitation'
    if ($incomplete) { Add-NotChecked 'Service Security Audit — неполные данные' 'Часть источников, путей или ACL не определена либо исключена.' 'UnknownOrIncomplete' }
    if ($stats.service_registry_denied -gt 0) { Add-NotChecked 'Service Security Audit — ACL реестра' ('Недостаточно прав чтения DACL: {0}' -f $stats.service_registry_denied) 'PermissionDenied' }
    if ($stats.service_registry_missing -gt 0 -or $stats.service_registry_errors -gt 0) { Add-NotChecked 'Service Security Audit — ACL реестра' ('Ключ не найден: {0}; другие ошибки чтения: {1}' -f $stats.service_registry_missing,$stats.service_registry_errors) 'UnknownOrIncomplete' }
    if ($stats.service_registry_not_attempted -gt 0 -and -not $limit) { Add-NotChecked 'Service Security Audit — ACL реестра' ('Исключено из проверки: {0}' -f $stats.service_registry_not_attempted) 'SourceLimitation' }
    if ($limit) { Add-NotChecked 'Service Security Audit — лимит'  'Достигнут лимит целевого обхода.' 'SourceLimitation' }
    $script:ServiceAuditSummary=$stats
    Write-Host ('    Service Audit: selected={0}; examined={1}; binary ACL={2}; wide={3}; parent ACL={4}; wide={5}; registry ACL={6}; wide={7}; partial={8}' -f $stats.services_selected,$stats.services_examined,$stats.service_binary_checked,$stats.service_binary_wide,$stats.service_parent_checked,$stats.service_parent_wide,$stats.service_registry_checked,$stats.service_registry_wide,$stats.partial)
    Write-Host ('    Registry ACL: unchecked={0}; missing={1}; denied={2}; errors={3}; not attempted={4}' -f $stats.service_registry_unchecked,$stats.service_registry_missing,$stats.service_registry_denied,$stats.service_registry_errors,$stats.service_registry_not_attempted)
    Write-Host ('    Task Audit: selected actions={0}; ACL checked={1}; wide={2}' -f $stats.task_actions_selected,$stats.task_actions_checked,$stats.task_actions_wide)
    $values=@(foreach ($k in @('remote_service_matches','remote_running_services','remote_process_matches','remote_software_matches')) { if ($null -eq $stats[$k]) { 'unknown' } else { [string]$stats[$k] } })
    Write-Host ('    Remote tools: services={0}; running services={1}; process names={2}; software records={3}; elapsed={4:N2}s' -f $values[0],$values[1],$values[2],$values[3],$clock.Elapsed.TotalSeconds)
}
