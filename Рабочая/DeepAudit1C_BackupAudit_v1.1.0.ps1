# DeepAudit 1C Backup Security Audit 1.1.0 — Windows PowerShell 5.1
# Metadata and DACL only. No file content, network calls, ACL modifications or restore tests.
function Get-BackupPathStatus([string]$Path) {
    try {
        if ($Path -notmatch '^[A-Za-z]:[\\/]' -or $Path -match '[:].*[:]') { return 'Excluded' }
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
            if ($null -eq $item -or @($pathErrors).Count -gt 0) {
                foreach ($err in @($pathErrors)) {
                    if ($null -eq $err -or -not $err.PSObject.Properties['CategoryInfo']) { continue }
                    $cat=$err.CategoryInfo
                    if ($null -eq $cat -or -not $cat.PSObject.Properties['Category']) { continue }
                    if ([string]$cat.Category -in @('PermissionDenied','SecurityError')) { return 'Denied' }
                    if ([string]$cat.Category -eq 'ObjectNotFound') { return 'Missing' }
                }
                return 'Unknown'
            }
            $attr=$item.Attributes
            if ($attr -band [IO.FileAttributes]::ReparsePoint) { return 'Excluded' }
            if ($parents.Count -gt 0 -and -not ($attr -band [IO.FileAttributes]::Directory)) { return 'Excluded' }
        }
        return 'Present'
    } catch {
        $ex=$_.Exception.GetBaseException()
        if ($ex -is [IO.FileNotFoundException] -or $ex -is [IO.DirectoryNotFoundException]) { return 'Missing' }
        if ($ex -is [UnauthorizedAccessException] -or $ex -is [Security.SecurityException]) { return 'Denied' }
        return 'Unknown'
    }
}
function Get-BackupAclCandidate([string]$Path,[bool]$Directory) {
    # Broad allow ACEs are only indicators. Effective permissions, deny precedence,
    # share access, identity membership and privileges are not evaluated.
    $answer=[pscustomobject]@{Known=$false; Read=$false; Write=$false; Delete=$false; DeleteChild=$false; DenyOverlap=$false}
    if ((Get-BackupPathStatus $Path) -ne 'Present') { return $answer }
    try {
        $acl=Get-Acl -LiteralPath $Path -ErrorAction Stop
        $allow=0L; $deny=0L
        foreach ($ace in $acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])) {
            if ($ace.IdentityReference.Value -notin @('S-1-1-0','S-1-5-11','S-1-5-32-545')) { continue }
            if ($ace.PropagationFlags -band [Security.AccessControl.PropagationFlags]::InheritOnly) { continue }
            $bits=[long]$ace.FileSystemRights
            if ($ace.AccessControlType -eq [Security.AccessControl.AccessControlType]::Allow) { $allow=$allow -bor $bits }
            elseif ($ace.AccessControlType -eq [Security.AccessControl.AccessControlType]::Deny) { $deny=$deny -bor $bits }
        }
        # Report observed Allow and overlapping broad Deny separately; no effective access decision.
        $answer.DenyOverlap=($allow -band $deny) -ne 0
        $bits=$allow
        $answer.Known=$true
        $answer.Read=($bits -band 1) -ne 0
        $answer.Write=($bits -band 6) -ne 0
        $answer.Delete=($bits -band 65536) -ne 0
        $answer.DeleteChild=$Directory -and (($bits -band 64) -ne 0)
    } catch { }
    return $answer
}
function Invoke-DeepAuditBackup {
    param([string[]]$Roots=@(),[int]$StaleDays=0)
    $clock=[Diagnostics.Stopwatch]::StartNew()
    $stats=[ordered]@{roots_selected=0; roots_checked=0; backup_candidates=0; filedb_candidates=0; acl_checked=0; acl_unknown=0; wide_read=0; wide_write=0; wide_delete=0; broad_deny_overlap=0; filedb_wide_acl=0; stale_candidates=0; age_checked=0; stale_days_threshold=$StaleDays; partial=$false}
    $explicit=@($Roots).Count -gt 0
    $candidates=New-Object 'System.Collections.Generic.List[string]'
    if ($explicit) { foreach ($p in $Roots) { $candidates.Add($p) } }
    else {
        foreach ($d in [IO.DriveInfo]::GetDrives()) {
            if ($d.DriveType -ne [IO.DriveType]::Fixed) { continue }
            foreach ($n in @('Backup','Backups','1CBackup','1C_Backup','SQLBackup','SQLBackups','Резервные копии','Бэкапы')) {
                $candidates.Add([IO.Path]::Combine($d.Name,$n))
            }
        }
    }
    $queue=New-Object 'System.Collections.Generic.Queue[object]'
    $seenDirs=@{}; $seenFiles=@{}; $parentAcls=@{}
    $rootsExamined=0; $dirsExamined=0; $entries=0; $excluded=0; $denied=0; $unknown=0; $limit=$false
    $latest=0; $ageKnown=0; $cutoff=[DateTime]::UtcNow.AddDays(-$StaleDays)
    foreach ($candidate in $candidates) {
        if ($rootsExamined -ge 32 -or $clock.Elapsed.TotalSeconds -ge 20) { $limit=$true; break }
        $rootsExamined++
        $status=Get-BackupPathStatus $candidate
        if ($status -eq 'Missing' -and -not $explicit) { continue }
        if ($status -ne 'Present') {
            if ($status -eq 'Denied') { $denied++ } elseif ($status -eq 'Excluded') { $excluded++ } else { $unknown++ }
            continue
        }
        try {
            $full=[IO.Path]::GetFullPath($candidate)
            if ($full.TrimEnd('\') -eq [IO.Path]::GetPathRoot($full).TrimEnd('\')) { $excluded++; continue }
            if (-not ([IO.File]::GetAttributes($full) -band [IO.FileAttributes]::Directory)) { $excluded++; continue }
            $full=$full.TrimEnd('\')
            if ($seenDirs.ContainsKey($full)) { continue }
            $seenDirs[$full]=$true
            $stats.roots_selected++
            $queue.Enqueue([pscustomobject]@{Path=$full;Depth=0})
        } catch { $unknown++ }
    }
    while ($queue.Count -gt 0 -and -not $limit) {
        if ($dirsExamined -ge 128 -or $clock.Elapsed.TotalSeconds -ge 20) { $limit=$true; break }
        $node=$queue.Dequeue(); $dirsExamined++
        $status=Get-BackupPathStatus $node.Path
        if ($status -ne 'Present') { if ($status -eq 'Denied') { $denied++ } else { $unknown++ }; continue }
        $enumerator=$null
        try {
            $di=New-Object IO.DirectoryInfo ($node.Path)
            $enumerator=$di.EnumerateFileSystemInfos().GetEnumerator()
            $rootCounted=$false
            while ($true) {
                if ($entries -ge 2000 -or ($stats.backup_candidates+$stats.filedb_candidates) -ge 100 -or $clock.Elapsed.TotalSeconds -ge 20) { $limit=$true; break }
                $hasEntry=$enumerator.MoveNext()
                if ($node.Depth -eq 0 -and -not $rootCounted) { $stats.roots_checked++; $rootCounted=$true }
                if (-not $hasEntry) { break }
                $entry=$enumerator.Current; $entries++
                if ($entry.Attributes -band [IO.FileAttributes]::ReparsePoint) { $excluded++; continue }
                if ($entry.Attributes -band [IO.FileAttributes]::Directory) {
                    if ($node.Depth -lt 2 -and -not $seenDirs.ContainsKey($entry.FullName)) {
                        $seenDirs[$entry.FullName]=$true
                        $queue.Enqueue([pscustomobject]@{Path=$entry.FullName;Depth=($node.Depth+1)})
                    }
                    continue
                }
                $ext=$entry.Extension.ToLowerInvariant()
                if ($ext -notin @('.dt','.bak','.dump','.backup','.trn','.1cd')) { continue }
                if ($seenFiles.ContainsKey($entry.FullName)) { continue }
                $seenFiles[$entry.FullName]=$true
                $isDb=$ext -eq '.1cd'
                if ($isDb) { $stats.filedb_candidates++ } else {
                    $stats.backup_candidates++
                    if ($StaleDays -gt 0) {
                        try { $stamp=$entry.LastWriteTimeUtc; if ($stamp.Year -gt 1601 -and $stamp -le [DateTime]::UtcNow) { $ageKnown++; if ($stamp -lt $cutoff) { $stats.stale_candidates++ } else { $latest++ } } } catch { }
                    }
                }
                $fileAcl=Get-BackupAclCandidate $entry.FullName $false
                if (-not $parentAcls.ContainsKey($node.Path)) { $parentAcls[$node.Path]=Get-BackupAclCandidate $node.Path $true }
                $parentAcl=$parentAcls[$node.Path]
                if ($fileAcl.Known -and $parentAcl.Known) { $stats.acl_checked++ } else { $stats.acl_unknown++ }
                if ($fileAcl.DenyOverlap -or $parentAcl.DenyOverlap) {$stats.broad_deny_overlap++}
                $canDelete=$fileAcl.Delete -or $parentAcl.DeleteChild
                if ($isDb) {
                    if ($fileAcl.Read -or $fileAcl.Write -or $canDelete) { $stats.filedb_wide_acl++ }
                } else {
                    if ($fileAcl.Read) { $stats.wide_read++ }
                    if ($fileAcl.Write) { $stats.wide_write++ }
                    if ($canDelete) { $stats.wide_delete++ }
                }
            }
        } catch {
            if ($_.Exception.GetBaseException() -is [UnauthorizedAccessException]) { $denied++ } else { $unknown++ }
        } finally { if ($enumerator -is [IDisposable]) { $enumerator.Dispose() } }
    }
    $stats.age_checked=$ageKnown
    $stats.partial=[bool]($limit -or $excluded -gt 0 -or $denied -gt 0 -or $unknown -gt 0 -or $stats.acl_unknown -gt 0 -or $stats.roots_checked -eq 0 -or ($StaleDays -gt 0 -and $ageKnown -lt $stats.backup_candidates))
    $script:BackupAuditSummary=$stats
    # Always declare limited scope; changing roots or sampling cannot auto-close old findings.
    Add-NotChecked 'Backup Security Audit' 'Только типовые или заданные локальные каталоги, глубина 2; тип файла определяется по расширению. Широкие Allow и пересекающиеся Deny учитываются отдельно; эффективные права, внешние копии и восстановление не проверяются.' 'SourceLimitation'
    if ($StaleDays -gt 0 -and $ageKnown -lt $stats.backup_candidates) { Add-NotChecked 'Backup Security Audit: age' 'Не все даты изменения удалось определить.' 'UnknownOrIncomplete' }
    if ($limit) { Add-NotChecked 'Backup Security Audit: limits' 'Достигнут лимит времени, корней, каталогов, записей или файлов-кандидатов.' 'UnknownOrIncomplete' }
    if ($denied -gt 0) { Add-NotChecked 'Backup Security Audit: access' 'Часть каталогов недоступна.' 'PermissionDenied' }
    if ($unknown -gt 0 -or $excluded -gt 0 -or $stats.acl_unknown -gt 0 -or $stats.roots_checked -eq 0) { Add-NotChecked 'Backup Security Audit: scope' 'Некоторые пути или ACL не проверены, исключены либо подходящие корни не найдены.' 'UnknownOrIncomplete' }
    if ($stats.backup_candidates -gt 0) { Add-Finding -Id 'BACKUP_DISCOVERED' -Evidence ('Кандидатов по расширению: '+$stats.backup_candidates) -Unreliable }
    if ($stats.wide_read -gt 0) { Add-Finding -Id 'BACKUP_WIDE_READ' -Evidence ('Кандидатов с широкими Allow ACE чтения: '+$stats.wide_read) -Unreliable }
    if ($stats.wide_write -gt 0) { Add-Finding -Id 'BACKUP_WIDE_WRITE' -Evidence ('Кандидатов с широкими Allow ACE записи: '+$stats.wide_write) -Unreliable }
    if ($stats.wide_delete -gt 0) { Add-Finding -Id 'BACKUP_WIDE_DELETE' -Evidence ('Кандидатов с Allow ACE удаления файла или дочерних объектов каталога: '+$stats.wide_delete) -Unreliable }
    if ($stats.filedb_wide_acl -gt 0) { Add-Finding -Id 'FILEDB_WIDE_ACL' -Evidence ('Кандидатов файловых баз с широкими Allow ACE: '+$stats.filedb_wide_acl) -Unreliable }
    if ($StaleDays -gt 0 -and -not $stats.partial -and $stats.backup_candidates -gt 0 -and $ageKnown -eq $stats.backup_candidates -and $latest -eq 0) {
        Add-Finding -Id 'BACKUP_STALE' -Evidence ('Все найденные кандидаты старше заданного порога дней: '+$StaleDays) -Unreliable
    }
    Write-Host ('    Backup Audit: roots={0}; backups={1}; filedb={2}; ACL checked={3}; ACL unknown={4}; partial={5}' -f $stats.roots_checked,$stats.backup_candidates,$stats.filedb_candidates,$stats.acl_checked,$stats.acl_unknown,$stats.partial)
    Write-Host ('    Backup ACL candidates: read={0}; write={1}; delete={2}; filedb broad={3}; elapsed={4:F2}s' -f $stats.wide_read,$stats.wide_write,$stats.wide_delete,$stats.filedb_wide_acl,$clock.Elapsed.TotalSeconds)
}
