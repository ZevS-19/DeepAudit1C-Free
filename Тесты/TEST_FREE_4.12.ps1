#Requires -Version 5.1
param([string]$SourceRoot=(Join-Path $PSScriptRoot '..\Рабочая'))
$ErrorActionPreference='Stop'
Set-StrictMode -Version 2
$source=(Resolve-Path $SourceRoot).Path
$core=Join-Path $source 'DeepAudit1C_v4.12.0.ps1'
. (Join-Path $source 'DeepAudit1C_FreeEvidence_v1.1.0.ps1')
function Assert-Free($Condition,[string]$Description) {if (-not $Condition) {throw "FAIL: $Description"};Write-Host "PASS: $Description"}
function HtmlEncode([string]$Text) {return [Net.WebUtility]::HtmlEncode($Text)}
$tokens=$null;$errors=$null
$ast=[System.Management.Automation.Language.Parser]::ParseFile($core,[ref]$tokens,[ref]$errors)
Assert-Free ($errors.Count -eq 0) 'PS 5.1 core parser'
foreach ($name in @('Get-IdentitySid','Get-DeepAuditLocalScanPath','Get-DeepAuditScanCandidate','Assert-MinimizedText','Test-FindingSourceComplete')) {
    $def=$ast.Find({param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq $name},$true)
    . ([scriptblock]::Create($def.Extent.Text))
}
foreach ($file in Get-ChildItem $source -Filter '*.ps1') {
    $null=[System.Management.Automation.Language.Parser]::ParseFile($file.FullName,[ref]$tokens,[ref]$errors)
    Assert-Free ($errors.Count -eq 0) ("Parser "+$file.Name)
}
foreach ($case in @(@(1,0,3,0,'AdminNoPrompt'),@(1,2,3,1,'AdminAlwaysPrompt'),@(1,5,3,1,'AdminPolicyPrompt'),@(0,0,3,0,'Disabled'))) {
    $uac=Get-FreeUacSummary ([pscustomobject]@{EnableLUA=$case[0];ConsentPromptBehaviorAdmin=$case[1];ConsentPromptBehaviorUser=$case[2];PromptOnSecureDesktop=$case[3]})
    Assert-Free ($uac.behavior -eq $case[4]) ("UAC "+$case[4])
}
Assert-Free ((Get-FreeUacSummary $null).behavior -eq 'Unknown') 'UAC missing properties'
$av=Get-FreeAvInventory @([pscustomobject]@{displayName='ESET'},[pscustomobject]@{displayName='ESET'},[pscustomobject]@{displayName='ESET'}) $true ([pscustomobject]@{AntivirusEnabled=$false;RealTimeProtectionEnabled=$false}) @([pscustomobject]@{Name='ekrn';DisplayName='ESET';State='Running'}) $true
Assert-Free ($av.third_party_registered -eq 1 -and $av.known_third_party_running_services -eq 1 -and $av.third_party_realtime -eq 'Unknown') 'AV dedup / defender off / third-party runtime unknown'
$agent=Get-FreeProtectionAgentSummary @([pscustomobject]@{Name='IPBan';DisplayName='IPBan';State='Running';StartMode='Auto'}) @() @(
    [pscustomobject]@{Name='IPBan1';DisplayName='IPBan';Direction='Inbound';Action='Allow'},
    [pscustomobject]@{Name='IPBan2';DisplayName='IPBan';Direction='Inbound';Action='Allow'},
    [pscustomobject]@{Name='IPBan3';DisplayName='IPBan';Direction='Inbound';Action='Block'}) $true $true $true
Assert-Free ($agent.running -eq 1 -and $agent.automatic -eq 1 -and $agent.inbound_allow -eq 2 -and $agent.inbound_block -eq 1 -and $agent.tasks -eq 0) 'IPBan local indicators'
$now=[datetime]'2026-12-21'
$users=@();$members=@();$admins=@()
for ($i=0;$i -lt 165;$i++) {
    $sid=[Security.Principal.SecurityIdentifier]::new("S-1-5-21-1-2-3-$($i+1000)")
    $age=if ($i -lt 64) {30} elseif ($i -lt 78) {100} elseif ($i -lt 153) {250} else {$null}
    $users += [pscustomobject]@{SID=$sid;Name="fixture$i";Enabled=($i -lt 158);LastLogon=$(if ($null -ne $age) {$now.AddDays(-$age)} else {$null});PasswordRequired=($i -ge 135);PasswordLastSet=$(if ($i -lt 29) {$now.AddDays(-10)} else {$now.AddDays(-40)});PasswordExpires=$now.AddDays(13)}
    $members += [pscustomobject]@{SID=$sid;ObjectClass='User';Name="fixture$i"}
    if ($i -lt 2) {$admins+=$members[-1]}
}
$rdp=Get-FreeRdpAccountSummary $users $members $admins $now
Assert-Free ($rdp.enabled -eq 158 -and $rdp.disabled -eq 7 -and $rdp.last_first -eq 64 -and $rdp.last_second -eq 14 -and $rdp.last_third -eq 75 -and $rdp.last_older -eq 0 -and $rdp.last_unknown -eq 5) 'RDP non-overlapping age buckets'
Assert-Free ($rdp.password_not_required -eq 135 -and $rdp.direct_admins -eq 2 -and $rdp.password_changed_30d -eq 29 -and $rdp.password_expires_30d -eq 158) 'RDP password flags and recent changes'
$customRdp=Get-FreeRdpAccountSummary $users $members $admins $now @(20,90,200)
Assert-Free ($customRdp.last_first -eq 0 -and $customRdp.last_second -eq 64 -and $customRdp.last_third -eq 14 -and $customRdp.last_older -eq 75) 'RDP configurable thresholds'
$logical=@(250000000000L,3840000000000L,3840000000000L | ForEach-Object {[pscustomobject]@{Size=$_;HealthStatus='Healthy';BusType='RAID';OperationalStatus='Online'}})
$vol=@([pscustomobject]@{DriveType='Fixed';Size=1000000000L;SizeRemaining=250000000L})
$storage=Get-FreeStorageSummary $logical $vol 'Available' 'Available'
Assert-Free ($storage.logical_devices.Count -eq 3 -and ($storage.logical_devices | ForEach-Object {$_.bytes} | Measure-Object -Sum).Sum -eq 7930000000000L -and $storage.physical_raid_members -eq 'Unknown' -and $storage.degraded_or_warning -eq 0) 'RAID logical capacity 7.93 TB / members unknown'
$logical[1].HealthStatus='Degraded'
Assert-Free ((Get-FreeStorageSummary $logical $vol 'Available' 'Available').degraded_or_warning -eq 1) 'Storage degraded'
$baseline=Get-FreeOsBaseline ([pscustomobject]@{Build='20348';UBR=4773;FullBuild='20348.4773';LastHotfixKB='KB5075906';LastHotfixDate='2026-02-25'}) $now
Assert-Free ($baseline.days_since_qfe -eq 299 -and $baseline.monthly_cycles_behind -eq 10 -and $baseline.security_build -eq '20348.6016' -and $baseline.oob_build -eq '20348.6019') 'Server 2022 QFE / ten security cycles / OOB'
Assert-Free ($null -eq (Get-FreeOsBaseline ([pscustomobject]@{Build='99999';UBR=1}) $now)) 'Unknown OS baseline'
$script:BroadAccessSids=@('S-1-5-32-545','S-1-1-0','S-1-5-11')
$sid=[Security.Principal.SecurityIdentifier]::new('S-1-5-32-545')
function New-TestAce($Bits,$Type,$Flags=0) {[pscustomobject]@{IdentityReference=$sid;FileSystemRights=[long]$Bits;AccessControlType=$Type;PropagationFlags=[Security.AccessControl.PropagationFlags]$Flags}}
$signals=Get-FreeBroadAclSignals ([pscustomobject]@{Access=@((New-TestAce 1 'Allow'),(New-TestAce 2 'Allow'),(New-TestAce 4 'Allow'),(New-TestAce 65536 'Allow' 2),(New-TestAce 1 'Deny'))}) $true
Assert-Free ($signals.read_or_list -and $signals.create_files -and $signals.create_directories -and -not $signals.delete -and -not $signals.write_file -and $signals.broad_deny_present) 'ACL SID / create vs modify / inherit-only / deny'
$signals=Get-FreeBroadAclSignals ([pscustomobject]@{Access=@((New-TestAce 2 'Allow'),(New-TestAce 65536 'Allow'))}) $false
Assert-Free ($signals.write_file -and $signals.delete -and -not $signals.create_files) 'ACL file modification and delete'
$rec=[pscustomobject]@{id='BACKUP_EXPOSED';source_admin=$true;source_profile='Custom';source_scope='fixture'}
Assert-Free (-not (Test-FreeComparableHistory $rec $false 'Custom' 'fixture')) 'State no closure after admin downgrade'
Assert-Free (-not (Test-FreeComparableHistory $rec $true 'Extended' 'fixture')) 'State no closure after profile change'
Assert-Free (Test-FreeComparableHistory $rec $true 'Custom' 'fixture') 'State same scope'
$fixture=Join-Path $PSScriptRoot 'fixtures'
$null=New-Item -ItemType Directory -Force -Path "$fixture/first","$fixture/middle","$fixture/last","$fixture/outside"
foreach ($path in @('first/one.1cd','first/two.dt','middle/three.dt','last/four.1cd','outside/secret.dt')) {
    if (-not (Test-Path -LiteralPath "$fixture/$path")) {New-Item -ItemType File -Path "$fixture/$path" | Out-Null}
}
if (-not (Test-Path -LiteralPath "$fixture/first/redirect")) {New-Item -ItemType Junction -Path "$fixture/first/redirect" -Target (Resolve-Path "$fixture/outside").Path | Out-Null}
$null=New-Item -ItemType Directory -Force -Path "$fixture/emptylog","$fixture/nonemptylog"
[IO.File]::WriteAllText((Join-Path $fixture 'nonemptylog/fixture.lgf'),'test')
Assert-Free ((Get-FreeLogDirectoryStatus "$fixture/emptylog").status -eq 'Empty') 'Registration log empty'
Assert-Free ((Get-FreeLogDirectoryStatus "$fixture/nonemptylog").status -eq 'NonEmpty') 'Registration log nonempty'
Assert-Free ((Get-FreeLogDirectoryStatus "$fixture/missinglog").status -eq 'Missing') 'Registration log missing'
function Get-Item {
    [CmdletBinding()]param([string]$LiteralPath,[switch]$Force)
    if ($LiteralPath -like '*deniedlog') {Write-Error 'synthetic access denied' -Category PermissionDenied -ErrorAction Stop}
    Microsoft.PowerShell.Management\Get-Item @PSBoundParameters
}
Assert-Free ((Get-FreeLogDirectoryStatus "$fixture/deniedlog").status -eq 'AccessDenied') 'Registration log AccessDenied not empty'
Remove-Item Function:\Get-Item
$script:scanAccessErrors=0;$script:scanRootTimeLimitHit=$false;$script:scanRootExcluded=0;$script:scanRootDepthHit=$false;$script:scanRootLimitHit=$false
$opts=@{MaxDepth=1;MaxFiles=1;TimeoutSeconds=180;BackupExtensions=@('.dt');FileBaseExtensions=@('.1cd');MaxBackupBytes=100;ExcludeParts=@()}
Assert-Free (@(Get-DeepAuditScanCandidate -Root "$fixture/first" -StartTime (Get-Date).AddSeconds(-181) @opts).Count -eq 0 -and $script:scanRootTimeLimitHit) 'Root timeout'
$script:scanRootTimeLimitHit=$false
Assert-Free (@(Get-DeepAuditScanCandidate -Root "$fixture/last" -StartTime (Get-Date) @opts).Count -eq 1 -and -not $script:scanRootTimeLimitHit) 'Next root independent timer'
Assert-Free ($null -eq (Get-DeepAuditLocalScanPath "$fixture/first/redirect/secret.dt")) 'Junction ancestor excluded'
Assert-Free ($null -eq (Get-DeepAuditLocalScanPath '\\invalid\network')) 'UNC excluded without enumeration'
$script:RuleAssessments=@{'REMOTE_ACCESS_TOOL'=@{scope_complete=$true;status='NotDetected'}; 'MSSQL_EOL'=@{scope_complete=$true;status='NotDetected'}}
Assert-Free (Test-FindingSourceComplete 'REMOTE_ACCESS_TOOL' 'Service & Remote Access Audit') 'Sufficient negative remote-tool scope'
Assert-Free (Test-FindingSourceComplete 'MSSQL_EOL' 'Версии ПО') 'Sufficient negative SQL scope'
$profileStart=$ast.Extent.Text.IndexOf('if ($AuditMenu -and')
$profileEnd=$ast.Extent.Text.IndexOf('# Free: authorization notice',$profileStart)
$profileCode=$ast.Extent.Text.Substring($profileStart,$profileEnd-$profileStart)+'; [pscustomobject]@{profile=$EffectiveProfile;skipped=[bool]$SkipDiskScan;roots=@($ScanRoots)}'
function Test-Profile([string[]]$Answers) {
    $queue=New-Object 'System.Collections.Generic.Queue[string]'
    foreach ($answer in $Answers) {$queue.Enqueue($answer)}
    function Read-Host {return $queue.Dequeue()}
    $AuditMenu=$true;$AuditProfile='';$NoPrompt=$false;$SkipDiskScan=$false;$ScanRoots=@();$LauncherDefaultQuick=$false;$SkipBackupAudit=$false;$Mode='Quick';$MaxDepth=6;$MaxScanFiles=200;$MaxScanFileSizeMB=0
    return (& ([scriptblock]::Create($profileCode)))
}
$p=Test-Profile @('')
Assert-Free ($p.profile -eq 'Quick' -and $p.skipped) 'Menu default Quick'
$p=Test-Profile @('2','y')
Assert-Free ($p.profile -eq 'Extended' -and -not $p.skipped -and $p.roots.Count -eq 0) 'Menu confirmed Extended'
$p=Test-Profile @('2','n','3','D:\Fixture;E:\Fixture','y')
Assert-Free ($p.profile -eq 'Custom' -and -not $p.skipped -and $p.roots.Count -eq 2) 'Decline followed by Custom with selected roots'
# Render a synthetic view for desktop/mobile inspection without real identifiers or external resources.
$synthetic='<!doctype html><html lang="ru"><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><style>body{font:16px system-ui;margin:1rem auto;max-width:900px;padding:1rem;background:#eef2f6;color:#17233a}.card{background:white;padding:1.5rem;margin-bottom:1rem;border-radius:12px}table{width:100%;border-collapse:collapse;overflow:auto}td,th{padding:.5rem;border-bottom:1px solid #ddd;text-align:left}progress{max-width:100%}.metrics{display:flex;flex-wrap:wrap;gap:1em}.metric{flex:1}.metric b{font-size:2em;display:block}@media(max-width:500px){td,th{padding:.25rem;font-size:.85em}}</style><body>'+(New-FreeOsBaselineHtml $baseline)+(New-FreeStorageHtml $storage)+(New-FreeRdpAgeHtml $rdp)+'</body></html>'
Assert-MinimizedText $synthetic
[IO.File]::WriteAllText((Join-Path $PSScriptRoot 'visual-412-base.html'),$synthetic,[Text.UTF8Encoding]::new($false))
Write-Host 'PASS: fixtures complete'

$reboot=Get-FreeRebootAssessment ([ordered]@{cbs=$false;windows_update=$false;rename=$true})
Assert-Free ($reboot.detected -and $reboot.severity -eq 'Low' -and $reboot.complete -and $reboot.markers.Count -eq 1) 'Reboot rename-only Low with distinct sources'
$reboot=Get-FreeRebootAssessment ([ordered]@{cbs=$null;windows_update=$false;rename=$false})
Assert-Free (-not $reboot.detected -and -not $reboot.complete) 'Reboot unavailable source not negative complete'
# Exercise the actual aggregation and rule projection, without loading the collector.
foreach ($name in @('Add-Finding','Finalize-Aggregated','Set-RuleAssessment','Set-RuleCondition','New-RuleCoverageSummary','Assert-RuleCoverageSummary')) {
    $def=$ast.Find({param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq $name},$true)
    . ([scriptblock]::Create($def.Extent.Text))
}
function Protect-Evidence([string]$Text) {return $Text}
$script:AuditRuleCatalog=@{SA_IN_USE=@{Sev='Medium';Title='Saved sa observation'};UNAVAILABLE=@{Sev='Low';Title='Unavailable'}}
$script:CurrentSection='Fixture'
$script:RuleAssessments=@{}
$script:RuleCoverageStatuses=@('Detected','NotDetected','NotApplicable','PartiallyChecked','PermissionDenied','Skipped','Error','Unknown')
$Findings=New-Object 'System.Collections.Generic.List[PSObject]'
$Aggregated=@{}
Add-Finding -Id 'SA_IN_USE' -Evidence 'fixture record A' -Severity Medium -Unreliable
Add-Finding -Id 'SA_IN_USE' -Evidence 'fixture record B' -Severity High -Unreliable
Add-Finding -Id 'SA_IN_USE' -Evidence 'fixture record A' -Severity Medium -Unreliable
Set-RuleCondition 'SA_IN_USE' $true $false
Set-RuleAssessment 'UNAVAILABLE' 'PermissionDenied' $false
Finalize-Aggregated
$SkipBackupAudit=$false;$SkipDiskScan=$true;$BackupRoots=@()
$coverage=New-RuleCoverageSummary
Assert-RuleCoverageSummary $coverage
Assert-Free ($Findings.Count -eq 1 -and $Findings[0].Severity -eq 'High' -and $Findings[0].Count -eq 2 -and $Findings[0].TotalCount -eq 3) 'Severity and unique evidence / calls aggregation'
Assert-Free ($coverage.detected_incomplete_or_unknown -eq 1 -and $coverage.counts.PermissionDenied -eq 1 -and $coverage.counts.NotDetected -eq 0) 'Positive finding with incomplete evidence, unknown denied separate'
# Execute the actual BAT against a controlled child with known exit codes.
$batFixture=Join-Path $PSScriptRoot 'bat-fixture-412'
$null=New-Item -ItemType Directory -Force $batFixture
Copy-Item (Join-Path $source 'DeepAudit1C_v4.12.0.bat') $batFixture
$bat=Join-Path $batFixture 'DeepAudit1C_v4.12.0.bat'
foreach ($code in @(0,1,7)) {
    [IO.File]::WriteAllText((Join-Path $batFixture 'DeepAudit1C_v4.12.0.ps1'),"exit $code")
    $output='x' | & $bat
    $actual=$LASTEXITCODE
    Assert-Free ($actual -eq $code -and ($output -join ' ') -match "Exit code: $code") ("BAT interactive child code $code preserved with pause")
    $output=& $bat -NoPrompt
    $actual=$LASTEXITCODE
    Assert-Free ($actual -eq $code -and ($output -join ' ') -notmatch 'Exit code:') ("BAT unattended child code $code without pause")
}
Write-Host 'PASS: added regression fixtures complete'


# P0: RU/EN exact data, no malformed value becomes zero.
$ru=@('Минимальный срок действия пароля (дней):   0','Максимальный срок действия пароля (дней):  42','Минимальная длина пароля: 0','Длина журнала паролей: Нет','Пороговое значение блокировки: 10','Продолжительность блокировки (минут): 10','Интервал наблюдения за блокировкой (минут): 10')
$en=@('Minimum password age (days): 0','Maximum password age (days): 42','Minimum password length: 0','Length of password history maintained: None','Lockout threshold: Never','Lockout duration (minutes): 30','Lockout observation window (minutes): 30')
$emptyNative=[ordered]@{values=@{};states=@{};status=@{level0='Unavailable';level3='AccessDenied'}}
$server=Merge-FreePasswordPolicy (ConvertFrom-FreeNetAccounts $ru 0) $emptyNative $false 3
$pc=Merge-FreePasswordPolicy (ConvertFrom-FreeNetAccounts $en 0) $emptyNative $false 1
Assert-Free ($server.lockout_threshold -eq 10 -and $server.lockout_duration_minutes -eq 10 -and $server.lockout_window_minutes -eq 10 -and $server.minimum_age_days -eq 0 -and $server.maximum_age_days -eq 42 -and $server.history_length -eq 0) 'RU server 10/10/10, age 0/42, history None'
Assert-Free ($pc.lockout_threshold -eq 0 -and $pc.field_states.lockout_threshold -eq 'Never' -and $pc.history_length -eq 0 -and $pc.lockout_duration_minutes -eq 30 -and $pc.lockout_window_minutes -eq 30 -and $pc.maximum_age_days -eq 42) 'EN PC Never/30/30, age 0/42, history None'
Assert-Free (@(Get-FreePasswordPolicyIssues $server | Where-Object {$_ -match 'Порог блокировки'}).Count -eq 0 -and @(Get-FreePasswordPolicyIssues $pc | Where-Object {$_ -match 'Порог блокировки'}).Count -eq 1) 'Weak-password rule uses same facts'
$missing=Merge-FreePasswordPolicy (ConvertFrom-FreeNetAccounts @('Lockout threshold: error') 0) $emptyNative $null $null
Assert-Free ($null -eq $missing.lockout_threshold -and $missing.field_states.lockout_threshold -eq 'Unknown' -and @(Get-FreePasswordPolicyIssues $missing).Count -eq 0) 'Malformed or missing threshold remains Unknown'
$denied=Merge-FreePasswordPolicy (ConvertFrom-FreeNetAccounts $ru 5) $emptyNative $null $null
Assert-Free ($null -eq $denied.lockout_threshold -and $denied.net_accounts_status -eq 'CommandFailed') 'Access denied does not trust partial command text'
$conflicting=[ordered]@{values=@{lockout_threshold=0};states=@{lockout_threshold='Never'};status=@{level0='Unavailable';level3='Available'}}
$conflict=Merge-FreePasswordPolicy (ConvertFrom-FreeNetAccounts $ru 0) $conflicting $false 3
Assert-Free ($null -eq $conflict.lockout_threshold -and $conflict.field_states.lockout_threshold -eq 'Conflict') 'Independent source disagreement remains Unknown'
Assert-Free ((New-FreePasswordPolicyHtml $server) -match '<td>10</td>' -and (New-FreePasswordPolicyHtml $server) -notmatch 'Never \(0\)') 'Server HTML matches merged policy'
# P1: thresholds, role and absolute-free-space conditions.
foreach($case in @(@(79.9,'Normal'),@(80,'Elevated'),@(89.9,'Elevated'),@(90,'LowSpace'),@(94.9,'LowSpace'),@(95,'CriticalSpace'),@(99,'CriticalSpace'),@(100,'CriticalSpace'))) {
    $occupied=Get-FreeVolumeOccupancy 1000000000 ([long](1000000000*(100-$case[0])/100)) 'Data'
    Assert-Free ($occupied.status -eq $case[1]) ("Volume "+$case[0]+"% "+$case[1])
}
Assert-Free ((Get-FreeVolumeOccupancy 0 0 'Data').status -eq 'Unknown') 'Zero-sized volume Unknown'
Assert-Free ((Get-FreeVolumeOccupancy 1000000000 $null 'Data').status -eq 'Unknown') 'Missing free space Unknown'
Assert-Free ((Get-FreeVolumeOccupancy 1000000000 10000000 'Service').status -eq 'Service' -and $null -eq (Get-FreeVolumeOccupancy 1000000000 10000000 'Service').severity) 'Confirmed EFI/recovery excluded from low-space rule'
Assert-Free ($null -eq (Get-FreeVolumeOccupancy 1000000000 10000000 'Unknown').severity) 'Unknown role cannot produce space finding'
Assert-Free ((Get-FreeVolumeOccupancy 3840680000000 41070000000 'Data').severity -eq 'High') 'Significant 99% volume 41 GB gets High'
Assert-Free ($null -eq (Get-FreeVolumeOccupancy 3840720000000 275320000000 'Data').severity) '93% with 275 GB visual orange, no automatic finding'
$baseline=Get-FreeOsBaseline ([pscustomobject]@{Build='20348';UBR=4773;FullBuild='20348.4773';LastHotfixKB='KB5075905';LastHotfixDate='2026-02-25'}) $now
Assert-Free ($baseline.installed_lcu_kb -eq 'KB5075906' -and $baseline.installed_qfe_kb -eq 'KB5075905' -and $baseline.days_since_qfe -eq 299 -and $baseline.monthly_cycles_behind -eq 10) 'Exact LCU KB and QFE separated'
foreach ($name in @('Get-RdpInventoryMetrics','New-RdpInventoryChartHtml','New-ExecutiveSeverityChart')) {
    $def=$ast.Find({param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq $name},$true)
    . ([scriptblock]::Create($def.Extent.Text))
}
$script:RdpAuditRows=@([pscustomobject]@{Item='Group Remote Desktop Users';Value='165'},[pscustomobject]@{Item='Group Remote Desktop Users: account inventory';Value='EnabledLocal=158; DisabledLocal=7; EnabledLastLogonOver90d=89; EnabledLastLogonUnknown=5; DirectGroups=0; OtherOrUnresolved=0'})
$metrics=Get-RdpInventoryMetrics
Assert-Free ($metrics.Total -eq 165 -and $metrics.Active -eq 64 -and $metrics.Stale -eq 89) 'RDP donut same totals'
$sevCounts=@{Critical=0;High=2;Medium=18;Low=8;Info=15}
$severityHtml=New-ExecutiveSeverityChart
$rdpHtml=New-RdpInventoryChartHtml $metrics
Assert-Free ($severityHtml -match '43' -and $rdpHtml -match '165' -and $rdpHtml -match '38.8%' -and $rdpHtml -match '53.9%') 'Rendered RDP and severity totals'
$visualStorage=Get-FreeStorageSummary @(250000000000L,3840000000000L,3840000000000L | ForEach-Object {[pscustomobject]@{Size=$_;BusType='RAID';HealthStatus='Healthy';OperationalStatus='Online'}}) @(
    [pscustomobject]@{DriveType='Fixed';AuditRole='Data';Size=3840680000000L;SizeRemaining=41070000000L},
    [pscustomobject]@{DriveType='Fixed';AuditRole='Service';Size=750000000L;SizeRemaining=120000000L},
    [pscustomobject]@{DriveType='Fixed';AuditRole='Data';Size=3840720000000L;SizeRemaining=275320000000L},
    [pscustomobject]@{DriveType='Fixed';AuditRole='System';Size=249150000000L;SizeRemaining=26790000000L},
    [pscustomobject]@{DriveType='Fixed';AuditRole='Data';Size=100000000000L;SizeRemaining=15000000000L},
    [pscustomobject]@{DriveType='Fixed';AuditRole='Data';Size=100000000000L;SizeRemaining=30000000000L}
) 'Available' 'Available'
Assert-Free ($visualStorage.volumes[0].status -eq 'CriticalSpace' -and $visualStorage.volumes[1].status -eq 'Service' -and $visualStorage.volumes[2].status -eq 'LowSpace' -and $visualStorage.volumes[3].status -eq 'Elevated' -and $visualStorage.volumes[4].status -eq 'Elevated' -and $visualStorage.volumes[5].status -eq 'Normal') 'Server and PC volume color fixtures'
# Reuse the production HTML template header and the actual production renderers.
$reportFn=$ast.Find({param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'New-ExecutiveReportHtml'},$true)
$header=$reportFn.Find({param($n) $n -is [System.Management.Automation.Language.StringConstantExpressionAst] -and $n.Value -like '<!DOCTYPE html>*'},$true).Value
# The supplied addendum lists four expiry buckets in report order; use them only in the synthetic screenshot.
$rdpVisual=[ordered]@{};foreach($key in $rdp.Keys){$rdpVisual[$key]=$rdp[$key]}
$rdpVisual.password_expired=114
$rdpVisual.password_expires_30d=26
$rdpVisual.password_expires_later=17
$rdpVisual.password_expiry_unknown=1
Assert-Free (($rdpVisual.password_expired+$rdpVisual.password_expires_30d+$rdpVisual.password_expires_later+$rdpVisual.password_expiry_unknown) -eq $rdpVisual.enabled) 'Expiry visual fixture partitions enabled total'
$visual=$header+"<p class='muted'>Синтетический контроль 4.12.0 · данные ТЗ без идентификаторов</p></header><section class='card'><h2>Результаты проверки · 43 находки, 28 сигналов риска</h2>"+$severityHtml+"</section><section class='card' id='rdp'><h2>Удалённый доступ / RDP</h2>"+$rdpHtml+(New-FreeRdpAgeHtml $rdp)+(New-FreeRdpPasswordHtml $rdpVisual)+'</section>'+(New-FreeStorageHtml $visualStorage)+(New-FreePasswordPolicyHtml $server)+(New-FreeOsBaselineHtml $baseline)+'</main></body></html>'
Assert-MinimizedText $visual
[IO.File]::WriteAllText((Join-Path $PSScriptRoot 'visual-412-server.html'),$visual,[Text.UTF8Encoding]::new($false))
$pcStorage=Get-FreeStorageSummary @() @([pscustomobject]@{DriveType='Fixed';AuditRole='System';Size=100000000000L;SizeRemaining=15000000000L}) 'Unknown' 'Available'
$visualPC=$header+"<p class='muted'>Синтетический контроль ПК · 4.12.0</p></header>"+(New-FreeStorageHtml $pcStorage)+(New-FreePasswordPolicyHtml $pc)+'</main></body></html>'
Assert-MinimizedText $visualPC
[IO.File]::WriteAllText((Join-Path $PSScriptRoot 'visual-412-pc.html'),$visualPC,[Text.UTF8Encoding]::new($false))
