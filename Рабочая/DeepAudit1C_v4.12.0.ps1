#Requires -Version 5.1 
<#
.SYNOPSIS
  DeepAudit 1C v4.12.0 — экспресс-аудит конфигурации Windows-сервера 1С / PostgreSQL / MS SQL.

  ЭТО НЕ ПЕНТЕСТ. Скрипт читает конфигурацию (файлы, реестр, WMI/CIM, службы,
  слушающие порты, ACL) и не меняет настройки ОС/1С. В стандартном режиме он
  создаёт локальные HTML-отчёт и state.json; для режима без записи используйте
  -NoWrite или -Stdout. Serve отключён. Не подбирает пароли и не эксплуатирует уязвимости.
  Запускайте только на своей инфраструктуре или с письменного согласия владельца
  (см. -Authorized).

  v4.8.1 — Rule Coverage v2 (schema 1): расширение явных оценок существующих правил.
  Автозакрытие требует явного отрицательного результата и прежнего контроля источника.

  v4.2.4 — Finding lifecycle & service classification (история):
  - Для находок дискового аудита полнота проверяется по фактическим
    ограничениям обхода; документированные исключения и неоднозначные
    файлы сами по себе больше не блокируют закрытие этих находок.
  - Для остальных разделов пока сохраняется консервативная секционная
    оценка полноты; переход к отдельному статусу каждого правила — следующий этап.
  - Реальные ограничения дискового обхода (лимит, таймаут, недоступный
    корень/каталог) сохраняют связанные находки как «не подтверждены».
  - SCAN_LIMIT_REACHED формирует явный список всех корней с лимитом.
  - Службы 1С классифицируются единым механизмом для правил и таблицы.
  - NETWORKSERVICE у PostgreSQL не считается риском Medium сам по себе;
    рекомендация не предлагает менять штатную учётную запись без проверки
    требований конкретной сборки и фактических привилегий.

  v4.2.3 — Reliability hotfix:
  - Сбор найденных файлов и сводки дисков переведён на типизированные списки;
    это устраняет небезопасное += в накопителях результатов сканирования.
  - При ошибке секции выводятся позиция, ErrorId и стек для диагностики.
  - Динамика больше не закрывает старые находки, если их исходная секция
    завершилась ошибкой, была пропущена или имеет существенные ограничения.
    Такие находки сохраняются со статусом «не подтверждён».
  - В state.json сохраняется секция-источник находки; старый формат читается.
  - Инвентаризация служб 1С учитывает кириллические имена и названия 1С-Рарус.

  v4.2.2 — Disk scan fairness & service-risk wording:
  - Сканирование получает отдельный лимит кандидатов и времени на каждый корень;
    достижение лимита на C: или D: больше не блокирует E: и последующие диски.
  - В консоли выводится статус и число найденных кандидатов по каждому корню;
    неполный обход конкретного диска отдельно отражается в Coverage.
  - SCAN_LIMIT_REACHED срабатывает только если найден дополнительный кандидат
    сверх лимита, а не просто при точном совпадении с лимитом.
  - 1C_SVC_SYSTEM: убрано утверждение, что любая RCE автоматически даёт SYSTEM;
    описан условный риск компрометации процесса службы.

  v4.2.1 — Accuracy hotfix:
  - LOCAL_USER_STALE: явно описывает локальные SAM-учётки; RDS-профили
    не смешиваются с локальными аккаунтами и не подавляют проверку.
  - WEAK_PASSWORD_POLICY: в Evidence фиксируется доменный статус узла;
    локальная и доменная области политики не смешиваются.
  - COM_CONNECTOR_ENABLED: регистрация компонента — Low/Unreliable,
    без утверждения о фактическом использовании или удалённом доступе.
  - RDP_ENABLED: Evidence содержит состояние NLA только при успешном
    чтении UserAuthentication; неизвестное состояние не считается включённым.
  - Исправлена проверка PasswordExpires для локальных учётных записей.
  - Добавлен поддерживаемый параметр -NoAnonymize; BAT сообщает его корректно.

  v4.2.0 — New checks (rules 4.2.0, EOL-данные на 2026-11-22):
  - Новые проверки: RDP (порт, NLA), SMB signing, широкие SMB-шары,
    парольная политика (min length, lockout), локальные учётки
    (пароль не истекает / давно не логинился), COMConnector 1С.
  - 1C_OUTDATED: платформа 1С ниже актуальной в ветке 8.3/8.5;
    при наличии обеих веток формируется отдельное замечание для ручной оценки миграции.
  - -LessAnonymize: маскирует только имя хоста и учётные записи, но
    сохраняет структуру путей. Для внутреннего использования отчёта.
  - Все новые секции завернуты в try/catch и при отсутствии провайдера
    (например, Get-SmbShare недоступен) честно попадают в Coverage
    как NotApplicableOrNoProvider — а не молча «всё чисто».
  - Правила v4.1.5 (Coverage, ACL, EOL, MS SQL SP, PG OUTDATED,
    SCHED_TASK_CRED_IN_ARGS) сохранены без изменения поведения.

  v4.1.8 — Anonymize regression fixes:
  - -Anonymize: системные профили (LocalService, NetworkService,
    systemprofile) больше не попадают в AnonKnownNames.
  - -Anonymize: имена MS SQL instance (MSSQLSERVER, MSSQL$<Instance>)
    больше не маскируются — evidence SA_IN_USE читается: «default
    (MSSQLSERVER), MSSQL$SQL2016».
  - Add-AnonKnownName: blacklist служебных имён.
  - OS_BUILD_BEHIND: оговорка про Windows 10 22H2/ESU только на Windows 10.

  v4.1.7 — Reliability hotfixes:
  - Scheduled Tasks: чтение действий через PSObject.Properties[].
    65 RuntimeError из v4.1.6 сворачиваются в 1 агрегированную запись.
  - state.json diff: сводка «Что нового / Закрыто» показывает rule_id.
  - OS_PENDING_REBOOT: при uptime > 7 дней — гипотеза «залипший флаг».
  - OS_BUILD_BEHIND: в WhyTech числа QFE-дней и uptime.
  - -Anonymize: встроенные субъекты (NT AUTHORITY\*, NT SERVICE\*,
    BUILTIN\*, S-1-5-*) не хэшируются.
  - SRVINFO_ACL: сноска о SCAN_LIMIT_REACHED.
  - Coverage UX: группировка по статусу через <details>.

  v4.1.5 — Coverage & Reliability candidate:
  - Coverage разделяет ограничения прав, нереализованные проверки,
    неприменимые источники, ограничения источника данных, нераспознанный
    формат, намеренные исключения и неизвестные случаи.
  - Сводка больше не называет все записи Coverage неудавшимися проверками.
  - .dt из известных каталогов Steam исключаются из поиска дампов 1С.
  - Для Windows 10 не используется устаревшая pre-EOL контрольная сборка;
    статус ESU остаётся отдельным неизвестным.
  - Для SQL Server после EOL не создаётся дублирующая находка SP.
  - Отсутствие logcfg.xml обозначается Low/Unreliable.

  v4.1.4 — Reliability & Accuracy candidate:
  - Чтение UBR/DisplayVersion, сравнение с контрольными сборками Microsoft
    на 2026-11-22; QFE больше не единственное доказательство отсутствия
    обновлений.
  - Отдельная оценка Windows 10 22H2: стандартное обслуживание завершено,
    применимость ESU требует ручного подтверждения.
  - SQL Server 2014/2016: проверка минимального уровня Service Pack.
  - Уточнено декодирование текстовых файлов кластера: BOM и UTF-16 LE/BE.
  - Сканирование бэкапов строже: неоднозначные .bak/.sql/.dump без
    признаков БД/резервирования исключаются.
  - CLST_LOG_EMPTY понижен до Medium/Unreliable.
  - Defender не объявляется отключённой защитой при стороннем AV.
  - SQL Server Browser с LocalService распознаётся отдельно.

  v4.1.3 — hotfix: остановка HTTP-просмотрщика, ACL отчётов, запрос TCP-портов.

  v4.1.2 — hotfix: интерполяция даты справочника в PG_OUTDATED.

  v4.1.1 — уточнение code review v4.1.0:
  - srvinfo считается доступным только после успешного чтения; проверяются
    только чувствительные списки кластера.
  - ACL-анализ учитывает SID широких групп.
  - Проверка портов — только процессы 1С.
  - Потоковое сканирование с проверкой лимитов.
  - -NoWrite/-Stdout/-Serve не создают каталоги и состояние.
  - Профили Firewall сверяются с активными сетевыми профилями.

  v4.1.0 — исправления после пилотного code review (см. v4.0.0 ниже):
  - Модель трёх состояний на каждое правило: OK / Finding / Not-Checked.
  - EOL-даты и пороги в отдельной таблице $EOL.
  - -Anonymize хэширует имена компьютера/пользователей и части путей.
  - Каталог отчётов получает ограниченный ACL.
  - Сбор «что не проверено и почему» в state.json.

  v4.0.0 — что изменилось относительно v3.5.0:
  - Format-FileSystemRights — исправлена регулярка отрицательных чисел.
  - RAS больше не путается с ragent.
  - Порты 1С — по имени процесса (ragent/rmngr/rphost/ras).
  - BACKUP_EXPOSED / FILEBASE_EXPOSED проверяют ACL каталога.
  - Регулярка категорий служб не путает "SQL Server Agent" с "Агент 1С".
  - Allowlist вендорных служб (hasplms, VSS, Sentinel).
  - 1C_SVC_ADMIN/1C_SVC_SYSTEM проверяют членство в Administrators.
  - Путь к журналу регистрации: reg_*\<GUID>\1Cv8Log.
  - icacls-рекомендации подставляют реальную учётку службы.

.PARAMETER Mode
  Quick (по умолчанию) | Baseline.
.PARAMETER Authorized
  Опциональный референс на согласие владельца инфраструктуры. Значение не экспортируется. Запуск без референса не подтверждает наличие разрешения.
.PARAMETER OutPath
  Корневой каталог: local (диагностика) и share (минимизированные результаты).
.PARAMETER TechnicalReport
  Дополнительный локальный подробный отчёт для отладки. Не входит в share. Компактный Executive Report сохраняется всегда при файловом выводе.
.PARAMETER Stdout
  HTML в stdout вместо файла.
.PARAMETER Serve
  Устаревший параметр: локальный HTTP-сервер отключён в Safe Export.
.PARAMETER NoWrite
  Только консоль, файл не создаём.
.PARAMETER NoPrompt
  Без интерактивных вопросов.
.PARAMETER SkipDiskScan
  Пропустить полный скан дисков. Целевой Backup Audit остаётся включён.
.PARAMETER BackupRoots
  Явные локальные каталоги для целевого Backup Audit при -SkipDiskScan; заменяют типовые корни.
.PARAMETER BackupStaleDays
  Согласованный порог возраста файлов-кандидатов по LastWriteTimeUtc; 0 (по умолчанию) отключает оценку возраста.
.PARAMETER SkipBackupAudit
  Пропустить новый целевой Backup Audit. Не влияет на прежний полный скан дисков.
.PARAMETER AuditMenu
  Предлагает Quick, Extended, Custom или выход. Полный обход требует подтверждения.
.PARAMETER ScanRoots
  Явные корни для скана.
.PARAMETER MaxDepth
  Глубина скана (по умолчанию 6).
.PARAMETER MaxScanFileSizeMB
  Лимит размера для дампов, МБ (0 = без лимита).
.PARAMETER MaxScanFiles
  Максимум найденных файлов-кандидатов НА ОДИН корень диска (по умолчанию 200).
  Каждый доступный диск получает собственный лимит и отдельный лимит времени.
.PARAMETER DelayMs
  Пауза между секциями, мс (по умолчанию 300).
.PARAMETER Anonymize
  Обезличить известные имена компьютера/пользователей и замаскировать
  типовые значения секретов.
.PARAMETER LessAnonymize
  Не поддерживается в Safe Export; предусмотрено только полное маскирование.
.PARAMETER NoAnonymize
  Не поддерживается в Safe Export.
.PARAMETER Help
  Показать справку.
#>

param(
    [ValidateSet('Quick', 'Baseline')]
    [string]$Mode = 'Quick',
    [string]$Authorized = '',
    [string]$OutPath = '',
    [switch]$Stdout,
    [switch]$Serve,
    [switch]$NoWrite,
    [switch]$NoPrompt,
    [switch]$SkipDiskScan,
    [switch]$SkipBackupAudit,
    [string[]]$BackupRoots = @(),
    [ValidateRange(0,3650)]
    [int]$BackupStaleDays = 0,
    [string]$PgDataPath = '',
    [string[]]$ScanRoots = @(),
    [ValidateRange(0, 64)]
    [int]$MaxDepth = 6,
    [ValidateRange(0, 1048576)]
    [int]$MaxScanFileSizeMB = 0,
    [ValidateRange(1, 100000)]
    [int]$MaxScanFiles = 200,
    [ValidateRange(0, 60000)]
    [int]$DelayMs = 300,
    [switch]$Anonymize,
    [switch]$LessAnonymize,
    [switch]$NoAnonymize,
    [switch]$TechnicalReport,
    [switch]$AuditMenu,
    [ValidateSet('Quick','Extended','Custom')]
    [string]$AuditProfile,
    [switch]$LauncherDefaultQuick,
    [ValidateCount(3,3)][ValidateRange(1,3650)][int[]]$RdpAgeThresholds=@(90,180,365),
    [ValidateCount(3,3)][ValidateRange(1,100)][double[]]$StorageSpaceThresholds=@(80,90,95),
    [ValidateRange(0,100000)][double]$StorageWarningFreeGB=100,
    [ValidateRange(0,100000)][double]$StorageCriticalFreeGB=50,
    [ValidateRange(30,3650)][int]$OsBuildHighDays=180,
    [ValidateRange(7,365)][int]$ReferenceMaxAgeDays=45,
    [switch]$Help
)

$UseAnonymize = (-not $NoAnonymize.IsPresent)
$UseLessAnonymize = ($UseAnonymize -and $LessAnonymize.IsPresent)

$ScriptVersion   = '4.12.0'
$RulesVersion    = '4.12.0'
$EolDataAsOf     = '2026-11-22' # Общий каталог; Server 2022 security baseline проверен 2026-12-21 отдельно.
$DiskScanTimeoutSec = 180
$StateSchemaVersion = 3

if ($Help) { Get-Help $MyInvocation.MyCommand.Path -Detailed; return }
if ($StorageSpaceThresholds[0] -ge $StorageSpaceThresholds[1] -or $StorageSpaceThresholds[1] -ge $StorageSpaceThresholds[2] -or $StorageCriticalFreeGB -gt $StorageWarningFreeGB) { Write-Host 'Invalid storage thresholds'; exit 2 }
if ($RdpAgeThresholds[0] -ge $RdpAgeThresholds[1] -or $RdpAgeThresholds[1] -ge $RdpAgeThresholds[2]) { Write-Host 'Invalid RdpAgeThresholds'; exit 2 }

if ($AuditMenu -and ($NoPrompt -or $AuditProfile -or $SkipDiskScan -or $ScanRoots.Count -gt 0)) {
    Write-Host '[!] AuditMenu требует самостоятельного интерактивного выбора профиля.'
    exit 2
}
if ($AuditMenu) {
    while ($true) {
        Write-Host '1. Quick Audit (по умолчанию, целевой Backup Audit)'
        Write-Host '2. Extended Audit (локальные фиксированные диски)'
        Write-Host '3. Custom Disk Audit (выбранные локальные диски или папки)'
        Write-Host '0. Выход'
        $choice = Read-Host 'Профиль [1]'
        if ($choice -eq '0') { return }
        if ([string]::IsNullOrWhiteSpace($choice) -or $choice -eq '1') {
            $SkipDiskScan = $true
            break
        }
        if ($choice -notin @('2','3')) { continue }
        $selectedRoots = @()
        if ($choice -eq '3') {
            $selectedRoots = @((Read-Host 'Абсолютные пути через точку с запятой (например D:\1C;E:\Backups)') -split ';' |
                ForEach-Object { $_.Trim() } | Where-Object { $_ })
            if ($selectedRoots.Count -eq 0 -or @($selectedRoots | Where-Object { $_ -notmatch '^[A-Za-z]:(?:$|[\\/][^:]*)$' }).Count -gt 0) {
                Write-Warning 'Укажите хотя бы один локальный диск или абсолютный путь.'
                continue
            }
        }
        Write-Warning 'Обход может нагрузить диски и антивирус. Запускайте в согласованное окно.'
        if ((Read-Host 'Начать сканирование? [y/N]') -ine 'y') { continue }
        $SkipDiskScan = $false
        $ScanRoots = $selectedRoots
        break
    }
}

if ($AuditProfile) {
    if (($AuditProfile -ne 'Quick' -and $SkipDiskScan) -or
        ($AuditProfile -eq 'Custom' -and $ScanRoots.Count -eq 0) -or
        ($AuditProfile -ne 'Custom' -and $ScanRoots.Count -gt 0)) {
        Write-Host '[!] Несогласованные параметры профиля и области сканирования.'
        exit 2
    }
    $SkipDiskScan = $AuditProfile -eq 'Quick'
} elseif ($LauncherDefaultQuick -and $ScanRoots.Count -eq 0) {
    $SkipDiskScan = $true
}
$EffectiveProfile = if ($SkipDiskScan) { 'Quick' } elseif ($ScanRoots.Count -gt 0) { 'Custom' } else { 'Extended' }
Write-Host ("[*] Profile={0}; mode={1}; disk_scan_skipped={2}; backup_audit_skipped={3}; depth={4}; max_candidates={5}; max_backup_mb={6}" -f $EffectiveProfile,$Mode,[bool]$SkipDiskScan,[bool]($SkipBackupAudit -or -not $SkipDiskScan),$MaxDepth,$MaxScanFiles,$MaxScanFileSizeMB)

# Free: authorization notice, without an interactive gate.
if ($NoAnonymize -or $LessAnonymize -or $Serve -or ($TechnicalReport -and ($Stdout -or $NoWrite))) {
    Write-Host '[!] Safe Export: недопустимое сочетание параметров. Отключение маскирования и Serve не поддерживаются; TechnicalReport требует файлового вывода.' -ForegroundColor Yellow
    exit 2
}
if ((@($BackupRoots).Count -gt 0 -or $BackupStaleDays -gt 0) -and (-not $SkipDiskScan -or $SkipBackupAudit)) { Write-Host '[!] BackupRoots и BackupStaleDays требуют -SkipDiskScan без -SkipBackupAudit.'; exit 2 }
$script:ConsentDeclared = -not [string]::IsNullOrWhiteSpace($Authorized)
Write-Host '[i] Используйте DeepAudit только на инфраструктуре, для аудита которой есть разрешение владельца. Результаты сохраняются локально.'
$script:ExportId = [guid]::NewGuid().ToString('N')
$script:ExportClock = [Diagnostics.Stopwatch]::StartNew()
$script:Perf = [ordered]@{ db_files=0; db_blocks=0; db_sql_hint_requests=0; db_sql_hint_queries=0; db_sql_hint_failures=0; db_read_ms=0.0; db_sql_hint_ms=0.0; db_parse_and_findings_ms=0.0; web_path_checks=0; web_path_ms=0.0; web_acl_checks=0; web_acl_ms=0.0; section_delay_ms=0.0; init_seconds=0.0; sections_wall_seconds=0.0; aggregation_seconds=0.0; report_build_seconds=0.0; stage_write_seconds=0.0; state_save_seconds=0.0; technical_save_seconds=0.0 }


Set-StrictMode -Version 2.0

try {
    [Console]::OutputEncoding = [Text.Encoding]::UTF8
    $OutputEncoding = [Text.Encoding]::UTF8
} catch {}

$ScriptDir = if ($PSScriptRoot) { $PSScriptRoot }
             elseif ($MyInvocation.MyCommand.Path) { Split-Path -Parent $MyInvocation.MyCommand.Path }
             else { $env:LOCALAPPDATA }

try {
    $freeEvidenceModule=Join-Path $ScriptDir 'DeepAudit1C_FreeEvidence_v1.1.0.ps1'
    if (-not (Test-Path -LiteralPath $freeEvidenceModule -PathType Leaf)) {throw 'Free evidence module missing'}
    . $freeEvidenceModule
} catch {
    Write-Host '[!] Не удалось загрузить модуль Free Evidence. Проверьте комплект и SHA-256.'
    exit 3
}
$script:FreeUac=$null
$script:FreeRdpAccounts=$null
$script:FreeAccountKinds=$null
$script:FreeAv=$null
$script:FreeStorage=$null
$script:FreeStorageLocal=@()
$script:FreeVolumeLocal=@()
$script:FreeProtection=[ordered]@{defender_antivirus=$null;defender_realtime=$null;defender_tamper=$null;signature_age_hours=$null;third_party_registered=$null;sense_service='Unknown';sense_onboarded=$null;ipban_service='Unknown';wef_configured=$null;blank_password_remote_limit=$null;filesystem_audit='Unknown';sacl_checked=0;sacl_with_delete_or_acl_audit=0;sacl_success=0;sacl_failure=0;sacl_unknown=0;sacl_scope_limited=$false}
$script:FreeLogSummary=[ordered]@{scope_status='Unknown';NonEmpty=0;Empty=0;Missing=0;AccessDenied=0;OtherError=0;Limited=0;Excluded=0;Unknown=0}
$script:FreeOsBaseline=$null
$script:FreeCom=$null
$script:FreePgConfig=@()
$script:FreeVersions=@()
$script:FreeSql=$null
$script:FreeAgents=$null
$script:FreeOsReboot=$null
$script:FreeDiskAcl=[ordered]@{backup=$null;filebase=$null}
$script:FreePasswordPolicy=$null
$script:SoftwareInventoryComplete=$false
$ComputerName = $env:COMPUTERNAME
$CurrentUser  = "$($env:USERDOMAIN)\$($env:USERNAME)"
$Timestamp    = Get-Date
$Ts           = $Timestamp.ToString('yyyy-MM-dd_HH-mm-ss')
$HostSafe     = ($ComputerName -replace '[^a-zA-Z0-9._-]', '_')
$IsAdmin      = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
$Utf8NoBom    = New-Object System.Text.UTF8Encoding($false)

function Write-Head([string]$msg)  { Write-Host "[*] $msg" -ForegroundColor Cyan }
function Write-Ok([string]$msg)    { Write-Host "[+] $msg" -ForegroundColor Green }
function Write-Warn2([string]$msg) { Write-Host "[!] $msg" -ForegroundColor Yellow }
function Write-Err([string]$msg)   { Write-Host "[-] $msg" -ForegroundColor Red }

# ---------- Анонимизация ----------
$script:AnonMap = @{}
$script:AnonKnownNames = @{}
$script:AnonSalt = New-Object byte[] 16
try { [System.Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($script:AnonSalt) } catch {}
function Add-AnonKnownName([string]$name) {
    if ([string]::IsNullOrWhiteSpace($name)) { return }
    $n = $name.Trim()
    # FIX v4.1.8: не добавляем системные имена — их маскирование ломает
    # читаемость AccountStatus / MS SQL instance.
    if ($n -in @('systemprofile','LocalService','NetworkService','LocalSystem',
                 'MSSQLSERVER','SQLSERVERAGENT','SQLBrowser','SQLWriter',
                 'DefaultAccount','WDAGUtilityAccount','Guest','Administrator')) { return }
    if ($n -match '^(?i)MSSQL\$') { return }
    $script:AnonKnownNames[$n] = $true
}
function Protect-Name([string]$s) {
    if (-not $UseAnonymize -or [string]::IsNullOrWhiteSpace($s)) { return $s }
    # FIX v4.1.7: встроенные субъекты не PII — оставляем как есть.
    if ($s -match '^(?i)(NT AUTHORITY|NT SERVICE|BUILTIN|IIS APPPOOL)\\[A-Za-z0-9 _$.$-]+$') { return $s }
    if ($s -match '^S-1-[0-9-]+$') { return $s }
    if ($script:AnonMap.ContainsKey($s)) { return $script:AnonMap[$s] }
    $sha = [System.Security.Cryptography.SHA256]::Create()
    $inputBytes = [System.Text.Encoding]::UTF8.GetBytes(([Convert]::ToBase64String($script:AnonSalt)) + '|' + $s.ToLowerInvariant())
    $bytes = $sha.ComputeHash($inputBytes)
    $hex = -join ($bytes[0..4] | ForEach-Object { $_.ToString('x2') })
    $label = "anon_$hex"
    $script:AnonMap[$s] = $label
    return $label
}
function Protect-Path([string]$path) {
    if (-not $UseAnonymize -or [string]::IsNullOrWhiteSpace($path)) { return $path }
    $p = $path
    # v4.2.0: -LessAnonymize — маскируем только известные имена (хост, профили,
    # учётки), но НЕ трогаем каждый сегмент пути. Для внутреннего использования.
    foreach ($name in @($script:AnonKnownNames.Keys | Sort-Object Length -Descending)) {
        if ($name.Length -lt 2) { continue }
        $pattern = '(?i)(?<![A-Za-z0-9._-])' + [regex]::Escape($name) + '(?![A-Za-z0-9._-])'
        $p = [regex]::Replace($p, $pattern, { param($m) Protect-Name $m.Value })
    }
    if ($ComputerName) { $p = [regex]::Replace($p, [regex]::Escape($ComputerName), { param($m) Protect-Name $m.Value }, [System.Text.RegularExpressions.RegexOptions]::IgnoreCase) }
    if ($UseLessAnonymize) { return $p }

    $p = [regex]::Replace($p, '(?<=\\)([^\\/\r\n]+)', {
        param($m)
        $segment = [string]$m.Value
        if ($segment -match '^anon_[0-9a-f]{10}$') { return $segment }
        $extension = ''
        $lastDot = $segment.LastIndexOf('.')
        if ($lastDot -gt 0 -and $lastDot -lt ($segment.Length - 1)) {
            $candidateExtension = $segment.Substring($lastDot)
            if ($candidateExtension -match '^\.[A-Za-z0-9]{1,12}$') {
                $extension = $candidateExtension
            }
        }
        $stem = if ($extension) { $segment.Substring(0, $segment.Length - $extension.Length) } else { $segment }
        if (-not [string]::IsNullOrWhiteSpace($stem)) {
            return ((Protect-Name $stem) + $extension)
        }
        return $segment
    })
    return $p
}

if ($UseAnonymize) {
    Add-AnonKnownName $env:USERNAME
    # FIX v4.1.8: пропускаем системные/специальные профили.
    try {
        Get-CimInstance Win32_UserProfile -ErrorAction Stop | Where-Object { -not $_.Special } | ForEach-Object {
            if ($_.LocalPath) { Add-AnonKnownName (Split-Path -Leaf $_.LocalPath) }
        }
    } catch {}
    try {
        Get-LocalUser -ErrorAction Stop | Where-Object {
            $_.Enabled -and $_.Name -notin @('DefaultAccount','WDAGUtilityAccount','Guest','Administrator')
        } | ForEach-Object { Add-AnonKnownName $_.Name }
    } catch {}
    if ($CurrentUser -match '\\') { Add-AnonKnownName (($CurrentUser -split '\\')[-1]) }
}
function Protect-Evidence([string]$s) {
    if ([string]::IsNullOrWhiteSpace($s)) { return $s }
    $out = $s
    if ($UseAnonymize) {
        $out = Protect-Path $out
        if ($CurrentUser) { $out = $out -replace [regex]::Escape($CurrentUser), (Protect-Name $CurrentUser) }
    }
    $out = [regex]::Replace($out, '(?i)\b(DBPwd|PGPASSWORD|password|passwd|pwd|token|secret)\s*=\s*("[^"]*"|[^;,\s]+)', { param($m) $m.Groups[1].Value + '=<REDACTED>' })
    return $out
}
function HtmlEncode([string]$s) {
    if ($null -eq $s) { return '' }
    $safe = Protect-Evidence $s
    return ($safe -replace '&', '&amp;' -replace '<', '&lt;' -replace '>', '&gt;' -replace '"', '&quot;' -replace "'", '&#39;')
}
function Get-IdentitySid($identityReference) {
    try { return $identityReference.Translate([System.Security.Principal.SecurityIdentifier]).Value }
    catch { return [string]$identityReference.Value }
}

$script:BroadAccessSids = @('S-1-5-32-545', 'S-1-1-0', 'S-1-5-11', 'S-1-5-7')
$script:BroadReadWriteMask = [int64](1 -bor 2 -bor 4 -bor 64 -bor 65536 -bor 262144 -bor 524288)
function Test-BroadAllowAcl($acl) {
    $signals=Get-FreeBroadAclSignals $acl $false
    return ($signals.read_or_list -or $signals.write_file -or $signals.delete -or $signals.change_acl_or_owner)
}
function Test-AccountInLocalAdmins([string]$AccountName) {
    if ([string]::IsNullOrWhiteSpace($AccountName)) { return $false }
    $normalized = $AccountName.Trim()
    if ($normalized.StartsWith('.\', [System.StringComparison]::Ordinal)) { $normalized = "$env:COMPUTERNAME\$($normalized.Substring(2))" }
    try {
        $nt = New-Object System.Security.Principal.NTAccount -ArgumentList $normalized
        $sid = $nt.Translate([System.Security.Principal.SecurityIdentifier]).Value
        return (@($script:localAdminMemberSids) -contains $sid)
    } catch { return $false }
}

function Get-LocalSqlInstanceNames {
    $result = @()
    try {
        $svcs = @(Get-CimInstance Win32_Service -ErrorAction Stop | Where-Object {
            $_.State -eq 'Running' -and ($_.Name -eq 'MSSQLSERVER' -or $_.Name -match '^MSSQL\$')
        })
        foreach ($s in $svcs) {
            if ($s.Name -eq 'MSSQLSERVER') { $result += 'default (MSSQLSERVER)' }
            else { $result += "MSSQL`$$($s.Name -replace '^MSSQL\$', '')" }
        }
    } catch { throw }
    return @($result | Sort-Object)
}

function Format-FileSystemRights($rights) {
    if ($null -eq $rights) { return '' }
    try {
        $raw = [int64]$rights
        try {
            $s = ([System.Security.AccessControl.FileSystemRights]$raw).ToString()
            if ($s -notmatch '^-?\d+$') { return $s }
        } catch {}
        $u = [uint32]($raw -band 0xFFFFFFFFL)
        $bits = @(
            @{ V = [int64]2147483648; N = 'GenericRead' }
            @{ V = [int64]1073741824; N = 'GenericWrite' }
            @{ V = [int64]536870912;  N = 'GenericExecute' }
            @{ V = [int64]268435456;  N = 'GenericAll' }
            @{ V = [int64]2032127;    N = 'FullControl' }
            @{ V = [int64]197055;     N = 'Modify' }
            @{ V = [int64]131241;     N = 'ReadAndExecute' }
            @{ V = [int64]1179785;    N = 'Read, Synchronize' }
            @{ V = [int64]1048576;    N = 'Synchronize' }
        )
        $parts = [System.Collections.Generic.List[string]]::new()
        foreach ($b in $bits) {
            if ($b.V -ne 0 -and (([int64]$u -band $b.V) -eq $b.V)) {
                $parts.Add($b.N) | Out-Null
                $u = [uint32]([int64]$u - $b.V)
            }
        }
        if ($u -ne 0) { $parts.Add(("0x{0:X8}" -f $u)) | Out-Null }
        if ($parts.Count -eq 0) { return '0x00000000' }
        return ($parts -join ', ')
    } catch { return "$rights" }
}

function Test-WritableDir([string]$dir) {
    if ([string]::IsNullOrWhiteSpace($dir)) { return $false }
    try {
        if (-not (Test-Path -LiteralPath $dir -PathType Container)) { return $false }
        $probe = Join-Path $dir ('.da_probe_' + [guid]::NewGuid().ToString('N').Substring(0, 8))
        [System.IO.File]::WriteAllText($probe, 'x', $Utf8NoBom)
        if (-not (Test-Path -LiteralPath $probe)) { return $false }
        Remove-Item -LiteralPath $probe -Force -ErrorAction Stop
        return $true
    } catch { return $false }
}

# Resolve from the drive down so a junction is rejected before touching its children.
function Get-DeepAuditLocalScanPath([string]$Path) {
    if ($Path -notmatch '^[A-Za-z]:[\\/][^:]*$') { return }
    try {
        $full = [IO.Path]::GetFullPath($Path)
        $driveRoot = [IO.Path]::GetPathRoot($full)
        if ([IO.DriveInfo]::new($driveRoot).DriveType -ne [IO.DriveType]::Fixed) { return }
        $current = $driveRoot
        $item = Get-Item -LiteralPath $current -Force -ErrorAction Stop
        foreach ($segment in ($full.Substring($driveRoot.Length) -split '\\' | Where-Object { $_ })) {
            if (-not $item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) { return }
            $current = Join-Path $current $segment
            $item = Get-Item -LiteralPath $current -Force -ErrorAction Stop
        }
        if (-not ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) { return $item }
    } catch { return }
}

function Get-DeepAuditScanCandidate {
    param(
        [Parameter(Mandatory)][string]$Root,
        [int]$MaxDepth,
        [int]$MaxFiles,
        [datetime]$StartTime,
        [int]$TimeoutSeconds,
        [string[]]$BackupExtensions,
        [string[]]$FileBaseExtensions,
        [int64]$MaxBackupBytes,
        [string[]]$ExcludeParts
    )
    $stack = New-Object System.Collections.Stack
    $stack.Push([PSCustomObject]@{ Path = $Root; Depth = 0 })
    $yielded = 0
    while ($stack.Count -gt 0) {
        if (((Get-Date) - $StartTime).TotalSeconds -ge $TimeoutSeconds) {
            $script:scanRootTimeLimitHit = $true; return
        }
        $node = $stack.Pop()
        if (-not (Get-DeepAuditLocalScanPath $node.Path)) { $script:scanAccessErrors++; continue }
        try {
            foreach ($entryPath in [System.IO.Directory]::EnumerateFileSystemEntries($node.Path)) {
                if (((Get-Date) - $StartTime).TotalSeconds -ge $TimeoutSeconds) {
                    $script:scanRootTimeLimitHit = $true; return
                }
                $item = Get-Item -LiteralPath $entryPath -Force -ErrorAction SilentlyContinue
                if ($null -eq $item) {
                    $script:scanAccessErrors++
                    continue
                }
                if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) { $script:scanRootExcluded++; continue }
                if ($item.PSIsContainer) {
                    if ($node.Depth -lt $MaxDepth) {
                        $dirExcluded = $false
                        $dirPathForExclude = $item.FullName
                        if (-not $dirPathForExclude.EndsWith('\', [System.StringComparison]::Ordinal)) { $dirPathForExclude += '\' }
                        foreach ($part in $ExcludeParts) {
                            if ($dirPathForExclude.IndexOf($part, [System.StringComparison]::OrdinalIgnoreCase) -ge 0) { $dirExcluded = $true; break }
                        }
                        if (-not $dirExcluded) {
                            $stack.Push([PSCustomObject]@{ Path = $item.FullName; Depth = $node.Depth + 1 })
                        } else { $script:scanRootExcluded++ }
                    } else { $script:scanRootDepthHit=$true }
                    continue
                }
                $ext = $item.Extension.ToLowerInvariant()
                if (-not ($BackupExtensions -contains $ext -or $FileBaseExtensions -contains $ext)) { continue }
                if ($BackupExtensions -contains $ext) {
                    $fullNameLower = $item.FullName.ToLowerInvariant()
                    if ($ext -eq '.dt' -and $fullNameLower -match '[\\/]steam[\\/]steamapps[\\/]common[\\/]') { continue }
                    $baseName = [System.IO.Path]::GetFileNameWithoutExtension($item.Name)
                    $previousExtension = [System.IO.Path]::GetExtension($baseName).ToLowerInvariant()
                    $ambiguousSuffixes = @('.log', '.conf', '.config', '.xml', '.ini', '.json', '.yaml', '.yml', '.txt', '.ps1', '.cmd', '.bat', '.properties', '.md', '.csv')
                    $hasDatabaseContext = ($fullNameLower -match '(?i)(^|[\\/])(backup|backups|db|database|dump|sql|1c|1с|1cv8|bases|базы|резерв|выгрузка|выгрузки)([\\/_. -]|$)')
                    $hasDatabaseName = ($item.Name -match '(?i)(^|[._ -])(1cv8|1c|db|database|sql|dump|backup)([._ -]|$)')
                    if ($ext -in @('.bak', '.sql', '.dump', '.backup')) {
                        if ($previousExtension -in $ambiguousSuffixes) { continue }
                        if (-not ($hasDatabaseContext -or $hasDatabaseName)) { continue }
                    }
                }
                if (($BackupExtensions -contains $ext) -and ($item.Length -gt $MaxBackupBytes)) { continue }
                $excluded = $false
                foreach ($part in $ExcludeParts) {
                    if ($item.FullName.IndexOf($part, [System.StringComparison]::OrdinalIgnoreCase) -ge 0) { $excluded = $true; break }
                }
                if ($excluded) { continue }
                # Проверяем лимит ДО выдачи следующего кандидата: если найдено ровно
                # MaxFiles и больше совпадений нет, скан не должен считаться усечённым.
                if ($yielded -ge $MaxFiles) { $script:scanRootLimitHit = $true; return }
                Write-Output $item
                $yielded++
            }
        } catch { $script:scanAccessErrors++ }
    }
}

function Protect-ReportsDir([string]$dir) {
    try {
        $currentSid = [System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value
        if ([string]::IsNullOrWhiteSpace($currentSid)) { return }
        $currentAce = "*${currentSid}:(OI)(CI)M"
        & icacls.exe $dir /inheritance:r /grant:r '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-18:(OI)(CI)F' $currentAce *>$null
    } catch {}
}
function Repair-ReportsDirAccess([string]$dir) {
    try {
        $currentSid = [System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value
        if ([string]::IsNullOrWhiteSpace($currentSid)) { return $false }
        $acl = Get-Acl -LiteralPath $dir -ErrorAction Stop
        $ownerSid = $acl.GetOwner([System.Security.Principal.SecurityIdentifier]).Value
        if ($ownerSid -ne $currentSid) { return $false }
        $currentAce = "*${currentSid}:(OI)(CI)M"
        & icacls.exe $dir /grant $currentAce *>$null
        return ($LASTEXITCODE -eq 0)
    } catch { return $false }
}

function Read-TextAuto([string]$path) {
    try {
        $bytes = [System.IO.File]::ReadAllBytes($path)
        if ($bytes.Length -ge 2) {
            if ($bytes[0] -eq 0xFF -and $bytes[1] -eq 0xFE) {
                return @{ Text = [Text.Encoding]::Unicode.GetString($bytes, 2, $bytes.Length - 2); Encoding = 'UTF-16LE' }
            }
            if ($bytes[0] -eq 0xFE -and $bytes[1] -eq 0xFF) {
                return @{ Text = [Text.Encoding]::BigEndianUnicode.GetString($bytes, 2, $bytes.Length - 2); Encoding = 'UTF-16BE' }
            }
        }
        if ($bytes.Length -ge 3 -and $bytes[0] -eq 0xEF -and $bytes[1] -eq 0xBB -and $bytes[2] -eq 0xBF) {
            return @{ Text = [Text.Encoding]::UTF8.GetString($bytes, 3, $bytes.Length - 3); Encoding = 'UTF-8-BOM' }
        }
        if ($bytes.Length -ge 8) {
            $evenNull = 0; $oddNull = 0; $pairs = [int][math]::Floor($bytes.Length / 2)
            for ($i = 0; $i -lt ($pairs * 2); $i += 2) {
                if ($bytes[$i] -eq 0) { $evenNull++ }
                if ($bytes[$i + 1] -eq 0) { $oddNull++ }
            }
            if ($oddNull -ge [math]::Max(2, [int]($pairs * 0.20)) -and $evenNull -lt [int]($pairs * 0.05)) {
                return @{ Text = [Text.Encoding]::Unicode.GetString($bytes); Encoding = 'UTF-16LE (heuristic)' }
            }
            if ($evenNull -ge [math]::Max(2, [int]($pairs * 0.20)) -and $oddNull -lt [int]($pairs * 0.05)) {
                return @{ Text = [Text.Encoding]::BigEndianUnicode.GetString($bytes); Encoding = 'UTF-16BE (heuristic)' }
            }
        }
        $strictUtf8 = New-Object System.Text.UTF8Encoding($false, $true)
        try { return @{ Text = $strictUtf8.GetString($bytes); Encoding = 'UTF-8' } }
        catch {
            $enc = [Text.Encoding]::GetEncoding(1251)
            return @{ Text = $enc.GetString($bytes); Encoding = 'CP1251' }
        }
    } catch { return @{ Text = ''; Encoding = 'error' } }
}

function Parse-ClusterFile([string]$path, $ReadResult = $null) {
    $result = [PSCustomObject]@{ ClusterGuid = ''; ClusterName = ''; Port = ''; Host = '' }
    if (-not (Test-Path -LiteralPath $path -ErrorAction SilentlyContinue)) { return $result }
    $read = if ($null -ne $ReadResult) { $ReadResult } else { Read-TextAuto $path }
    $txt = $read.Text
    if (-not $txt) { return $result }
    $txt = $txt -replace "^\uFEFF", ''
    $m = [regex]::Match($txt, '\{([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}),\s*"([^"]*)",\s*(\d+),\s*"([^"]*)"')
    if ($m.Success) {
        $result.ClusterGuid = $m.Groups[1].Value
        $result.ClusterName = $m.Groups[2].Value
        $result.Port        = $m.Groups[3].Value
        $result.Host        = $m.Groups[4].Value
    }
    return $result
}

function Get-ClusterFileInfo([string]$name, [double]$sizeKB, [bool]$exists) {
    $purpose = ''; $status = ''; $meaning = ''; $rec = ''
    switch ($name) {
        '1CV8Clst.lst' {
            $purpose = 'Основной список информационных баз кластера'
            if (-not $exists) { $status = '❌ отсутствует'; $meaning = 'Кластер не инициализирован или файл удалён.'; $rec = 'Проверить службу ragent, права учётной записи агента.' }
            elseif ($sizeKB -lt 0.5) { $status = '⚠ подозрительно мал'; $meaning = "Размер $sizeKB КБ — кластер без баз или файл повреждён."; $rec = 'Проверить кластер через консоль администрирования.' }
            elseif ($sizeKB -gt 200) { $status = 'ℹ большой'; $meaning = "Размер $sizeKB КБ — много баз."; $rec = 'Норма.' }
            else { $status = '✅ норма'; $meaning = "Размер $sizeKB КБ — активный кластер."; $rec = 'Оставить как есть.' }
        }
        '1CV8Clsto.lst' {
            $purpose = 'Резервный список кластера (failover)'
            if ($exists) { $status = '✅ есть'; $meaning = 'Резервный список есть.'; $rec = 'Оставить.' }
            else { $status = '⚠ отсутствует'; $meaning = 'Нет резервной копии конфигурации кластера.'; $rec = 'Включить резервирование srvinfo.' }
        }
        'logcfg.xml' {
            $purpose = 'Настройка технологического журнала 1С'
            if ($exists) { $status = '✅ есть'; $meaning = "Настроен ($sizeKB КБ)."; $rec = 'Проверить, какие события реально логируются.' }
            else { $status = '❌ отсутствует'; $meaning = 'Техжурнал не настроен.'; $rec = 'Создать logcfg.xml с EXCP/ADMIN/CALL/SDBL.' }
        }
        'rescntsrv.lst' {
            $purpose = 'Кэш счётчиков сервера 1С'
            if ($exists) { $status = '✅ норма'; $meaning = "Размер $sizeKB КБ — кэш."; $rec = 'Не требует действий.' }
            else { $status = 'ℹ отсутствует'; $meaning = 'Норма — пересоздаётся.'; $rec = 'Не требует действий.' }
        }
        '1cv8wsrv.lst' {
            $purpose = 'Список веб-сервисов 1С'
            if ($exists) { $status = '✅ есть'; $meaning = "Веб-сервисы ($sizeKB КБ)."; $rec = 'Если не нужны — удалить публикацию.' }
            else { $status = 'ℹ отсутствует'; $meaning = 'Веб-сервисы не опубликованы.'; $rec = 'Не требует действий.' }
        }
        default {
            $purpose = "Файл $name"
            $status  = if ($exists) { '✅ есть' } else { 'ℹ отсутствует' }
            $meaning = 'Справочно.'; $rec = 'См. документацию 1С.'
        }
    }
    return [PSCustomObject]@{ File = $name; Purpose = $purpose; Status = $status; Meaning = $meaning; Recommendation = $rec; Exists = $exists; SizeKB = $sizeKB }
}

$KnownPortPurpose = @{
    1540 = @{ Purpose = '1С 8.3: агент сервера (ragent)';                 Risk = 'High';   Rec = 'Открывать только с серверов приложений и админ-станций.' }
    1541 = @{ Purpose = '1С 8.3: менеджер кластера (rmngr)';              Risk = 'Medium'; Rec = 'Только между процессами кластера.' }
    1542 = @{ Purpose = '1С 8.3: хранилище конфигурации';                 Risk = 'High';   Rec = 'Только разработчикам/админ-станциям.' }
    1545 = @{ Purpose = '1С 8.3: RAS (админ-сервер), порт по умолчанию';  Risk = 'High'; Rec = 'Только с доверенных админ-станций, никогда не публично.' }
    1560 = @{ Purpose = '1С 8.3: рабочий процесс (rphost), начало диапазона'; Risk = 'High'; Rec = 'Только с серверов приложений.' }
    2540 = @{ Purpose = '1С 8.5: агент сервера (ragent)';                 Risk = 'High';   Rec = 'Открывать только с серверов приложений и админ-станций.' }
    2541 = @{ Purpose = '1С 8.5: менеджер кластера (rmngr)';              Risk = 'Medium'; Rec = 'Только между процессами кластера.' }
    2545 = @{ Purpose = '1С 8.5: RAS (админ-сервер), порт по умолчанию';  Risk = 'Critical'; Rec = 'Только с доверенных админ-станций, никогда не публично.' }
    2560 = @{ Purpose = '1С 8.5: рабочий процесс (rphost), начало диапазона'; Risk = 'High'; Rec = 'Только с серверов приложений.' }
}
function Get-PortPurposeByProcess([int]$port, [string]$proc) {
    switch -Regex ($proc) {
        '^ras$'     { return @{ Purpose = "RAS — административный сервер 1С (порт $port)"; Risk = 'High'; Rec = 'Ограничить доступ доверенными административными станциями; не публиковать в недоверенные сети.' } }
        '^ragent$'  { return @{ Purpose = "Агент сервера 1С (ragent), порт $port"; Risk = 'High'; Rec = 'Разрешать доступ только необходимым узлам кластера и административным станциям.' } }
        '^rmngr$'   { return @{ Purpose = "Менеджер кластера 1С (rmngr), порт $port"; Risk = 'Medium'; Rec = 'Разрешать доступ только необходимым узлам кластера.' } }
        '^rphost$'  { return @{ Purpose = "Рабочий процесс 1С (rphost), порт $port"; Risk = 'High'; Rec = 'Разрешать доступ только необходимым узлам приложений.' } }
        default {
            if ($KnownPortPurpose.ContainsKey($port)) { return $KnownPortPurpose[$port] }
            return @{ Purpose = "Неидентифицированный процесс (порт $port)"; Risk = 'Info'; Rec = 'Проверить процесс и назначение порта вручную.' }
        }
    }
}

$VendorSystemAllowlist = 'hasplms|sentinel.*ldk|sqlwriter|vss|licserver.*sentinel'

function Resolve-PgDataDirs {
    $result = @()
    $seen = @{}
    if ($PgDataPath -and (Test-Path -LiteralPath $PgDataPath)) {
        try {
            $p = (Resolve-Path -LiteralPath $PgDataPath).Path
            if (-not $seen.ContainsKey($p.ToLower())) { $seen[$p.ToLower()] = $true; $result += [PSCustomObject]@{ Dir = $p; Source = 'параметр -PgDataPath' } }
        } catch {}
    }
    try {
        $pgSvcs = @(Get-CimInstance Win32_Service -ErrorAction SilentlyContinue | Where-Object { $_.Name -match '^(pgsql|postgres)' -or $_.DisplayName -match 'PostgreSQL' })
        foreach ($s in $pgSvcs) {
            $pn = $s.PathName
            if (-not $pn) { continue }
            $m = [regex]::Match($pn, '-D\s+["'']?([^"''\s]+)["'']?')
            if ($m.Success) {
                $dir = $m.Groups[1].Value
                if (Test-Path -LiteralPath $dir) {
                    try {
                        $p = (Resolve-Path -LiteralPath $dir).Path
                        if (-not $seen.ContainsKey($p.ToLower())) { $seen[$p.ToLower()] = $true; $result += [PSCustomObject]@{ Dir = $p; Source = "PathName службы $($s.Name)" } }
                    } catch {}
                }
            }
        }
    } catch {}
    foreach ($regRoot in @('HKLM:\SOFTWARE\PostgreSQL\Installations', 'HKLM:\SOFTWARE\WOW6432Node\PostgreSQL\Installations')) {
        if (-not (Test-Path $regRoot)) { continue }
        try {
            Get-ChildItem -Path $regRoot -ErrorAction SilentlyContinue | ForEach-Object {
                try {
                    $props = Get-ItemProperty -Path $_.PSPath -ErrorAction SilentlyContinue
                    if ($props -and $props.PSObject.Properties['Data Directory'] -and $props.'Data Directory') {
                        $dir = $props.'Data Directory'
                        if (Test-Path -LiteralPath $dir) {
                            $p = (Resolve-Path -LiteralPath $dir).Path
                            if (-not $seen.ContainsKey($p.ToLower())) { $seen[$p.ToLower()] = $true; $result += [PSCustomObject]@{ Dir = $p; Source = "реестр $($_.PSChildName)" } }
                        }
                    }
                } catch {}
            }
        } catch {}
    }
    if ($env:PGDATA -and (Test-Path -LiteralPath $env:PGDATA)) {
        try {
            $p = (Resolve-Path -LiteralPath $env:PGDATA).Path
            if (-not $seen.ContainsKey($p.ToLower())) { $seen[$p.ToLower()] = $true; $result += [PSCustomObject]@{ Dir = $p; Source = 'env PGDATA' } }
        } catch {}
    }
    $defaults = @(
        'C:\Program Files\1cv8\pgsql','C:\Program Files\PostgreSQL','D:\Program Files\1cv8\pgsql',
        'D:\Program Files\PostgreSQL','C:\Program Files\1C\pgsql','D:\Program Files\1C\pgsql',
        'E:\Program Files\1cv8\pgsql','E:\Program Files\PostgreSQL','D:\1cv8\pgsql','D:\1C\pgsql','E:\1cv8\pgsql'
    )
    foreach ($d in $defaults) {
        if (-not (Test-Path -LiteralPath $d)) { continue }
        try {
            Get-ChildItem -LiteralPath $d -Directory -Recurse -Depth 3 -ErrorAction SilentlyContinue |
                Where-Object { $_.Name -eq 'data' } | ForEach-Object {
                    $hba = Join-Path $_.FullName 'pg_hba.conf'
                    if (Test-Path -LiteralPath $hba) {
                        $p = $_.FullName
                        if (-not $seen.ContainsKey($p.ToLower())) { $seen[$p.ToLower()] = $true; $result += [PSCustomObject]@{ Dir = $p; Source = "стандартный путь $d" } }
                    }
                }
        } catch {}
    }
    return $result
}

function Test-IsOneCService($service) {
    if ($null -eq $service) { return $false }
    $name = [string]$service.Name
    $displayName = [string]$service.DisplayName
    return (
        $name -match '^(1C|1С|srv1cv|ras1cv|crserver|LicServer82$)' -or
        $displayName -match '1C:Enterprise|1C-Paypc|1С:Предприятие|1С-Рарус|1С.*лиценз|Менеджер лицензий 1С|Сервер.*1С|1C.*(?:Configuration Repository|License Manager)'
    )
}

function Get-ServiceSecurityInfo([string]$name, [string]$displayName, [string]$startName, [bool]$isLocalAdmin) {
    $n = "$name $displayName".ToLower()
    $category = switch -Regex ($n) {
        'configuration repository'                              { 'Config Repository 1C' }
        '1c.*remote administration|remote administration.*1c'   { 'RAS 1C' }
        '1c.*server agent|агент сервера 1с'                      { 'Server Agent 1C' }
        'postgres'                                                { 'PostgreSQL' }
        $VendorSystemAllowlist                                    { 'Vendor System Service' }
        'sentinel|hasp|licens|licser|рарус|лицензир'              { 'License Server' }
        'sql server browser|sqlbrowser|обозреватель sql server'   { 'SQL Server Browser' }
        'sql server agent'                                        { 'SQL Server Agent' }
        default                                                   { 'Прочее' }
    }
    $acct = if ($startName) { $startName } else { '' }
    $acctLower = $acct.ToLower()
    $accountStatus = '✅ выделенная'; $risk = 'Low'
    $isAdminAcct = $false
    if ($acctLower -match 'administrator$|^\.\\administrator$|^administrator$') { $isAdminAcct = $true }
    if ($isLocalAdmin) { $isAdminAcct = $true }
    if ($isAdminAcct) { $accountStatus = '❌ администратор/член Administrators'; $risk = 'Critical' }
    elseif ($category -eq 'Vendor System Service') { $accountStatus = 'ℹ LocalSystem (норма для этого вендора)'; $risk = 'Info' }
    elseif ($acctLower -match 'nt authority\\system|localsystem|^system$') { $accountStatus = '⚠ LocalSystem (SYSTEM)'; $risk = 'High' }
    elseif ($category -eq 'SQL Server Browser' -and $acctLower -match 'nt authority\\localservice') { $accountStatus = 'ℹ LocalService (обычная учётная запись SQL Browser)'; $risk = 'Info' }
    elseif ($acctLower -match 'nt authority\\networkservice') {
        if ($category -eq 'PostgreSQL') {
            $accountStatus = 'ℹ NETWORKSERVICE (может быть штатным для этой сборки PostgreSQL)'
            $risk = 'Info'
        } else {
            $accountStatus = '🟡 NETWORKSERVICE'
            $risk = 'Medium'
        }
    } elseif ($acctLower -match 'nt authority\\localservice') { $accountStatus = '🟡 LocalService'; $risk = 'Medium' }
    elseif (-not $acct) { $accountStatus = '❓ неизвестно'; $risk = 'Medium' }
    $recommendation = switch ($category) {
        'Server Agent 1C'        { if ($risk -in @('Low', 'Info')) { 'Оставить как есть — правильная практика.' } else { 'Создать выделенную учётную запись без прав администратора и перевести службу на неё.' } }
        'RAS 1C'                 { if ($risk -in @('Low', 'Info')) { 'Оставить как есть — отдельная учётка для RAS.' } else { 'Создать выделенную учётную запись для RAS.' } }
        'Config Repository 1C'   { 'Перевести на выделенную учётку без прав администратора. Хранилище конфигураций — потенциальная цель для RCE.' }
        'PostgreSQL'              {
            if ($risk -eq 'Info' -and $acctLower -match 'nt authority\\networkservice') {
                'NETWORKSERVICE может быть штатным для конкретной сборки PostgreSQL. Не менять учётную запись без проверки документации поставщика, ACL каталогов данных и фактических привилегий.'
            } elseif ($risk -in @('Low', 'Info')) {
                'Оставить как есть; периодически проверять минимальность прав учётной записи и ACL каталогов данных.'
            } elseif ($risk -eq 'Medium') {
                'Проверить необходимость и объём прав учётной записи; не менять её без проверки требований конкретной сборки PostgreSQL.'
            } else {
                'Проверить возможность выделенной учётной записи без административных прав с учётом требований конкретной сборки PostgreSQL.'
            }
        }
        'License Server'         { if ($risk -in @('Low', 'Info')) { 'Оставить как есть.' } else { 'Перевести на выделенную учётку без прав администратора (сервисы лицензирования — сетевая поверхность).' } }
        'Vendor System Service'  { 'Оставить как есть — LocalSystem здесь предусмотрен вендором.' }
        'SQL Server Browser'     { 'LocalService — штатная низкопривилегированная учётная запись SQL Server Browser. Проверить, нужна ли служба; при работе ограничить UDP 1434 сетевыми правилами.' }
        'SQL Server Agent'       { 'Штатная служба MS SQL — не 1С. Проверяйте по стандартам SQL Server, не по правилам этого скрипта.' }
        default                  { if ($risk -in @('Low', 'Info')) { 'Оставить как есть.' } else { 'Проверить, нужны ли права SYSTEM/Administrator; если нет — перевести на выделенную учётку.' } }
    }
    return [PSCustomObject]@{ Category = $category; AccountStatus = $accountStatus; Risk = $risk; Recommendation = $recommendation }
}

# ---------- Таблица EOL / версий (rules 4.2.0, данные на $EolDataAsOf) ----------
$EOL = @{
    OS = @(
        @{ MajorMinor = '6.0'; Name = 'Windows Server 2008';     EolDate = '2020-01-14' }
        @{ MajorMinor = '6.1'; Name = 'Windows Server 2008 R2';  EolDate = '2020-01-14' }
        @{ MajorMinor = '6.2'; Name = 'Windows Server 2012';     EolDate = '2023-10-10' }
        @{ MajorMinor = '6.3'; Name = 'Windows Server 2012 R2';  EolDate = '2023-10-10' }
        @{ ProductPattern = 'Windows Server 2016'; Name = 'Windows Server 2016'; EolDate = '2027-01-12' }
        @{ ProductPattern = 'Windows Server 2019'; Name = 'Windows Server 2019'; EolDate = '2029-01-09' }
        @{ ProductPattern = 'Windows Server 2022'; Name = 'Windows Server 2022'; EolDate = '2031-10-14' }
        @{ ProductPattern = 'Windows Server 2025'; Name = 'Windows Server 2025'; EolDate = '2034-11-14' }
        @{ ProductPattern = 'Windows 10'; Name = 'Windows 10 22H2 (обычный канал)'; EolDate = '2025-10-14' }
    )
    OsLatestBuilds = @{
        '14393' = @{ Version = '14393.9688'; AsOf = '2026-11-10'; Product = 'Windows Server 2016 / Windows 10 LTSB 2016' }
        '17763' = @{ Version = '17763.9488'; AsOf = '2026-11-13'; Product = 'Windows Server 2019 / Windows 10 LTSC 2019' }
        '19045' = @{ Version = '19045.6456'; AsOf = '2025-10-14'; Product = 'Windows 10 22H2 (последняя до EOL; ESU отдельно)' }
        '20348' = @{ Version = '20348.6016'; AsOf = '2026-12-08'; Product = 'Windows Server 2022'; KB='KB5133464'; OOB='20348.6019'; OOBKB='KB5143584' }
        '26100' = @{ Version = '26100.33828'; AsOf = '2026-11-13'; Product = 'Windows Server 2025 / Windows 11 24H2' }
    }
    PgPre10Eol = @{
        '9.0' = @{ EolDate = '2015-10-08' }; '9.1' = @{ EolDate = '2016-10-27' }; '9.2' = @{ EolDate = '2017-11-09' }
        '9.3' = @{ EolDate = '2018-11-08' }; '9.4' = @{ EolDate = '2020-02-13' }; '9.5' = @{ EolDate = '2021-02-11' }
        '9.6' = @{ EolDate = '2021-11-11' }
    }
    PgMajorEol = @{
        10 = @{ EolDate = '2022-11-10' }; 11 = @{ EolDate = '2023-11-09' }; 12 = @{ EolDate = '2024-11-21' }
        13 = @{ EolDate = '2025-11-13' }; 14 = @{ EolDate = '2026-11-12' }; 15 = @{ EolDate = '2027-11-11' }
        16 = @{ EolDate = '2028-11-09' }; 17 = @{ EolDate = '2029-11-08' }; 18 = @{ EolDate = '2030-11-14' }
        19 = @{ EolDate = '2031-11-19' }
    }
    PgCurrentMinor = @{ 14 = 25; 15 = 20; 16 = 16; 17 = 12; 18 = 7; 19 = 0 }
    MssqlMajorEol = @{
        10 = @{ Year = '2008'; EolDate = '2019-07-09' }; 11 = @{ Year = '2012'; EolDate = '2022-07-12' }
        12 = @{ Year = '2014'; EolDate = '2024-07-10' }; 13 = @{ Year = '2016'; EolDate = '2026-07-14' }
        14 = @{ Year = '2017'; EolDate = '2027-10-12' }; 15 = @{ Year = '2019'; EolDate = '2030-01-08' }
        16 = @{ Year = '2022'; EolDate = '2033-01-11' }; 17 = @{ Year = '2025'; EolDate = '2036-01-07' }
    }
    MssqlSpMinimum = @{
        12 = @{ Minimum = '12.0.6024.0'; Sp = 'SP3'; Year = '2014' }
        13 = @{ Minimum = '13.0.6300.2'; Sp = 'SP3'; Year = '2016' }
    }
    # v4.2.0: 1С. Для ветки 8.3 фиксируем последний известный patch и порог,
    # ниже которого ветка 8.3 считается устаревшей. Для 8.5 — то же. Даты
    # сверены на $EolDataAsOf; обновлять при выходе новых релизов.
    Platform1C = @{
        '8.3' = @{ LatestPatch = 27; LatestBuild = '8.3.27.1989'; MinSupportedPatch = 24; AsOf = '2026-11-22'; Note = 'Ветка 8.3' }
        '8.5' = @{ LatestPatch = 4;  LatestBuild = '8.5.4.2072';  MinSupportedPatch = 1;  AsOf = '2026-11-22'; Note = 'Ветка 8.5' }
    }
    PlatformMinPatch83 = 24   # сохранено для обратной совместимости v4.1.x
    OsNoUpdatesWarnDays = 180
    OsNoUpdatesHighDays = 365
    LocalUserStaleDays = 90
}

# ---- RULES: severity и заголовок (rules 4.2.0) ----
$script:AuditRuleCatalog = @{
    'WIN_LEGACY_TLS_DEFAULT_ENABLED' = @{ Sev = 'Medium'; Title = 'SCHANNEL: устаревшие протоколы разрешены по умолчанию (оценка)' }
    'WIN_LEGACY_TLS_CONFIGURED' = @{ Sev = 'Medium'; Title = 'SCHANNEL: явно разрешены устаревшие протоколы' }
    'WIN_NTLM_LEGACY_CONFIGURED' = @{ Sev = 'Medium'; Title = 'NTLM: задан устаревший уровень LAN Manager authentication' }
    'WIN_WDIGEST_CREDENTIAL_CACHE' = @{ Sev = 'High'; Title = 'WDigest: явно разрешено кэширование учётных данных' }
    'WIN_LSA_PPL_CONFIG_DISABLED' = @{ Sev = 'Medium'; Title = 'LSA: локальная настройка RunAsPPL явно отключена' }
    'WIN_SMB_CLIENT_SIGNING_NOT_REQUIRED' = @{ Sev = 'Medium'; Title = 'SMB: клиент не требует обязательную подпись' }
    'WEB_IIS_DETECTED' = @{ Sev = 'Info'; Title = 'Обнаружен IIS' }
    'WEB_APACHE_DETECTED' = @{ Sev = 'Info'; Title = 'Обнаружен Apache' }
    'WEB_1C_PUBLICATION' = @{ Sev = 'Info'; Title = 'Обнаружен дескриптор публикации 1С' }
    'WEB_VRD_READABLE' = @{ Sev = 'Info'; Title = 'VRD прочитан без повышения прав' }
    'WEB_VRD_CREDENTIALS' = @{ Sev = 'High'; Title = 'VRD содержит признаки сохранённого пароля' }
    'WEB_VRD_WIDE_ACL' = @{ Sev = 'Low'; Title = 'VRD содержит широкое разрешение на чтение' }
    'WEB_VRD_WIDE_WRITE' = @{ Sev = 'Medium'; Title = 'VRD содержит широкое разрешение на изменение' }
    'WEB_APACHE_CONFIG' = @{ Sev = 'Info'; Title = 'Apache: статическая инвентаризация конфигурации' }
    'WEB_HTTP_ENABLED' = @{ Sev = 'Medium'; Title = 'Сайт публикации имеет HTTP-привязку' }
    'WEB_BASIC_NO_TLS' = @{ Sev = 'High'; Title = 'Basic Authentication и HTTP без обязательного SSL' }
    'WEB_ANONYMOUS_AUTH' = @{ Sev = 'Info'; Title = 'Включена анонимная аутентификация IIS' }
    'WEB_HTTPS_BINDING' = @{ Sev = 'Info'; Title = 'Сайт публикации имеет HTTPS-привязку' }
    'WEB_CERT_EXPIRED' = @{ Sev = 'High'; Title = 'Сертификат HTTPS просрочен' }
    'WEB_CERT_EXPIRING' = @{ Sev = 'Low'; Title = 'Сертификат HTTPS истекает в течение 30 дней' }
    'WEB_WS_PUBLISHED' = @{ Sev = 'Info'; Title = 'VRD содержит описание веб-сервисов' }
    'WEB_HTTP_SERVICE' = @{ Sev = 'Info'; Title = 'VRD содержит описание HTTP-сервисов' }
    'WEB_ODATA_ENABLED' = @{ Sev = 'Info'; Title = 'VRD явно разрешает OData' }
    'SRVINFO_READABLE'        = @{ Sev = 'High'; Title = 'Чувствительный файл кластера 1С прочитан непривилегированной учётной записью' }
    'SA_IN_USE'                = @{ Sev = 'Medium';     Title = 'В сохранённых параметрах 1С указана учётная запись sa' }
    'PG_DEFAULT_SUPERUSER_NAME'= @{ Sev = 'Medium';   Title = 'Подключение 1С к PostgreSQL от учётной записи postgres' }
    'CO_LOCATED'               = @{ Sev = 'Info';     Title = 'Архитектурная особенность: 1С и СУБД на одном сервере' }
    'SRVINFO_ACL'              = @{ Sev = 'Medium'; Title = 'ACL каталога srvinfo содержит потенциально широкое разрешение' }
    'PORT_PUBLIC'              = @{ Sev = 'Medium';     Title = 'Порт 1С слушает на всех интерфейсах' }
    'RAS_PUBLIC'               = @{ Sev = 'Medium';     Title = 'RAS (админ-сервер 1С) слушает на всех интерфейсах' }
    'FW_MISSING'               = @{ Sev = 'Info';     Title = 'Не найдены правила Firewall с очевидными именами 1С' }
    'FW_PROFILE_OFF'           = @{ Sev = 'High';     Title = 'Брандмауэр Windows выключен для активного сетевого профиля' }
    '1C_SVC_ADMIN'             = @{ Sev = 'High'; Title = 'Служба 1С работает под членом группы Administrators' }
    '1C_SVC_SYSTEM'            = @{ Sev = 'Medium';     Title = 'Служба 1С работает под SYSTEM/LocalSystem' }
    'CLST_LOGCFG_TEMP'         = @{ Sev = 'High'; Title = 'Техжурнал 1С пишется в Temp/профиль пользователя' }
    'CLST_LOGCFG_FILTER'       = @{ Sev = 'High';     Title = 'Техжурнал 1С фильтрует почти все события' }
    'CLST_LOGCFG_EXCLUDE'      = @{ Sev = 'High';     Title = 'Техжурнал 1С исключает ключевые события (ne/le)' }
    'CLST_LOGCFG_MISSING'      = @{ Sev = 'Medium';   Title = 'Конфигурация технологического журнала не обнаружена в проверенных источниках' }
    'CLST_LOG_EMPTY'           = @{ Sev = 'Medium';   Title = 'Каталог журнала регистрации 1С почти пуст' }
    'CLST_NO_FAILOVER'         = @{ Sev = 'Medium';   Title = 'Нет резервного списка кластера / failover' }
    'BACKUP_DISCOVERED'         = @{ Sev = 'Info'; Title = 'Обнаружены файлы-кандидаты резервных копий по расширению' }
    'BACKUP_WIDE_READ'          = @{ Sev = 'Medium'; Title = 'ACL кандидатов резервных копий содержит широкие Allow ACE чтения' }
    'BACKUP_WIDE_WRITE'         = @{ Sev = 'High'; Title = 'ACL кандидатов резервных копий содержит широкие Allow ACE изменения содержимого' }
    'BACKUP_WIDE_DELETE'        = @{ Sev = 'High'; Title = 'ACL кандидатов резервных копий или родительских каталогов содержит широкие Allow ACE удаления' }
    'BACKUP_STALE'              = @{ Sev = 'Medium'; Title = 'Все найденные кандидаты резервных копий старше заданного порога по времени изменения' }
    'FILEDB_WIDE_ACL'           = @{ Sev = 'Medium'; Title = 'ACL кандидатов файловых баз 1С содержит широкие разрешения чтения, изменения или удаления' }
    'BACKUP_EXPOSED'           = @{ Sev = 'Medium'; Title = 'ACL файлов резервных копий содержит потенциально широкое разрешение' }
    'BACKUP_FOUND_RESTRICTED'  = @{ Sev = 'Info';     Title = 'Бэкапы найдены; широкое разрешение ACL не обнаружено' }
    'FILEBASE_EXPOSED'         = @{ Sev = 'Medium';     Title = 'ACL файловой базы 1С содержит потенциально широкое разрешение' }
    'FILEBASE_FOUND_RESTRICTED'= @{ Sev = 'Info';     Title = 'Файловые базы найдены; широкое разрешение ACL не обнаружено' }
    'SCAN_LIMIT_REACHED'       = @{ Sev = 'Info';     Title = 'На отдельных дисках достигнут лимит файлов сканирования' }
    'FRESH_CLOUD_DETECTED'     = @{ Sev = 'Medium';   Title = 'Обнаружено подключение к 1С Fresh (облако)' }
    'PG_TRUST'                 = @{ Sev = 'High'; Title = 'PostgreSQL: trust в pg_hba.conf' }
    'PG_LISTEN_ALL'            = @{ Sev = 'High';     Title = 'PostgreSQL: listen_addresses = *' }
    'PG_WEAK_ENCRYPTION'       = @{ Sev = 'High';     Title = 'PostgreSQL: для новых паролей задан устаревший формат MD5' }
    'LOCAL_ADMIN_COUNT'        = @{ Sev = 'Medium';   Title = 'В локальной группе Administrators более трёх участников' }
    'SVC_ACCOUNT_IS_ADMIN'     = @{ Sev = 'Medium';   Title = 'Учётная запись с признаками служебной состоит в группе Administrators' }
    'GUEST_ACTIVE'             = @{ Sev = 'High';     Title = 'Встроенная гостевая учётная запись включена' }
    'UAC_ADMIN_NO_PROMPT'      = @{ Sev = 'Medium'; Title = 'UAC настроен на повышение административного токена без запроса' }
    'STORAGE_VOLUME_LOW_FREE_SPACE' = @{ Sev = 'Medium'; Title = 'На значимом томе подтверждён дефицит свободного места' }
    'STORAGE_HEALTH_DEGRADED'  = @{ Sev = 'High'; Title = 'Windows сообщает предупреждение или отклонение состояния хранения' }
    'UAC_DISABLED'             = @{ Sev = 'Critical'; Title = 'UAC отключён' }
    'ALWAYS_INSTALL_ELEVATED'  = @{ Sev = 'Critical'; Title = 'AlwaysInstallElevated включён' }
    'SMBV1_ENABLED'            = @{ Sev = 'High';     Title = 'SMBv1 включён' }
    'SMB_SIGNING_DISABLED'     = @{ Sev = 'Medium';   Title = 'SMB signing не требуется (RequireSecuritySignature=False)' }
    'SMB_SHARE_EVERYONE'       = @{ Sev = 'Medium';   Title = 'SMB-шара с широким доступом (Everyone/Authenticated Users)' }
    'AUDIT_DISABLED'           = @{ Sev = 'High';     Title = 'Аудит входа отключён' }
    'WEAK_PASSWORD_POLICY'     = @{ Sev = 'Medium';   Title = 'Парольная политика слабая (min length / lockout)' }
    'LOCAL_USER_NEVER_EXPIRES' = @{ Sev = 'Low';      Title = 'У активных локальных учёток пароль не истекает' }
    'LOCAL_PASSWORD_NOT_REQUIRED' = @{ Sev = 'Medium'; Title = 'Включённые локальные учётные записи с признаком необязательного пароля' }
    'LOCAL_BUILTIN_ADMIN_STATUS' = @{ Sev = 'Info'; Title = 'Состояние встроенной административной учётной записи определено' }
    'LOCAL_LAST_LOGON_UNKNOWN' = @{ Sev = 'Info'; Title = 'Включённые локальные учётные записи без известной даты последнего входа' }
    'LOCAL_ACCOUNT_INVENTORY' = @{ Sev = 'Info'; Title = 'Инвентаризация локальных учётных записей Windows' }
    'LOCAL_USER_STALE'         = @{ Sev = 'Low';      Title = 'Активная локальная учётка давно не логинилась' }
    'RDP_ENABLED'              = @{ Sev = 'Info';     Title = 'RDP включён — убедитесь в NLA и ограничении доступа' }
    'RDP_NLA_DISABLED'         = @{ Sev = 'High';     Title = 'RDP без Network Level Authentication (NLA)' }
    'RDP_NATIVE_SECURITY_LAYER' = @{ Sev = 'Medium'; Title = 'RDP настроен на собственный уровень безопасности RDP' }
    'RDP_LOW_ENCRYPTION'       = @{ Sev = 'Medium'; Title = 'RDP: низкий минимальный уровень шифрования' }
    'RDP_LISTEN_ALL'           = @{ Sev = 'Info'; Title = 'RDP: обнаружен слушающий сокет процесса службы на всех интерфейсах' }
    'RDP_FIREWALL_DEFAULT_ALLOW' = @{ Sev = 'Medium'; Title = 'RDP: активная сетевая категория с разрешающей входящей политикой Firewall' }
    'RDP_FIREWALL_ANY_REMOTE'  = @{ Sev = 'Medium'; Title = 'RDP: разрешающее правило с широким адресным охватом (кандидат)' }
    'COM_CONNECTOR_ENABLED'    = @{ Sev = 'Low';      Title = 'COMConnector 1С зарегистрирован (использование не подтверждено)' }
    'PS_POLICY_WEAK'           = @{ Sev = 'Low';      Title = 'PowerShell: слабая ExecutionPolicy и не включён ScriptBlockLogging' }
    'DEFENDER_DISABLED'        = @{ Sev = 'Medium';   Title = 'Microsoft Defender отключён или исключён целый диск' }
    'PLATFORM_EOL'             = @{ Sev = 'Medium';   Title = 'Устаревшая версия платформы 1С' }
    '1C_OUTDATED'              = @{ Sev = 'Medium';   Title = 'Установлена платформа 1С ниже последнего известного patch-релиза ветки' }
    'OS_NO_UPDATES_WARN'       = @{ Sev = 'Low';      Title = 'ОС: давно не было записей QFE' }
    'OS_NO_UPDATES_HIGH'       = @{ Sev = 'Medium';   Title = 'ОС: очень давно не было записей QFE' }
    'OS_EOL'                   = @{ Sev = 'High';     Title = 'ОС: версия Windows не поддерживается' }
    'OS_BUILD_BEHIND'          = @{ Sev = 'Medium';   Title = 'ОС: сборка ниже последней опубликованной на дату сверки' }
    'OS_PENDING_REBOOT'        = @{ Sev = 'Medium';   Title = 'ОС: найден признак ожидающей перезагрузки' }
    'PG_EOL'                   = @{ Sev = 'High';     Title = 'PostgreSQL: версия не поддерживается' }
    'PG_OUTDATED'              = @{ Sev = 'Low';      Title = 'PostgreSQL: вышел более свежий upstream minor-релиз' }
    'MSSQL_EOL'                = @{ Sev = 'High';     Title = 'MS SQL: завершилась стандартная расширенная поддержка (проверьте ESU)' }
    'MSSQL_SP_OUTDATED'        = @{ Sev = 'Medium';   Title = 'MS SQL: установлен устаревший Service Pack' }
    'NET_FRAMEWORK_OLD'        = @{ Sev = 'Medium';   Title = '.NET Framework устарел' }
    'AV_MISSING'               = @{ Sev = 'Medium';   Title = 'Антивирус не обнаружен в доступных источниках' }
    'AV_OUTDATED'              = @{ Sev = 'Medium';   Title = 'Сигнатуры Microsoft Defender давно не обновлялись' }
    'REMOTE_ACCESS_TOOL'       = @{ Sev = 'Info'; Title = 'Обнаружены признаки средства удалённого администрирования' }
    'SVC_BINARY_WIDE_ACL' = @{ Sev = 'High'; Title = 'ACL файла службы 1С или СУБД содержит широкие разрешения изменения или управления' }
    'SVC_PARENT_WIDE_ACL' = @{ Sev = 'High'; Title = 'ACL ближайшего каталога службы содержит широкие разрешения удаления или управления' }
    'SVC_REGISTRY_WIDE_ACL' = @{ Sev = 'High'; Title = 'ACL ключа конфигурации службы содержит широкие разрешения изменения или управления' }
    'TASK_EXEC_WIDE_ACL' = @{ Sev = 'Medium'; Title = 'ACL файла действия задания 1С или СУБД содержит широкие разрешения изменения или управления' }
    'EDR_MISSING'              = @{ Sev = 'Low';      Title = 'Работоспособность EDR не подтверждена' }
    'SIEM_AGENT_MISSING'       = @{ Sev = 'Low';      Title = 'Централизованный сбор событий не подтверждён' }
    'SCHED_TASK_CRED_IN_ARGS'  = @{ Sev = 'High';     Title = 'Задание планировщика содержит похожий на пароль аргумент' }
}

$Findings   = New-Object System.Collections.Generic.List[PSObject]
$Aggregated = @{}
$Coverage = New-Object System.Collections.Generic.List[PSObject]
$script:SectionStates = @{}
$script:SectionTimings = @()
$script:CurrentSection = $null
# Rule coverage v1: explicit collector attestations, separate from finding severity.
$script:RuleAssessments = @{}
$script:RuleCoverageStatuses = @('Detected','NotDetected','NotApplicable','PartiallyChecked','PermissionDenied','Skipped','Error','Unknown')
function Set-RuleAssessment([string]$Id,[string]$Status,$ScopeComplete=$null) {
    if (-not $script:AuditRuleCatalog.ContainsKey($Id) -or $Status -cnotin $script:RuleCoverageStatuses) { throw 'Invalid rule assessment.' }
    if ($null -ne $ScopeComplete -and $ScopeComplete -isnot [bool]) { throw 'Invalid scope completeness.' }
    if ($Status -eq 'NotDetected' -and $ScopeComplete -ne $true) { throw 'Negative assessment requires completed scope.' }
    if ($ScopeComplete -eq $true -and $Status -notin @('Detected','NotDetected')) { throw 'Invalid completed scope status.' }
    if ($script:RuleAssessments.ContainsKey($Id)) { throw 'Duplicate rule assessment.' }
    $script:RuleAssessments[$Id]=[ordered]@{status=$Status;scope_complete=$ScopeComplete}
}
function Set-RuleCondition([string]$Id,[bool]$Detected,[bool]$Complete) {
    $status=if ($Detected) {'Detected'} elseif ($Complete) {'NotDetected'} else {'PartiallyChecked'}
    Set-RuleAssessment $Id $status $Complete
}
function Set-RuleGroupSkipped([string[]]$Ids) {
    foreach ($id in $Ids) { Set-RuleAssessment $id 'Skipped' $false }
}
# Use only after an explicitly observed, evaluated subset. Never produces a negative complete result.
function Set-BoundedRuleCoverage([string[]]$Ids) {
    foreach ($id in $Ids) {
        $hit = $Aggregated.ContainsKey($id)
        Set-RuleCondition $id $hit $false
    }
}
function Register-AccountRuleCoverage($Summary) {
    if ($null -eq $Summary) { return }
    Set-RuleCondition 'LOCAL_ACCOUNT_INVENTORY' $true ($Summary.enabled_unknown -eq 0)
    if ($null -ne $Summary.guest_enabled) { Set-RuleCondition 'GUEST_ACTIVE' $Summary.guest_enabled $true }
    if ($null -ne $Summary.builtin_admin_enabled) { Set-RuleCondition 'LOCAL_BUILTIN_ADMIN_STATUS' $true $true }
    Set-RuleCondition 'LOCAL_PASSWORD_NOT_REQUIRED' ($Summary.password_not_required -gt 0) ($Summary.enabled_unknown -eq 0 -and $Summary.password_required_unknown -eq 0)
    # The rule concerns missing/unknown dates, not actual absence of logons.
    Set-RuleCondition 'LOCAL_LAST_LOGON_UNKNOWN' ($Summary.last_logon_unknown -gt 0) (-not $Summary.partial)
}
function Register-BackupRuleCoverage($Summary) {
    if ($null -eq $Summary) { return }
    $complete= -not $Summary.partial
    Set-RuleCondition 'BACKUP_DISCOVERED' ($Summary.backup_candidates -gt 0) $complete
    foreach ($spec in @(@('BACKUP_WIDE_READ','wide_read','backup_candidates'),@('BACKUP_WIDE_WRITE','wide_write','backup_candidates'),@('BACKUP_WIDE_DELETE','wide_delete','backup_candidates'),@('FILEDB_WIDE_ACL','filedb_wide_acl','filedb_candidates'))) {
        $id=$spec[0]; $n=$Summary[$spec[2]]
        if ($complete -and $n -eq 0) { Set-RuleAssessment $id 'NotApplicable' $false }
        else { Set-RuleCondition $id ($Summary[$spec[1]] -gt 0) $complete }
    }
    if ($Summary.stale_days_threshold -eq 0) { Set-RuleAssessment 'BACKUP_STALE' 'Skipped' $false }
    elseif (-not $complete) { Set-RuleAssessment 'BACKUP_STALE' 'PartiallyChecked' $false }
    elseif ($Summary.backup_candidates -eq 0) { Set-RuleAssessment 'BACKUP_STALE' 'NotApplicable' $false }
    elseif ($Summary.age_checked -eq $Summary.backup_candidates) { Set-RuleCondition 'BACKUP_STALE' ($Summary.stale_candidates -eq $Summary.backup_candidates) $true }
}
function Register-ServiceRuleCoverage($Summary) {
    if ($null -eq $Summary) { return }
    foreach ($spec in @(@('SVC_BINARY_WIDE_ACL','service_binary'),@('SVC_PARENT_WIDE_ACL','service_parent'),@('SVC_REGISTRY_WIDE_ACL','service_registry'))) {
        $id=$spec[0]; $prefix=$spec[1]; $checked=$Summary[$prefix+'_checked']; $wide=$Summary[$prefix+'_wide']; $selected=$Summary.services_selected
        if (-not $Summary.services_source_known) { if ($wide -gt 0) { Set-RuleCondition $id $true $false }; continue }
        if ($selected -eq 0) { Set-RuleAssessment $id 'NotApplicable' $false; continue }
        if ($id -eq 'SVC_REGISTRY_WIDE_ACL' -and $checked -eq 0) {
            if ($Summary.service_registry_denied -eq $selected) { Set-RuleAssessment $id 'PermissionDenied' $false; continue }
            if ($Summary.service_registry_errors -eq $selected) { Set-RuleAssessment $id 'Error' $false; continue }
        }
        if ($checked -gt 0) { Set-RuleCondition $id ($wide -gt 0) ($checked -eq $selected -and -not $Summary.partial) }
    }
    if ($Summary.tasks_source_known -and -not $Summary.partial -and $Summary.task_actions_selected -eq 0) { Set-RuleAssessment 'TASK_EXEC_WIDE_ACL' 'NotApplicable' $false }
    elseif ($Summary.task_actions_checked -gt 0) { Set-RuleCondition 'TASK_EXEC_WIDE_ACL' ($Summary.task_actions_wide -gt 0) ($Summary.tasks_source_known -and -not $Summary.partial -and $Summary.task_actions_checked -eq $Summary.task_actions_selected) }
    $remoteKnown=($null -ne $Summary.remote_service_matches -and $null -ne $Summary.remote_process_matches -and $null -ne $Summary.remote_software_matches)
    $remoteDetected=($Summary.remote_service_matches -gt 0 -or $Summary.remote_process_matches -gt 0 -or $Summary.remote_software_matches -gt 0)
    if ($remoteKnown -or $remoteDetected) { Set-RuleCondition 'REMOTE_ACCESS_TOOL' $remoteDetected $remoteKnown }
}
function New-RuleCoverageSummary {
    $observed=@{}
    foreach ($f in $Findings) { $observed[$f.Id]=$true }
    $counts=[ordered]@{}
    foreach ($status in $script:RuleCoverageStatuses) { $counts[$status]=0 }
    $rows=@(); $completeDetected=0; $completeNegative=0
    foreach ($id in @($script:AuditRuleCatalog.Keys | Sort-Object)) {
        $status='Unknown'; $complete=$null; $basis='NotInstrumented'
        if ($script:RuleAssessments.ContainsKey($id)) {
            $assessment=$script:RuleAssessments[$id]
            $status=$assessment.status; $complete=$assessment.scope_complete; $basis='Collector'
        }
        if ($observed.ContainsKey($id)) {
            if ($status -eq 'NotDetected' -or $status -in @('NotApplicable','Skipped')) { throw 'Rule coverage contradicts a recorded finding.' }
            if ($status -ne 'Detected') { $status='Detected'; $basis='Finding'; if ($complete -eq $true) { $complete=$null } }
        } elseif ($status -eq 'Detected') { throw 'Rule coverage detected without recorded finding.' }
        $rows += [ordered]@{id=[string]$id;status=$status;scope_complete=$complete;basis=$basis}
        $counts[$status]++
        if ($complete -eq $true) {
            if ($status -eq 'Detected') { $completeDetected++ }
            elseif ($status -eq 'NotDetected') { $completeNegative++ }
        }
    }
    $backupScope=if ($SkipBackupAudit -or -not $SkipDiskScan) {'Disabled'} elseif (@($BackupRoots).Count -gt 0) {'CustomRoots'} else {'DefaultRoots'}
    return [ordered]@{schema_version=1;catalog_total=[int]$rows.Count;counts=$counts;complete_evaluations=[int]($completeDetected+$completeNegative);complete_detected=[int]$completeDetected;complete_not_detected=[int]$completeNegative;detected_incomplete_or_unknown=[int]($counts.Detected-$completeDetected);backup_scope=$backupScope;rules=@($rows)}
}
function Assert-RuleCoverageSummary($Summary) {
    $seen=@{}; $findingsById=@{}; $tally=@{}; $completeDetected=0; $completeNegative=0
    foreach ($f in $Findings) { $findingsById[$f.Id]=$true }
    foreach ($status in $script:RuleCoverageStatuses) { $tally[$status]=0 }
    foreach ($r in $Summary.rules) {
        if ($r.id -cnotmatch '^[A-Z0-9_]+$' -or -not $script:AuditRuleCatalog.ContainsKey($r.id) -or $seen.ContainsKey($r.id) -or $r.status -cnotin $script:RuleCoverageStatuses -or $r.basis -cnotin @('Collector','Finding','NotInstrumented')) { throw 'Invalid rule coverage row.' }
        if ($null -ne $r.scope_complete -and $r.scope_complete -isnot [bool]) { throw 'Invalid coverage completeness type.' }
        if (($r.status -eq 'Detected') -ne $findingsById.ContainsKey($r.id)) { throw 'Inconsistent rule coverage detection.' }
        if ($r.status -eq 'NotDetected' -and $r.scope_complete -ne $true) { throw 'Unconfirmed negative rule result.' }
        if ($r.scope_complete -eq $true) {
            if ($r.status -eq 'Detected') { $completeDetected++ }
            elseif ($r.status -eq 'NotDetected') { $completeNegative++ }
            else { throw 'Invalid complete rule status.' }
        }
        $seen[$r.id]=$true; $tally[$r.status]++
    }
    if ($seen.Count -ne $script:AuditRuleCatalog.Count -or $seen.Count -ne $Summary.catalog_total -or $Summary.schema_version -ne 1 -or $Summary.backup_scope -cnotin @('Disabled','CustomRoots','DefaultRoots')) { throw 'Incomplete rule coverage catalog.' }
    foreach ($status in $script:RuleCoverageStatuses) { if ($Summary.counts[$status] -ne $tally[$status]) { throw 'Inconsistent rule coverage totals.' } }
    if ($Summary.complete_detected -ne $completeDetected -or $Summary.complete_not_detected -ne $completeNegative -or $Summary.complete_evaluations -ne ($completeDetected+$completeNegative) -or $Summary.detected_incomplete_or_unknown -ne ($tally.Detected-$completeDetected)) { throw 'Inconsistent rule coverage denominator.' }
}
function Add-NotChecked([string]$Area, [string]$Reason, [string]$Status = '') {
    if (-not $Status) {
        if ($Area -match 'исключ|пропущено|намеренно') { $Status = 'IntentionallySkipped' }
        elseif ($Area -match 'Firewall.*сопостав|сопоставлен.*Firewall|автоматическ') { $Status = 'NotImplemented' }
        elseif ($Reason -match 'не реализован|не поддерживается|не реализовано') { $Status = 'NotImplemented' }
        elseif ($Reason -match 'без прав|нет прав|не удалось перечислить|не смогла подтвердить|недоступ|Access is denied|Отказано в доступе') { $Status = 'PermissionDenied' }
        elseif ($Reason -match 'не найден|не обнаружен|отсутствует.*провайдер|SecurityCenter2 недоступен') { $Status = 'NotApplicableOrNoProvider' }
        elseif ($Reason -match 'не обнаружены|формат|ожидаемые поля|не распозн') { $Status = 'FormatUnrecognized' }
        elseif ($Reason -match 'QFE|не является полным|источник') { $Status = 'SourceLimitation' }
        else { $Status = 'UnknownOrIncomplete' }
    }
    $Coverage.Add([PSCustomObject]@{
        Area = (Protect-Evidence $Area); Status = $Status; Reason = (Protect-Evidence $Reason)
    })
}

# Preflight literal Add-Finding IDs in the actual module AST; no module code executed.
function Test-AuditModuleRules([string]$ModulePath) {
    $tokens=$null; $parseErrors=$null
    $ast=[System.Management.Automation.Language.Parser]::ParseFile($ModulePath,[ref]$tokens,[ref]$parseErrors)
    if (@($parseErrors).Count -gt 0) {
        Add-NotChecked 'Module preflight' 'Синтаксические ошибки модуля; выполнение отменено' 'RuntimeError'
        Write-Warn2 'Module preflight: syntax error'; return $false
    }
    $commands=@($ast.FindAll({param($node) $node -is [System.Management.Automation.Language.CommandAst] -and $node.GetCommandName() -eq 'Add-Finding'},$true))
    $valid=$true
    foreach ($cmd in $commands) {
        $idNode=$null
        for ($i=1; $i -lt $cmd.CommandElements.Count; $i++) {
            $el=$cmd.CommandElements[$i]
            if ($el -is [System.Management.Automation.Language.CommandParameterAst] -and $el.ParameterName -eq 'Id') {
                if ($null -ne $el.Argument) { $idNode=$el.Argument }
                elseif (($i+1) -lt $cmd.CommandElements.Count) { $idNode=$cmd.CommandElements[$i+1] }
                break
            }
        }
        if ($idNode -isnot [System.Management.Automation.Language.StringConstantExpressionAst]) { $valid=$false; continue }
        if (-not $script:AuditRuleCatalog.ContainsKey($idNode.Value)) { $valid=$false }
    }
    if (-not $valid) {
        Add-NotChecked 'Module preflight' 'Не удалось подтвердить регистрацию всех статических Add-Finding ID; модуль не выполнен' 'RuntimeError'
        Write-Warn2 'Module preflight: rule catalog validation failed'; return $false
    }
    return $true
}

function Add-Finding {
    param(
        [Parameter(Mandatory)][string]$Id,
        [Parameter(Mandatory)][AllowEmptyString()][string]$Evidence,
        [string]$WhyBusiness = '', [string]$WhyTech = '', [string]$Fix = '',
        [string]$Severity = '', [string]$Title = '', [switch]$Unreliable
    )
    $rule = $script:AuditRuleCatalog[$Id]
    if (-not $rule) {
        Write-Warn2 "Unknown rule: $Id"
        Add-NotChecked 'Rule catalog' 'Вызов незарегистрированного правила; часть результатов потеряна' 'RuntimeError'
        return
    }
    $sev = if ($Severity) { $Severity } else { $rule.Sev }
    $ttl = if ($Title) { $Title } else { $rule.Title }
    $unrel = $Unreliable.IsPresent
    $evidenceSafe = Protect-Evidence $Evidence
    if ($Aggregated.ContainsKey($Id)) {
        $a = $Aggregated[$Id]
        if (-not [string]::IsNullOrEmpty($evidenceSafe) -and -not $a.UniqueEvidence.ContainsKey($evidenceSafe)) {
            $a.UniqueEvidence[$evidenceSafe] = $true
            $a.Affected += $evidenceSafe
        }
        $severityRank = @{Critical=0; High=1; Medium=2; Low=3; Info=4}
        if ($severityRank[$sev] -lt $severityRank[$a.Severity]) { $a.Severity = $sev }
        $a.TotalCount++
        if ($unrel) { $a.Unreliable = $true }
        return
    }
    $titleSafe = Protect-Evidence $ttl
    $whyBusinessSafe = Protect-Evidence $WhyBusiness
    $whyTechSafe = Protect-Evidence $WhyTech
    $fixSafe = Protect-Evidence $Fix
    $Aggregated[$Id] = [PSCustomObject]@{
        Id = $Id; Title = $titleSafe; Severity = $sev
        WhyBusiness = $whyBusinessSafe; WhyTech = $whyTechSafe; Fix = $fixSafe
        Unreliable = $unrel; TotalCount = 1; Section = $script:CurrentSection
        Affected = @($evidenceSafe); UniqueEvidence = @{ $evidenceSafe = $true }
    }
}

function Finalize-Aggregated {
    foreach ($id in $Aggregated.Keys) {
        $a = $Aggregated[$id]
        $total = $a.TotalCount
        $uniq = @($a.Affected).Count
        $sample = @($a.Affected | Select-Object -First 10)
        if ($uniq -eq 1 -and $total -gt 1) { $ev = "Найдено совпадений: $total`n" + $sample[0] }
        elseif ($total -gt $uniq) {
            $ev = "Всего вызовов: $total, уникальных: $uniq`n" + ($sample -join "`n")
            if ($uniq -gt 10) { $ev += "`n… и ещё " + ($uniq - 10) + " уникальных" }
        } else {
            $ev = "Затронуто объектов: $uniq`n" + ($sample -join "`n")
            if ($uniq -gt 10) { $ev += "`n… и ещё " + ($uniq - 10) + " объект(ов)" }
        }
        $Findings.Add([PSCustomObject]@{
            Id = $a.Id; Title = $a.Title; Severity = $a.Severity
            Evidence = $ev
            WhyBusiness = $a.WhyBusiness; WhyTech = $a.WhyTech; Fix = $a.Fix
            Unreliable = $a.Unreliable; Affected = @($a.Affected)
            Count = $uniq; TotalCount = $total; Section = $a.Section; Fingerprint = "$($a.Id)|agg"
        })
    }
    $Aggregated.Clear()
}

# Restrict output to local fixed drives; reject junctions/symlinks in existing ancestors.
function Assert-ExportLocalPath([string]$Path) {
    $full = [IO.Path]::GetFullPath($Path)
    if ($full -notmatch '^[A-Za-z]:\\') { throw 'Output path must be a local drive path.' }
    $drive = New-Object System.IO.DriveInfo ([IO.Path]::GetPathRoot($full))
    if ($drive.DriveType -ne [IO.DriveType]::Fixed) { throw 'Output drive must be fixed.' }
    $ancestors = New-Object System.Collections.Stack
    $cur = $full
    while ($cur) {
        $ancestors.Push($cur)
        $parent = [IO.Path]::GetDirectoryName($cur)
        if (-not $parent -or $parent -eq $cur) { break }
        $cur = $parent
    }
    while ($ancestors.Count -gt 0) {
        $cur = [string]$ancestors.Pop()
        if (-not (Test-Path -LiteralPath $cur -ErrorAction Stop)) { break }
        $item = Get-Item -LiteralPath $cur -Force -ErrorAction Stop
        if ($null -eq $item -or (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0)) { throw 'Reparse point or unresolved output path.' }
        if ($ancestors.Count -gt 0 -and -not $item.PSIsContainer) { throw 'Output ancestor is not a directory.' }
    }
    return $full
}
function New-ExportDirectory([string]$Path) {
    $full = Assert-ExportLocalPath $Path
    [void][IO.Directory]::CreateDirectory($full)
    return (Assert-ExportLocalPath $full)
}
function Assert-PrivateExportAcl([string]$Path) {
    $sid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
    $allowed = @($sid,'S-1-5-18','S-1-5-32-544')
    $acl = Get-Acl -LiteralPath $Path -ErrorAction Stop
    foreach ($ace in $acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])) {
        if ($ace.AccessControlType -eq [Security.AccessControl.AccessControlType]::Allow -and $ace.IdentityReference.Value -notin $allowed) {
            throw 'Unexpected allow ACE in local diagnostics.'
        }
    }
}
function New-PrivateExportDirectory([string]$Path) {
    $full = Assert-ExportLocalPath $Path
    if (-not [IO.Directory]::Exists($full)) {
        $security = New-Object Security.AccessControl.DirectorySecurity
        $security.SetAccessRuleProtection($true,$false)
        $sid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
        foreach ($principal in @($sid,'S-1-5-18','S-1-5-32-544')) {
            $identity = New-Object Security.Principal.SecurityIdentifier($principal)
            $rule = New-Object Security.AccessControl.FileSystemAccessRule($identity,[Security.AccessControl.FileSystemRights]::FullControl,([Security.AccessControl.InheritanceFlags]::ContainerInherit -bor [Security.AccessControl.InheritanceFlags]::ObjectInherit),[Security.AccessControl.PropagationFlags]::None,[Security.AccessControl.AccessControlType]::Allow)
            $security.AddAccessRule($rule)
        }
        if ($PSVersionTable.PSEdition -eq 'Core') { [void][IO.FileSystemAclExtensions]::CreateDirectory($security,$full) } else { [void][IO.Directory]::CreateDirectory($full,$security) }
    }
    $full = Assert-ExportLocalPath $full
    Assert-PrivateExportAcl $full
    return $full
}
function Resolve-ReportDir {
    $candidates = if ($OutPath) { @($OutPath) } else { @((Join-Path $ScriptDir 'reports'),(Join-Path $env:LOCALAPPDATA 'DeepAudit\reports')) }
    foreach ($c in $candidates) {
        try {
            $root = New-ExportDirectory $c
            $local = New-PrivateExportDirectory (Join-Path $root 'local')
            $share = New-ExportDirectory (Join-Path $root 'share')
            foreach ($name in @('state.json','diagnostic.json')) {
                $path = Assert-ExportLocalPath (Join-Path $local $name)
                if (Test-Path -LiteralPath $path) {
                    if (-not (Test-Path -LiteralPath $path -PathType Leaf)) { throw 'Invalid local file.' }
                    Assert-PrivateExportAcl $path
                }
            }
            if ((Test-WritableDir $local) -and (Test-WritableDir $share)) { return @{ Dir=$local; Share=$share } }
        } catch { }
    }
    return @{ Dir=$null; Share=$null }
}

function Load-State([string]$reportsDir) {
    $empty = @{ version = $StateSchemaVersion; last_run = 0; history = @(); findings = @{} }
    $path = Join-Path $reportsDir 'state.json'
    if (-not (Test-Path -LiteralPath $path)) { return $empty }
    try {
        $raw = Get-Content -LiteralPath $path -Raw -Encoding UTF8
        if ([string]::IsNullOrWhiteSpace($raw)) { return $empty }
        $obj = $raw | ConvertFrom-Json
        $findingsHt = @{}
        if ($obj.PSObject.Properties['findings'] -and $obj.findings) {
            foreach ($item in @($obj.findings)) {
                if ($item -and $item.PSObject.Properties['fp'] -and $item.fp) { $findingsHt[$item.fp] = $item }
            }
        }
        $historyArr = @()
        if ($obj.PSObject.Properties['history'] -and $obj.history) { $historyArr = @($obj.history) }
        $lastRun = 0
        if ($obj.PSObject.Properties['last_run'] -and $obj.last_run) { try { $lastRun = [int]$obj.last_run } catch { $lastRun = 0 } }
        return @{ version = $StateSchemaVersion; last_run = $lastRun; history = $historyArr; findings = $findingsHt }
    } catch {
        Write-Warn2 'Load-State: не удалось прочитать локальную историю; начинаю с чистого состояния.'
        return $empty
    }
}

function Save-State([string]$reportsDir, $state) {
    $path = Join-Path $reportsDir 'state.json'
    $findingsArray = @()
    foreach ($fp in $state.findings.Keys) {
        $rec = $state.findings[$fp]
        $recSection = $null
        if ($rec -is [System.Collections.IDictionary]) { if ($rec.Contains('section')) { $recSection = $rec['section'] } }
        elseif ($rec.PSObject.Properties['section']) { $recSection = $rec.section }
        $findingsArray += [PSCustomObject]@{ fp = $fp; id = $rec.id; sev = $rec.sev; first_seen = $rec.first_seen; last_seen = $rec.last_seen; status = $rec.status; section = $recSection; source_admin=(Get-FreeStateField $rec 'source_admin'); source_profile=(Get-FreeStateField $rec 'source_profile'); source_scope=(Get-FreeStateField $rec 'source_scope') }
    }
    $payload = @{ version = $StateSchemaVersion; last_run = $state.last_run; history = @($state.history); findings = $findingsArray }
    $json = $payload | ConvertTo-Json -Depth 8
    [System.IO.File]::WriteAllText($path, $json, $Utf8NoBom)
}

function Do-Section([string]$name, [scriptblock]$block) {
    Write-Head $name
    $sectionClock = [Diagnostics.Stopwatch]::StartNew()
    $previousSection = $script:CurrentSection
    $coverageStart = $Coverage.Count
    $sectionCompleted = $false
    $script:CurrentSection = $name
    try {
        & $block
        $sectionCompleted = $true
    } catch {
        $message = [string]$_.Exception.Message
        $position = [string]$_.InvocationInfo.PositionMessage
        $stack = [string]$_.ScriptStackTrace
        $errorId = [string]$_.FullyQualifiedErrorId
        if ($UseAnonymize) { $message='Details suppressed in anonymized mode'; $position=''; $stack=''; $errorId='' }
        Write-Warn2 "Секция ${name}: $message"
        if ($position) { Write-Warn2 ("Место ошибки: " + ($position -replace '\s+', ' ').Trim()) }
        if ($errorId) { Write-Warn2 ("ErrorId: " + $errorId) }
        if ($stack) { Write-Warn2 ("Стек: " + ($stack -replace '[\r\n]+', ' | ')) }
        Add-NotChecked -Area $name -Reason ("Не удалось завершить секцию: " + $message) -Status 'RuntimeError'
    } finally {
        $blockingStatuses = @('RuntimeError','PermissionDenied','IntentionallySkipped','UnknownOrIncomplete','SourceLimitation','NotImplemented','FormatUnrecognized','NotApplicableOrNoProvider')
        if ($sectionCompleted -and $Coverage.Count -gt $coverageStart) {
            for ($ci = $coverageStart; $ci -lt $Coverage.Count; $ci++) {
                $coverageItem = $Coverage[$ci]
                $isDocumentedScopeNote = (
                    $name -eq 'Бэкапы и файловые базы на дисках' -and
                    [string]$coverageItem.Area -in @(
                        'Каталоги, исключённые из поиска файлов',
                        'Классификация неоднозначных резервных файлов'
                    )
                )
                # The two documented disk-scan scope notes do not invalidate disk findings.
                # Actual skipped checks and scan failures remain blockers.
                if (-not $isDocumentedScopeNote -and $blockingStatuses -contains $coverageItem.Status) {
                    $sectionCompleted = $false
                    break
                }
            }
        }
        $script:SectionStates[$name] = [PSCustomObject]@{ Completed = $sectionCompleted; CoverageStart = $coverageStart; CoverageEnd = $Coverage.Count }
        $sectionClock.Stop()
        $script:SectionTimings += [pscustomobject]@{section=$name; seconds=[Math]::Round($sectionClock.Elapsed.TotalSeconds,2)}
        $script:CurrentSection = $previousSection
    }
    $delayClock = [Diagnostics.Stopwatch]::StartNew()
    Start-Sleep -Milliseconds $DelayMs
    $script:Perf.section_delay_ms += $delayClock.Elapsed.TotalMilliseconds
}

# === Старт ===
Write-Head "DeepAudit 1C v$ScriptVersion (rules v$RulesVersion, EOL-данные на $EolDataAsOf) — профиль аудита: $EffectiveProfile (технический режим ядра: $Mode)"
Write-Head "Сервер: $(Protect-Name $ComputerName) | Пользователь: $(Protect-Name $CurrentUser) | Admin: $IsAdmin"
if ($script:ConsentDeclared) { Write-Head 'Разрешение заявлено оператором (не проверено независимо).' } else { Write-Head 'Референс разрешения не указан; ответственность за согласование несёт оператор.' }
if ($IsAdmin) { Write-Warn2 "Запуск с повышенными правами — часть проверок доступности 'как обычный пользователь' будет недостоверной." }
if ($UseAnonymize -and $UseLessAnonymize) { Write-Head 'Анонимизация: LessAnonymize (только хост и учётки, пути сохраняются).' }
Write-Host ''

$resolved = @{ Dir=$null; Share=$null }
$skipReportFiles = ($NoWrite.IsPresent -or $Stdout.IsPresent)
if (-not $skipReportFiles) {
    $resolved = Resolve-ReportDir
    if (-not $resolved.Dir -or -not $resolved.Share) {
        Write-Err 'Не удалось подготовить безопасные локальные каталоги. Укажите доступный локальный -OutPath; существующие ACL не изменены.'
        exit 3
    }
} else { Write-Head 'Файловая запись отчёта отключена.' }
$ReportsDir = $resolved.Dir
$ShareDir = $resolved.Share
if ($ReportsDir) { Write-Head "Каталоги: local (только для себя), share (проверенный экспорт). Корень: $(Protect-Path (Split-Path -Parent $ReportsDir))" }
$state = if ($ReportsDir) { Load-State $ReportsDir } else { @{ version = $StateSchemaVersion; last_run = 0; history = @(); findings = @{} } }
$RunNumber = [int]$state.last_run + 1

$script:Perf.init_seconds = $script:ExportClock.Elapsed.TotalSeconds
$collectClock = [Diagnostics.Stopwatch]::StartNew()

# ---------- Железо ----------
$hardware = $null
Do-Section 'Железо' {
    try {
        $cs = Get-CimInstance Win32_ComputerSystem -ErrorAction Stop
        $os = Get-CimInstance Win32_OperatingSystem -ErrorAction Stop
        $cpus = @(Get-CimInstance Win32_Processor -ErrorAction SilentlyContinue)
        $cores = 0; $logical = 0; $cpuNames = @()
        foreach ($c in $cpus) {
            if ($c.PSObject.Properties['NumberOfCores'] -and $c.NumberOfCores) { $cores += [int]$c.NumberOfCores }
            if ($c.PSObject.Properties['NumberOfLogicalProcessors'] -and $c.NumberOfLogicalProcessors) { $logical += [int]$c.NumberOfLogicalProcessors }
            if ($c.Name) { $cpuNames += ($c.Name -replace '\s+', ' ').Trim() }
        }
        $lastBoot = $null
        try { $lastBoot = $os.LastBootUpTime } catch {}
        $uptime = if ($lastBoot) { (Get-Date) - $lastBoot } else { $null }
        $script:hardware = [PSCustomObject]@{
            Manufacturer = $cs.Manufacturer
            Model        = $cs.Model
            TotalRAMGB   = [math]::Round($cs.TotalPhysicalMemory / 1GB, 1)
            CPU          = ($cpuNames -join '; ')
            CPUCores     = $cores
            CPULogical   = $logical
            LastBoot     = if ($lastBoot) { $lastBoot.ToString('yyyy-MM-dd HH:mm:ss') } else { '' }
            UptimeHuman  = if ($uptime) { "$([int]$uptime.Days) д $($uptime.Hours) ч $($uptime.Minutes) мин" } else { '' }
        }
        Write-Host ("    {0} {1}, RAM {2} GB, CPU {3} cores, uptime {4}" -f $cs.Manufacturer, $cs.Model, $script:hardware.TotalRAMGB, $cores, $script:hardware.UptimeHuman)
    } catch { Write-Warn2 "Hardware: $($_.Exception.Message)"; Add-NotChecked 'Железо' $_.Exception.Message }
}

# ---------- ОС и обновления ----------
$osInfo = $null
Do-Section 'ОС и обновления' {
    try {
        $os = Get-CimInstance Win32_OperatingSystem -ErrorAction Stop
        $caption = [string]$os.Caption
        $version = [string]$os.Version
        $build   = [string]$os.BuildNumber
        $displayVersion = ''; $ubr = $null
        try {
            $cvOs = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -ErrorAction Stop
            if ($cvOs.PSObject.Properties['DisplayVersion'] -and $cvOs.DisplayVersion) { $displayVersion = [string]$cvOs.DisplayVersion }
            if ($cvOs.PSObject.Properties['UBR'] -and $null -ne $cvOs.UBR) { $ubr = [int]$cvOs.UBR }
            if ($cvOs.PSObject.Properties['ProductName'] -and $cvOs.ProductName) { $productName = [string]$cvOs.ProductName } else { $productName = $caption }
        } catch { $productName = $caption; Add-NotChecked 'Revision ОС (UBR)' 'Не удалось прочитать UBR из реестра CurrentVersion.' }

        $osMajor = 0; $osMinor = 0
        if ($version -match '^(\d+)\.(\d+)') { $osMajor = [int]$Matches[1]; $osMinor = [int]$Matches[2] }
        $mm = "$osMajor.$osMinor"
        $eolRow = $null
        if ($caption -match 'Windows Server') {
            foreach ($row in $EOL.OS) {
                $pattern = $null
                if ($row -is [System.Collections.IDictionary] -and $row.Contains('ProductPattern')) { $pattern = [string]$row['ProductPattern'] }
                if ($pattern -and $caption -match $pattern) { $eolRow = $row; break }
            }
            if (-not $eolRow) { $eolRow = $EOL.OS | Where-Object { $_.Contains('MajorMinor') -and $_['MajorMinor'] -eq $mm } | Select-Object -First 1 }
        } elseif ($caption -match 'Windows 10' -and $caption -notmatch 'LTSC|LTSB') {
            $eolRow = $EOL.OS | Where-Object { $_.Contains('ProductPattern') -and $_['ProductPattern'] -eq 'Windows 10' } | Select-Object -First 1
            Add-NotChecked 'Статус участия Windows 10 ESU' 'Скрипт не подтверждает регистрацию устройства в ESU; получение обновлений после 14.10.2025 требует отдельной проверки.'
        } elseif ($caption -match 'Windows 10' -and $caption -match 'LTSC|LTSB') {
            Add-NotChecked 'Жизненный цикл Windows 10 LTSC/LTSB' 'Для LTSC/LTSB срок зависит от выпуска; не сопоставлен автоматически.'
        }
        $osEolDate = $null
        if ($eolRow -and $eolRow['EolDate']) {
            try { $osEolDate = [datetime]::ParseExact([string]$eolRow['EolDate'], 'yyyy-MM-dd', [System.Globalization.CultureInfo]::InvariantCulture) } catch {}
        }
        $osEolKnown = [bool]$eolRow
        $osIsEol = [bool]($osEolDate -and $osEolDate.Date -lt (Get-Date).Date)

        $latestBuild = $null
        if ($build -and $ubr -ne $null -and $EOL.OsLatestBuilds.ContainsKey($build)) { $latestBuild = $EOL.OsLatestBuilds[$build] }
        $fullBuild = if ($ubr -ne $null) { "$build.$ubr" } else { $build }
        $buildBehind = $false
        if ($latestBuild -and $ubr -ne $null) {
            try {
                $buildBehind = ([version]$fullBuild -lt [version]$latestBuild.Version)
                if (-not ($caption -match 'Windows 10' -and $caption -notmatch 'LTSC|LTSB')) {
                    $referenceFresh=((Get-Date).Date-[datetime]::ParseExact($latestBuild.AsOf,'yyyy-MM-dd',[cultureinfo]::InvariantCulture)).TotalDays -le $ReferenceMaxAgeDays
                    Set-RuleCondition 'OS_BUILD_BEHIND' $buildBehind ($buildBehind -or $referenceFresh)
                    if (-not $referenceFresh) {Add-NotChecked 'Актуальность справочника ОС' 'Контрольная сборка старше допустимого срока справочника; текущая актуальность требует сверки.' 'SourceLimitation'}
                }
            } catch { $buildBehind = $false }
        } elseif ($latestBuild -and $ubr -eq $null) {
            Add-NotChecked 'Сравнение сборки ОС' 'Известна контрольная сборка, но UBR не прочитан.'
        }
        $hotfixes = @()
        try { $hotfixes = @(Get-CimInstance Win32_QuickFixEngineering -ErrorAction SilentlyContinue | Sort-Object InstalledOn -Descending) } catch {}
        $lastHotfix = if ($hotfixes.Count -gt 0) { $hotfixes[0] } else { $null }
        $lastHotfixKB = ''; $lastHotfixDate = $null; $daysSinceHotfix = -1
        if ($lastHotfix) {
            if ($lastHotfix.PSObject.Properties['HotFixID']) { $lastHotfixKB = [string]$lastHotfix.HotFixID }
            if ($lastHotfix.PSObject.Properties['InstalledOn'] -and $lastHotfix.InstalledOn) {
                try { $lastHotfixDate = [datetime]$lastHotfix.InstalledOn; $daysSinceHotfix = ((Get-Date) - $lastHotfixDate).Days } catch {}
            }
        } else { Add-NotChecked 'История QFE' 'Win32_QuickFixEngineering не вернул данных.' }
        if ($daysSinceHotfix -gt $EOL.OsNoUpdatesWarnDays) {
            Add-NotChecked 'История обновлений QFE' 'Последняя запись Win32_QuickFixEngineering старая, но QFE не отражает все способы установки обновлений.'
        }
        $pendingReboot=$false
        $pendingReasons=@()
        $script:FreeOsReboot=Get-FreeRebootSignals
        $rebootAssessment=Get-FreeRebootAssessment $script:FreeOsReboot
        $pendingReboot=$rebootAssessment.detected
        $pendingReasons=@($rebootAssessment.markers)

        $eolReason = if ($eolRow) { "$($eolRow['Name']) (окончание стандартного обслуживания $($eolRow['EolDate']))" } else { '' }
        $script:osInfo = [PSCustomObject]@{
            Caption = $caption; ProductName = $productName; Version = $version; Build = $build
            UBR = $ubr; FullBuild = $fullBuild; DisplayVersion = $displayVersion
            LatestBuild = if ($latestBuild) { $latestBuild.Version } else { '' }
            LatestBuildAsOf = if ($latestBuild) { $latestBuild.AsOf } else { '' }
            BuildBehind = $buildBehind
            LastHotfixKB = $lastHotfixKB
            LastHotfixDate = if ($lastHotfixDate) { $lastHotfixDate.ToString('yyyy-MM-dd') } else { '' }
            DaysSinceHotfix = $daysSinceHotfix
            PendingReboot = $pendingReboot
            EOL = $osIsEol; EOLKnown = $osEolKnown; EOLReason = $eolReason
        }

        if ($null -ne $osEolDate) { Set-RuleCondition 'OS_EOL' $osIsEol $true }
        if ($osIsEol) {
            if ($caption -match 'Windows 10' -and $caption -notmatch 'LTSC|LTSB') {
                Add-Finding -Id 'OS_EOL' -Severity 'Medium' -Unreliable `
                    -Evidence ("{0} {1}, build {2}; стандартное обслуживание завершилось {3}; статус ESU не подтверждён" -f $caption, $displayVersion, $fullBuild, $eolRow['EolDate']) `
                    -WhyBusiness 'Стандартное обслуживание этой редакции Windows 10 завершилось. Для части устройств могут применяться программы ESU; наличие действующего права и получение обновлений нужно подтвердить.' `
                    -WhyTech "Windows 10 22H2: дата окончания стандартного обслуживания $($eolRow['EolDate']). Скрипт не подтверждает зачисление в ESU." `
                    -Fix 'Проверить редакцию, участие в ESU и фактическое получение ежемесячных обновлений; планировать переход на поддерживаемую ОС.'
            } else {
                Add-Finding -Id 'OS_EOL' `
                    -Evidence ("{0} (version {1}, build {2}, расширенная поддержка завершилась {3})" -f $caption, $version, $fullBuild, $eolRow['EolDate']) `
                    -WhyBusiness 'Завершилась расширенная поддержка этой версии Windows Server. Проверьте наличие и применимость ESU.' `
                    -WhyTech "$($eolRow['Name']): окончание расширенной поддержки $($eolRow['EolDate']) по Microsoft Lifecycle." `
                    -Fix 'Планировать переход на поддерживаемую версию; отдельно проверить право на ESU.'
            }
        } elseif (-not $osEolKnown -and $caption -match 'Windows Server') {
            Add-NotChecked 'Жизненный цикл Windows Server' 'Название/сборка Windows Server отсутствует в локальной таблице EOL.'
        }

        if ($buildBehind -and $latestBuild -and -not ($caption -match 'Windows 10' -and $caption -notmatch 'LTSC|LTSB')) {
            $hotfixHint = if ($daysSinceHotfix -ge 0 -and $lastHotfixKB) {
                ("Последний QFE-индикатор: {0} от {1} ({2} дн. назад)." -f $lastHotfixKB, $script:osInfo.LastHotfixDate, $daysSinceHotfix)
            } else { 'Записей QFE нет или они не прочитаны.' }
            $uptimeHint = if ($script:hardware -and $script:hardware.UptimeHuman) { "Uptime: $($script:hardware.UptimeHuman)." } else { '' }
            $win10Note = if ($caption -match 'Windows 10') {
                ' Для Windows 10 22H2 используется последняя стандартная ревизия до окончания поддержки; участие устройства в ESU не проверяется.'
            } else { '' }
            Add-Finding -Id 'OS_BUILD_BEHIND' -Severity $(if ($build -eq '20348' -and $daysSinceHotfix -ge $OsBuildHighDays -and $ubr -lt 5622) {'High'} else {'Medium'}) -Unreliable `
                -Evidence ("Текущая сборка {0}; в справочнике Microsoft на {1} указана {2} ({3})" -f $fullBuild, $latestBuild.AsOf, $latestBuild.Version, $latestBuild.Product) `
                -WhyBusiness 'Сборка ОС ниже последней опубликованной в справочнике на дату сверки.' `
                -WhyTech ("Сравнивается номер Build.UBR с опубликованной контрольной сборкой. {0} {1}{2} Скрипт не видит политику отсрочки обновлений и состояние WSUS/SCCM/Intune." -f $hotfixHint, $uptimeHint, $win10Note) `
                -Fix 'Сверить устройство с WSUS/SCCM/Intune и установить одобренные накопительные обновления.'
        }

        if ($pendingReboot) {
            Set-RuleCondition 'OS_PENDING_REBOOT' $true $rebootAssessment.complete
            $uptimeDaysForReboot = -1
            try { if ($os.LastBootUpTime) { $uptimeDaysForReboot = [int]((Get-Date) - $os.LastBootUpTime).TotalDays } } catch {}
            $renameOnly = ($rebootAssessment.severity -eq 'Low')
            $techMsg = if ($renameOnly) { 'Есть отложенные файловые операции. Источник и необходимость перезапуска требуют уточнения.' } else { 'Есть системный маркер CBS или Windows Update.' }
            Add-Finding -Id 'OS_PENDING_REBOOT' -Severity $(if ($renameOnly) {'Low'} else {'Medium'}) -Unreliable `
                -Evidence ("Причины: {0}; uptime: {1} д" -f ($pendingReasons -join ', '), $uptimeDaysForReboot) `
                -WhyBusiness 'Отложенные операции могут потребовать согласованного обслуживания.' `
                -WhyTech $techMsg `
                -Fix 'Уточнить источник флага и необходимость обслуживания. Согласовать перезапуск, если он необходим.'
        }
        Write-Host ("    {0} | build {1} | hotfix {2} ({3}) | EOL={4} (known={5}) | pendingReboot={6}" -f $caption, $fullBuild, $lastHotfixKB, $script:osInfo.LastHotfixDate, $osIsEol, $osEolKnown, $pendingReboot)
    } catch { Write-Warn2 "OS: $($_.Exception.Message)"; Add-NotChecked 'ОС и обновления' $_.Exception.Message }
}

# ---------- Платформы 1С (с 1C_OUTDATED v4.2.0) ----------
$platforms = @()
Do-Section 'Платформы 1С' {
    foreach ($root in @('C:\Program Files\1cv8', 'C:\Program Files (x86)\1cv8', 'D:\Program Files\1cv8', 'D:\Program Files (x86)\1cv8')) {
        if (-not (Test-Path -LiteralPath $root)) { continue }
        Get-ChildItem -LiteralPath $root -Directory -ErrorAction SilentlyContinue |
            Where-Object { $_.Name -match '^\d+\.\d+\.\d+\.\d+$' } |
            ForEach-Object {
                $ver = $_.Name
                $ragent = Join-Path $_.FullName 'bin\ragent.exe'
                $exists = Test-Path -LiteralPath $ragent
                $script:platforms += [PSCustomObject]@{ Version = $ver; Path = $_.FullName; RagentExists = $exists }
            }
    }
    if (@($platforms).Count -eq 0) { Write-Warn2 'Платформа 1С не обнаружена в стандартных путях (проверьте нестандартную установку вручную).' }

    # Наборы (major.minor), реально установленные на хосте.
    $installedBranches = @{}
    foreach ($p in $platforms) {
        $parts = $p.Version -split '\.'
        if (@($parts).Count -ge 3) {
            $major = [int]$parts[0]; $minor = [int]$parts[1]; $patch = [int]$parts[2]
            $branch = "$major.$minor"
            if (-not $installedBranches.ContainsKey($branch)) { $installedBranches[$branch] = @() }
            $installedBranches[$branch] += [PSCustomObject]@{ Version = $p.Version; Major = $major; Minor = $minor; Patch = $patch; Path = $p.Path }
        }
    }

    $platformEolEvaluated=0; $platformPatchEvaluated=0
    foreach ($p in $platforms) {
        $parts = $p.Version -split '\.'
        if (@($parts).Count -lt 3) { continue }
        $major = [int]$parts[0]; $minor = [int]$parts[1]; $patch = [int]$parts[2]
        $branch = "$major.$minor"

        # Старое правило PLATFORM_EOL: 8.3 < 24 (минимально поддерживаемая ветка).
        if ($major -eq 8 -and $minor -eq 3) { $platformEolEvaluated++ }
        if ($major -eq 8 -and $minor -eq 3 -and $patch -lt $EOL.PlatformMinPatch83) {
            Add-Finding -Id 'PLATFORM_EOL' `
                -Evidence ("Платформа {0} ({1})" -f $p.Version, $p.Path) `
                -WhyBusiness 'Платформа не получает обновлений безопасности.' `
                -WhyTech "Версия ниже 8.3.$($EOL.PlatformMinPatch83) — проверьте актуальную поддерживаемую ветку на releases.1c.ru." `
                -Fix 'Обновить платформу до поддерживаемой ветки 8.3 (рекомендуется 8.3.24+ или 8.5.x).'
            continue
        }

        # v4.2.0: 1C_OUTDATED — сравнение с последним релизом в ветке.
        if ($EOL.Platform1C.ContainsKey($branch)) {
            $branchInfo = $EOL.Platform1C[$branch]
            $platformPatchEvaluated++
            if ($patch -lt [int]$branchInfo.LatestPatch) {
                Add-Finding -Id '1C_OUTDATED' -Severity 'Medium' -Unreliable `
                    -Evidence ("Установлена платформа {0}; последний релиз ветки {1} на {2}: {3}" -f $p.Version, $branch, $branchInfo.AsOf, $branchInfo.LatestBuild) `
                    -WhyBusiness 'На сервере обнаружена установленная версия платформы ниже последнего известного patch-релиза этой ветки. Это повод проверить, используется ли она и требуется ли обновление.' `
                    -WhyTech ("Версия {0} обнаружена в каталоге установки и ниже последней в ветке {1} ({2}). Наличие каталога не доказывает, что эта версия используется работающим кластером; активную версию и совместимость конфигурации нужно проверить отдельно." -f $p.Version, $branch, $branchInfo.LatestBuild) `
                    -Fix ('Спланировать обновление до ' + $branchInfo.LatestBuild + ' после проверки совместимости конфигурации; не смешивать обновление платформы и релиза конфигурации в одном окне.')
            }
        } else {
            Add-NotChecked "Актуальность платформы 1С $($p.Version)" 'Ветка отсутствует в локальной таблице актуальных релизов 1С; автоматический вывод не делается. Проверьте releases.1c.ru.'
        }
    }

    if ($platformEolEvaluated -gt 0) { Set-BoundedRuleCoverage @('PLATFORM_EOL') }
    if ($platformPatchEvaluated -gt 0) { Set-BoundedRuleCoverage @('1C_OUTDATED') }

    # Info: если есть 8.5, но на хосте используется 8.3 — рекомендация миграции.
    if ($installedBranches.ContainsKey('8.5') -and $installedBranches.ContainsKey('8.3')) {
        $has85 = @($installedBranches['8.5'] | Where-Object { $_.Patch -ge $EOL.Platform1C['8.5'].MinSupportedPatch }).Count -gt 0
        $hasOld83 = @($installedBranches['8.3'] | Where-Object { $_.Patch -lt $EOL.Platform1C['8.3'].LatestPatch }).Count -gt 0
        if ($has85 -and $hasOld83) {
            Add-NotChecked 'Рекомендация миграции 8.3 → 8.5' 'На сервере установлены обе ветки (8.3 и 8.5). Часть 8.3-платформ ниже актуальной. Рассмотрите миграцию кластера/баз на 8.5 в согласованное окно; автоматический вывод о необходимости миграции не делается.'
        }
    }
    if (@($platforms).Count -gt 0) {
        Write-Host ("    найдено платформ 1С: {0} (веток: {1})" -f @($platforms).Count, ($installedBranches.Keys -join ', '))
    }
}

# ---------- Службы ----------
$svcList = @()
$svcEnriched = @()
$script:svcClassification = @{}
$script:localAdminMembers = @()
$script:localAdminMemberSids = @()
$localAdminObjects = @()
$script:ServiceAuditSource=@()
$script:ServiceAuditSourceKnown=$false
Do-Section 'Службы' {
    $svcSourceErrors=@()
    $all = @(Get-CimInstance Win32_Service -ErrorAction SilentlyContinue -ErrorVariable svcSourceErrors)
    $script:ServiceAuditSource=@($all)
    $script:ServiceAuditSourceKnown=([bool]($all.Count -gt 0 -and @($svcSourceErrors).Count -eq 0))
    if (@($all).Count -eq 0) { Add-NotChecked 'Службы' 'Win32_Service недоступен'; return }
    try {
        $localAdminObjects = @(Get-LocalGroupMember -SID 'S-1-5-32-544' -ErrorAction Stop)
        $script:localAdminMembers = @($localAdminObjects | ForEach-Object { $_.Name })
        $script:localAdminMemberSids = @($localAdminObjects | ForEach-Object { if ($_.SID) { $_.SID.Value } })
    } catch { Add-NotChecked 'Членство служебных учёток в Administrators' $_.Exception.Message }
    if (-not $script:localAdminMembers) { $script:localAdminMembers = @() }
    if (-not $script:localAdminMemberSids) { $script:localAdminMemberSids = @() }
    $nestedAdminGroups = @($localAdminObjects | Where-Object { $_.ObjectClass -eq 'Group' })
    if (@($nestedAdminGroups).Count -gt 0) {
        Add-NotChecked 'Членство служб в Administrators через вложенные группы' 'В локальную группу Administrators добавлены другие группы. Проверьте членство служебных учётных записей вручную.'
    }
    $script:svcList = @($all | Where-Object {
        (Test-IsOneCService $_) -or
        $_.Name -match '^(pgsql|postgres|LicServer|Sentinel|MSSQL|SQLSERVERAGENT|SQLBrowser|SQLWriter|hasplms)'
    })
    $oneCSeen=0; $oneCStartKnown=0; $oneCSystemHit=$false

    foreach ($s in $svcList) {
        $isOneCService = Test-IsOneCService $s
        $startName = if ($s.StartName) { $s.StartName } else { '' }
        $isSystemServiceAccount = ($startName -match '^(NT AUTHORITY\\SYSTEM|LocalSystem|SYSTEM)$')
        $isMemberOfAdmins = if ($isSystemServiceAccount) { $false } else { Test-AccountInLocalAdmins $startName }
        $securityInfo = Get-ServiceSecurityInfo -name $s.Name -displayName $s.DisplayName -startName $startName -isLocalAdmin $isMemberOfAdmins
        $serviceKey = [string]$s.Name
        $script:svcClassification[$serviceKey] = [PSCustomObject]@{
            IsOneCService = [bool]$isOneCService
            IsLocalAdmin = [bool]$isMemberOfAdmins
            SecurityInfo = $securityInfo
            StartName = $startName
        }
        if (-not $isOneCService) { continue }
        $oneCSeen++
        if (-not [string]::IsNullOrWhiteSpace([string]$startName)) { $oneCStartKnown++ }
        if ($isSystemServiceAccount) { $oneCSystemHit=$true }
        if (-not $isSystemServiceAccount -and ($isMemberOfAdmins)) {
            Add-Finding -Id '1C_SVC_ADMIN' `
                -Evidence ("{0}: {1}" -f $s.Name, $startName) `
                -WhyBusiness 'Компромисс службы 1С = полный контроль над сервером.' `
                -WhyTech 'Служба работает под учётной записью — членом группы Administrators.' `
                -Fix 'Создать служебную учётную запись без прав администратора и перевести службу на неё.'
        } elseif ($startName -match '^(NT AUTHORITY\\SYSTEM|LocalSystem|SYSTEM)$') {
            Add-Finding -Id '1C_SVC_SYSTEM' `
                -Evidence ("{0}: {1}" -f $s.Name, $startName) `
                -WhyBusiness 'Если злоумышленник сможет выполнить код в контексте этой службы, последствия могут затронуть весь сервер.' `
                -WhyTech 'Настроенная учётная запись службы — LocalSystem (SYSTEM). Это контекст с максимальными локальными привилегиями Windows; сама по себе уязвимость или RCE в другом процессе 1С не означает автоматического получения SYSTEM.' `
                -Fix 'Проверить, поддерживает ли продукт запуск под выделенной служебной учётной записью с минимально необходимыми правами. Не менять учётную запись системной службы без проверки требований производителя.'
        }
    }
    if ($oneCSeen -gt 0) {
        Set-RuleCondition '1C_SVC_SYSTEM' $oneCSystemHit ($script:ServiceAuditSourceKnown -and $oneCStartKnown -eq $oneCSeen)
        if ($oneCStartKnown -gt 0) { Set-BoundedRuleCoverage @('1C_SVC_ADMIN') }
    } elseif ($script:ServiceAuditSourceKnown) {
        Set-RuleAssessment '1C_SVC_SYSTEM' 'NotApplicable' $false
        Set-RuleAssessment '1C_SVC_ADMIN' 'NotApplicable' $false
    }
    if (@($svcList).Count -eq 0) { Write-Warn2 'Службы 1С/PostgreSQL/MSSQL не найдены.' }
}

# ---------- srvinfo + файлы кластера ----------
$srvinfoPaths = @()
$clusterFiles = @()
$clusterInfo = @()
$clusterFileAnalysis = @()
$agentAccountByPath = @{}
Do-Section 'Файлы кластера (srvinfo)' {
    foreach ($s in ($svcList | Where-Object { $_.Name -match 'Server Agent' -or $_.Name -match 'srv1cv' -or $_.DisplayName -match 'Агент сервера' })) {
        if ($s.PathName -match '-d\s+"([^"]+)"') {
            $p = $Matches[1]
            $script:srvinfoPaths += $p
            $script:agentAccountByPath[$p] = $(if ($s.StartName) { $s.StartName } else { '' })
        }
    }
    foreach ($root in @('C:\Program Files\1cv8', 'D:\Program Files\1cv8', 'C:\Program Files (x86)\1cv8')) {
        if (Test-Path -LiteralPath $root) {
            Get-ChildItem -LiteralPath $root -Directory -Filter 'srvinfo*' -ErrorAction SilentlyContinue | ForEach-Object { $script:srvinfoPaths += $_.FullName }
        }
    }
    $script:srvinfoPaths = @($srvinfoPaths | Select-Object -Unique)
    if (@($srvinfoPaths).Count -eq 0) { Add-NotChecked 'srvinfo' 'Каталог не найден в стандартных путях и не извлечён из командной строки службы.' }

    $checkNames = @('1CV8Clst.lst', '1CV8Clsto.lst', 'logcfg.xml', 'rescntsrv.lst', '1cv8wsrv.lst')
    $adminCouldNotValidateRead = $false
    foreach ($sp in $srvinfoPaths) {
        if (-not (Test-Path -LiteralPath $sp)) { continue }
        $svcAccount = if ($agentAccountByPath.ContainsKey($sp)) { [string]$agentAccountByPath[$sp] } else { '' }
        $svcAccountKnown = -not [string]::IsNullOrWhiteSpace($svcAccount)
        try {$regDirs=@(Get-ChildItem -LiteralPath $sp -Directory -ErrorAction Stop | Where-Object {$_.Name -like 'reg_*' -and -not ($_.Attributes -band [IO.FileAttributes]::ReparsePoint)})}
        catch {$script:FreeLogSummary.AccessDenied++;Add-NotChecked 'Журнал регистрации' 'Каталоги reg_* недоступны.' 'UnknownOrIncomplete';continue}
        foreach ($rd in $regDirs) {
            $clstPath = Join-Path $rd.FullName '1CV8Clst.lst'
            $clstRead = if (Test-Path -LiteralPath $clstPath -ErrorAction SilentlyContinue) { Read-TextAuto $clstPath } else { $null }
            $parsed = Parse-ClusterFile $clstPath $clstRead
            $hasLogcfg = Test-Path -LiteralPath (Join-Path $rd.FullName 'logcfg.xml')
            $hasFailover = Test-Path -LiteralPath (Join-Path $rd.FullName '1CV8Clsto.lst')
            $clstSizeKB = 0
            if (Test-Path -LiteralPath $clstPath) { $clstSizeKB = [math]::Round((Get-Item -LiteralPath $clstPath).Length / 1KB, 1) }
            $script:clusterInfo += [PSCustomObject]@{
                RegPath = $rd.FullName; ClusterGuid = $parsed.ClusterGuid; ClusterName = $parsed.ClusterName
                Port = $parsed.Port; Host = $parsed.Host; ClstSizeKB = $clstSizeKB
                HasLogcfg = $hasLogcfg; HasFailover = $hasFailover
            }
            foreach ($n in $checkNames) {
                $fp = Join-Path $rd.FullName $n
                $exists = Test-Path -LiteralPath $fp
                $size = 0
                if ($exists) {
                    $size = [math]::Round((Get-Item -LiteralPath $fp).Length / 1KB, 1)
                    $script:clusterFiles += [PSCustomObject]@{ Path = $fp; Name = $n; SizeKB = $size; RegDir = $rd.FullName }
                    $icaclsFix = if ($svcAccountKnown) {
                        "icacls `"$($rd.FullName)`" /inheritance:r /grant:r `"*S-1-5-32-544:(OI)(CI)F`" `"*S-1-5-18:(OI)(CI)F`" `"$svcAccount`":(OI)(CI)F"
                    } else {
                        'Ограничить ACL каталога srvinfo: оставить полный доступ Administrators (SID S-1-5-32-544), SYSTEM (SID S-1-5-18) и фактической учётной записи службы агента 1С.'
                    }
                    if ($n -in @('1CV8Clst.lst', '1CV8Clsto.lst')) {
                        $read = if ($n -eq '1CV8Clst.lst' -and $null -ne $clstRead -and $clstRead.Encoding -ne 'error') { $clstRead } else { Read-TextAuto $fp }
                        if ($IsAdmin) { $adminCouldNotValidateRead = $true }
                        elseif ($read.Encoding -ne 'error' -and $read.Text -match '(?im)^\s*(DBSrvr|DB|DBUID|DBPwd)\s*=') {
                            Add-Finding -Id 'SRVINFO_READABLE' `
                                -Evidence ("Текущий пользователь {0} прочитал {1} ({2} КБ); обнаружены поля подключения к СУБД" -f $CurrentUser, $fp, $size) `
                                -WhyBusiness 'Непривилегированная учётная запись смогла прочитать конфигурацию кластера с полями подключения к СУБД.' `
                                -WhyTech 'Чтение подтверждено File.ReadAllBytes; в тексте найдены поля DB/DBSrvr/DBUID/DBPwd. Наличие поля не доказывает, что пароль в открытом виде.' `
                                -Fix $icaclsFix
                        } elseif ($read.Encoding -ne 'error') {
                            Add-NotChecked "Содержимое $fp" 'Файл прочитан, но ожидаемые поля подключения к СУБД не обнаружены.'
                        } else {
                            Add-NotChecked "Чтение $fp" 'Файл существует, но текущая учётная запись не смогла подтвердить чтение.'
                        }
                    }
                }
                $analysis = Get-ClusterFileInfo -name $n -sizeKB $size -exists $exists
                $script:clusterFileAnalysis += [PSCustomObject]@{
                    RegPath = $rd.FullName; File = $n
                    Purpose = $analysis.Purpose; Status = $analysis.Status
                    Meaning = $analysis.Meaning; Recommendation = $analysis.Recommendation
                    Exists = $exists; SizeKB = $size
                }
            }
            $clstRead = $null
            $read = $null
        }
    }
    if ($adminCouldNotValidateRead) {
        Add-NotChecked 'Доступ к чувствительным файлам srvinfo' 'Запуск с правами администратора. Нельзя достоверно определить, сможет ли обычный пользователь прочитать файлы; повторите проверку под непривилегированной учётной записью.'
    }
}

# ---------- Строки подключения к СУБД ----------
Do-Section 'Строки подключения к СУБД' {
    $dbUidKnown=0; $dbServerKnown=0
    $sqlHints = @()
    $sqlHintsAttempted = $false
    foreach ($cf in ($clusterFiles | Where-Object { $_.Name -eq '1CV8Clst.lst' })) {
        $dbReadClock = [Diagnostics.Stopwatch]::StartNew()
        $script:Perf.db_files++
        $content = (Read-TextAuto $cf.Path).Text
        $script:Perf.db_read_ms += $dbReadClock.Elapsed.TotalMilliseconds
        if (-not $content) { continue }
        $dbParseClock = [Diagnostics.Stopwatch]::StartNew()
        $blocks = $content -split '}'
        $script:Perf.db_blocks += @($blocks).Count
        foreach ($block in $blocks) {
            if ($block -match 'DB=([^;]+)') {
                $db = $Matches[1]
                $srvr = if ($block -match 'DBSrvr=([^;]+)') { $Matches[1] } else { '' }
                $uid  = if ($block -match 'DBUID=([^;]+)') { $Matches[1] } else { '' }
                if (-not [string]::IsNullOrWhiteSpace($uid)) { $dbUidKnown++ }
                if (-not [string]::IsNullOrWhiteSpace($srvr)) { $dbServerKnown++ }
                if ($uid -ieq 'sa') {
                    $srvDisplay = $srvr
                    if ($srvr -match '^(localhost|127\.0\.0\.1|\.)$' -or $srvr -ieq $ComputerName) {
                        $script:Perf.db_sql_hint_requests++
                        if (-not $sqlHintsAttempted) {
                            $sqlHintsAttempted = $true
                            $script:Perf.db_sql_hint_queries++
                            $dbQueryClock = [Diagnostics.Stopwatch]::StartNew()
                            try { $sqlHints = @(Get-LocalSqlInstanceNames) }
                            catch {
                                $script:Perf.db_sql_hint_failures++
                                Add-NotChecked 'SQL instance hints' 'Не удалось получить снимок служб SQL; экземпляр не уточнён' 'UnknownOrIncomplete'
                            } finally { $script:Perf.db_sql_hint_ms += $dbQueryClock.Elapsed.TotalMilliseconds }
                        }
                        if (@($sqlHints).Count -eq 1) { $srvDisplay = "$srvr (instance: $($sqlHints[0]))" }
                        elseif (@($sqlHints).Count -gt 1) { $srvDisplay = "$srvr (кандидаты: $($sqlHints -join ', '))" }
                        else { $srvDisplay = "$srvr (instance не идентифицирован)" }
                    }
                    Add-Finding -Id 'SA_IN_USE' -Unreliable `
                        -Evidence ("БД={0}, сервер={1}, пользователь={2}" -f (Protect-Name $db), (Protect-Name $srvDisplay), $uid) `
                        -WhyBusiness 'В сохранённых параметрах 1С указано имя sa. Если эти параметры применяются, привилегированное подключение увеличивает последствия компрометации.' `
                        -WhyTech 'Статическая запись, а не сеанс подключения. Фактическое существование роли, права и использование не подтверждены.' `
                        -Fix 'Создать отдельную учётную запись для каждой базы/приложения с минимально необходимыми правами; отключить sa, если это совместимо с эксплуатацией.'
                } elseif ($uid -ieq 'postgres') {
                    Add-Finding -Id 'PG_DEFAULT_SUPERUSER_NAME' -Unreliable `
                        -Evidence ("БД={0}, сервер={1}, пользователь={2}" -f (Protect-Name $db), (Protect-Name $srvr), $uid) `
                        -WhyBusiness '1С подключается к PostgreSQL под учётной записью с типовым именем postgres.' `
                        -WhyTech 'Имя postgres часто принадлежит суперпользователю в стандартной установке, но одно имя не подтверждает фактические атрибуты роли.' `
                        -Fix 'Проверить атрибуты роли через администратора PostgreSQL и при необходимости создать отдельную роль 1С с минимальными правами.'
                }
                if ($srvr -match '^(localhost|127\.0\.0\.1|\.)$' -or $srvr -ieq $ComputerName) {
                    Add-Finding -Id 'CO_LOCATED' -Severity 'Info' `
                        -Title 'Архитектурная особенность: 1С и СУБД размещены на одном сервере' `
                        -Evidence ("БД={0}, сервер={1}" -f (Protect-Name $db), (Protect-Name $srvr)) `
                        -WhyBusiness 'Совместное размещение само по себе не является уязвимостью. Оно повышает последствия компрометации сервера и требует особенно строгого контроля локальных пользователей и служб.' `
                        -WhyTech '1С и СУБД используют один хост; фактический риск зависит от разграничения доступа, сегментации и изоляции процессов.' `
                        -Fix 'Проверить, работают ли на сервере интерактивные пользователи, и оценить необходимость разделения ролей/сегментов.'
                }
            }
        }
    $script:Perf.db_parse_and_findings_ms += $dbParseClock.Elapsed.TotalMilliseconds
    }
    if ($dbUidKnown -gt 0) { Set-BoundedRuleCoverage @('SA_IN_USE','PG_DEFAULT_SUPERUSER_NAME') }
    if ($dbServerKnown -gt 0) { Set-BoundedRuleCoverage @('CO_LOCATED') }

    Write-Host ('    Performance DB: files={0}; blocks={1}; SQL hint requests={2}; actual queries={3}; query ms={4:N0}' -f $script:Perf.db_files,$script:Perf.db_blocks,$script:Perf.db_sql_hint_requests,$script:Perf.db_sql_hint_queries,$script:Perf.db_sql_hint_ms)
}

# ---------- ACL на srvinfo ----------
Do-Section 'ACL на srvinfo' {
    foreach ($sp in $srvinfoPaths) {
        if (-not (Test-Path -LiteralPath $sp)) { continue }
        $svcAccount = if ($agentAccountByPath.ContainsKey($sp)) { $agentAccountByPath[$sp] } else { 'учётная запись агента сервера' }
        try {
            $acl = Get-Acl -LiteralPath $sp -ErrorAction Stop
            foreach ($ace in $acl.Access) {
                if ($ace.AccessControlType -ne 'Allow' -or ($ace.PropagationFlags -band [Security.AccessControl.PropagationFlags]::InheritOnly)) { continue }
                $sid = Get-IdentitySid $ace.IdentityReference
                if ($script:BroadAccessSids -contains $sid) {
                    $rights = [int64]$ace.FileSystemRights
                    if (($rights -band $script:BroadReadWriteMask) -eq 0) { continue }
                    $rightsStr = Format-FileSystemRights $ace.FileSystemRights
                    $bits=[long]$ace.FileSystemRights
                    $rightsStr += ('; List/read={0}; CreateFiles={1}; CreateDirectories={2}; Delete={3}; DeleteChild={4}; Inherited={5}; Inheritance={6}; Propagation={7}' -f [bool]($bits -band 1),[bool]($bits -band 2),[bool]($bits -band 4),[bool]($bits -band 65536),[bool]($bits -band 64),$ace.IsInherited,$ace.InheritanceFlags,$ace.PropagationFlags)
                    Add-Finding -Id 'SRVINFO_ACL' -Severity 'Medium' -Unreliable `
                        -Evidence ("{0}: {1} ({2}) => {3}" -f $sp, $ace.IdentityReference.Value, $sid, $rightsStr) `
                        -WhyBusiness 'В разрешениях каталога srvinfo обнаружена широкая группа.' `
                        -WhyTech 'Найдена Allow ACE для Users, Everyone, Authenticated Users или Anonymous Logon. Это потенциальное разрешение; эффективные права зависят также от Deny ACE, наследования и членства пользователя в группах. Если в этом прогоне сработал SCAN_LIMIT_REACHED, оценка неполная — перезапустите с увеличенным -MaxScanFiles и явным -ScanRoots.' `
                        -Fix 'Проверить ACL каталога и дочерних объектов; оставить доступ только необходимой учётной записи агента 1С, SYSTEM и администраторам. Не применять команду вслепую на работающем кластере.'
                }
            }
        } catch { Write-Warn2 "ACL $sp : $($_.Exception.Message)"; Add-NotChecked "ACL $sp" $_.Exception.Message }
    }
}

# ---------- Порты 1С ----------
$allListening = @()
$fw1cRuleExists = $false
Do-Section 'Порты 1С' {
    $portQuerySucceeded = $false
    $candidatePorts = @($KnownPortPurpose.Keys)
    $unresolvedOwners=0; $portHit=$false; $rasHit=$false
    $onecProcNames = @('ragent', 'rmngr', 'rphost', 'ras')
    try {
        $allConns = @(Get-NetTCPConnection -State Listen -ErrorAction Stop)
        $portQuerySucceeded = $true
        foreach ($c in $allConns) {
            $proc = Get-Process -Id $c.OwningProcess -ErrorAction SilentlyContinue
            if (-not $proc -or [string]::IsNullOrWhiteSpace([string]$proc.ProcessName)) { $unresolvedOwners++ }
            if ($proc -and ($onecProcNames -contains $proc.ProcessName)) {
                $script:allListening += [PSCustomObject]@{ Port = [int]$c.LocalPort; Address = $c.LocalAddress; PID = $c.OwningProcess; Proc = $proc.ProcessName }
            } elseif ((-not $proc) -and ($candidatePorts -contains [int]$c.LocalPort)) {
                Add-NotChecked "Владелец порта $($c.LocalPort)" "Сокет LISTEN обнаружен, но процесс PID $($c.OwningProcess) определить не удалось. Он не классифицирован как 1С."
            }
        }
    } catch {
        $portQuerySucceeded = $false
        Add-NotChecked 'Слушающие порты 1С' ("Не удалось получить список TCP-сокетов или владельцев: " + $_.Exception.Message)
    }
    $byPort = @($allListening | Group-Object -Property Port,Proc)
    foreach ($g in $byPort) {
        $allInterfaces = @($g.Group | Where-Object { $_.Address -in @('0.0.0.0', '::', '[::]') })
        if (@($allInterfaces).Count -gt 0) {
            $procNames = ($g.Group | ForEach-Object { $_.Proc } | Select-Object -Unique) -join ','
            $primaryProc = [string]$g.Group[0].Proc
            $info = Get-PortPurposeByProcess -port ([int]$g.Group[0].Port) -proc $primaryProc
            $isRas = @($g.Group | Where-Object { $_.Proc -eq 'ras' }).Count -gt 0
            $ruleId = if ($isRas) { 'RAS_PUBLIC' } else { 'PORT_PUBLIC' }
            if ($isRas) { $rasHit=$true } else { $portHit=$true }
            $addrs = ($allInterfaces | ForEach-Object { $_.Address } | Select-Object -Unique) -join ', '
            Add-Finding -Id $ruleId -Unreliable `
                -Evidence ("Порт {0} ({1}) слушает на {2}" -f $g.Group[0].Port, $procNames, $addrs) `
                -WhyBusiness $(if ($isRas) { 'Административный интерфейс 1С принимает соединения на всех интерфейсах. Его следует ограничить доверенными административными узлами.' } else { 'Компонент 1С принимает соединения на всех сетевых интерфейсах; доступность из конкретных сегментов нужно проверить отдельно.' }) `
                -WhyTech ("Локальная привязка LISTEN — 0.0.0.0/::. Это не доказывает доступность из Интернета или других VLAN: на неё влияют Firewall и сетевые ACL. Назначение: $($info.Purpose).") `
                -Fix $info.Rec
        }
    }
    if ($portQuerySucceeded) {
        Set-RuleCondition 'PORT_PUBLIC' $portHit ($unresolvedOwners -eq 0)
        Set-RuleCondition 'RAS_PUBLIC' $rasHit ($unresolvedOwners -eq 0)
    } elseif ($portHit -or $rasHit) { Set-BoundedRuleCoverage @('PORT_PUBLIC','RAS_PUBLIC') }
    if ($portQuerySucceeded -and @($allListening).Count -eq 0) {
        Add-NotChecked 'Слушающие порты 1С' 'Компоненты 1С не обнаружены среди TCP LISTEN либо процессы не запущены.'
    }
}

# ---------- Брандмауэр ----------
$fwProfilesAll = @()
Do-Section 'Брандмауэр' {
    try {
        $script:fwProfilesAll = @(Get-NetFirewallProfile -ErrorAction Stop)
        $activeProfileNames = @()
        $profileSourceKnown=$false; $categoryUnknown=0
        try {
            $netProfiles = @(Get-NetConnectionProfile -ErrorAction Stop)
            foreach ($np in $netProfiles) {
                switch ([string]$np.NetworkCategory) {
                    'DomainAuthenticated' { $activeProfileNames += 'Domain' }
                    'Private'             { $activeProfileNames += 'Private' }
                    'Public'              { $activeProfileNames += 'Public' }
                    default { $categoryUnknown++ }
                }
            }
            $activeProfileNames = @($activeProfileNames | Select-Object -Unique)
            $profileSourceKnown=$true
        } catch {
            Add-NotChecked 'Активный профиль сети' ("Get-NetConnectionProfile недоступен: " + $_.Exception.Message)
        }
        if (@($activeProfileNames).Count -gt 0) {
            $activeDisabled = @($fwProfilesAll | Where-Object { ($activeProfileNames -contains $_.Name) -and ($_.Enabled -eq $false) })
            $profileComplete=($profileSourceKnown -and $categoryUnknown -eq 0)
            foreach ($pn in $activeProfileNames) {
                $matched=@($fwProfilesAll | Where-Object { $_.Name -eq $pn })
                if ($matched.Count -ne 1 -or [string]$matched[0].Enabled -notin @('True','False')) { $profileComplete=$false }
            }
            Set-RuleCondition 'FW_PROFILE_OFF' ($activeDisabled.Count -gt 0) $profileComplete
            foreach ($p in $activeDisabled) {
                Add-Finding -Id 'FW_PROFILE_OFF' `
                    -Evidence ("Активный сетевой профиль {0}: Firewall Enabled=False" -f $p.Name) `
                    -WhyBusiness 'Для активного типа сети встроенный брандмауэр Windows отключён.' `
                    -WhyTech 'Профиль сопоставлен с активной сетевой категорией Get-NetConnectionProfile.' `
                    -Fix "Согласовать правила доступа и включить профиль: Set-NetFirewallProfile -Profile $($p.Name) -Enabled True"
            }
        } else {
            Add-NotChecked 'Профиль Windows Firewall' 'Активный сетевой профиль не определён; состояние неактивных профилей не трактуется как уязвимость.'
        }
        if (@($allListening).Count -gt 0) {
            Add-NotChecked 'Соответствие правил Firewall портам 1С' 'Автоматическое сопоставление всех действующих правил, портов, адресов и сетевых профилей не реализовано. Отсутствие правила с названием 1С не означает отсутствие фильтрации.'
        }
    } catch {
        Write-Warn2 "Firewall: $($_.Exception.Message)"
        Add-NotChecked 'Брандмауэр' $_.Exception.Message
    }
}

# ---------- Гигиена учётных записей (расширено в v4.2.0) ----------
$script:LocalAccountSummary = $null
Do-Section 'Учётные записи' {
    $admins = @()
    $adminsKnown = $false
    $samUsers = @()
    $samKnown = $false
    # Administrators
    try {
        $admins = @(Get-LocalGroupMember -SID 'S-1-5-32-544' -ErrorAction Stop)
        $adminsKnown = $true
        Set-RuleCondition 'LOCAL_ADMIN_COUNT' ($admins.Count -gt 3) $true
        if (@($admins).Count -gt 3) {
            Add-Finding -Id 'LOCAL_ADMIN_COUNT' `
                -Evidence ("Членов локальной группы Administrators: {0} — {1}" -f @($admins).Count, (($admins | ForEach-Object { Protect-Name $_.Name }) -join ', ')) `
                -WhyBusiness 'Большая группа привилегированных участников усложняет контроль доступа.' `
                -WhyTech 'Порог более трёх участников используется как эвристика; в группе могут находиться доменные группы, а не отдельные пользователи.' -Unreliable `
                -Fix 'Сократить группу Administrators до минимума, использовать именные учётки вместо общих.'
        }
        foreach ($m in $admins) {
            $serviceMatches=0
            if ($script:ServiceAuditSourceKnown -and $m.SID) {
                foreach ($service in $script:ServiceAuditSource) {
                    $name=[string]$service.StartName
                    if (-not $name -or $name -match '^(LocalSystem|NT AUTHORITY\\|NT SERVICE\\)') {continue}
                    if ($name.StartsWith('.\')) {$name="$env:COMPUTERNAME\$($name.Substring(2))"}
                    try {
                        $sid=([Security.Principal.NTAccount]::new($name)).Translate([Security.Principal.SecurityIdentifier]).Value
                        if ($sid -eq $m.SID.Value) {$serviceMatches++}
                    } catch {}
                }
            }
            if ($m.ObjectClass -eq 'User' -and ($serviceMatches -gt 0 -or $m.Name -match '(?i)usr1cv8|srv|svc|service|\$$')) {
                Add-Finding -Id 'SVC_ACCOUNT_IS_ADMIN' -Unreliable `
                    -Evidence ("{0}; совпадений SID с настройками служб: {1}; источник служб известен: {2}" -f (Protect-Name $m.Name),$serviceMatches,$script:ServiceAuditSourceKnown) `
                    -WhyBusiness 'Участник группы похож по имени на служебную или машинную учётную запись.' `
                    -WhyTech 'Эвристика имени прямого члена Administrators. Использование службой и эффективное членство отдельно требуют подтверждения.' `
                    -Fix 'Проверить, какая служба использует эту учётку, и перевести на права по минимуму необходимого.'
            }
        }
    } catch { Add-NotChecked 'Учётные записи — Administrators' $_.Exception.Message }

    # Single local SAM snapshot for Guest and account hygiene.
    try {
        $samUsers = @(Get-LocalUser -ErrorAction Stop)
        $samKnown = ($samUsers.Count -gt 0)
        if (-not $samKnown) { Add-NotChecked 'Локальные учётные записи' 'Источник не вернул локальных пользователей.' 'UnknownOrIncomplete' }
    } catch { Add-NotChecked 'Локальные учётные записи' 'Не удалось получить локальный SAM через Get-LocalUser.' 'UnknownOrIncomplete' }

    # UAC
    try {
        $uac = Get-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' -ErrorAction Stop
        $script:FreeUac=Get-FreeUacSummary $uac
        if ($script:FreeUac.behavior -eq 'AdminNoPrompt') {
            Add-Finding -Id 'UAC_ADMIN_NO_PROMPT' -Evidence 'EnableLUA=1; ConsentPromptBehaviorAdmin=0' -WhyBusiness 'Повышение применимого административного токена может происходить без запроса согласия.' -WhyTech 'Политика административного токена отличается от ConsentPromptBehaviorUser обычного пользователя. UAC не является самостоятельной границей безопасности.' -Fix 'Согласовать защищённый рабочий стол и политику запроса с владельцем Windows.'
            Set-RuleCondition 'UAC_ADMIN_NO_PROMPT' $true $true
        } elseif ($script:FreeUac.behavior -ne 'Unknown') { Set-RuleCondition 'UAC_ADMIN_NO_PROMPT' $false $true }
        $enableLUA = if ($uac -and $uac.PSObject.Properties['EnableLUA']) { $uac.EnableLUA } else { $null }
        if ($enableLUA -is [int] -and $enableLUA -in @(0,1)) { Set-RuleCondition 'UAC_DISABLED' ($enableLUA -eq 0) $true }
        if ($enableLUA -eq 0) {
            Add-Finding -Id 'UAC_DISABLED' -Evidence 'EnableLUA = 0' `
                -WhyBusiness 'Административные учётные записи запускают приложения без фильтрации токена UAC.' `
                -WhyTech 'EnableLUA=0. Стандартные пользователи не получают административный токен автоматически.' `
                -Fix 'Установить EnableLUA=1 и перезагрузить.'
        }
    } catch { Add-NotChecked 'UAC' $_.Exception.Message }

    # AlwaysInstallElevated
    try {
        $hklm = Get-ItemProperty -Path 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\Installer' -ErrorAction SilentlyContinue
        $hkcu = Get-ItemProperty -Path 'HKCU:\SOFTWARE\Policies\Microsoft\Windows\Installer' -ErrorAction SilentlyContinue
        $hklmAie = if ($hklm -and $hklm.PSObject.Properties['AlwaysInstallElevated']) { $hklm.AlwaysInstallElevated } else { 0 }
        $hkcuAie = if ($hkcu -and $hkcu.PSObject.Properties['AlwaysInstallElevated']) { $hkcu.AlwaysInstallElevated } else { 0 }
        if ($hklmAie -eq 1 -and $hkcuAie -eq 1) {
            Add-Finding -Id 'ALWAYS_INSTALL_ELEVATED' -Evidence 'AlwaysInstallElevated=1 в HKLM и HKCU' `
                -WhyBusiness 'Любой пользователь может установить MSI с правами SYSTEM.' `
                -WhyTech 'Классическая эскалация через MSI.' `
                -Fix 'Удалить оба ключа AlwaysInstallElevated.'
        }
    } catch {}

    # SMBv1
$smb1Enabled = $null
$smb1 = $null

try {
    if ($IsAdmin) { $smb1 = Get-WindowsOptionalFeature -Online -FeatureName SMB1Protocol -ErrorAction SilentlyContinue }
} catch {}

if ($smb1) {
    $smb1Enabled = ($smb1.State -eq 'Enabled')
} else {
    $cfg = $null
    try {
        $cfg = Get-SmbServerConfiguration -ErrorAction SilentlyContinue
    } catch {}

    if ($cfg -and $cfg.PSObject.Properties['EnableSMB1Protocol']) {
        $smb1Enabled = [bool]$cfg.EnableSMB1Protocol
    } else {
        Add-NotChecked 'SMBv1' 'Не удалось подтвердить состояние SMBv1 доступными источниками.'
    }
}
    if ($smb1 -and [string]$smb1.State -in @('Enabled','Disabled','DisabledWithPayloadRemoved')) {
        Set-RuleCondition 'SMBV1_ENABLED' ($smb1Enabled -eq $true) $true
    } elseif ($null -ne $smb1Enabled) {
        Set-RuleCondition 'SMBV1_ENABLED' ($smb1Enabled -eq $true) $false
    }
    if ($smb1Enabled -eq $true) {
        Add-Finding -Id 'SMBV1_ENABLED' -Evidence 'SMB1Protocol включён' `
            -WhyBusiness 'Устаревший протокол с известными уязвимостями.' `
            -WhyTech 'SMBv1 активен.' `
            -Fix 'Disable-WindowsOptionalFeature -Online -FeatureName SMB1Protocol -NoRestart'
    }

    # v4.2.0: локальные учётки — пароль не истекает / давно не логинился
    try {
        if (-not $samKnown) { throw 'Local SAM inventory unavailable.' }
        $localUsers = @($samUsers | Where-Object {
            $_.Enabled -and $_.SID.Value -notmatch '-(501|503|504)$'
        })
        $expiryFlags=@{}
        try {foreach ($metadata in Get-CimInstance Win32_UserAccount -Filter 'LocalAccount=True' -ErrorAction Stop) { $expiryFlags[[string]$metadata.SID]=$metadata.PasswordExpires }} catch {Add-NotChecked 'Срок действия локальных паролей' 'Флаг PasswordExpires недоступен; пустая дата не доказывает отсутствие срока.' 'UnknownOrIncomplete'}
        $neverExpires = @()
        $stale = @()
        foreach ($u in $localUsers) {
            $pwNeverExpires = $false
            if ($expiryFlags.ContainsKey($u.SID.Value) -and $expiryFlags[$u.SID.Value] -eq $false) { $pwNeverExpires = $true }
            if ($pwNeverExpires) {
                # Доменные/машинные учётки с $ пропускаем — у них типовое поведение.
                if ($u.Name -notmatch '\$$') { $neverExpires += $u.Name }
            }
            $lastLogon = $null
            if ($u.PSObject.Properties['LastLogon'] -and $u.LastLogon) { try { $lastLogon = [datetime]$u.LastLogon } catch {} }
            if ($lastLogon -and $lastLogon.Year -gt 1900) {
                $days = ((Get-Date) - $lastLogon).Days
                if ($days -gt $EOL.LocalUserStaleDays) { $stale += [PSCustomObject]@{ Name = $u.Name; Days = $days; Last = $lastLogon.ToString('yyyy-MM-dd') } }
            }
        }
        if (@($neverExpires).Count -gt 0) {
            Add-Finding -Id 'LOCAL_USER_NEVER_EXPIRES' -Unreliable `
                -Evidence ("Активных локальных учёток с 'Password never expires': {0}`n{1}" -f @($neverExpires).Count, (($neverExpires | ForEach-Object { Protect-Name $_ }) -join "`n")) `
                -WhyBusiness 'Пароль не истекает — риск долгосрочной компрометации. Для сервисных учёток это может быть осознанным решением; для интерактивных — нет.' `
                -WhyTech 'Win32_UserAccount.PasswordExpires=False сопоставлен по SID локального SAM. Неопределённая дата истечения сама по себе не доказательство.' `
                -Fix 'Для интерактивных учёток включить истечение пароля; для сервисных — задокументировать причину и компенсировать (gMSA, ротация).'
        }
        if (@($stale).Count -gt 0) {
            $sample = @($stale | Select-Object -First 10)
            Add-Finding -Id 'LOCAL_USER_STALE' -Unreliable `
                -Evidence ("Локальных SAM-учёток без входа > {0} дн.: {1}`n{2}" -f $EOL.LocalUserStaleDays, @($stale).Count, (($sample | ForEach-Object { "{0} — последний вход {1} ({2} дн.)" -f (Protect-Name $_.Name), $_.Last, $_.Days }) -join "`n")) `
                -WhyBusiness 'Активная локальная учётная запись без входов — кандидат на проверку назначения и необходимости. Само по себе это не доказывает компрометацию.' `
                -WhyTech 'Источник — Get-LocalUser (локальная SAM), а не Win32_UserProfile. Доменные пользователи и их RDS-профили этим правилом не перечисляются; LastLogon может быть не заполнен.' `
                -Fix 'Проверить назначение учёток, рабочие проекты и согласовать ревизию доступа.'
        }
    } catch { Add-NotChecked 'Локальные учётные записи — PasswordExpires/LastLogon' $_.Exception.Message }
    # v4.7.1: only account metadata; no password material or authentication attempts.
    if ($samKnown) {
        try {
            $summary = [ordered]@{
                total=[int]$samUsers.Count; enabled=0; disabled=0; enabled_unknown=0
                password_not_required=0; password_required=0; password_required_unknown=0
                last_logon_unknown=0; last_logon_known=0
                guest_enabled=$null; builtin_admin_enabled=$null
                direct_admin_password_not_required=$null; partial=$false
            }
            $directAdminSids = @{}
            if ($adminsKnown) {
                foreach ($member in $admins) {
                    if ($null -eq $member -or -not $member.PSObject.Properties['SID'] -or $null -eq $member.SID) { $adminsKnown=$false; break }
                    $directAdminSids[[string]$member.SID]=$true
                }
            }
            if ($adminsKnown) { $summary.direct_admin_password_not_required=0 }
            $guestCount=0; $builtinAdminCount=0; $invalidMetadata=$false
            foreach ($account in $samUsers) {
                $sidText=''
                if ($null -ne $account -and $account.PSObject.Properties['SID'] -and $null -ne $account.SID) { $sidText=[string]$account.SID }
                $enabledValue=$null
                if ($null -ne $account -and $account.PSObject.Properties['Enabled'] -and $account.Enabled -is [bool]) { $enabledValue=$account.Enabled }
                if ($sidText -match '^S-1-5-21-[0-9]+-[0-9]+-[0-9]+-501$') { $guestCount++; $summary.guest_enabled=$enabledValue }
                if ($sidText -match '^S-1-5-21-[0-9]+-[0-9]+-[0-9]+-500$') { $builtinAdminCount++; $summary.builtin_admin_enabled=$enabledValue }
                if (-not $sidText) { $invalidMetadata=$true; $summary.direct_admin_password_not_required=$null }
                if ($null -eq $enabledValue) { $summary.enabled_unknown++; $invalidMetadata=$true; continue }
                if (-not $enabledValue) { $summary.disabled++; continue }
                $summary.enabled++
                if ($account.PSObject.Properties['PasswordRequired'] -and $account.PasswordRequired -is [bool]) {
                    if ($account.PasswordRequired) { $summary.password_required++ }
                    else {
                        $summary.password_not_required++
                        if ($null -ne $summary.direct_admin_password_not_required -and $directAdminSids.ContainsKey($sidText)) { $summary.direct_admin_password_not_required++ }
                    }
                } else { $summary.password_required_unknown++; $invalidMetadata=$true }
                $lastKnown=$false
                if ($account.PSObject.Properties['LastLogon']) {
                    if ($null -ne $account.LastLogon) {
                        try { $lastKnown=(([datetime]$account.LastLogon).Year -gt 1900) } catch { $invalidMetadata=$true }
                    }
                } else { $invalidMetadata=$true }
                if ($lastKnown) { $summary.last_logon_known++ } else { $summary.last_logon_unknown++ }
            }
            if ($guestCount -ne 1) { $summary.guest_enabled=$null }
            if ($builtinAdminCount -ne 1) { $summary.builtin_admin_enabled=$null }
            if ($summary.password_required_unknown -gt 0 -or $summary.enabled_unknown -gt 0) { $summary.direct_admin_password_not_required=$null }
            $summary.partial=($invalidMetadata -or $null -eq $summary.guest_enabled -or $null -eq $summary.builtin_admin_enabled -or $null -eq $summary.direct_admin_password_not_required)
            if ($summary.partial) { Add-NotChecked 'Локальные учётные записи — метаданные' 'Часть свойств SAM, встроенных SID или прямого членства в Administrators не определена.' 'UnknownOrIncomplete' }
            $script:LocalAccountSummary=$summary
            if ($summary.guest_enabled -eq $true) {
                Add-Finding -Id 'GUEST_ACTIVE' -Evidence 'Встроенная гостевая учётная запись (RID 501) включена.' `
                    -WhyBusiness 'Гостевой доступ требует проверки необходимости и ограничений.' `
                    -WhyTech 'Локальный SAM: Enabled=True; фактические права входа не вычислены.' `
                    -Fix 'Проверить назначение и согласовать отключение ненужной гостевой учётной записи.'
            }
            if ($summary.password_not_required -gt 0) {
                Add-Finding -Id 'LOCAL_PASSWORD_NOT_REQUIRED' -Evidence ('Включённых локальных учётных записей с PasswordRequired=False: {0}' -f $summary.password_not_required) `
                    -WhyBusiness 'Необязательность пароля требует проверки политики и назначения учётных записей.' `
                    -WhyTech 'PasswordRequired=False не доказывает пустой пароль. Хеши, пароли и попытки входа не используются.' `
                    -Fix 'Проверить назначение учётных записей и необходимость данного флага; согласовать изменения.'
            }
            if ($null -ne $summary.builtin_admin_enabled) {
                Add-Finding -Id 'LOCAL_BUILTIN_ADMIN_STATUS' -Evidence ('Встроенный Administrator (RID 500), Enabled={0}' -f $summary.builtin_admin_enabled) `
                    -WhyTech 'Статус локального SAM, не оценка эффективных прав входа.'
            }
            if ($summary.last_logon_unknown -gt 0) {
                Add-Finding -Id 'LOCAL_LAST_LOGON_UNKNOWN' -Unreliable -Evidence ('Включённые локальные учётные записи без известного LastLogon: {0}' -f $summary.last_logon_unknown) `
                    -WhyTech 'Неизвестная дата не доказывает отсутствие входов; источник не специфичен для RDP.'
            }
            Add-Finding -Id 'LOCAL_ACCOUNT_INVENTORY' -Evidence ('Всего локальных учётных записей: {0}; включено: {1}; отключено: {2}; статус неизвестен: {3}' -f $summary.total,$summary.enabled,$summary.disabled,$summary.enabled_unknown) `
                -WhyTech 'Снимок локального SAM, без доменных пользователей и вложенных групп.'
            Write-Host ('    Account Audit: total={0}; enabled={1}; disabled={2}; enabled unknown={3}; password not required={4}; password flag unknown={5}; last logon unknown={6}; partial={7}' -f $summary.total,$summary.enabled,$summary.disabled,$summary.enabled_unknown,$summary.password_not_required,$summary.password_required_unknown,$summary.last_logon_unknown,$summary.partial)
            $directText=if ($null -eq $summary.direct_admin_password_not_required) { 'unknown' } else { [string]$summary.direct_admin_password_not_required }
            $guestText=if ($null -eq $summary.guest_enabled) { 'unknown' } else { [string]$summary.guest_enabled }
            $adminText=if ($null -eq $summary.builtin_admin_enabled) { 'unknown' } else { [string]$summary.builtin_admin_enabled }
            Write-Host ('    Built-in accounts: Guest enabled={0}; Administrator enabled={1}; direct admins with PasswordRequired=False={2}' -f $guestText,$adminText,$directText)
            Register-AccountRuleCoverage $summary
        } catch {
            $script:LocalAccountSummary=$null
            Add-NotChecked 'Account Security Audit' 'Не удалось завершить обработку локальных метаданных.' 'RuntimeError'
        }
    }
}

# ---------- Парольная политика (v4.2.1) ----------
Do-Section 'Парольная политика' {
    $out=@();$code=-1
    try {$out=@(& net.exe accounts 2>$null);$code=$LASTEXITCODE} catch {}
    $netPolicy=ConvertFrom-FreeNetAccounts $out $code
    $nativePolicy=Get-FreeNativePasswordPolicy
    $domainJoined=$null;$domainRole=$null
    try {
        $cs=Get-CimInstance Win32_ComputerSystem -ErrorAction Stop
        $domainJoined=Get-FreeProperty $cs 'PartOfDomain'
        $domainRole=Get-FreeProperty $cs 'DomainRole'
    } catch {}
    $script:FreePasswordPolicy=Merge-FreePasswordPolicy $netPolicy $nativePolicy $domainJoined $domainRole
    $policy=$script:FreePasswordPolicy
    if ($policy.scope -eq 'DomainController') {
        Set-RuleAssessment 'WEAK_PASSWORD_POLICY' 'Unknown' $false
        Add-NotChecked 'Парольная политика' 'Контроллер домена; самостоятельная оценка доменной политики необходима.' 'SourceLimitation'
        return
    }
    $issues=@(Get-FreePasswordPolicyIssues $policy)
    $known=@('minimum_length','history_length','lockout_threshold','maximum_age_days' | Where-Object {$null -ne $policy[$_]})
    if ($known.Count -gt 0) {Set-RuleCondition 'WEAK_PASSWORD_POLICY' ($issues.Count -gt 0) ($known.Count -eq 4 -and $policy.scope -eq 'LocalSAM')}
    if ($issues.Count -gt 0) {
        Add-Finding -Id 'WEAK_PASSWORD_POLICY' -Evidence (($issues -join '; ') + "; область: $($policy.scope)") -WhyBusiness 'Подтверждённые параметры политики могут повысить риск подбора пароля.' -WhyTech 'net accounts и локальный NetUserModalsGet; неизвестные и противоречивые поля из оценки исключены.' -Fix 'Согласовать локальные параметры с владельцем; отдельно проверить доменные GPO и фактические требования.'
    }
    if ($known.Count -lt 4) {Add-NotChecked 'Парольная политика' 'Часть порогов не распознана, недоступна или источники расходятся.' 'UnknownOrIncomplete'}
    Write-Host ("    Policy scope={0}; threshold={1}; history={2}; min age={3}; max age={4}" -f $policy.scope,(Get-FreeScalarText $policy.lockout_threshold),(Get-FreeScalarText $policy.history_length),(Get-FreeScalarText $policy.minimum_age_days),(Get-FreeScalarText $policy.maximum_age_days))
}
# ---------- Политика аудита ----------
# ---------- Политика аудита ----------
Do-Section 'Политика аудита' {
    $logonAudit=Get-FreeAuditPolicyStatus '{0CCE9215-69AE-11D9-BED3-505054503030}'
    if ($logonAudit -eq 'Unknown') {
        Set-RuleAssessment 'AUDIT_DISABLED' $(if ($IsAdmin) {'Unknown'} else {'PermissionDenied'}) $false
        Add-NotChecked 'Политика аудита Logon' 'auditpol не подтвердил effective policy; источник недоступен либо формат не распознан.' 'UnknownOrIncomplete'
    } else {
        Set-RuleCondition 'AUDIT_DISABLED' ($logonAudit -eq 'None') $true
        if ($logonAudit -eq 'None') {
            Add-Finding -Id 'AUDIT_DISABLED' -Evidence 'Effective Logon audit: None' -WhyBusiness 'Аудит входов Windows не настроен в проверенной подкатегории.' -WhyTech 'Ответ auditpol для GUID Logon. Другие подкатегории и источники событий могут применяться.' -Fix 'Согласовать локальную политику аудита входа и централизованный сбор.'
        }
    }
}

# ---------- Базовая защита (PowerShell/Defender/AV/удалённый доступ) ----------
Do-Section 'Базовая защита (PowerShell/Defender/AV/удалённый доступ)' {
    try {
        $ep = $null
        try { $ep = Get-ExecutionPolicy -Scope LocalMachine -ErrorAction Stop } catch {}
        $sbl = $null
$sblPath = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging'

if (Test-Path -LiteralPath $sblPath -ErrorAction SilentlyContinue) {
    try {
        $sblKey = Get-ItemProperty -Path $sblPath -ErrorAction SilentlyContinue
        if ($sblKey -and $sblKey.PSObject.Properties['EnableScriptBlockLogging']) {
            $sbl = $sblKey.EnableScriptBlockLogging
        }
    } catch {}
}
        $sblEnabled = ($sbl -eq 1)
        $epWeak = ($ep -eq 'Unrestricted' -or $ep -eq 'Bypass')
        if ($epWeak -and -not $sblEnabled) {
            Add-Finding -Id 'PS_POLICY_WEAK' `
                -Evidence ("ExecutionPolicy=$ep; ScriptBlockLogging=" + $(if ($sblEnabled) { 'Enabled' } else { 'Disabled/Not set' })) `
                -WhyBusiness 'Снижает прозрачность выполнения PowerShell-команд и затрудняет расследование. ExecutionPolicy — не граница безопасности.' `
                -WhyTech 'Локальная ExecutionPolicy = Unrestricted/Bypass, ScriptBlockLogging не включён.' `
                -Fix 'Set-ExecutionPolicy RemoteSigned -Scope LocalMachine; включить ScriptBlockLogging через GPO.'
        }
    } catch { Add-NotChecked 'PowerShell policy' $_.Exception.Message }

    $avNames = @()
    $avProducts=@();$status=$null
    $avInventoryKnown = $false
    if ($osInfo -and $osInfo.Caption -match 'Windows Server') {
    Add-NotChecked 'Инвентаризация AV через SecurityCenter2' `
        'SecurityCenter2 обычно недоступен на Windows Server; наличие антивируса проверяется через другие доступные источники.'
} else {
    try {
        $avProducts = @(Get-CimInstance -Namespace 'root\SecurityCenter2' -ClassName AntiVirusProduct -ErrorAction Stop)
        $avInventoryKnown = $true

        foreach ($av in $avProducts) {
            if ($av.PSObject.Properties['displayName'] -and $av.displayName) {
                $avNames += [string]$av.displayName
            }
        }

        $avNames = @($avNames | Sort-Object -Unique)
    } catch {
        Add-NotChecked 'Инвентаризация AV через SecurityCenter2' `
            'SecurityCenter2 недоступен; это не доказывает отсутствие антивируса.'
    }
}
    $thirdPartyAvNames = @($avNames | Where-Object { $_ -notmatch '(?i)Microsoft Defender|Windows Defender' })
    if ($avInventoryKnown) {$script:FreeProtection.third_party_registered=$thirdPartyAvNames.Count}

    $defenderRtp = $null; $defenderMode = ''
    try {
        $status = Get-MpComputerStatus -ErrorAction Stop
        $script:FreeProtection.defender_antivirus=Get-FreeBool $status 'AntivirusEnabled'
        $script:FreeProtection.defender_realtime=Get-FreeBool $status 'RealTimeProtectionEnabled'
        $script:FreeProtection.defender_tamper=Get-FreeBool $status 'IsTamperProtected'
        $sigDate=Get-FreeProperty $status 'AntivirusSignatureLastUpdated'
        if ($sigDate -is [datetime] -and $sigDate -le (Get-Date)) {$script:FreeProtection.signature_age_hours=[int][math]::Floor(((Get-Date)-$sigDate).TotalHours)}
        if ($status -and $status.PSObject.Properties['RealTimeProtectionEnabled']) { $defenderRtp = [bool]$status.RealTimeProtectionEnabled }
        if ($status -and $status.PSObject.Properties['AMRunningMode']) { $defenderMode = [string]$status.AMRunningMode }
    } catch { Add-NotChecked 'Defender статус' 'Get-MpComputerStatus недоступен; состояние Defender не подтверждено.' }
    $script:FreeAv=Get-FreeAvInventory $avProducts $avInventoryKnown $status $script:ServiceAuditSource $script:ServiceAuditSourceKnown
    if ($defenderRtp -eq $false) {
        if (@($thirdPartyAvNames).Count -gt 0) {
            Add-NotChecked 'Состояние стороннего AV/EDR' ("Defender RTP выключен; зарегистрирован сторонний продукт: {0}. Его фактическая активность этим скриптом не подтверждается — проверьте консоль продукта." -f ($thirdPartyAvNames -join ', '))
        } elseif ($avInventoryKnown) {
            Add-Finding -Id 'DEFENDER_DISABLED' -Severity 'Medium' -Unreliable -Evidence ("RealTimeProtectionEnabled=False; AMRunningMode={0}" -f $defenderMode) `
                -WhyBusiness 'Защита Microsoft Defender в реальном времени отключена; сторонний AV в Windows Security Center не зарегистрирован.' `
                -WhyTech 'Проверены флаги Get-MpComputerStatus и успешный запрос SecurityCenter2; наличие неинтегрированных средств защиты не исключено.' `
                -Fix 'Проверить активную защиту в консоли AV/EDR и политику Defender; не включать Defender принудительно без проверки совместимости.'
        } else {
            Add-NotChecked 'Состояние альтернативной AV/EDR-защиты' 'Defender RTP выключен, но SecurityCenter2 недоступен; наличие сторонней защиты не удалось проверить.'
        }
    }
    try {
        $mp = Get-MpPreference -ErrorAction Stop
        if ($mp -and $mp.PSObject.Properties['ExclusionPath']) {
            $exPaths = @($mp.ExclusionPath) | Where-Object { $_ }
            $driveExclusions = @($exPaths | Where-Object { $_ -match '^[A-Za-z]:\\?$' })
            foreach ($d in $driveExclusions) {
                Add-Finding -Id 'DEFENDER_DISABLED' -Severity 'Low' -Unreliable `
                    -Evidence ("Defender exclusion на целый диск: {0}" -f $d) `
                    -WhyBusiness 'Microsoft Defender исключает целый диск из проверки.' `
                    -WhyTech 'ExclusionPath содержит корень диска.' `
                    -Fix 'Удалить широкое исключение через Remove-MpPreference -ExclusionPath; исключать точечно.'
            }
        }
    } catch {}

    if ($null -ne $defenderRtp) { Set-BoundedRuleCoverage @('DEFENDER_DISABLED') }

    $avDetected = (@($avNames).Count -gt 0)
    if (-not $avDetected) {
        try {
            $mpStatus = Get-MpComputerStatus -ErrorAction Stop
            if ($mpStatus -and $mpStatus.PSObject.Properties['AntivirusEnabled'] -and [bool]$mpStatus.AntivirusEnabled) {
                $avDetected = $true; $avNames += 'Windows Defender'
            }
        } catch {}
    }
    if (-not $avDetected) {
        if ($avInventoryKnown) {
            Add-Finding -Id 'AV_MISSING' -Unreliable -Evidence 'Windows Security Center не зарегистрировал сторонний AV; Windows Defender не подтвердил активную антивирусную защиту.' `
                -WhyBusiness 'В доступных системных источниках антивирусная защита не подтверждена.' `
                -WhyTech 'SecurityCenter2 опрошен, но AV не зарегистрирован; Get-MpComputerStatus не подтвердил AntivirusEnabled.' `
                -Fix 'Проверить наличие и активность AV/EDR в консоли установленного продукта и системе централизованного управления.'
        } else {
            Add-NotChecked 'Наличие AV/EDR' 'SecurityCenter2 недоступен, а Windows Defender не подтвердил активную защиту.'
        }
    } else {
        Write-Ok ("AV: " + ($avNames -join ', '))
        Set-RuleCondition 'AV_MISSING' $false ($script:FreeProtection.defender_antivirus -eq $true -and $script:FreeProtection.defender_realtime -eq $true)
    }

    try {
        $mpStatus2 = Get-MpComputerStatus -ErrorAction Stop
        $defenderActiveForSignatures = ($mpStatus2 -and $mpStatus2.PSObject.Properties['AntivirusEnabled'] -and [bool]$mpStatus2.AntivirusEnabled -and $mpStatus2.PSObject.Properties['RealTimeProtectionEnabled'] -and [bool]$mpStatus2.RealTimeProtectionEnabled)
        if ($defenderActiveForSignatures -and $mpStatus2.PSObject.Properties['AntivirusSignatureLastUpdated'] -and $mpStatus2.AntivirusSignatureLastUpdated) {
            $sigAge = ((Get-Date) - $mpStatus2.AntivirusSignatureLastUpdated).Days
            if ($mpStatus2.AntivirusEnabled -is [bool] -and $mpStatus2.RealTimeProtectionEnabled -is [bool] -and $mpStatus2.AntivirusSignatureLastUpdated -is [datetime] -and $sigAge -ge 0) {
                Set-RuleCondition 'AV_OUTDATED' ($sigAge -gt 7) $true
            }
            if ($sigAge -gt 7) {
                Add-Finding -Id 'AV_OUTDATED' -Unreliable `
                    -Evidence ("Defender: сигнатуры от {0} ({1} дней назад)" -f $mpStatus2.AntivirusSignatureLastUpdated.ToString('yyyy-MM-dd'), $sigAge) `
                    -WhyBusiness 'У активного Microsoft Defender давно не обновлялись сигнатуры.' `
                    -WhyTech "Возраст сигнатур $sigAge дней (> 7); для стороннего AV/EDR неприменимо." `
                    -Fix 'Проверить источник обновлений Defender и GPO/WSUS; для стороннего продукта проверить его консоль управления.'
            }
        } elseif ($mpStatus2) {
            Add-NotChecked 'Актуальность сигнатур Defender' 'Microsoft Defender не активен в режиме реального времени или статус не подтверждён.'
        }
    } catch { Add-NotChecked 'Актуальность сигнатур Defender' 'Get-MpComputerStatus недоступен.' }

    # Remote access inventory is collected in Service & Remote Access Audit.

}

# ---------- RDP Audit v1.2.0 ----------
$script:RdpAuditRows = @()
Do-Section 'RDP' {
    $rdpModule = Join-Path $ScriptDir 'DeepAudit1C_RDPAudit_v1.3.1.ps1'
    if (-not (Test-Path -LiteralPath $rdpModule -PathType Leaf)) {
        Add-NotChecked 'RDP' 'Файл модуля отсутствует' 'IntentionallySkipped'
        Set-RuleGroupSkipped @('RDP_ENABLED','RDP_FIREWALL_ANY_REMOTE','RDP_FIREWALL_DEFAULT_ALLOW','RDP_LISTEN_ALL','RDP_LOW_ENCRYPTION','RDP_NATIVE_SECURITY_LAYER','RDP_NLA_DISABLED')
    } else {
        if (Test-AuditModuleRules $rdpModule) {
            . $rdpModule
            Invoke-DeepAuditRdp
        }
    }
}

# ---------- SMB и шары (v4.2.0) ----------
Do-Section 'SMB и шары' {
    # SMB signing
    try {
        $smbCfg = Get-SmbServerConfiguration -ErrorAction Stop
        $requireSigning = $null
        if ($smbCfg.PSObject.Properties['RequireSecuritySignature']) { $requireSigning = [bool]$smbCfg.RequireSecuritySignature }
        if ($smbCfg.PSObject.Properties['RequireSecuritySignature'] -and $smbCfg.RequireSecuritySignature -is [bool]) { Set-RuleCondition 'SMB_SIGNING_DISABLED' (-not $smbCfg.RequireSecuritySignature) $true }
        if ($requireSigning -eq $false) {
            Add-Finding -Id 'SMB_SIGNING_DISABLED' `
                -Evidence 'RequireSecuritySignature=False' `
                -WhyBusiness 'SMB без обязательной подписи уязвим к relay-атакам (NTLM relay).' `
                -WhyTech 'Get-SmbServerConfiguration: RequireSecuritySignature=False. В смешанных средах проверьте совместимость перед включением.' `
                -Fix 'Включить: Set-SmbServerConfiguration -RequireSecuritySignature $true -Force. Проверить совместимость с legacy-клиентами.'
        } else {
            Write-Ok 'SMB signing: требуется.'
        }
    } catch { Add-NotChecked 'SMB signing' ('Get-SmbServerConfiguration недоступен: ' + $_.Exception.Message) }

    # Шары с широким доступом
    try {
        $shares = @(Get-SmbShare -ErrorAction Stop | Where-Object { $_.Name -notmatch '\$$' })
        if (@($shares).Count -eq 0) {
            Write-Host '    SMB-шар (без $) не обнаружено.'
            Set-RuleAssessment 'SMB_SHARE_EVERYONE' 'NotApplicable' $false
        } else {
            $broadShares = @()
            foreach ($sh in $shares) {
                try {
                    $access = @(Get-SmbShareAccess -Name $sh.Name -ErrorAction Stop)
                    $broad = @($access | Where-Object {
                        $_.AccessControlType -eq 'Allow' -and
                        ($_.AccountName -match '(?i)^(Everyone|Everyone|All|Все|Authenticated Users|Прошедшие проверку|ANONYMOUS LOGON|Анонимный вход)$')
                    })
                    if (@($broad).Count -gt 0) {
                        $broadShares += [PSCustomObject]@{
                            Name = $sh.Name; Path = $sh.Path
                            Access = (($broad | ForEach-Object { "{0}: {1}" -f $_.AccountName, $_.AccessRight }) -join '; ')
                        }
                    }
                } catch { Add-NotChecked ("ACL шары $($sh.Name)") ('Не удалось прочитать Get-SmbShareAccess: ' + $_.Exception.Message) }
            }
            if (@($broadShares).Count -gt 0) {
                $ev = ($broadShares | ForEach-Object { "Шара {0} ({1}): {2}" -f $_.Name, (Protect-Path $_.Path), $_.Access }) -join "`n"
                Add-Finding -Id 'SMB_SHARE_EVERYONE' -Unreliable `
                    -Evidence $ev `
                    -WhyBusiness 'SMB-шара доступна для Everyone/Authenticated Users. Это может быть штатно (например, общий каталог), но требует проверки содержимого и назначения.' `
                    -WhyTech 'Get-SmbShareAccess вернул Allow для широкой группы. Эффективные права и содержимое не вычисляются.' `
                    -Fix 'Проверить содержимое шары; ограничить права доменными группами (не Everyone); включить аудит доступа.'
            } else {
                Write-Ok 'SMB-шары: широких разрешений не обнаружено.'
            }
        }
    } catch { Add-NotChecked 'SMB-шары' ('Get-SmbShare недоступен: ' + $_.Exception.Message) }
}

# ---------- COMConnector 1С (v4.2.1) ----------
Do-Section 'COMConnector 1С' {
    $script:FreeCom=Get-FreeComConnectorSummary
    if ($script:FreeCom.versions.Count -gt 0) {
        Add-Finding -Id 'COM_CONNECTOR_ENABLED' -Severity 'Info' -Unreliable -Evidence ("Зарегистрированы ProgID: "+($script:FreeCom.versions -join ', ')) -WhyBusiness 'Зарегистрированы компоненты для интеграций 1С.' -WhyTech 'Машинная и текущая пользовательская регистрация 32/64; наличие ProgID не подтверждает использование COM или сетевой доступ.' -Fix 'Уточнить назначение интеграций, права и хранение учётных данных.'
    }
    if ($script:FreeCom.views_checked -eq 4) {Set-RuleCondition 'COM_CONNECTOR_ENABLED' ($script:FreeCom.versions.Count -gt 0) $true}
    else {Add-NotChecked 'COMConnector 1С' 'Часть регистрационных представлений недоступна.' 'UnknownOrIncomplete'}
}

# ---------- PostgreSQL ----------
$pgConfs = @()
Do-Section 'PostgreSQL' {
    $pgHbaRead=0; $pgConfRead=0
    $resolvedDirs = @(Resolve-PgDataDirs)
    foreach ($r in $resolvedDirs) {
        $hba = Join-Path $r.Dir 'pg_hba.conf'
        $conf = Join-Path $r.Dir 'postgresql.conf'
        if (Test-Path -LiteralPath $hba) {
            $script:pgConfs += [PSCustomObject]@{ Dir = $r.Dir; Hba = $hba; Conf = $conf; Source = $r.Source }
            Write-Host ("    pg data: {0} (источник: {1})" -f (Protect-Path $r.Dir), (Protect-Evidence $r.Source))
        }
    }
    if (@($pgConfs).Count -eq 0 -and ($svcList | Where-Object { $_.Name -match 'postgres|pgsql' })) {
        Add-NotChecked 'PostgreSQL конфигурация' 'Служба PostgreSQL найдена, но каталог data с pg_hba.conf не найден ни через -PgDataPath, ни через PathName службы, ни в реестре, ни в стандартных путях. Укажите путь явно: -PgDataPath "D:\...\data".'
    } elseif (@($pgConfs).Count -gt 0) {
        Write-Ok ("PostgreSQL: найдено data-каталогов — {0}" -f @($pgConfs).Count)
    }
    foreach ($p in $pgConfs) {
        if (Test-Path -LiteralPath $p.Hba) {
            $txt = (Read-TextAuto $p.Hba).Text
            if (-not [string]::IsNullOrWhiteSpace($txt)) { $pgHbaRead++ }
            if ($txt -match '(?im)^\s*(?:host(?:ssl|nossl)?\s+\S+\s+\S+\s+\S+|local\s+\S+\s+\S+)\s+trust(?:\s|$)') {
                Add-Finding -Id 'PG_TRUST' -Evidence $p.Hba `
                    -WhyBusiness 'Обнаружено правило PostgreSQL, допускающее соединение без проверки пароля.' `
                    -WhyTech 'В pg_hba.conf найдена активная строка host/hostssl/hostnossl или local с методом trust. Фактическое применение зависит от порядка правил и включённых файлов.' `
                    -Fix 'Заменить trust на scram-sha-256 и перезагрузить PostgreSQL.'
            }
        }
        if (Get-DeepAuditLocalScanPath $p.Conf) {
            $txt = (Read-TextAuto $p.Conf).Text
            if (-not [string]::IsNullOrWhiteSpace($txt)) { $pgConfRead++ }
            if ($txt -match "(?m)^\s*listen_addresses\s*=\s*'\*'") {
                Add-Finding -Id 'PG_LISTEN_ALL' -Severity 'Medium' -Unreliable -Evidence $p.Conf `
                    -WhyBusiness 'В конфигурации PostgreSQL указана широкая привязка. Фактический listener и сетевые ограничения требуют отдельной сверки.' `
                    -WhyTech "listen_addresses = '*'; runtime, overrides и доступность не подтверждены." `
                    -Fix "Указать listen_addresses = 'localhost,<internal-ip>' и перезапустить."
            }
            $pgEvidence=Get-FreePgConfigStatus $p.Conf $txt
            $script:FreePgConfig+= $pgEvidence
            if ($pgEvidence.override_value -eq 'md5' -or ($pgEvidence.primary -eq 'md5' -and $pgEvidence.override_value -ne 'scram-sha-256')) {
                Add-Finding -Id 'PG_WEAK_ENCRYPTION' -Severity 'Medium' -Unreliable -Evidence ("Конфигурация MD5; основной файл={0}; override={1}; includes={2}; runtime Unknown" -f $pgEvidence.primary,$pgEvidence.override_status,$pgEvidence.include_directive) `
                    -WhyBusiness 'Новые или изменённые пароли PostgreSQL могут сохраняться в устаревшем формате MD5.' `
                    -WhyTech 'Прочитан postgresql.conf. Runtime, postgresql.auto.conf и include могут менять итоговое значение. Формат новых паролей не доказывает формат существующих; требуется согласованная ротация после проверки совместимости.' `
                    -Fix "Установить password_encryption = 'scram-sha-256', перевыпустить пароли ролей."
            }
        }
    }
    if ($pgHbaRead -gt 0) { Set-BoundedRuleCoverage @('PG_TRUST') }
    if ($pgConfRead -gt 0) { Set-BoundedRuleCoverage @('PG_LISTEN_ALL','PG_WEAK_ENCRYPTION') }
}

# ---------- Версии ПО ----------
$softwareVersions = @()
Do-Section 'Версии ПО' {
    $pgVersion = ''; $pgMajor = 0; $pgMinor = 0; $pgSource = ''
    foreach ($c in $pgConfs) {
        $verFile = Join-Path $c.Dir 'PG_VERSION'
        if (Test-Path $verFile) {
            $v = Get-Content $verFile -ErrorAction SilentlyContinue | Select-Object -First 1
            if ($v) {
                $pgVersion = $v.Trim()
                if ($pgVersion -match '^(\d+)(?:\.(\d+))?') { $pgMajor = [int]$Matches[1]; $pgMinor = if ($Matches[2]) { [int]$Matches[2] } else { 0 } }
                $pgSource = $verFile
                break
            }
        }
    }
    if (-not $pgVersion) {
        foreach ($s in $svcList) {
            if ($s.DisplayName -match 'PostgreSQL.*?(\d+\.\d+)') {
                $pgVersion = $Matches[1]
                if ($pgVersion -match '^(\d+)\.(\d+)') { $pgMajor = [int]$Matches[1]; $pgMinor = [int]$Matches[2] }
                $pgSource = "service: $($s.Name)"
                break
            }
        }
    }
    if ($pgVersion -and $pgMinor -eq 0) {
        foreach ($s in $svcList) {
            $svcVer = $null
            if ($s.Name -match '^pgsql-(\d+)\.(\d+)') { $svcVer = "$($Matches[1]).$($Matches[2])" }
            elseif ($s.DisplayName -match 'PostgreSQL\s+(\d+)\.(\d+)') { $svcVer = "$($Matches[1]).$($Matches[2])" }
            if ($svcVer -and $svcVer -match '^(\d+)\.(\d+)$' -and [int]$Matches[1] -eq $pgMajor) {
                $oldSrc = $pgSource
                $pgVersion = $svcVer; $pgMinor = [int]$Matches[2]
                $pgSource = "$oldSrc + служба ($($s.Name))"
                break
            }
        }
    }
    if ($pgVersion) {
        $script:softwareVersions += [PSCustomObject]@{ Product = 'PostgreSQL'; Version = $pgVersion; Source = $pgSource }
        $pgVersionBranch = [string]$pgMajor
        if ($pgMajor -eq 9 -and $pgVersion -match '^9\.(\d+)') { $pgVersionBranch = "9.$([int]$Matches[1])" }
        elseif ($pgMajor -eq 9) { $pgVersionBranch = '' }
        $pgEolEntry = $null
        if ($pgMajor -eq 9 -and $pgVersionBranch -and $EOL.PgPre10Eol.ContainsKey($pgVersionBranch)) { $pgEolEntry = $EOL.PgPre10Eol[$pgVersionBranch] }
        elseif ($pgMajor -ge 10 -and $EOL.PgMajorEol.ContainsKey($pgMajor)) { $pgEolEntry = $EOL.PgMajorEol[$pgMajor] }
        $pgEolDate = $null
        if ($pgEolEntry -and $pgEolEntry.EolDate) { try { $pgEolDate = [datetime]::ParseExact($pgEolEntry.EolDate, 'yyyy-MM-dd', [System.Globalization.CultureInfo]::InvariantCulture) } catch {} }
        elseif ($pgMajor -gt 0) { Add-NotChecked "Жизненный цикл PostgreSQL $pgVersion" 'Версия отсутствует в локальной таблице EOL.' }
        if ($pgEolDate -and $pgEolDate -lt (Get-Date)) {
            Add-Finding -Id 'PG_EOL' `
                -Evidence ("PostgreSQL $pgVersion (ветка $pgVersionBranch, EOL $($pgEolEntry.EolDate)), источник: $pgSource") `
                -WhyBusiness 'СУБД не получает обновлений безопасности.' `
                -WhyTech "Ветка PostgreSQL $pgVersionBranch не поддерживается сообществом (EOL $($pgEolEntry.EolDate))." `
                -Fix 'Обновиться до поддерживаемой версии.'
        } elseif ($pgMajor -gt 0 -and $pgMinor -eq 0) {
            Add-NotChecked 'Минорная версия PostgreSQL' 'Файл PG_VERSION содержит только major; минорная версия не определена из имени службы.'
        } elseif ($pgMajor -ge 14 -and $EOL.PgCurrentMinor.ContainsKey($pgMajor) -and $pgMinor -lt [int]$EOL.PgCurrentMinor[$pgMajor]) {
            Add-Finding -Id 'PG_OUTDATED' -Severity 'Low' -Unreliable `
                -Evidence ("PostgreSQL $pgVersion; upstream minor-релиз ветки $pgMajor на ${EolDataAsOf}: $($pgMajor).$($EOL.PgCurrentMinor[$pgMajor])") `
                -WhyBusiness 'Для этой ветки PostgreSQL вышел более свежий выпуск с исправлениями ошибок и безопасности.' `
                -WhyTech 'Сравнение с последним upstream minor-релизом из справочника на дату сверки. Сборка поставщика может содержать отдельные патчи; проверяйте release notes и матрицу совместимости 1С.' `
                -Fix 'Сверить сборку с актуальным пакетом PostgreSQL от 1С и планом обновления; не заменять vendor build upstream-пакетом без проверки совместимости.'
        }
    }

    if ($pgVersion -and $pgEolDate) { Set-BoundedRuleCoverage @('PG_EOL') }
    if ($pgVersion -and $pgMajor -ge 14 -and $pgMinor -gt 0 -and $EOL.PgCurrentMinor.ContainsKey($pgMajor) -and -not ($pgEolDate -and $pgEolDate -lt (Get-Date))) { Set-BoundedRuleCoverage @('PG_OUTDATED') }
    $sqlEolKnown=0; $sqlSpEvaluated=0

    $sqlSnapshot=Get-FreeRegistrySqlSnapshot
    $sqlServices=@($svcList | Where-Object {$_.Name -eq 'MSSQLSERVER' -or $_.Name -match '^MSSQL\$'})
    $script:FreeSql=[ordered]@{registry_views_read=$sqlSnapshot.views_read;registered_instances=$sqlSnapshot.rows.Count;services=$(if ($script:ServiceAuditSourceKnown) {$sqlServices.Count} else {$null});running=$(if ($script:ServiceAuditSourceKnown) {@($sqlServices | Where-Object State -eq 'Running').Count} else {$null});versions_known=0}
    foreach ($inst in @($sqlSnapshot.rows)) {
        $ver=[string]$inst.Version
        if ($ver -notmatch '^(\d+)\.\d+\.\d+(?:\.\d+)?$') {Add-NotChecked 'MS SQL Setup' 'Версия зарегистрированного экземпляра недоступна.' 'UnknownOrIncomplete';continue}
        $major=[int]$Matches[1];$script:FreeSql.versions_known++
        $eolInfo=$EOL.MssqlMajorEol[$major]
        $yearLabel=if ($eolInfo) {$eolInfo.Year} else {"major $major"}
        $edition=if ($inst.Edition -match 'Developer|Enterprise|Standard|Express|Web|Evaluation') {$Matches[0]} else {'Unknown'}
        $script:softwareVersions += [PSCustomObject]@{Product='MS SQL Server'; Version=$ver; Source=(Protect-Name $inst.Instance); Notes="SQL Server $yearLabel; edition $edition"}
        $eolDate=$null
        if ($eolInfo -and $eolInfo.EolDate) {$eolDate=[datetime]::ParseExact($eolInfo.EolDate,'yyyy-MM-dd',[cultureinfo]::InvariantCulture);$sqlEolKnown++}
        if ($eolDate -and $eolDate -lt (Get-Date)) {
            Add-Finding -Id 'MSSQL_EOL' -Evidence ("SQL Server $yearLabel $ver; edition $edition; extended support $($eolInfo.EolDate); instance $(Protect-Name $inst.Instance)") -WhyBusiness 'Расширенная поддержка завершилась; ESU, назначение экземпляра и использование требуют сверки.' -WhyTech 'Версия и редакция из registry Setup.' -Fix 'Проверить ESU и согласовать совместимый план обновления.'
        } elseif (-not $eolInfo) {Add-NotChecked 'MS SQL support' 'Ветвь отсутствует в офлайн справочнике.' 'UnknownOrIncomplete'}
        $spInfo=$EOL.MssqlSpMinimum[$major]
        if ($spInfo -and (-not $eolDate -or $eolDate -ge (Get-Date))) {
            if ([version]$ver -lt [version]$spInfo.Minimum) {
                Add-Finding -Id 'MSSQL_SP_OUTDATED' -Severity 'Medium' -Evidence ("SQL Server $yearLabel $ver; baseline $($spInfo.Minimum)") -WhyBusiness 'Сборка ниже минимального уровня SP справочника.' -WhyTech 'Не оценены актуальные GDR/CU и ESU.' -Fix 'Согласовать обновление после проверки совместимости.'
            }
            $sqlSpEvaluated++
        }
    }
    if ($sqlSnapshot.views_read -eq 2 -and $script:ServiceAuditSourceKnown -and $sqlSnapshot.rows.Count -eq 0 -and $sqlServices.Count -eq 0) {
        Set-RuleCondition 'MSSQL_EOL' $false $true
        Set-RuleCondition 'MSSQL_SP_OUTDATED' $false $true
    } else {
        if ($sqlEolKnown -gt 0) {Set-BoundedRuleCoverage @('MSSQL_EOL')}
        if ($sqlSpEvaluated -gt 0) {Set-BoundedRuleCoverage @('MSSQL_SP_OUTDATED')}
        if ($sqlServices.Count -gt $sqlSnapshot.rows.Count) {Add-NotChecked 'MS SQL instance inventory' 'Обнаружено больше служб, чем зарегистрированных экземпляров; охват неполный.' 'UnknownOrIncomplete'}
    }

    $netRelease = 0
    try {
        $ndp = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full' -ErrorAction Stop
        if ($ndp.PSObject.Properties['Release']) { $netRelease = [int]$ndp.Release }
    } catch { Add-NotChecked '.NET Framework версия' $_.Exception.Message }
    $netVersion = ''
    if ($netRelease -ge 533320) { $netVersion = '4.8.1' }
    elseif ($netRelease -ge 528040) { $netVersion = '4.8' }
    elseif ($netRelease -ge 461808) { $netVersion = '4.7.2' }
    elseif ($netRelease -gt 0) { $netVersion = "старше 4.7.2 (Release=$netRelease)" }
    if ($netVersion) {
        if ($netRelease -gt 0) { Set-RuleCondition 'NET_FRAMEWORK_OLD' ($netRelease -lt 528040) $true }
        $script:softwareVersions += [PSCustomObject]@{ Product = '.NET Framework'; Version = $netVersion; Source = "registry Release=$netRelease" }
        if ($netRelease -gt 0 -and $netRelease -lt 528040) {
            Add-Finding -Id 'NET_FRAMEWORK_OLD' `
                -Evidence (".NET Framework $netVersion (Release=$netRelease)") `
                -WhyBusiness 'Устаревшая версия .NET Framework может не получать патчей безопасности.' `
                -WhyTech "Release=$netRelease < 528040 (соответствует 4.8)." `
                -Fix 'Обновить .NET Framework до актуальной версии.'
        }
    }

    $psVer = $PSVersionTable.PSVersion.ToString()
    $script:softwareVersions += [PSCustomObject]@{ Product = 'PowerShell'; Version = $psVer; Source = '$PSVersionTable' }
    foreach ($sw in $script:softwareVersions) { Write-Host ("    {0}: {1}" -f $sw.Product, $sw.Version) }
}

# ---------- Бэкапы и файловые базы ----------
$foundBackups = New-Object 'System.Collections.Generic.List[string]'
$foundFileBases = New-Object 'System.Collections.Generic.List[string]'
$scanLimitHit = $false
$scanTimeLimitHit = $false
$scanAccessErrors = 0
$scanRootsSummary = New-Object 'System.Collections.Generic.List[PSObject]'
$scanDistinct=New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
Do-Section 'Бэкапы и файловые базы на дисках' {
    if ($SkipDiskScan) {
        Write-Warn2 'Скан дисков пропущен (-SkipDiskScan).'
        Set-RuleGroupSkipped @('BACKUP_EXPOSED','BACKUP_FOUND_RESTRICTED','FILEBASE_EXPOSED','FILEBASE_FOUND_RESTRICTED','SCAN_LIMIT_REACHED')
        Add-NotChecked 'Скан дисков на бэкапы/файловые базы' 'Пропущено параметром -SkipDiskScan.' 'IntentionallySkipped'
        return
    }
    Write-Warn2 'Скан дисков может создать нагрузку на диск и антивирус. Для пилота на продуктивных серверах используйте -SkipDiskScan; файловый аудит запускайте отдельно в согласованное окно.'
    $disks = if (@($ScanRoots).Count -gt 0) { @($ScanRoots) } else { @(Get-FreeFixedScanRoots) }
    if (@($disks).Count -eq 0) {
        Add-NotChecked 'Сканирование дисков' 'Не удалось определить доступные локальные диски.' 'UnknownOrIncomplete'
        return
    }
    Write-Host ("    корни: {0} (depth={1}, maxFileSize={2}, лимит кандидатов на диск={3}, лимит времени на диск={4} с)" -f ($disks -join ', '), $MaxDepth, $(if ($MaxScanFileSizeMB -gt 0) { "$MaxScanFileSizeMB MB (только дампы)" } else { 'без лимита' }), $MaxScanFiles, $DiskScanTimeoutSec)

    $backupExts   = @('.dt', '.bak', '.dump', '.backup', '.sql')
    $fileBaseExts = @('.1cd')
    $maxFileBytes = if ($MaxScanFileSizeMB -gt 0) { [int64]$MaxScanFileSizeMB * 1MB } else { [int64]::MaxValue }
    $excludeParts = @(
        '\Windows\', '\Program Files\', '\Program Files (x86)\', '\AppData\', '\node_modules\', '\.git\',
        '\Tor Browser\', '\Mozilla\', '\Google\Chrome\', '\Microsoft\Edge\', '\Microsoft\EdgeUpdate\',
        '\YandexBrowser\', '\System Volume Information\', '\$Recycle.Bin\', '\Windows Defender\'
    )
    foreach ($disk in $disks) {
        $rootClock = [Diagnostics.Stopwatch]::StartNew()
        $scanRoot = [string]$disk
        if ($scanRoot -match '^[A-Za-z]:$') { $scanRoot += '\' }
        $rootItem = Get-DeepAuditLocalScanPath $scanRoot
        $excludedRoot = $rootItem -and @($excludeParts | Where-Object {
            ($rootItem.FullName.TrimEnd('\') + '\').IndexOf($_, [StringComparison]::OrdinalIgnoreCase) -ge 0
        }).Count -gt 0
        if (-not $rootItem -or -not $rootItem.PSIsContainer -or $excludedRoot) {
            Write-Warn2 "Путь недоступен: $scanRoot"
            $scanRootsSummary.Add([PSCustomObject]@{ Root=$scanRoot; Status='Недоступен'; Count=0; DurationSeconds=[math]::Round($rootClock.Elapsed.TotalSeconds,2); AccessErrors=0; DepthLimited=$false; Excluded=0; Partial=$true })
            Add-NotChecked "Скан $scanRoot" 'Корень недоступен либо исключён из области локального сканирования.' 'UnknownOrIncomplete'
            continue
        }

        $scanRoot = $rootItem.FullName
        Write-Host "    scanning $scanRoot ..."
        # Лимиты независимы для каждого корня: насыщение C: или D: не блокирует E:.
        $rootStart = Get-Date
        $accessErrorsBefore = $script:scanAccessErrors
        $rootCount=0
        $script:scanRootDepthHit=$false
        $script:scanRootExcluded=0
        $script:scanRootLimitHit = $false
        $script:scanRootTimeLimitHit = $false
        foreach ($f in Get-DeepAuditScanCandidate -Root $scanRoot -MaxDepth $MaxDepth -MaxFiles $MaxScanFiles -StartTime $rootStart -TimeoutSeconds $DiskScanTimeoutSec -BackupExtensions $backupExts -FileBaseExtensions $fileBaseExts -MaxBackupBytes $maxFileBytes -ExcludeParts $excludeParts) {
            $rootCount++
            if (-not $scanDistinct.Add([string]$f.FullName)) {continue}
            if ($fileBaseExts -contains $f.Extension.ToLowerInvariant()) { [void]$script:foundFileBases.Add([string]$f.FullName) }
            else { [void]$script:foundBackups.Add([string]$f.FullName) }
        }
        # Per-root candidate count stays independent; global ACL checks are deduplicated.
        $rootLimitHit = [bool]$script:scanRootLimitHit
        $rootTimeHit = [bool]$script:scanRootTimeLimitHit
        if ($rootLimitHit) {
            $scanLimitHit = $true
            $rootStatus = 'Достигнут лимит файлов'
        } elseif ($rootTimeHit) {
            $scanTimeLimitHit = $true
            $rootStatus = 'Достигнут лимит времени'
        } elseif ($script:scanAccessErrors -gt $accessErrorsBefore) {
            $rootStatus = 'Часть путей недоступна'
        } elseif ($script:scanRootDepthHit) {
            $rootStatus = 'Достигнута граница глубины'
        } else {
            $rootStatus = 'Обход завершён в заданных пределах'
        }
        $scanRootsSummary.Add([PSCustomObject]@{ Root=$scanRoot; Status=$rootStatus; Count=$rootCount; DurationSeconds=[math]::Round($rootClock.Elapsed.TotalSeconds,2); AccessErrors=($script:scanAccessErrors-$accessErrorsBefore); DepthLimited=[bool]$script:scanRootDepthHit; Excluded=$script:scanRootExcluded; Partial=($rootLimitHit -or $rootTimeHit -or $script:scanRootDepthHit -or $script:scanAccessErrors -gt $accessErrorsBefore) })
        Write-Host ("    результат {0}: {1}; кандидатов: {2}; секунд: {3}; ошибок доступа: {4}" -f $scanRoot, $rootStatus, $rootCount, $scanRootsSummary[$scanRootsSummary.Count-1].DurationSeconds, $scanRootsSummary[$scanRootsSummary.Count-1].AccessErrors)
    }

    Add-NotChecked 'Каталоги, исключённые из поиска файлов' ("Для снижения нагрузки пропущены каталоги, содержащие следующие сегменты пути: {0}. Базы/копии внутри них этим проходом не проверялись." -f ($excludeParts -join ', '))
    Add-NotChecked 'Классификация неоднозначных резервных файлов' 'Файлы .bak/.sql/.dump/.backup без признаков базы или каталога резервирования, а также копии логов/конфигураций, намеренно исключаются для снижения ложных срабатываний.'

    Write-Host '    сводка по корням сканирования:'
    foreach ($rootResult in $scanRootsSummary) {
        Write-Host ("      {0} — {1} (кандидатов: {2})" -f $rootResult.Root, $rootResult.Status, $rootResult.Count)
        if ($rootResult.Status -like 'Достигнут лимит файлов*') {
            Add-NotChecked "Полнота скана $($rootResult.Root)" "Достигнут лимит -MaxScanFiles=$MaxScanFiles кандидатов для этого корня; оставшаяся часть корня не проверена. Следующие корни при этом сканировались независимо."
        } elseif ($rootResult.Status -like 'Достигнут лимит времени*') {
            Add-NotChecked "Полнота скана $($rootResult.Root)" "Достигнут лимит времени $DiskScanTimeoutSec секунд для этого корня; оставшаяся часть корня не проверена. Следующие корни при этом сканировались независимо."
        }
    }
    if ($scanLimitHit) {
        $limitedRootDetails = New-Object 'System.Collections.Generic.List[string]'
        foreach ($rootEntry in $scanRootsSummary) {
            if ([string]$rootEntry.Status -like 'Достигнут лимит файлов*') {
                $rootPath = ([string]$rootEntry.Root).TrimEnd([char[]]@('\','/'))
if ([string]::IsNullOrWhiteSpace($rootPath)) {
    $rootPath = [string]$rootEntry.Root
}
                $rootCount = [int]$rootEntry.Count
                $limitedRootDetails.Add("$rootPath — $rootCount кандидат(ов)") | Out-Null
            }
        }
        $limitedRootText = [string]::Join("`n", [string[]]$limitedRootDetails.ToArray())
        $scanLimitEvidence = "Лимит -MaxScanFiles=$MaxScanFiles достигнут на корнях:`n" + $limitedRootText +
            "`nВсего обнаружено файлов-кандидатов: " + (@($foundBackups).Count + @($foundFileBases).Count)
        Add-Finding -Id 'SCAN_LIMIT_REACHED' `
            -Evidence $scanLimitEvidence `
            -WhyBusiness 'На перечисленных дисках проверена только часть каталогов; дополнительные резервные копии и файловые базы могут остаться необнаруженными. Остальные корни сканируются независимо.' `
            -WhyTech 'Лимит количества кандидатов применяется отдельно к каждому корню. Достижение лимита на одном диске не прекращает обход следующих дисков.' `
            -Fix 'Для более полного охвата повторить сканирование с увеличенным -MaxScanFiles и согласованным окном. Проверить в сводке статус каждого корня.'
    }
    if ($scanTimeLimitHit) { Add-NotChecked 'Сканирование дисков' ("На одном или нескольких корнях достигнут индивидуальный лимит времени $DiskScanTimeoutSec секунд; их оставшаяся часть не проверена. Остальные корни продолжали сканироваться.") }
    if (@($scanRootsSummary | Where-Object DepthLimited).Count -gt 0) {Add-NotChecked 'Сканирование дисков' 'Корни с достигнутым пределом глубины содержат непроверенные дочерние каталоги.' 'SourceLimitation'}
    if ($scanAccessErrors -gt 0) { Add-NotChecked 'Недоступные каталоги при сканировании дисков' ("Не удалось перечислить $scanAccessErrors каталог(ов). Это может скрывать дополнительные файлы.") }

    function Test-BroadlyReadable([string]$path,$Summary) {
        if (-not (Get-DeepAuditLocalScanPath $path)) { $Summary.unknown++;return $null }
        try {
            $signals=Get-FreeBroadAclSignals (Get-Acl -LiteralPath $path -ErrorAction Stop) $false
            $Summary.checked++
            foreach ($key in @('read_or_list','write_file','delete','change_acl_or_owner','broad_deny_present')) {if ($signals[$key]) {$Summary[$key]++}}
            return ($signals.read_or_list -or $signals.write_file -or $signals.delete -or $signals.change_acl_or_owner)
        } catch { $Summary.unknown++;return $null }
    }
    $script:FreeDiskAcl.backup=[ordered]@{checked=0;unknown=0;read_or_list=0;write_file=0;delete=0;change_acl_or_owner=0;broad_deny_present=0}
    $script:FreeDiskAcl.filebase=[ordered]@{checked=0;unknown=0;read_or_list=0;write_file=0;delete=0;change_acl_or_owner=0;broad_deny_present=0}
    if (@($foundBackups).Count -gt 0) {
        $broad = @(); $noBroad = @(); $unknown = @()
        foreach ($path in $foundBackups) {
            $result = Test-BroadlyReadable $path $script:FreeDiskAcl.backup
            if ($result -eq $true) { $broad += $path } elseif ($result -eq $false) { $noBroad += $path } else { $unknown += $path }
        }
        if (@($broad).Count -gt 0) {
            $sample = @($broad | Select-Object -First 15)
            $ev = "Файлов с потенциально широким Allow ACE: " + @($broad).Count + "`n" + ($sample -join "`n")
            if (@($broad).Count -gt 15) { $ev += "`n… и ещё " + (@($broad).Count - 15) + " файл(ов)" }
            Add-Finding -Id 'BACKUP_EXPOSED' -Severity 'Medium' -Unreliable -Title 'ACL резервных копий содержит потенциально широкое разрешение' -Evidence $ev `
                -WhyBusiness 'В ACL обнаружено разрешение для широкой группы. Это потенциальный риск доступа к резервной копии; фактическое чтение обычной учётной записью ещё не подтверждено.' `
                -WhyTech 'Найдена Allow ACE для широкой группы в ACL файла. Расчёт эффективных прав с учётом Deny ACE, вложенных групп и токена пользователя не выполняется.' `
                -Fix 'Проверить эффективные права на файлы и каталоги; ограничить чтение резервных копий выделенными группами; отдельно проверить шифрование тома/резервной копии и место хранения.'
        }
        if (@($noBroad).Count -gt 0) {
            Add-Finding -Id 'BACKUP_FOUND_RESTRICTED' -Severity 'Info' -Evidence ("Бэкапов, для которых широкие Allow ACE не обнаружены: " + @($noBroad).Count) `
                -WhyBusiness 'Резервные копии найдены. Явные разрешения для широких групп не обнаружены, но это не является доказательством отсутствия доступа через вложенные группы.' `
                -WhyTech 'В ACL файла не найдено разрешающих ACE для Users, Everyone, Authenticated Users или Anonymous Logon с правами чтения/изменения.' `
                -Fix 'Для критичных копий дополнительно проверить эффективные права и выполнить тест восстановления.'
        }
        if (@($unknown).Count -gt 0) { Add-NotChecked 'ACL резервных копий' ("Не удалось прочитать ACL у $(@($unknown).Count) файла(ов).") }
    }
    if (@($foundFileBases).Count -gt 0) {
        $broad = @(); $noBroad = @(); $unknown = @()
        foreach ($path in $foundFileBases) {
            $result = Test-BroadlyReadable $path $script:FreeDiskAcl.filebase
            if ($result -eq $true) { $broad += $path } elseif ($result -eq $false) { $noBroad += $path } else { $unknown += $path }
        }
        if (@($broad).Count -gt 0) {
            $sample = @($broad | Select-Object -First 15)
            $ev = "Файловых баз *.1CD с потенциально широким Allow ACE: " + @($broad).Count + "`n" + ($sample -join "`n")
            if (@($broad).Count -gt 15) { $ev += "`n… и ещё " + (@($broad).Count - 15) + " файл(ов)" }
            Add-Finding -Id 'FILEBASE_EXPOSED' -Severity 'Medium' -Unreliable -Title 'ACL файловых баз содержит потенциально широкое разрешение' -Evidence $ev `
                -WhyBusiness 'В ACL файловой базы обнаружено разрешение для широкой группы. Это потенциальный риск копирования базы в обход штатной авторизации 1С.' `
                -WhyTech 'Найдена Allow ACE для широкой группы в ACL файла. Эффективные права с учётом Deny ACE, вложенных групп и токена пользователя не вычисляются.' `
                -Fix 'Проверить эффективные права, ограничить доступ к файлам баз и оценить целесообразность клиент-серверного режима.'
        }
        if (@($noBroad).Count -gt 0) {
            Add-Finding -Id 'FILEBASE_FOUND_RESTRICTED' -Severity 'Info' -Evidence ("Файловых баз, для которых широкие Allow ACE не обнаружены: " + @($noBroad).Count) `
                -WhyBusiness 'Файловые базы найдены; явные широкие разрешения в ACL не обнаружены. Это не заменяет проверку эффективных прав.' `
                -WhyTech 'В ACL файла не найдено разрешающих ACE для широких групп с правами чтения/изменения.' `
                -Fix 'Для критичных баз подтвердить права тестовой непривилегированной учётной записью; отдельно проверить шифрование тома/резервной копии.'
        }
        if (@($unknown).Count -gt 0) { Add-NotChecked 'ACL файловых баз' ("Не удалось прочитать ACL у $(@($unknown).Count) файла(ов).") }
    }
    $diskComplete=($scanRootsSummary.Count -gt 0 -and @($scanRootsSummary | Where-Object Partial).Count -eq 0 -and $script:FreeDiskAcl.backup.unknown -eq 0 -and $script:FreeDiskAcl.filebase.unknown -eq 0)
    foreach ($id in @('BACKUP_EXPOSED','BACKUP_FOUND_RESTRICTED','FILEBASE_EXPOSED','FILEBASE_FOUND_RESTRICTED','SCAN_LIMIT_REACHED')) {Set-RuleCondition $id ($Aggregated.ContainsKey($id)) $diskComplete}
    if (@($foundBackups).Count -eq 0 -and @($foundFileBases).Count -eq 0 -and -not $scanLimitHit -and -not $scanTimeLimitHit -and $scanAccessErrors -eq 0 -and @($scanRootsSummary | Where-Object { $_.Status -eq 'Недоступен' }).Count -eq 0) {
        Write-Ok 'В доступных просканированных каталогах бэкапы и файловые базы не обнаружены.'
    }
}

# ---------- Установленное ПО + EDR/SIEM ----------
$installedSoftware = @()
Do-Section 'Установленное ПО, EDR, SIEM' {
    $uninstRoots = @(
        'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall',
        'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall',
        'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall'
    )
    $seen = @{}
    $inventoryComplete=$true
    foreach ($root in $uninstRoots) {
        $entries=@()
        try {
            $key=Get-Item -LiteralPath $root -ErrorAction Stop
            $children=@(Get-ChildItem -LiteralPath $root -ErrorAction Stop)
            foreach ($child in $children) {
                try {$entries += Get-ItemProperty -LiteralPath $child.PSPath -ErrorAction Stop} catch {$inventoryComplete=$false}
            }
        } catch { if ($_.CategoryInfo.Category -ne 'ObjectNotFound') {$inventoryComplete=$false} }
        foreach ($props in $entries) {
            try {
                $name = if ($props.PSObject.Properties['DisplayName']) { $props.DisplayName } else { $null }
                if (-not $name) { continue }
                $ver = if ($props.PSObject.Properties['DisplayVersion']) { $props.DisplayVersion } else { '' }
                $pub = if ($props.PSObject.Properties['Publisher']) { $props.Publisher } else { '' }
                $key = "$name|$ver"
                if ($seen.ContainsKey($key)) { continue }
                $seen[$key] = $true
                $isMS = [bool]($pub -and $pub -match 'Microsoft')
                $script:installedSoftware += [PSCustomObject]@{ Name = $name; Version = $ver; Publisher = $pub; IsMicrosoft = $isMS }
            } catch {}
        }
    }
    $script:SoftwareInventoryComplete=$inventoryComplete
    Write-Host ("    Установлено программ: {0}" -f @($installedSoftware).Count)
    $softwareNames = ($installedSoftware | ForEach-Object { "$($_.Name) $($_.Publisher)" }) -join ' '
    $svcNamesAll = ''
    try { $svcNamesAll = (@(Get-CimInstance Win32_Service -ErrorAction SilentlyContinue | ForEach-Object { "$($_.Name) $($_.DisplayName)" }) -join ' ') } catch {}
    $allNames = "$softwareNames $svcNamesAll"
    $edrPattern = 'CrowdStrike|SentinelOne|Cylance|Carbon Black|Cortex XDR|Symantec Endpoint|Trellix|McAfee Endpoint|Kaspersky Endpoint|Microsoft Defender for Endpoint|Falcon|Bitdefender GravityZone|Sophos Intercept X'
    $siemPattern = 'Splunk|Wazuh|Elastic Agent|Winlogbeat|Filebeat|LogRhythm|QRadar|ArcSight|Sumo Logic|NXLog|Snare|OSSEC|Graylog'
    if ($script:ServiceAuditSourceKnown) {
        $sense=@($script:ServiceAuditSource | Where-Object Name -eq 'Sense')
        $ipban=@($script:ServiceAuditSource | Where-Object { "$($_.Name) $($_.DisplayName)" -match '(?i)IPBan' })
        $script:FreeProtection.sense_service=if ($sense.Count -eq 0) {'NotFound'} elseif ($sense[0].State -eq 'Running') {'Running'} else {'PresentNotRunning'}
        $script:FreeProtection.ipban_service=if ($ipban.Count -eq 0) {'NotFound'} elseif (@($ipban | Where-Object State -eq 'Running').Count -gt 0) {'Running'} else {'PresentNotRunning'}
    }
    try {
        $mde=Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows Advanced Threat Protection\Status' -ErrorAction Stop
        $onboarding=Get-FreeProperty $mde 'OnboardingState'
        if ($onboarding -in @(0,1)) {$script:FreeProtection.sense_onboarded=($onboarding -eq 1)}
    } catch {}
    if ($allNames -notmatch $edrPattern -and -not ($script:FreeProtection.sense_service -eq 'Running' -and $script:FreeProtection.sense_onboarded -eq $true)) {
        Add-Finding -Id 'EDR_MISSING' -Evidence 'EDR-агент из справочного списка не найден в программах и службах.' -Unreliable `
            -WhyBusiness 'Без поведенческого обнаружения сложнее заметить целевую атаку на ранней стадии.' `
            -WhyTech 'Список известных EDR не исчерпывающий — отсутствие в нём не доказывает отсутствие защиты.' `
            -Fix 'Подтвердить вручную наличие/отсутствие EDR; при отсутствии — рассмотреть внедрение.'
    } else { Write-Head 'EDR: найден признак известного компонента; работоспособность не подтверждена.' }
    $wefConfigured=$null
    try {
        $wef=Get-Item -LiteralPath 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\EventLog\EventForwarding\SubscriptionManager' -ErrorAction Stop
        $wefConfigured=(@($wef.GetValueNames() | Where-Object { $_ -match '^\d+$' }).Count -gt 0)
    } catch { if ($_.CategoryInfo.Category -eq 'ObjectNotFound') {$wefConfigured=$false} else {Add-NotChecked 'WEF SubscriptionManager' 'Политика недоступна.' 'SourceLimitation'} }
    $script:FreeProtection.wef_configured=$wefConfigured
    if ($allNames -notmatch $siemPattern -and -not $wefConfigured) {
        Add-Finding -Id 'SIEM_AGENT_MISSING' -Evidence 'SIEM-агент из справочного списка не найден в программах и службах.' -Unreliable `
            -WhyBusiness 'Централизованное наблюдение требует подтверждения администратором.' `
            -WhyTech 'Проверен ограниченный перечень агентов и локальный WEF. Внешний или agentless SIEM возможен.' `
            -Fix 'Подтвердить вручную; при отсутствии — рассмотреть агент Wazuh/Elastic с правилами под 1С.'
    } else { Write-Head 'Централизованный сбор: найден локальный признак, доставка событий не подтверждена.' }
}

# ---------- Журнал регистрации, техжурнал, failover ----------
Do-Section 'Журналы и failover кластера' {
    $totalClusters = @($clusterInfo).Count
    $clustersWithLogcfg = @($clusterInfo | Where-Object { $_.HasLogcfg }).Count
    $machineConfigFound=$false
    foreach ($base in @($env:ProgramFiles,${env:ProgramFiles(x86)} | Where-Object {$_})) {
        $configRoots=@((Join-Path $base '1cv8\conf'))
        $platformRoot=Join-Path $base '1cv8'
        if (Get-DeepAuditLocalScanPath $platformRoot) {
            $configRoots+=@(Get-ChildItem -LiteralPath $platformRoot -Directory -ErrorAction SilentlyContinue | Where-Object {$_.Name -match '^8\.' -and -not ($_.Attributes -band [IO.FileAttributes]::ReparsePoint)} | ForEach-Object {Join-Path $_.FullName 'conf'})
        }
        foreach ($config in $configRoots) {
            if (Get-DeepAuditLocalScanPath (Join-Path $config 'logcfg.xml')) {$machineConfigFound=$true}
            $confFile=Join-Path $config 'conf.cfg'
            if (Get-DeepAuditLocalScanPath $confFile) {
                try {
                    $confText=(Read-TextAuto $confFile).Text
                    if ($confText -match '(?im)^\s*ConfLocation\s*=\s*(.+?)\s*$') {
                        $override=$Matches[1].Trim().Trim('"')
                        if ($override -match '^[A-Za-z]:[\\/]') {
                            if (Get-DeepAuditLocalScanPath (Join-Path $override 'logcfg.xml')) {$machineConfigFound=$true}
                        }
                    }
                } catch {}
            }
        }
    }
    foreach ($config in @(Get-FreeServiceConfigRoots $svcList)) {
        if (Get-DeepAuditLocalScanPath (Join-Path $config 'logcfg.xml')) {$machineConfigFound=$true}
        $confFile=Join-Path $config 'conf.cfg'
        if (Get-DeepAuditLocalScanPath $confFile) {
            $profileText=(Read-TextAuto $confFile).Text
            if ($profileText -match '(?im)^\s*ConfLocation\s*=\s*(.+?)\s*$') {
                $override=$Matches[1].Trim().Trim('"')
                if ($override -match '^[A-Za-z]:[\\/]' -and (Get-DeepAuditLocalScanPath (Join-Path $override 'logcfg.xml'))) {$machineConfigFound=$true}
            }
        }
    }
    if ($totalClusters -gt 0) {Add-NotChecked 'Технологический журнал: область' 'Проверены reg-каталоги, доступные машинные каталоги и разрешённые профили служб; нестандартные пути и полный ConfLocation не подтверждены.' 'SourceLimitation'}
    if ($totalClusters -gt 0 -and $clustersWithLogcfg -eq 0 -and -not $machineConfigFound) {
        $paths = @($clusterInfo | ForEach-Object { $_.RegPath })
        Add-Finding -Id 'CLST_LOGCFG_MISSING' -Severity 'Low' -Unreliable `
            -Evidence ("В проверенных источниках {0} кластеров не обнаружен logcfg.xml:`n{1}" -f $totalClusters, ($paths -join "`n")) `
            -WhyBusiness 'Файл logcfg.xml не найден. Это означает отсутствие обнаруженной конфигурации технологического журнала в проверенных каталогах, но не доказывает отсутствие иных механизмов журналирования.' `
            -WhyTech 'Проверены найденные каталоги reg_*. Технологический журнал и 1Cv8Log — разные механизмы. Возможны defaultlog, ConfLocation и профиль служебного пользователя; их полный охват не подтверждён.' `
            -Fix 'Сверить требования к технологическому журналу. Если он необходим — настроить logcfg.xml с согласованными событиями, ротацией, защитой и сроком хранения.'
    }
    foreach ($cf in ($clusterFiles | Where-Object { $_.Name -eq 'logcfg.xml' })) {
        $txt = (Read-TextAuto $cf.Path).Text
        if ($txt -match 'location="([^"]+)"') {
            $loc = $Matches[1]
            if ($loc -match '(?i)\\(Temp|AppData\\Local\\Temp)\\' -or $loc -match '(?i)Users\\[^\\]+\\AppData') {
                Add-Finding -Id 'CLST_LOGCFG_TEMP' `
                    -Evidence ("{0}: location=`"{1}`"" -f $cf.Path, $loc) `
                    -WhyBusiness 'Журнал событий 1С хранится в месте, доступном обычным пользователям, и может быть потерян/очищен Temp-клинером.' `
                    -WhyTech 'Техжурнал в Temp/профиле — потеря следов при расследовании.' `
                    -Fix 'Перенастроить logcfg.xml на защищённый каталог вне Temp/профилей.'
            }
        }
        if ($txt -match 'eq\s+property="name"\s+value="([^"]+)"') {
            Add-Finding -Id 'CLST_LOGCFG_FILTER' `
                -Evidence ("{0}: eq name=`"{1}`"" -f $cf.Path, $Matches[1]) `
                -WhyBusiness 'В журнал попадает только один тип событий — остального не видно.' `
                -WhyTech "Фильтр eq property=`"name`" value=`"$($Matches[1])`" отсекает всё остальное." `
                -Fix 'Убрать узкий фильтр или расширить до EXCP/ADMIN/CALL/SDBL.'
        }
        if ($txt -match '(?i)\b(ne|le)\s+property="name"\s+value="([^"]+)"') {
            Add-Finding -Id 'CLST_LOGCFG_EXCLUDE' `
                -Evidence ("{0}: {1} name=`"{2}`"" -f $cf.Path, $Matches[1], $Matches[2]) `
                -WhyBusiness 'Часть событий 1С умышленно не логируется.' `
                -WhyTech "Условие '$($Matches[1])' на name='$($Matches[2])' исключает события из техжурнала." `
                -Fix 'Убрать ne/le-фильтры либо задокументировать причину их наличия.'
        }
    }
    $logClock=[Diagnostics.Stopwatch]::StartNew();$logChecked=0
    if (@($srvinfoPaths).Count -gt 0) {$script:FreeLogSummary.scope_status='LimitedMetadata'}
    foreach ($sp in $srvinfoPaths) {
        if (-not (Get-DeepAuditLocalScanPath $sp)) { Add-NotChecked 'Журнал регистрации' 'Корневой srvinfo недоступен либо исключён.' 'UnknownOrIncomplete';continue }
        try {$regDirs=@(Get-ChildItem -LiteralPath $sp -Directory -ErrorAction Stop | Where-Object {$_.Name -like 'reg_*' -and -not ($_.Attributes -band [IO.FileAttributes]::ReparsePoint)})}
        catch {$script:FreeLogSummary.AccessDenied++;Add-NotChecked 'Журнал регистрации' 'Каталоги reg_* недоступны.' 'UnknownOrIncomplete';continue}
        foreach ($rd in $regDirs) {
            $ibDirs = @(Get-ChildItem -LiteralPath $rd.FullName -Directory -ErrorAction SilentlyContinue | Where-Object { $_.Name -match '^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$' })
            if (@($ibDirs).Count -eq 0) { Add-NotChecked "Журнал регистрации в $($rd.FullName)" 'Подкаталоги информационных баз (GUID) не найдены — возможно, нет прав или другая версия кластера.'; continue }
            foreach ($ib in $ibDirs) {
                $logPath = Join-Path $ib.FullName '1Cv8Log'
                if ($logChecked -ge 250 -or $logClock.Elapsed.TotalSeconds -ge 60) { $script:FreeLogSummary.Limited++;continue }
                $logChecked++
                $logState=Get-FreeLogDirectoryStatus $logPath
                $script:FreeLogSummary[$logState.status]++
                if ($logState.status -notin @('Empty','NonEmpty')) {
                    Add-NotChecked 'Журнал регистрации 1С' ("Метаданные каталога: {0}" -f $logState.status) $(if ($logState.status -eq 'AccessDenied') {'PermissionDenied'} else {'UnknownOrIncomplete'})
                    continue
                }
                $sum=$logState.bytes
                if ($logState.status -eq 'Empty') {
                    Add-Finding -Id 'CLST_LOG_EMPTY' -Severity 'Medium' -Unreliable `
                        -Evidence ("{0} — {1:N1} КБ" -f $logPath, (([double]$sum) / 1KB)) `
                        -WhyBusiness 'В каталоге журнала регистрации очень мало данных.' `
                        -WhyTech 'Доступный каталог 1Cv8Log полностью перечислен в заданных пределах, непустых файлов не найдено. Активность базы, настройки и достаточность журналирования не подтверждены.' `
                        -Fix 'Проверить настройки журнала регистрации в конфигураторе, место хранения и права учётной записи агента.'
                }
            }
        }
    }
    if ($script:FreeLogSummary.Limited -gt 0) {Add-NotChecked 'Журнал регистрации' 'Достигнут лимит перечисления каталогов или файлов.' 'SourceLimitation'}
    $hasBackup = @($clusterFiles | Where-Object { $_.Name -eq '1CV8Clsto.lst' }).Count -gt 0
    if (-not $hasBackup -and @($srvinfoPaths).Count -gt 0) {
        Add-Finding -Id 'CLST_NO_FAILOVER' `
            -Evidence ("srvinfo без 1CV8Clsto.lst: " + ($srvinfoPaths -join ', ')) `
            -WhyBusiness 'Нет резервной копии конфигурации кластера.' `
            -WhyTech 'Файл 1CV8Clsto.lst не найден.' `
            -Fix 'Проверить настройки резервирования srvinfo.'
    }
}

# ---------- 1C Fresh ----------
Do-Section '1C Fresh (облако)' {
    $ibasesCandidates = @()
    if ($env:APPDATA)      { $ibasesCandidates += (Join-Path $env:APPDATA '1C\1CEStart\ibases.v8i') }
    if ($env:LOCALAPPDATA) { $ibasesCandidates += (Join-Path $env:LOCALAPPDATA '1C\1CEStart\ibases.v8i') }
    if ($IsAdmin) {
        $userRoots = @(Get-ChildItem -Path 'C:\Users' -Directory -ErrorAction SilentlyContinue)
        foreach ($u in $userRoots) {
            $ibasesCandidates += (Join-Path $u.FullName 'AppData\Roaming\1C\1CEStart\ibases.v8i')
            $ibasesCandidates += (Join-Path $u.FullName 'AppData\Local\1C\1CEStart\ibases.v8i')
        }
    } else {
        Add-NotChecked '1C Fresh у других пользователей' 'Без прав администратора проверяется только текущий профиль.'
    }
    $ibasesCandidates = @($ibasesCandidates | Select-Object -Unique)
    $freshHits = @()
    foreach ($ib in $ibasesCandidates) {
        if (-not (Test-Path -LiteralPath $ib -ErrorAction SilentlyContinue)) { continue }
        $txt = (Read-TextAuto $ib).Text
        if ($txt -match '(?im)(\*\.)?1cfresh\.com') {
            $blocks = $txt -split '(?m)^\s*\['
            foreach ($b in $blocks) {
                if ($b -match '1cfresh\.com') {
                    $name = if ($b -match '^\s*([^\]]+)\]') { $Matches[1] } else { '(unknown)' }
                    $freshHits += $name
                }
            }
            if ($freshHits.Count -eq 0) { $freshHits += ("файл: " + $ib) }
        }
    }
    if (@($freshHits).Count -gt 0) {
        Add-Finding -Id 'FRESH_CLOUD_DETECTED' `
            -Evidence ("Обнаружены базы 1cfresh.com:`n" + (@($freshHits) -join "`n")) `
            -WhyBusiness 'Облачная 1С Fresh — данные у провайдера, этот аудит её не покрывает.' `
            -WhyTech 'В ibases.v8i найдено подключение к *.1cfresh.com.' `
            -Fix 'Запросить у провайдера отчёт о соответствии ИБ; проверить учётки и 2FA в 1cfresh.'
    } else { Write-Ok 'Подключений к 1cfresh.com не обнаружено.' }
}

# ---------- Планировщик: пароли в аргументах ----------
$script:ServiceAuditTasks=@()
$script:ServiceAuditTasksKnown=$false
Do-Section 'Планировщик заданий' {
    try {
        $tasks = @(Get-ScheduledTask -ErrorAction Stop)
        $script:ServiceAuditTasks=@($tasks)
        $script:ServiceAuditTasksKnown=($tasks.Count -gt 0)
        if (@($tasks).Count -eq 0) { Add-NotChecked 'Планировщик заданий' 'Задания не найдены или нет доступа.'; return }
        $taskErrors = @()
        foreach ($t in $tasks) {
            try {
                $taskName = if ($t.PSObject.Properties['TaskName']) { [string]$t.TaskName } else { '(без имени)' }
                $actions = @($t.Actions)
                foreach ($a in $actions) {
                    $execCmd  = if ($a.PSObject.Properties['Execute'])   { [string]$a.Execute   } else { '' }
                    $execArgs = if ($a.PSObject.Properties['Arguments']) { [string]$a.Arguments } else { '' }
                    $argsLine = "$execCmd $execArgs".Trim()
                    if ([string]::IsNullOrWhiteSpace($argsLine)) { continue }
                    if ($argsLine -match '(?i)(/P\s|PGPASSWORD|-Password\s|DBPwd=|-P\s)\S') {
                        Add-Finding -Id 'SCHED_TASK_CRED_IN_ARGS' `
                            -Evidence ("Задание: {0} — команда содержит похожий на пароль аргумент" -f $taskName) `
                            -WhyBusiness 'Пароль в командной строке задания виден любому, кто может прочитать XML задания или список процессов.' `
                            -WhyTech 'Аргументы действия задания содержат признак передачи пароля открытым текстом.' `
                            -Fix 'Вынести учётные данные в защищённое хранилище (gMSA, Credential Manager, переменные окружения с ограниченным ACL) вместо аргументов командной строки.'
                    }
                }
            } catch {
                $failedName = if ($t.PSObject.Properties['TaskName']) { [string]$t.TaskName } else { '?' }
                $taskErrors += ("{0}: {1}" -f $failedName, $_.Exception.Message)
            }
        }
        if (@($taskErrors).Count -gt 0) {
            Add-NotChecked 'Планировщик заданий: нечитаемые задания' `
                ("Заданий с ошибкой чтения: {0}. Первая ошибка: {1}" -f @($taskErrors).Count, $taskErrors[0]) `
                -Status 'RuntimeError'
        }
    } catch { Add-NotChecked 'Планировщик заданий' $_.Exception.Message }
}

# ---------- Web Publishing Audit ----------
$script:WebAuditRows = @()
Do-Section 'Web Publishing Audit' {
    $webModule = Join-Path $ScriptDir 'DeepAudit1C_WebAudit_v1.4.2.ps1'
    if (-not (Test-Path -LiteralPath $webModule)) {
        Add-NotChecked 'Web Publishing Audit' 'Файл модуля отсутствует' 'IntentionallySkipped'
        Set-RuleGroupSkipped @('WEB_1C_PUBLICATION','WEB_ANONYMOUS_AUTH','WEB_APACHE_CONFIG','WEB_APACHE_DETECTED','WEB_BASIC_NO_TLS','WEB_CERT_EXPIRED','WEB_CERT_EXPIRING','WEB_HTTPS_BINDING','WEB_HTTP_ENABLED','WEB_HTTP_SERVICE','WEB_IIS_DETECTED','WEB_ODATA_ENABLED','WEB_VRD_CREDENTIALS','WEB_VRD_READABLE','WEB_VRD_WIDE_ACL','WEB_VRD_WIDE_WRITE','WEB_WS_PUBLISHED')
    } else {
        try { if (Test-AuditModuleRules $webModule) { . $webModule; Invoke-DeepAuditWeb } } catch {
            Add-NotChecked 'Web Publishing Audit' 'Не удалось завершить модуль; подробности скрыты для защиты данных' 'RuntimeError'
        }
    }
}

# ---------- Windows Hardening Audit ----------
$script:WindowsAuditRows = @()
$script:WinAuditBaseline = 'Unknown'
Do-Section 'Windows Hardening Audit' {
    $winModule = Join-Path $ScriptDir 'DeepAudit1C_WindowsAudit_v1.1.1.ps1'
    if (-not (Test-Path -LiteralPath $winModule -PathType Leaf)) {
        Add-NotChecked 'Windows Hardening Audit' 'Файл модуля отсутствует' 'IntentionallySkipped'
        Set-RuleGroupSkipped @('WIN_LEGACY_TLS_CONFIGURED','WIN_LEGACY_TLS_DEFAULT_ENABLED','WIN_LSA_PPL_CONFIG_DISABLED','WIN_NTLM_LEGACY_CONFIGURED','WIN_SMB_CLIENT_SIGNING_NOT_REQUIRED','WIN_WDIGEST_CREDENTIAL_CACHE')
    } else {
        if (Test-AuditModuleRules $winModule) { . $winModule; Invoke-DeepAuditWindows }
    }
}

# ---------- Backup Security Audit ----------
$script:BackupAuditSummary = $null
Do-Section 'Backup Security Audit' {
    if ($SkipBackupAudit) {
        Add-NotChecked 'Backup Security Audit' 'Целевой поиск пропущен параметром -SkipBackupAudit.' 'IntentionallySkipped'
        Set-RuleGroupSkipped @('BACKUP_DISCOVERED','BACKUP_STALE','BACKUP_WIDE_DELETE','BACKUP_WIDE_READ','BACKUP_WIDE_WRITE','FILEDB_WIDE_ACL')
    } elseif (-not $SkipDiskScan) {
        Add-NotChecked 'Backup Security Audit' 'Целевой модуль не дублирует прежний полный скан. Для него используйте -SkipDiskScan.' 'IntentionallySkipped'
        Set-RuleGroupSkipped @('BACKUP_DISCOVERED','BACKUP_STALE','BACKUP_WIDE_DELETE','BACKUP_WIDE_READ','BACKUP_WIDE_WRITE','FILEDB_WIDE_ACL')
    } else {
        $backupModule = Join-Path $ScriptDir 'DeepAudit1C_BackupAudit_v1.1.0.ps1'
        if (-not (Test-Path -LiteralPath $backupModule -PathType Leaf)) {
            Add-NotChecked 'Backup Security Audit' 'Файл модуля отсутствует.' 'IntentionallySkipped'
        Set-RuleGroupSkipped @('BACKUP_DISCOVERED','BACKUP_STALE','BACKUP_WIDE_DELETE','BACKUP_WIDE_READ','BACKUP_WIDE_WRITE','FILEDB_WIDE_ACL')
        } else {
            if (Test-AuditModuleRules $backupModule) { . $backupModule; Invoke-DeepAuditBackup -Roots $BackupRoots -StaleDays $BackupStaleDays; Register-BackupRuleCoverage $script:BackupAuditSummary }
        }
    }
}

$script:ServiceAuditSummary=$null
Do-Section 'Service & Remote Access Audit' {
    $serviceModule=Join-Path $ScriptDir 'DeepAudit1C_ServiceAudit_v1.0.1.ps1'
    if (-not (Test-Path -LiteralPath $serviceModule -PathType Leaf)) {
        Add-NotChecked 'Service & Remote Access Audit' 'Файл модуля отсутствует.' 'IntentionallySkipped'
        Set-RuleGroupSkipped @('REMOTE_ACCESS_TOOL','SVC_BINARY_WIDE_ACL','SVC_PARENT_WIDE_ACL','SVC_REGISTRY_WIDE_ACL','TASK_EXEC_WIDE_ACL')
    } else {
        if (Test-AuditModuleRules $serviceModule) {
            . $serviceModule
            Invoke-DeepAuditService -Services $script:ServiceAuditSource -ServicesKnown $script:ServiceAuditSourceKnown -Tasks $script:ServiceAuditTasks -TasksKnown $script:ServiceAuditTasksKnown -Software $script:installedSoftware -SoftwareKnown $script:SoftwareInventoryComplete
            Register-ServiceRuleCoverage $script:ServiceAuditSummary
        }
    }
}
$fwAgentRules=@();$fwAgentKnown=$false
try {$fwAgentRules=@(Get-NetFirewallRule -PolicyStore ActiveStore -Enabled True -Direction Inbound -ErrorAction Stop);$fwAgentKnown=$true} catch {}
$script:FreeAgents=Get-FreeProtectionAgentSummary $script:ServiceAuditSource $script:ServiceAuditTasks $fwAgentRules $script:ServiceAuditSourceKnown $script:ServiceAuditTasksKnown $fwAgentKnown
$script:ServiceAuditSource=@()
$script:ServiceAuditTasks=@()
$script:Perf.sections_wall_seconds = $collectClock.Elapsed.TotalSeconds
$aggregateClock = [Diagnostics.Stopwatch]::StartNew()

# ---------- Обогащение служб аналитикой ----------
if (@($svcList).Count -gt 0) {
    $svcEnriched = @()
    foreach ($s in $svcList) {
        $serviceKey = [string]$s.Name
        $classification = $script:svcClassification[$serviceKey]
        if ($null -eq $classification) {
            # Defensive fallback: the same classifier is still used for both views.
            $startName = if ($s.StartName) { $s.StartName } else { '' }
            $isAdmin = if ($startName -match '^(NT AUTHORITY\\SYSTEM|LocalSystem|SYSTEM)$') { $false } else { Test-AccountInLocalAdmins $startName }
            $info = Get-ServiceSecurityInfo -name $s.Name -displayName $s.DisplayName -startName $startName -isLocalAdmin $isAdmin
        } else {
            $startName = [string]$classification.StartName
            $info = $classification.SecurityInfo
        }
        $svcEnriched += [PSCustomObject]@{
            Name = $s.Name; DisplayName = $(if ($s.DisplayName -match '^(SQL Server(?: Agent)? )\(([^)]+)\)$') { $Matches[1] + '(' + (Protect-Name $Matches[2]) + ')' } else { $s.DisplayName }); StartName = (Protect-Name $startName); State = $s.State
            Category = $info.Category; AccountStatus = $info.AccountStatus; Risk = $info.Risk; Recommendation = $info.Recommendation
        }
    }
}

Do-Section 'Дополнительные локальные свидетельства Free' {
    if (-not $script:FreeOsReboot) {$script:FreeOsReboot=Get-FreeRebootSignals}
    if (-not $script:RuleAssessments.ContainsKey('OS_PENDING_REBOOT')) {
        $reboot=Get-FreeRebootAssessment $script:FreeOsReboot
        Set-RuleCondition 'OS_PENDING_REBOOT' $reboot.detected $reboot.complete
        if ($reboot.detected) {
            Add-Finding -Id 'OS_PENDING_REBOOT' -Severity $reboot.severity -Unreliable -Evidence ("Системные маркеры: "+($reboot.markers -join ', ')) -WhyBusiness 'Отложенные операции могут потребовать согласованного обслуживания.' -WhyTech 'Источники CBS, Windows Update и отложенные файловые операции различаются; источник файлового маркера не подтверждён.' -Fix 'Уточнить происхождение маркера и согласовать обслуживание при необходимости.'
        }
    }
    try {
        $lsa=Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' -ErrorAction Stop
        $blank=Get-FreeProperty $lsa 'LimitBlankPasswordUse'
        if ($blank -in @(0,1)) {$script:FreeProtection.blank_password_remote_limit=($blank -eq 1)}
    } catch {}
    $script:FreeProtection.filesystem_audit=Get-FreeAuditPolicyStatus '{0CCE921D-69AE-11D9-BED3-505054503030}'
    $script:FreeProtection.sacl_scope_limited=@($srvinfoPaths).Count -gt 16
    foreach ($path in @($srvinfoPaths | Select-Object -First 16)) {
            if (-not (Get-DeepAuditLocalScanPath $path)) {$script:FreeProtection.sacl_unknown++;continue}
            try {
                $acl=Get-Acl -LiteralPath $path -Audit -ErrorAction Stop
                $script:FreeProtection.sacl_checked++
                $relevant=@($acl.Audit | Where-Object {($_.FileSystemRights -band 851968) -ne 0 -and -not ($_.PropagationFlags -band [Security.AccessControl.PropagationFlags]::InheritOnly)})
                if ($relevant.Count -gt 0) {$script:FreeProtection.sacl_with_delete_or_acl_audit++}
                if (@($relevant | Where-Object {$_.AuditFlags -band [Security.AccessControl.AuditFlags]::Success}).Count -gt 0) {$script:FreeProtection.sacl_success++}
                if (@($relevant | Where-Object {$_.AuditFlags -band [Security.AccessControl.AuditFlags]::Failure}).Count -gt 0) {$script:FreeProtection.sacl_failure++}
            } catch {$script:FreeProtection.sacl_unknown++}
    }
    if ($script:FreeProtection.filesystem_audit -eq 'Unknown') {Add-NotChecked 'Audit File System / SACL' 'Эффективная политика или привилегия чтения SACL недоступны.' 'PermissionDenied'}
    $script:FreeOsBaseline=Get-FreeOsBaseline $osInfo $Timestamp
    $script:FreeVersions=@(foreach ($item in $softwareVersions) {
        if ($item.Product -in @('MS SQL Server','PostgreSQL','1C','1С','1C Enterprise','1С:Предприятие')) {
            [ordered]@{product=$item.Product;version=(Format-FreeVersionForExport $item.Version);source='Version inventory'}
        }
    })
    $script:FreeVersions+=@(foreach ($platform in $platforms) {
        [ordered]@{product='1C';version=(Format-FreeVersionForExport $platform.Version);source='Installed platform'}
    })
    foreach ($service in @($svcList | Where-Object {Test-IsOneCService $_})) {
        $configured='Unknown';$running='Unknown'
        try {
            $exe=Get-ServiceAuditExecutable ([string]$service.PathName) $false
            if ($exe -and (Get-DeepAuditLocalScanPath $exe)) {
                $configured=Format-FreeVersionForExport ((Get-Item -LiteralPath $exe -ErrorAction Stop).VersionInfo.FileVersion -replace '\s.*$','')
            }
            if ($service.State -eq 'Running' -and $service.ProcessId -gt 0) {
                $process=Get-Process -Id $service.ProcessId -ErrorAction Stop
                if ($process.Path -and (Get-DeepAuditLocalScanPath $process.Path)) {$running=Format-FreeVersionForExport ((Get-Item -LiteralPath $process.Path -ErrorAction Stop).VersionInfo.FileVersion -replace '\s.*$','')}
            }
        } catch {}
        $script:FreeVersions+= [ordered]@{product='1C service';version=$configured;runtime_version=$running;source=$(if ($service.State -eq 'Running') {'Running service'} else {'Configured service'})}
    }
}
Do-Section 'Storage Health Audit' {
    $storage=Invoke-FreeStorageRead $StorageSpaceThresholds $StorageWarningFreeGB $StorageCriticalFreeGB
    $script:FreeStorage=$storage.summary
    $script:FreeStorageLocal=$storage.local
    $script:FreeVolumeLocal=$storage.local_volumes
    $spaceFindings=@($script:FreeStorage.volumes | Where-Object {$_.space_severity -in @('High','Medium')})
    foreach ($v in $spaceFindings) {
        Add-Finding -Id 'STORAGE_VOLUME_LOW_FREE_SPACE' -Severity $v.space_severity -Evidence ("Том {0}; роль {1}; занято {2:N2}%; свободно {3:N2} GB" -f $v.ordinal,$v.role,$v.used_percent,($v.free_bytes/1e9)) -WhyBusiness 'Дефицит свободного места может затруднять рост данных и операции обслуживания.' -WhyTech 'Подтверждена роль значимого тома и сочетание процентного и абсолютного порогов. Доступность базы данных не проверялась.' -Fix 'Согласовать проверку роста, доступного места и план очистки или расширения.'
    }
    $spaceComplete=($script:FreeStorage.volume_source -eq 'Available' -and @($script:FreeStorage.volumes).Count -gt 0 -and @($script:FreeStorage.volumes | Where-Object {$_.role -eq 'Unknown' -or ($_.role -ne 'Service' -and $null -eq $_.used_percent)}).Count -eq 0)
    Set-RuleCondition 'STORAGE_VOLUME_LOW_FREE_SPACE' ($spaceFindings.Count -gt 0) $spaceComplete
    if (-not $spaceComplete) {Add-NotChecked 'Свободное место томов' 'Роль или ёмкость части томов не подтверждена.' 'UnknownOrIncomplete'}
    if ($script:FreeStorage.degraded_or_warning -gt 0) {
        Add-Finding -Id 'STORAGE_HEALTH_DEGRADED' -Evidence ("Логических устройств с предупреждением или отклонением Windows: {0}" -f $script:FreeStorage.degraded_or_warning) -WhyBusiness 'Имеется наблюдаемый сигнал возможной проблемы доступности хранения.' -WhyTech 'Статус Get-Disk; физическое состояние RAID и причина отклонения не подтверждены.' -Fix 'Сверить состояние контроллера и целостность резервирования с администратором.'
        Set-RuleCondition 'STORAGE_HEALTH_DEGRADED' $true $false
    } elseif ($script:FreeStorage.disk_source -eq 'Available' -and $script:FreeStorage.logical_devices.Count -gt 0 -and @($script:FreeStorage.logical_devices | Where-Object {$_.health -eq 'Unknown' -or 'Unknown' -in $_.operational}).Count -eq 0) {
        Set-RuleCondition 'STORAGE_HEALTH_DEGRADED' $false $true
    } else {Add-NotChecked 'Storage Health' 'Логические устройства или статус недоступны.' 'UnknownOrIncomplete'}
    Add-NotChecked 'Storage Health RAID' 'Физические члены аппаратного RAID, контроллер и избыточность не подтверждены.' 'SourceLimitation'
}
Finalize-Aggregated

try {
    $script:RuleCoverageSummary=New-RuleCoverageSummary
    Assert-RuleCoverageSummary $script:RuleCoverageSummary
} catch {
    Write-Err 'Rule Coverage: несогласованность статусов и находок; экспорт отменён.'
    exit 3
}

function Test-FindingSourceComplete([string]$ruleId, [string]$sectionName) {
    if ($ruleId -in @('REMOTE_ACCESS_TOOL','MSSQL_EOL','MSSQL_SP_OUTDATED') -and $script:RuleAssessments.ContainsKey($ruleId) -and $script:RuleAssessments[$ruleId].scope_complete -eq $true) {return $true}
    if ($ruleId -in @('BACKUP_DISCOVERED','BACKUP_WIDE_READ','BACKUP_WIDE_WRITE','BACKUP_WIDE_DELETE','BACKUP_STALE','FILEDB_WIDE_ACL')) { return $false }
    if (-not $sectionName -or -not $script:SectionStates.ContainsKey($sectionName)) {
        # Legacy records without source provenance: be conservative only when
        # an actual operational/information-source failure occurred this run.
        $blocking = @('RuntimeError','PermissionDenied','IntentionallySkipped','UnknownOrIncomplete','SourceLimitation','NotImplemented','FormatUnrecognized','NotApplicableOrNoProvider')
        foreach ($sectionState in $script:SectionStates.Keys) {
            $stateInfo = $script:SectionStates[$sectionState]
            if (-not $stateInfo) { continue }
            for ($ci = [int]$stateInfo.CoverageStart; $ci -lt [int]$stateInfo.CoverageEnd; $ci++) {
                if ($ci -lt $Coverage.Count -and $blocking -contains $Coverage[$ci].Status) {
                    return $false
                }
            }
        }
        return $true
    }

    $stateInfo = $script:SectionStates[$sectionName]
    $diskFindingRules = @('BACKUP_EXPOSED','BACKUP_FOUND_RESTRICTED','FILEBASE_EXPOSED','FILEBASE_FOUND_RESTRICTED','SCAN_LIMIT_REACHED')
    if ($sectionName -eq 'Бэкапы и файловые базы на дисках' -and $ruleId -in $diskFindingRules) {
        # These rules share the disk scan. Only operational failures or incomplete
        # roots block closure; exclusions and ambiguous-file filtering are declared scope.
        $diskBlockingAreas = @(
            'Сканирование дисков',
            'Недоступные каталоги при сканировании дисков'
        )
        for ($ci = [int]$stateInfo.CoverageStart; $ci -lt [int]$stateInfo.CoverageEnd; $ci++) {
            if ($ci -ge $Coverage.Count) { continue }
            $c = $Coverage[$ci]
            if ($c.Status -eq 'IntentionallySkipped' -and $c.Area -match '^Скан дисков на бэкапы/файловые базы$') {
                return $false
            }
            if ($c.Area -like 'Полнота скана *' -or $c.Area -like 'Скан *' -or $diskBlockingAreas -contains [string]$c.Area) {
                if ($c.Status -in @('RuntimeError','PermissionDenied','UnknownOrIncomplete','SourceLimitation','NotImplemented','FormatUnrecognized','NotApplicableOrNoProvider')) {
                    return $false
                }
            }
        }
        return $true
    }

    return [bool]$stateInfo.Completed
}

# ---------- Динамика между прогонами ----------
$sevOrder = @{ Critical = 0; High = 1; Medium = 2; Low = 3; Info = 4 }
$sevCounts = @{ Critical = 0; High = 0; Medium = 0; Low = 0; Info = 0 }
foreach ($f in $Findings) { if ($sevCounts.ContainsKey($f.Severity)) { $sevCounts[$f.Severity]++ } }

$newFindings = New-Object System.Collections.Generic.List[string]
$stillOpen   = New-Object System.Collections.Generic.List[string]
$closedIds   = New-Object System.Collections.Generic.List[string]
$newState = @{ findings = @{} }
$nowIso = $Timestamp.ToString('yyyy-MM-ddTHH:mm:ss')
$currentDiskScope=Get-FreeDiskScopeKey @($scanRootsSummary) $MaxDepth $MaxScanFiles $MaxScanFileSizeMB
foreach ($f in $Findings) {
    $fp = $f.Fingerprint
    if ($state.findings.ContainsKey($fp)) {
        $rec = $state.findings[$fp]
        $stillOpen.Add($f.Title) | Out-Null
        $newState.findings[$fp] = @{ id = $f.Id; sev = $f.Severity; first_seen = $rec.first_seen; last_seen = $nowIso; status = 'open'; section = $f.Section; source_admin=[bool]$IsAdmin; source_profile=$EffectiveProfile; source_scope=$currentDiskScope }
    } else {
        $newFindings.Add($f.Id) | Out-Null
        $newState.findings[$fp] = @{ id = $f.Id; sev = $f.Severity; first_seen = $nowIso; last_seen = $nowIso; status = 'open'; section = $f.Section; source_admin=[bool]$IsAdmin; source_profile=$EffectiveProfile; source_scope=$currentDiskScope }
    }
}
$unconfirmedIds = New-Object System.Collections.Generic.List[string]
foreach ($fp in $state.findings.Keys) {
    if ($newState.findings.ContainsKey($fp)) { continue }
    $oldRec = $state.findings[$fp]
    if ($oldRec.status -eq 'closed') {$newState.findings[$fp]=$oldRec;continue}
    $oldSection = $null
    if ($oldRec -is [System.Collections.IDictionary]) { if ($oldRec.Contains('section')) { $oldSection = [string]$oldRec['section'] } }
    elseif ($oldRec.PSObject.Properties['section']) { $oldSection = [string]$oldRec.section }
    # Migration fallback for the disk-scan findings created by versions before section provenance was stored.
    if (-not $oldSection) {
        switch ([string]$oldRec.id) {
            { $_ -in @('BACKUP_EXPOSED','BACKUP_FOUND_RESTRICTED','FILEBASE_EXPOSED','FILEBASE_FOUND_RESTRICTED','SCAN_LIMIT_REACHED') } { $oldSection = 'Бэкапы и файловые базы на дисках'; break }
        }
    }
    $sourceComplete = Test-FindingSourceComplete -ruleId ([string]$oldRec.id) -sectionName $oldSection
    $ruleNegative=$false
    if ($script:RuleAssessments.ContainsKey([string]$oldRec.id)) {
        $previousRuleAssessment=$script:RuleAssessments[[string]$oldRec.id]
        $ruleNegative=($previousRuleAssessment.status -eq 'NotDetected' -and $previousRuleAssessment.scope_complete -eq $true)
    }
    $mustPreserve = -not ($sourceComplete -and $ruleNegative -and (Test-FreeComparableHistory $oldRec $IsAdmin $EffectiveProfile $currentDiskScope))
    if ($mustPreserve) {
        $unconfirmedIds.Add([string]$oldRec.id) | Out-Null
        $newState.findings[$fp] = @{ id = $oldRec.id; sev = $oldRec.sev; first_seen = $oldRec.first_seen; last_seen = $oldRec.last_seen; status = 'unconfirmed'; section = $oldSection; source_admin=(Get-FreeStateField $oldRec 'source_admin'); source_profile=(Get-FreeStateField $oldRec 'source_profile'); source_scope=(Get-FreeStateField $oldRec 'source_scope') }
    } else {
        $closedIds.Add($oldRec.id) | Out-Null
        $newState.findings[$fp]=@{id=$oldRec.id;sev=$oldRec.sev;first_seen=$oldRec.first_seen;last_seen=$oldRec.last_seen;status='closed';section=$oldSection;source_admin=(Get-FreeStateField $oldRec 'source_admin');source_profile=(Get-FreeStateField $oldRec 'source_profile');source_scope=(Get-FreeStateField $oldRec 'source_scope')}
    }
}

# ---------- Покрытие: сводка ----------
$coverageCounts = @{}
foreach ($c in $Coverage) {
    if (-not $coverageCounts.ContainsKey($c.Status)) { $coverageCounts[$c.Status] = 0 }
    $coverageCounts[$c.Status]++
}
$coverageNote = if (@($Coverage).Count -gt 0) {
    $coverageParts = @($coverageCounts.Keys | Sort-Object | ForEach-Object { "{0}: {1}" -f $_, $coverageCounts[$_] })
    "Зафиксировано $(@($Coverage).Count) ограничений покрытия (это не означает, что все проверки завершились ошибкой): $($coverageParts -join '; '). См. подробности ниже."
} else { 'Ограничений покрытия не зарегистрировано; это не является гарантией полного охвата всех возможных проверок.' }


$script:Perf.aggregation_seconds = $aggregateClock.Elapsed.TotalSeconds
$reportClock = [Diagnostics.Stopwatch]::StartNew()

# ---------- Генерация HTML-отчёта ----------
function Get-SeverityBadge([string]$sev) {
    $cls = switch ($sev) { 'Critical' { 'sev-critical' } 'High' { 'sev-high' } 'Medium' { 'sev-medium' } 'Low' { 'sev-low' } default { 'sev-info' } }
    return "<span class='badge $cls'>$sev</span>"
}
function Get-RdpInventoryMetrics {
    $metrics = [ordered]@{ Total = $null; Enabled = $null; Disabled = $null; Stale = $null; Unknown = $null; Nested = $null; Unresolved = $null; Active = $null }
    foreach ($row in @($script:RdpAuditRows)) {
        if ($row.Item -eq 'Group Remote Desktop Users') {
            $v = 0
            if ([int]::TryParse([string]$row.Value, [ref]$v)) { $metrics.Total = $v }
        } elseif ($row.Item -eq 'Group Remote Desktop Users: account inventory') {
            foreach ($part in ([string]$row.Value -split ';')) {
                $segment = $part.Trim()
                if ($segment -match '^EnabledLocal=(\d+)$') { $metrics.Enabled = [int]$Matches[1] }
                elseif ($segment -match '^DisabledLocal=(\d+)$') { $metrics.Disabled = [int]$Matches[1] }
                elseif ($segment -match '^EnabledLastLogonOver90d=(\d+)$') { $metrics.Stale = [int]$Matches[1] }
                elseif ($segment -match '^EnabledLastLogonUnknown=(\d+)$') { $metrics.Unknown = [int]$Matches[1] }
                elseif ($segment -match '^DirectGroups=(\d+)$') { $metrics.Nested = [int]$Matches[1] }
                elseif ($segment -match '^OtherOrUnresolved=(\d+)$') { $metrics.Unresolved = [int]$Matches[1] }
            }
        }
    }
    # Do not silently treat missing or inconsistent inventory as zero.
    foreach ($key in @('Total','Enabled','Disabled','Stale','Unknown','Nested','Unresolved')) {
        if ($null -eq $metrics[$key] -or $metrics[$key] -lt 0) { return $null }
    }
    if (([long]$metrics.Stale + $metrics.Unknown) -gt $metrics.Enabled) { return $null }
    if (([long]$metrics.Enabled + $metrics.Disabled + $metrics.Nested + $metrics.Unresolved) -ne $metrics.Total) { return $null }
    $metrics.Active = $metrics.Enabled - $metrics.Stale - $metrics.Unknown
    return [pscustomobject]$metrics
}
function New-RdpInventoryChartHtml {
    param($Metrics)
    if ($null -eq $Metrics) { return "<p class='muted'>Диаграмма участников RDP недоступна: данные инвентаризации отсутствуют или неполны.</p>" }
    if ($Metrics.Total -eq 0) { return "<p class='muted'>В группе Remote Desktop Users нет прямых участников.</p>" }
    $segments = @(
        [pscustomobject]@{ Label='Вход за последние 90 дней'; Value=$Metrics.Active; Fill='#329c79' },
        [pscustomobject]@{ Label='Последний вход более 90 дней назад'; Value=$Metrics.Stale; Fill='#d1690d' },
        [pscustomobject]@{ Label='Дата последнего входа неизвестна'; Value=$Metrics.Unknown; Fill='#64748b' },
        [pscustomobject]@{ Label='Отключённые локальные учётки'; Value=$Metrics.Disabled; Fill='#808080' },
        [pscustomobject]@{ Label='Вложенные группы'; Value=$Metrics.Nested; Fill='#578cce' },
        [pscustomobject]@{ Label='Прочие / не определены'; Value=$Metrics.Unresolved; Fill='#9b79bd' }
    )
    $culture=[Globalization.CultureInfo]::InvariantCulture
    $sb=New-Object System.Text.StringBuilder
    [void]$sb.Append("<div class='rdp-chart-wrap'><h4>Активность участников Remote Desktop Users</h4><div class='rdp-donut-layout'>")
    $chartSegments=@(foreach($segment in $segments) {[pscustomobject]@{Value=$segment.Value;Color=$segment.Fill}})
    [void]$sb.Append((New-FreeDonut $chartSegments "Всего участников: $($Metrics.Total)" ([string]$Metrics.Total) 'участников'))
    [void]$sb.Append("<div class='rdp-donut-legend'>")
    foreach ($segment in $segments) {
        if ($segment.Value -eq 0 -and $segment.Label -in @('Вложенные группы','Прочие / не определены')) { continue }
        $pct=(100.0*$segment.Value/$Metrics.Total).ToString('0.0',$culture)
        [void]$sb.Append("<div class='rdp-legend-row'><span class='rdp-swatch' style='background:$($segment.Fill)'></span><span>$(HtmlEncode $segment.Label)</span><strong>$($segment.Value) <small>($pct%)</small></strong></div>")
    }
    [void]$sb.Append("</div></div><div class='rdp-chart-stats'><div><b>$($Metrics.Enabled)</b><span>Включённые локальные учётки</span></div>")
    $stalePct=if ($Metrics.Enabled -gt 0) { (100.0*$Metrics.Stale/$Metrics.Enabled).ToString('0.0',$culture)+'%' } else { 'н/д' }
    [void]$sb.Append("<div><b>$stalePct</b><span>Последний вход более 90 дней назад — среди включённых локальных учёток</span></div></div>")
    [void]$sb.Append("<p class='muted'>Данные по прямым участникам группы; <code>LastLogon</code> отражает последний известный вход Windows, не обязательно RDP. Эффективные права входа и фактические RDP-сессии не подтверждены. Доли в легенде рассчитаны от всех прямых участников.</p></div>")
    return $sb.ToString()
}

# Executive view uses a fixed presentation vocabulary; never embeds Evidence, Fix,
# host/account names, file paths, raw provider output or authorization references.
function Get-ExecutiveFindingGroup([string]$Id) {
    switch -Regex ($Id) {
        '^(RDP_|LOCAL_|GUEST_|WEAK_PASSWORD_|SVC_ACCOUNT_|1C_SVC_)' { return 'access' }
        '^(PORT_PUBLIC|RAS_PUBLIC|FW_|SMB|WIN_SMB_|WIN_LEGACY_TLS_)' { return 'network' }
        '^(SA_IN_USE|PG_DEFAULT_SUPERUSER_NAME|PG_TRUST|PG_LISTEN_ALL|PG_WEAK_ENCRYPTION|CO_LOCATED)' { return 'database' }
        '^(WEB_|COM_CONNECTOR_|FRESH_)' { return 'web' }
        '^(PLATFORM_EOL|1C_OUTDATED|OS_|PG_EOL|PG_OUTDATED|MSSQL_|NET_FRAMEWORK_)' { return 'updates' }
        '^(CLST_LOG|AUDIT_|SIEM_|PS_POLICY_)' { return 'monitor' }
        '^(STORAGE_|SRVINFO_|BACKUP_|FILEBASE_|FILEDB_|SCAN_LIMIT_|CLST_NO_FAILOVER|SVC_BINARY_|SVC_PARENT_|SVC_REGISTRY_|TASK_EXEC_)' { return 'data' }
        default { return 'endpoint' }
    }
}
function Get-ExecutiveFindingTitle([string]$Id) {
    # Clarify statements that would otherwise overstate the actual evidence.
    switch ($Id) {
        'SA_IN_USE' { return 'В сохранённых параметрах подключения 1С указана учётная запись sa' }
        'PG_DEFAULT_SUPERUSER_NAME' { return 'В сохранённых параметрах подключения указано имя postgres' }
        'PG_LISTEN_ALL' { return 'В конфигурации PostgreSQL задано прослушивание всех интерфейсов' }
        'PG_WEAK_ENCRYPTION' { return 'В конфигурации PostgreSQL указан формат MD5 для новых паролей' }
        'PG_TRUST' { return 'В конфигурации PostgreSQL обнаружено правило trust' }
        '1C_SVC_SYSTEM' { return 'Обнаружены службы 1С с настроенной учётной записью LocalSystem' }
        '1C_SVC_ADMIN' { return 'Обнаружены службы 1С с признаками административных полномочий' }
        'CLST_LOGCFG_MISSING' { return 'Конфигурация технологического журнала не найдена в проверенных каталогах' }
        'CLST_LOG_EMPTY' { return 'В доступных каталогах журнала регистрации обнаружено мало данных' }
        'CLST_NO_FAILOVER' { return 'Резервирование кластера требует уточнения' }
        'SIEM_AGENT_MISSING' { return 'Централизованный сбор событий не подтверждён' }
        'EDR_MISSING' { return 'Работоспособность EDR не подтверждена' }
        'SMB_SIGNING_DISABLED' { return 'Сервер SMB не требует обязательную подпись' }
        'LOCAL_USER_STALE' { return 'Включённые локальные учётные записи с давней датой входа' }
        'LOCAL_USER_NEVER_EXPIRES' { return 'Включённые локальные учётные записи без срока истечения пароля (оценка)' }
        'OS_PENDING_REBOOT' { return 'Обнаружен системный признак ожидающей перезагрузки' }
        'WEB_BASIC_NO_TLS' { return 'Признаки Basic Authentication без обязательного TLS в проверенной конфигурации' }
        'WEB_VRD_CREDENTIALS' { return 'В дескрипторе веб-публикации обнаружен признак сохранённого пароля' }
        'DEFENDER_DISABLED' { return 'Обнаружены признаки отключения Defender или широкого исключения' }
        'AUDIT_DISABLED' { return 'Обнаружены признаки отключённого аудита входа' }
        'PS_POLICY_WEAK' { return 'Политика PowerShell и расширенное журналирование требуют проверки' }
        'WEB_ANONYMOUS_AUTH' { return 'IIS: настроена анонимная аутентификация веб-уровня' }
        'FW_MISSING' { return 'Правила Firewall с очевидными именами 1С не обнаружены' }
        'RDP_ENABLED' { return 'Удалённый рабочий стол настроен как включённый' }
        default {
            if ($script:AuditRuleCatalog.ContainsKey($Id)) { return [string]$script:AuditRuleCatalog[$Id].Title }
            return 'Сигнал автоматической проверки (описание требует уточнения)'
        }
    }
}
function Get-ExecutiveWebCount([string]$Id) {
    $match = @($Findings | Where-Object { $_.Id -eq $Id })
    if ($match.Count -eq 1) { return [string]$match[0].Count }
    return 'н/д'
}
function Get-ExecutiveProviderStatus([string]$Item, [string]$On, [string]$Off) {
    $match = @($script:WindowsAuditRows | Where-Object { $_.Item -eq $Item -and $_.State -in @('ReportedStatus','Configured') })
    if ($match.Count -ne 1) { return 'Не определено' }
    switch ([string]$match[0].Value) {
        'True' { return $On }
        'False' { return $Off }
        '1' { return $On }
        '0' { return $Off }
        default { return 'Не определено' }
    }
}
function New-ExecutiveSeverityChart {
    $segments = @(
        [pscustomobject]@{ Key='Critical'; Label='Критический'; Fill='#b3261e' },
        [pscustomobject]@{ Key='High'; Label='Высокий'; Fill='#d1690d' },
        [pscustomobject]@{ Key='Medium'; Label='Средний'; Fill='#b08900' },
        [pscustomobject]@{ Key='Low'; Label='Низкий'; Fill='#578cce' },
        [pscustomobject]@{ Key='Info'; Label='Информация'; Fill='#808080' }
    )
    $total = 0
    foreach ($segment in $segments) { $total += [int]$sevCounts[$segment.Key] }
    $sb=New-Object System.Text.StringBuilder
    $culture=[Globalization.CultureInfo]::InvariantCulture
    $chartSegments=@(foreach($segment in $segments) {[pscustomobject]@{Value=[int]$sevCounts[$segment.Key];Color=$segment.Fill}})
    [void]$sb.Append("<div class='rdp-donut-layout'>")
    [void]$sb.Append((New-FreeDonut $chartSegments "Распределение находок по приоритету, всего $total" ([string]$total) 'находок'))
    [void]$sb.Append("<div class='rdp-donut-legend'>")
    foreach ($segment in $segments) {
        $value=[int]$sevCounts[$segment.Key]
        [void]$sb.Append("<div class='rdp-legend-row'><span class='rdp-swatch' style='background:$($segment.Fill)'></span><span>$($segment.Label) ($($segment.Key))</span><strong>$value</strong></div>")
    }
    [void]$sb.Append('</div></div>')
    return $sb.ToString()
}
function Assert-ExportInputs {
    $knownSeverity = @('Critical','High','Medium','Low','Info')
    $knownCoverage = @('RuntimeError','PermissionDenied','NotImplemented','NotApplicableOrNoProvider','FormatUnrecognized','SourceLimitation','IntentionallySkipped','UnknownOrIncomplete')
    $seen = @{}
    foreach ($f in $Findings) {
        if ($f.Id -cnotmatch '^[A-Z0-9_]+$' -or -not $script:AuditRuleCatalog.ContainsKey($f.Id) -or $f.Severity -cnotin $knownSeverity -or $seen.ContainsKey($f.Id) -or [int]$f.Count -lt 0) { throw 'Invalid finding for export.' }
        $seen[$f.Id]=$true
    }
    foreach ($c in $Coverage) { if ($c.Status -cnotin $knownCoverage) { throw 'Unknown coverage status.' } }
}
function Assert-MinimizedText([string]$Text) {
    # Defense in depth. The actual boundary is construction from static labels,
    # enum values and numeric aggregates, not a blacklist of possible secrets.
    $decoded = [Net.WebUtility]::HtmlDecode($Text)
    if ($decoded -match '(?i)anon_[a-f0-9]{10}|[a-z]:[\\/]|\\\\[^\s]|https?://|(?:[a-z0-9._%+-]+)@(?:[a-z0-9.-]+\.[a-z]{2,})|\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b|<\s*(?:script|iframe|object|embed|link|img)\b|\s(?:href|src|on[a-z]+)\s*=' ) { throw 'Unexpected identifier or active content in export.' }
}
function Get-MinimizedBackupSummary {
    if ($null -eq $script:BackupAuditSummary) { return $null }
    $b=$script:BackupAuditSummary
    $safe=[ordered]@{
        roots_selected=[int]$b.roots_selected; roots_checked=[int]$b.roots_checked; backup_candidates=[int]$b.backup_candidates; filedb_candidates=[int]$b.filedb_candidates
        acl_checked=[int]$b.acl_checked; acl_unknown=[int]$b.acl_unknown; wide_read=[int]$b.wide_read; wide_write=[int]$b.wide_write
        broad_deny_overlap=[int]$b.broad_deny_overlap; wide_delete=[int]$b.wide_delete; filedb_wide_acl=[int]$b.filedb_wide_acl; stale_days_threshold=[int]$b.stale_days_threshold
        age_checked=[int]$b.age_checked; stale_candidates=$(if ($b.stale_days_threshold -gt 0) { [int]$b.stale_candidates } else { $null }); partial=[bool]$b.partial
    }
    foreach ($k in $safe.Keys) { if ($null -ne $safe[$k] -and $k -ne 'partial' -and [int]$safe[$k] -lt 0) { throw 'Invalid backup metric.' } }
    $total=$safe.backup_candidates+$safe.filedb_candidates
    if ($safe.broad_deny_overlap -gt $total -or $total -gt 100 -or $safe.roots_selected -gt 32 -or $safe.roots_checked -gt $safe.roots_selected -or ($safe.acl_checked+$safe.acl_unknown) -ne $total -or $safe.filedb_wide_acl -gt $safe.filedb_candidates -or $safe.age_checked -gt $safe.backup_candidates) { throw 'Invalid backup totals.' }
    foreach ($k in @('wide_read','wide_write','wide_delete')) { if ($safe[$k] -gt $safe.backup_candidates) { throw 'Invalid backup ACL count.' } }
    if ($null -ne $safe.stale_candidates -and $safe.stale_candidates -gt $safe.age_checked) { throw 'Invalid backup age count.' }
    return $safe
}
function Get-MinimizedLocalAccountSummary {
    if ($null -eq $script:LocalAccountSummary) { return $null }
    $a=$script:LocalAccountSummary
    $safe=[ordered]@{}
    foreach ($k in @('total','enabled','disabled','enabled_unknown','password_not_required','password_required','password_required_unknown','last_logon_unknown','last_logon_known')) {
        if ($null -eq $a[$k] -or $a[$k] -isnot [int] -or $a[$k] -lt 0) { throw 'Invalid account metric.' }
        $safe[$k]=[int]$a[$k]
    }
    foreach ($k in @('guest_enabled','builtin_admin_enabled')) {
        if ($null -ne $a[$k] -and $a[$k] -isnot [bool]) { throw 'Invalid built-in account status.' }
        $safe[$k]=$a[$k]
    }
    $direct=$a.direct_admin_password_not_required
    if ($null -ne $direct -and ($direct -isnot [int] -or $direct -lt 0 -or $direct -gt $safe.password_not_required)) { throw 'Invalid direct admin count.' }
    $safe['direct_admin_password_not_required']=$direct
    if ($a.partial -isnot [bool]) { throw 'Invalid account coverage status.' }
    $safe['partial']=$a.partial
    if (($safe.enabled+$safe.disabled+$safe.enabled_unknown) -ne $safe.total -or ($safe.password_required+$safe.password_not_required+$safe.password_required_unknown) -ne $safe.enabled -or ($safe.last_logon_known+$safe.last_logon_unknown) -ne $safe.enabled) { throw 'Invalid account totals.' }
    return $safe
}
function Get-MinimizedServiceSummary {
    if ($null -eq $script:ServiceAuditSummary) { return $null }
    $source=$script:ServiceAuditSummary
    $safe=[ordered]@{}
    foreach ($k in @('services_selected','services_examined','service_binary_checked','service_binary_wide','service_parent_checked','service_parent_wide','service_registry_checked','service_registry_wide','service_registry_unchecked','service_registry_missing','service_registry_denied','service_registry_errors','service_registry_not_attempted','task_actions_selected','task_actions_checked','task_actions_wide')) {
        if ($source[$k] -isnot [int] -or $source[$k] -lt 0) { throw 'Invalid service metric.' }
        $safe[$k]=$source[$k]
    }
    foreach ($k in @('remote_service_matches','remote_running_services','remote_process_matches','remote_software_matches')) {
        if ($null -ne $source[$k] -and ($source[$k] -isnot [int] -or $source[$k] -lt 0)) { throw 'Invalid remote tool metric.' }
        $safe[$k]=$source[$k]
    }
    foreach ($k in @('services_source_known','tasks_source_known','software_source_known','partial')) {
        if ($source[$k] -isnot [bool]) { throw 'Invalid service coverage status.' }
        $safe[$k]=$source[$k]
    }
    if ($safe.services_examined -gt $safe.services_selected -or $safe.services_examined -gt 64 -or $safe.task_actions_selected -gt 128 -or $safe.task_actions_checked -gt $safe.task_actions_selected -or $safe.task_actions_wide -gt $safe.task_actions_checked) { throw 'Invalid service or task totals.' }
    foreach ($prefix in @('service_binary','service_parent','service_registry')) {
        if ($safe[$prefix+'_checked'] -gt $safe.services_examined -or $safe[$prefix+'_wide'] -gt $safe[$prefix+'_checked']) { throw 'Invalid service ACL totals.' }
    }
    if ($safe.service_registry_checked+$safe.service_registry_unchecked -ne $safe.services_selected -or $safe.service_registry_missing+$safe.service_registry_denied+$safe.service_registry_errors+$safe.service_registry_not_attempted -ne $safe.service_registry_unchecked -or ($safe.service_registry_unchecked -gt 0 -and -not $safe.partial)) { throw 'Invalid registry ACL coverage totals.' }
    if ($null -ne $safe.remote_running_services -and ($null -eq $safe.remote_service_matches -or $safe.remote_running_services -gt $safe.remote_service_matches)) { throw 'Invalid remote service totals.' }
    return $safe
}
function New-MinimizedPilotSummary {
    $rdp = Get-RdpInventoryMetrics
    $rdpSafe = $null
    if ($null -ne $rdp) {
        $rdpSafe = [ordered]@{ total=[int]$rdp.Total; enabled=[int]$rdp.Enabled; disabled=[int]$rdp.Disabled; stale_over_90d=[int]$rdp.Stale; unknown_last_logon=[int]$rdp.Unknown; nested=[int]$rdp.Nested; unresolved=[int]$rdp.Unresolved; recent=[int]$rdp.Active }
    }
    $webSafe = [ordered]@{}
    foreach ($pair in @(@{Key='descriptors';Id='WEB_1C_PUBLICATION'},@{Key='ws';Id='WEB_WS_PUBLISHED'},@{Key='http_services';Id='WEB_HTTP_SERVICE'},@{Key='odata';Id='WEB_ODATA_ENABLED'})) {
        $value = Get-ExecutiveWebCount $pair.Id
        $webSafe[$pair.Key] = if ($value -eq 'н/д') { $null } else { [int]$value }
    }
    $findingsSafe = @($Findings | Sort-Object Id | ForEach-Object { [ordered]@{ id=[string]$_.Id; severity=[string]$_.Severity; heuristic=[bool]$_.Unreliable; observation_records=[int]$_.Count; evidence_calls=[int]$_.TotalCount } })
    $coverageSafe = [ordered]@{}
    foreach ($key in @($coverageCounts.Keys | Sort-Object)) { $coverageSafe[$key]=[int]$coverageCounts[$key] }
    $countsSafe = [ordered]@{}
    foreach ($key in @('Critical','High','Medium','Low','Info')) { $countsSafe[$key]=[int]$sevCounts[$key] }
    $payload = [ordered]@{ schema_version=2; profile=$EffectiveProfile; backup_audit_skipped=[bool]($SkipBackupAudit -or -not $SkipDiskScan); export_id=$script:ExportId; audit_version=$ScriptVersion; rules_version=$RulesVersion; reference_date=$EolDataAsOf; audit_date=$Timestamp.ToString('yyyy-MM-dd'); mode=$Mode; admin=[bool]$IsAdmin; disk_scan_skipped=[bool]$SkipDiskScan; consent_declared=[bool]$script:ConsentDeclared; elapsed_before_export_seconds=[int][Math]::Round($script:ExportClock.Elapsed.TotalSeconds); counts=$countsSafe; coverage=$coverageSafe; findings=$findingsSafe; rdp=$rdpSafe; web=$webSafe; backup=(Get-MinimizedBackupSummary); accounts=(Get-MinimizedLocalAccountSummary); services=(Get-MinimizedServiceSummary); rule_coverage=$script:RuleCoverageSummary }
    $payload.local_evidence=[ordered]@{uac=$script:FreeUac;av_inventory=$script:FreeAv;account_kinds=$script:FreeAccountKinds;protection=$script:FreeProtection;protection_agents=$script:FreeAgents;rdp_accounts=$script:FreeRdpAccounts;password_policy=$script:FreePasswordPolicy;log_directories=$script:FreeLogSummary;os_baseline=$script:FreeOsBaseline;reboot_sources=$script:FreeOsReboot;com_connector=$script:FreeCom;sql_inventory=$script:FreeSql;pg_config=$script:FreePgConfig;versions=$script:FreeVersions;storage=$script:FreeStorage;disk_acl=$script:FreeDiskAcl}
    if (-not $SkipDiskScan) {
        $payload.disk_scan = [ordered]@{
            scope = $(if ($ScanRoots.Count -gt 0) { 'CustomRoots' } else { 'FixedDrives' })
            max_depth = $MaxDepth
            max_candidates_per_root = $MaxScanFiles
            max_backup_file_mb = $MaxScanFileSizeMB
            timeout_seconds_per_root = $DiskScanTimeoutSec
            access_errors = $scanAccessErrors
            roots = @($scanRootsSummary | ForEach-Object { [ordered]@{ status = $_.Status; candidates = $_.Count; duration_seconds=$_.DurationSeconds; access_errors=$_.AccessErrors; depth_limited=$_.DepthLimited; excluded=$_.Excluded; partial=[bool]$_.Partial } })
        }
    }
    return ($payload | ConvertTo-Json -Depth 6)
}
function New-ExecutiveReportHtml {
    $groupCatalog = [ordered]@{
        access = @{ Label='Учётные записи и привилегии'; Impact='Несогласованные полномочия повышают последствия компрометации учётных записей.'; Action='Проверить необходимость полномочий, доступ RDP и парольную политику; изменения согласовать с владельцами служб.' }
        network = @{ Label='Сетевая безопасность'; Impact='Широкие привязки и слабые настройки защиты соединений увеличивают поверхность риска.'; Action='Проверить доступность из разрешённых сегментов, правила фильтрации и совместимость защищённых протоколов.' }
        database = @{ Label='Безопасность СУБД'; Impact='Избыточные права и настройки подключения могут повысить риск доступа к данным.'; Action='Проверить эффективные параметры СУБД, роли приложений и сетевые ограничения; согласовать изменения.' }
        web = @{ Label='Веб-публикации и интеграции'; Impact='Ошибки настройки публикаций и интеграций могут увеличить риск несанкционированного доступа.'; Action='Проверить фактическую аутентификацию, TLS, доступность и права к конфигурации публикаций.' }
        updates = @{ Label='Актуальность ПО'; Impact='Устаревшие версии и неприменённые обновления могут оставлять известные проблемы неисправленными.'; Action='Сверить активные версии, поддержку и обновления с поставщиками; составить согласованный план обновлений.' }
        monitor = @{ Label='Журналирование и мониторинг'; Impact='Недостаточная наблюдаемость затрудняет обнаружение и расследование инцидентов.'; Action='Проверить полноту событий, сроки хранения и централизованный контроль Windows, 1С и СУБД.' }
        data = @{ Label='Защита файлов и устойчивость'; Impact='Широкие разрешения и непроверенное резервирование могут увеличить риск утраты или раскрытия данных.'; Action='Проверить эффективные ACL, резервные копии и восстановление в согласованном объёме.' }
        endpoint = @{ Label='Защита операционной системы'; Impact='Недостаточные механизмы защиты ОС могут повысить последствия компрометации.'; Action='Проверить применимость и фактическую работу защитных механизмов, согласовать усиление настроек.' }
    }
    $rowsExec = @($Findings | Sort-Object @{Expression={ $sevOrder[$_.Severity] }}, Id | ForEach-Object {
        [pscustomobject]@{ Id=[string]$_.Id; Severity=[string]$_.Severity; Group=(Get-ExecutiveFindingGroup $_.Id); Title=(Get-ExecutiveFindingTitle $_.Id); Unreliable=[bool]$_.Unreliable; Count=[int]$_.Count }
    })
    $risks = @($rowsExec | Where-Object { $_.Severity -ne 'Info' })
    $infos = @($rowsExec | Where-Object { $_.Severity -eq 'Info' })
    $heuristics = @($risks | Where-Object { $_.Unreliable }).Count
    $riskGroups = @($risks | Group-Object Group | Sort-Object @{Expression={ $sevOrder[$_.Group[0].Severity] }}, @{Expression='Count';Descending=$true}, Name)
    $adminLabel = if ($IsAdmin) { 'С повышенными правами' } else { 'Без административных прав' }
    $privacyLabel = 'Минимизированный экспорт'
    $authLabel = if ($script:ConsentDeclared) { 'Разрешение заявлено оператором' } else { 'Референс разрешения не указан' }
    $sb=New-Object System.Text.StringBuilder
    [void]$sb.Append(@'
<!DOCTYPE html><html lang="ru"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>DeepAudit 1C — Executive Report</title>
<style>
:root{color-scheme:light dark;--bg:#f4f6fa;--card:#fff;--border:#dce3eb;--text:#202936;--muted:#586778;--accent:#245d98}
@media(prefers-color-scheme:dark){:root{--bg:#10151d;--card:#19212d;--border:#344252;--text:#e7edf5;--muted:#a5b4c6;--accent:#8cbcf1}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--text);font:15px/1.5 'Segoe UI',Arial,sans-serif}main{max-width:1080px;margin:auto;padding:28px 20px}header{border-top:5px solid var(--accent);padding:20px 0 8px}h1{font-size:30px;margin:0}h2{font-size:20px;margin:0 0 12px}h3{font-size:16px;margin:12px 0 4px}p{margin:8px 0}.muted{color:var(--muted);font-size:13px}.eyebrow{font-size:12px;letter-spacing:.13em;font-weight:700;color:var(--accent)}.card{padding:18px 22px;background:var(--card);border:1px solid var(--border);border-radius:12px;margin:16px 0}.metrics{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:10px;margin:14px 0}.metric{border:1px solid var(--border);border-radius:8px;padding:12px}.metric b{font-size:25px;display:block;line-height:1.2}.metric span{font-size:13px;color:var(--muted);overflow-wrap:anywhere}.badge{display:inline-block;font-size:12px;font-weight:600;padding:2px 8px;border-radius:4px;color:#fff;white-space:nowrap}.sev-critical{background:#b3261e}.sev-high{background:#a64b00}.sev-medium{background:#846800}.sev-low{background:#3d6fa8}.sev-info{background:#5b6473}.topic{border-top:1px solid var(--border);padding:10px 0}.topic:first-of-type{border-top:0}.tablewrap{overflow-x:auto}.tablewrap progress{width:100%;max-width:100%;display:block}table{border-collapse:collapse;width:100%;font-size:13px}th,td{text-align:left;padding:8px;border-bottom:1px solid var(--border);vertical-align:top}th{color:var(--muted)}code{font-size:11px;overflow-wrap:anywhere}details{margin-top:12px}summary{cursor:pointer;font-weight:600;padding:6px 0}.rdp-chart-wrap{max-width:780px}.rdp-chart-wrap h4{margin:0 0 12px;font-size:16px}.rdp-donut-layout{display:flex;align-items:center;gap:24px;flex-wrap:wrap}.rdp-donut{display:block;width:170px;max-width:100%;height:auto;flex:none;color:var(--text)}.rdp-donut-legend{flex:1 1 240px;min-width:0;max-width:100%}.rdp-legend-row{display:grid;grid-template-columns:12px minmax(0,1fr) auto;gap:10px;align-items:center;padding:7px 0;border-bottom:1px solid var(--border);font-size:14px}.rdp-swatch{display:block;width:12px;height:12px;border-radius:3px}.rdp-legend-row strong{white-space:normal;font-variant-numeric:tabular-nums}.rdp-legend-row small{color:var(--muted);font-weight:400}.rdp-chart-stats{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:10px;margin:14px 0 8px}.rdp-chart-stats div{border:1px solid var(--border);border-radius:8px;padding:10px}.rdp-chart-stats b{display:block;font-size:22px}.rdp-chart-stats span{font-size:13px;color:var(--muted)}footer{font-size:12px;color:var(--muted);padding:8px 0}@media(max-width:600px){main{width:100%;padding:12px;min-width:0}.card{padding:14px;min-width:0;max-width:100%;overflow-wrap:anywhere}h1{font-size:25px}.rdp-donut-layout{flex-direction:column;align-items:flex-start;gap:12px}.rdp-donut-legend{flex:none;width:100%;max-width:100%}.rdp-donut-legend strong{text-align:right}.metrics,.rdp-chart-stats{grid-template-columns:repeat(2,minmax(0,1fr));gap:8px}.volume-grid{grid-template-columns:minmax(0,1fr)!important}.tablewrap{max-width:100%}.tablewrap table{table-layout:fixed;overflow-wrap:anywhere}.tablewrap td,.tablewrap th{padding:5px}}@media print{:root{color-scheme:light;--bg:#fff;--card:#fff;--text:#111;--muted:#444;--border:#ccc;--accent:#245d98}main{max-width:none;padding:0}.card{break-inside:auto;margin:8px 0}.topic,tr,.rdp-donut-layout{break-inside:avoid}body{font-size:11pt}details{display:block}svg,.badge{-webkit-print-color-adjust:exact;print-color-adjust:exact}}
</style></head><body><main><header><div class="eyebrow">FREE EDITION · ЭКСПРЕСС-АУДИТ</div><h1>DeepAudit 1C</h1><p>Предварительная оценка безопасности инфраструктуры 1С</p>
'@)
    [void]$sb.Append("<p class='muted'>Версия $ScriptVersion | $($Timestamp.ToString('yyyy-MM-dd')) | Профиль аудита $EffectiveProfile | технический режим ядра $Mode | disk_scan_skipped=$([bool]$SkipDiskScan) | backup_audit_skipped=$([bool]($SkipBackupAudit -or -not $SkipDiskScan)) | $adminLabel | $privacyLabel | $authLabel</p></header>")
    [void]$sb.Append("<section class='card'><h2>Результаты проверки</h2><div class='metrics'><div class='metric'><b>$($risks.Count)</b><span>Сигналы риска</span></div><div class='metric'><b>$([int]$sevCounts.Critical + [int]$sevCounts.High)</b><span>Критический и высокий приоритет</span></div><div class='metric'><b>$heuristics</b><span>Эвристические сигналы риска</span></div><div class='metric'><b>$($risks.Count-$heuristics)</b><span>Наблюдения риска без эвристической метки</span></div><div class='metric'><b>$($Coverage.Count)</b><span>Ограничения покрытия</span></div></div>")
    [void]$sb.Append((New-ExecutiveSeverityChart))
    [void]$sb.Append("<p class='muted'>Приоритет и достоверность — разные показатели. Сигнал не равен доказанной уязвимости. Нулевое число критических находок не гарантирует безопасность. Информационные находки не входят в число сигналов риска.</p>")
    if ($RunNumber -gt 1) { [void]$sb.Append("<p>История: наблюдается сейчас $($rowsExec.Count); впервые в сохранённой истории $($newFindings.Count); повторно $($stillOpen.Count); закрыто алгоритмом $($closedIds.Count); ранее выявлено, но не подтверждено из-за неполноты $($unconfirmedIds.Count).</p>") }
    else { [void]$sb.Append("<p>Первый прогон в текущей истории: наблюдается $($rowsExec.Count) находок. Динамика пока не определена.</p>") }
    [void]$sb.Append('</section>')
    [void]$sb.Append("<section class='card' id='rdp'><h2>Удалённый доступ / RDP</h2>")
    $rdpState=@($script:RdpAuditRows | Where-Object Item -eq 'RDP state' | Select-Object -First 1)
    if ($rdpState.Count -eq 1 -and $rdpState[0].Value -eq 'disabled') {
        [void]$sb.Append('<p>В конфигурации RDP отключён. Членство группы может сохраняться; активность удалённых сеансов не подтверждена.</p>')
    }
    if (@($script:RdpAuditRows | Where-Object { $_.Item -eq 'Detailed checks' -and $_.Value -eq 'Пропущены' }).Count -gt 0) { [void]$sb.Append('<p>Подробная проверка не применима: RDP отключён и служба остановлена.</p>') } else { [void]$sb.Append((New-RdpInventoryChartHtml -Metrics (Get-RdpInventoryMetrics))) }
    if ($script:FreeRdpAccounts -and $script:FreeRdpAccounts.enabled -gt 0) {
        [void]$sb.Append((New-FreeRdpAgeHtml $script:FreeRdpAccounts))
        [void]$sb.Append((New-FreeRdpPasswordHtml $script:FreeRdpAccounts))
    } else {[void]$sb.Append('<p class="muted">Возраст входов и парольные агрегаты: нет включённых участников или данные не определены.</p>')}
    [void]$sb.Append('</section>')
    if ($script:FreeUac) { [void]$sb.Append((New-FreeMetricTable 'Политики UAC' $script:FreeUac)) }
    [void]$sb.Append((New-FreeMetricTable 'Локальные признаки защиты и аудита' $script:FreeProtection))
    if ($script:FreeAv) { [void]$sb.Append((New-FreeMetricTable 'Антивирус · источники регистрации и состояние Defender' $script:FreeAv)) }
    if ($script:FreeAccountKinds) { [void]$sb.Append((New-FreeMetricTable 'Локальные учётки · типы и эвристика имён' $script:FreeAccountKinds)) }
    [void]$sb.Append('<p>Запись стороннего AV, работа Sense или IPBan и настройка WEF не подтверждают фактическую защиту и доставку событий. File System и SACL нужны для корреляции 4663, 4660, 4670; журнал 1С отдельный. Unknown означает, что источник или полномочия не подтверждены. Ноль проверенных объектов SACL означает отсутствие подтверждённого охвата.</p>')
    [void]$sb.Append((New-FreeOsBaselineHtml $script:FreeOsBaseline))
    if ($script:FreeOsReboot) { [void]$sb.Append((New-FreeMetricTable 'Источники признака перезапуска' $script:FreeOsReboot)) }
    if ($script:FreeAgents) { [void]$sb.Append((New-FreeMetricTable 'Признаки защиты от перебора · службы, задачи и входящие правила' $script:FreeAgents)) }
    if ($script:FreeStorage) { [void]$sb.Append((New-FreeStorageHtml $script:FreeStorage)) }
    if ($script:FreeDiskAcl.backup) { [void]$sb.Append((New-FreeMetricTable 'Дисковый скан · ACL резервных файлов' $script:FreeDiskAcl.backup)) }
    if ($script:FreeDiskAcl.filebase) { [void]$sb.Append((New-FreeMetricTable 'Дисковый скан · ACL файловых баз' $script:FreeDiskAcl.filebase)) }
    if ($script:FreePasswordPolicy) { [void]$sb.Append((New-FreePasswordPolicyHtml $script:FreePasswordPolicy)) }
    if ($script:FreeCom) { [void]$sb.Append((New-FreeMetricTable 'COMConnector · инвентаризация' @{views_checked=$script:FreeCom.views_checked;versions=($script:FreeCom.versions -join ', ')})) }
    if ($script:FreeSql) { [void]$sb.Append((New-FreeMetricTable 'SQL Server · инвентаризация служб и реестра' $script:FreeSql)) }
    foreach ($pg in $script:FreePgConfig) {[void]$sb.Append((New-FreeMetricTable 'PostgreSQL · конфигурация паролей и override' $pg))}
    if ($script:FreeVersions.Count -gt 0) { [void]$sb.Append("<section class='card'><h2>Инвентаризация версий</h2><table><tr><th>Продукт</th><th>Версия</th><th>Источник</th><th>Версия процесса</th></tr>"); foreach ($v in $script:FreeVersions) {[void]$sb.Append("<tr><td>$(HtmlEncode $v.product)</td><td>$(HtmlEncode $v.version)</td><td>$(HtmlEncode $v.source)</td><td>$(HtmlEncode (Get-FreeScalarText $v['runtime_version']))</td></tr>")};[void]$sb.Append("</table><p>Офлайн-каталог имеет дату сверки. Vendor-сборка PostgreSQL и точный patch 1С требуют сверки у поставщика. Одинаковые номера версий могут относиться к разным платформам или службам; строки сохраняют свой источник.</p></section>") }
    [void]$sb.Append((New-FreeMetricTable 'Журнал регистрации · метаданные каталогов' $script:FreeLogSummary))
    [void]$sb.Append("<section class='card'><h2>Что важно руководителю</h2>")
    if ($riskGroups.Count -eq 0) { [void]$sb.Append('<p>В выполненных проверках сигналы риска не зарегистрированы. Ограничения проверки сохраняются.</p>') }
    foreach ($rg in $riskGroups) {
        $meta=$groupCatalog[$rg.Name]
        $highest=$rg.Group[0].Severity
        $examples = @($rg.Group | Select-Object -First 3 | ForEach-Object { HtmlEncode $_.Title })
        $exampleText = $examples -join '; '
        [void]$sb.Append("<div class='topic'><h3>$(HtmlEncode $meta.Label) — $($rg.Count)</h3>$(Get-SeverityBadge $highest)<p><b>Обнаружено:</b> $exampleText.</p><p>$(HtmlEncode $meta.Impact)</p><p><b>Что проверить:</b> $(HtmlEncode $meta.Action)</p></div>")
    }
    [void]$sb.Append('</section>')

    if (@($script:WebAuditRows).Count -gt 0) {
        [void]$sb.Append("<section class='card'><h2>Веб-публикации 1С</h2><div class='metrics'><div class='metric'><b>$(Get-ExecutiveWebCount 'WEB_1C_PUBLICATION')</b><span>Найденные дескрипторы</span></div><div class='metric'><b>$(Get-ExecutiveWebCount 'WEB_WS_PUBLISHED')</b><span>С описанием веб-сервисов</span></div><div class='metric'><b>$(Get-ExecutiveWebCount 'WEB_HTTP_SERVICE')</b><span>С описанием HTTP-сервисов</span></div><div class='metric'><b>$(Get-ExecutiveWebCount 'WEB_ODATA_ENABLED')</b><span>С явно разрешённым OData</span></div></div><p class='muted'>Статические признаки; категории пересекаются. н/д — правило не зарегистрировало результат; это не подтверждённый ноль. Активность, доступность, TLS и аутентификация не подтверждены.</p></section>")
    }
    $accountSafe = Get-MinimizedLocalAccountSummary
    [void]$sb.Append("<section class='card'><h2>Локальные учётные записи Windows</h2>")
    if ($null -eq $accountSafe) { [void]$sb.Append('<p>Инвентаризация не определена доступными источниками.</p>') }
    else {
        [void]$sb.Append("<div class='metrics'>")
        foreach ($metric in @(
            @{Label='Всего локальных учётных записей';Key='total'},@{Label='Включены';Key='enabled'},@{Label='Отключены';Key='disabled'},
            @{Label='Статус включения неизвестен';Key='enabled_unknown'},@{Label='Включены, пароль не обязателен';Key='password_not_required'},
            @{Label='Включены, признак обязательности неизвестен';Key='password_required_unknown'},
            @{Label='Включены, дата последнего входа неизвестна';Key='last_logon_unknown'},
            @{Label='Включённые локальные участники Administrators с необязательным паролем';Key='direct_admin_password_not_required'})) {
            $value=if ($null -eq $accountSafe[$metric.Key]) { 'н/д' } else { [string]$accountSafe[$metric.Key] }
            [void]$sb.Append("<div class='metric'><b>$value</b><span>$(HtmlEncode $metric.Label)</span></div>")
        }
        [void]$sb.Append('</div>')
        $guestStatus=if ($null -eq $accountSafe.guest_enabled) { 'не определено' } elseif ($accountSafe.guest_enabled) { 'включена' } else { 'отключена' }
        $adminStatus=if ($null -eq $accountSafe.builtin_admin_enabled) { 'не определено' } elseif ($accountSafe.builtin_admin_enabled) { 'включена' } else { 'отключена' }
        [void]$sb.Append("<p>Встроенная гостевая учётная запись: $guestStatus. Встроенная административная учётная запись: $adminStatus.</p>")
        if ($accountSafe.partial) { [void]$sb.Append('<p>Часть метаданных не определена; охват неполный.</p>') }
        [void]$sb.Append('<p class="muted">Только локальный SAM. Необязательность пароля не доказывает пустой пароль. Прямое членство не равно эффективным административным полномочиям. Домен, вложенные группы, пароли и попытки входа не проверялись. LastLogon не специфичен для RDP.</p>')
    }
    [void]$sb.Append('</section>')
    $serviceSafe=Get-MinimizedServiceSummary
    [void]$sb.Append("<section class='card'><h2>Защита служб и сторонний удалённый доступ</h2>")
    if ($null -eq $serviceSafe) { [void]$sb.Append('<p>Результаты модуля не определены.</p>') }
    else {
        [void]$sb.Append("<div class='metrics'>")
        foreach ($metric in @(
            @{Label='Службы-кандидаты';Key='services_selected'},@{Label='Службы с проверенным ACL EXE';Key='service_binary_checked'},@{Label='Из них с широкими Allow ACE';Key='service_binary_wide'},
            @{Label='Проверены ближайшие каталоги служб';Key='service_parent_checked'},@{Label='Из них с широкими Allow ACE';Key='service_parent_wide'},
            @{Label='Проверены ключи реестра служб';Key='service_registry_checked'},@{Label='Из них с широкими Allow ACE';Key='service_registry_wide'},@{Label='Не проверены ACL ключей реестра';Key='service_registry_unchecked'},
            @{Label='Действия заданий с проверенным ACL EXE';Key='task_actions_checked'},@{Label='Из них с широкими Allow ACE';Key='task_actions_wide'},
            @{Label='Совпадения удалённого доступа: службы';Key='remote_service_matches'},@{Label='Из них запущены';Key='remote_running_services'},
            @{Label='Совпадения: имена процессов';Key='remote_process_matches'},@{Label='Совпадения: записи ПО';Key='remote_software_matches'})) {
            $value=if ($null -eq $serviceSafe[$metric.Key]) { 'н/д' } else { [string]$serviceSafe[$metric.Key] }
            [void]$sb.Append("<div class='metric'><b>$value</b><span>$(HtmlEncode $metric.Label)</span></div>")
        }
        [void]$sb.Append('</div>')
        if ($serviceSafe.service_registry_unchecked -gt 0) { [void]$sb.Append(('<p class="muted">ACL реестра: ключ не найден — {0}; нет прав — {1}; другие ошибки — {2}; не выполнялось — {3}.</p>' -f $serviceSafe.service_registry_missing,$serviceSafe.service_registry_denied,$serviceSafe.service_registry_errors,$serviceSafe.service_registry_not_attempted)) }
        if ($serviceSafe.partial) { [void]$sb.Append('<p>Охват неполный: часть источников или путей исключена, недоступна либо достигнут лимит.</p>') }
        [void]$sb.Append('<p class="muted">Только явные локальные EXE, ближайшие каталоги и ключи реестра; SCM, эффективные ACL, скрипты в аргументах и фактические привилегии не проверены. Совпадения средств удалённого управления по именам не доказывают активные соединения или уязвимость. Источники ограничены; показатели нельзя складывать. Ноль не доказывает отсутствие риска.</p>')
    }
    [void]$sb.Append('</section>')
    $backupSafe = Get-MinimizedBackupSummary
    if ($null -ne $backupSafe) {
        [void]$sb.Append("<section class='card'><h2>Защита данных и резервных копий</h2><div class='metrics'>")
        foreach ($metric in @(
            @{Label='Корни с начатым обходом';Key='roots_checked'},@{Label='Кандидаты резервных копий';Key='backup_candidates'},
            @{Label='Кандидаты файловых баз';Key='filedb_candidates'},@{Label='Проверены ACL файла и каталога';Key='acl_checked'},
            @{Label='ACL не определены полностью';Key='acl_unknown'},@{Label='Широкие Allow ACE чтения копий';Key='wide_read'},
            @{Label='Широкие Allow ACE изменения копий';Key='wide_write'},@{Label='Широкие Allow ACE удаления копий';Key='wide_delete'},
            @{Label='Файловые базы с широкими Allow ACE';Key='filedb_wide_acl'})) {
            [void]$sb.Append("<div class='metric'><b>$($backupSafe[$metric.Key])</b><span>$(HtmlEncode $metric.Label)</span></div>")
        }
        [void]$sb.Append('</div>')
        if ($backupSafe.roots_checked -eq 0) { [void]$sb.Append('<p>Не удалось начать обход подходящих корней; оценить наличие резервных копий невозможно.</p>') }
        elseif ($backupSafe.partial) { [void]$sb.Append('<p>Охват ограничен: часть путей или ACL недоступна, исключена либо достигнут лимит.</p>') }
        if ($backupSafe.stale_days_threshold -gt 0) {
            [void]$sb.Append("<p>Порог возраста: $($backupSafe.stale_days_threshold) дней. Дата изменения проверена у $($backupSafe.age_checked) кандидатов; старше порога: $($backupSafe.stale_candidates).</p>")
        } else { [void]$sb.Append('<p class="muted">Оценка возраста отключена: норматив резервирования не задан.</p>') }
        [void]$sb.Append('<p class="muted">Целевой поиск по расширениям, без чтения содержимого. Нулевые значения не доказывают отсутствие копий или рисков. Категории ACL пересекаются; широкие Allow ACE не доказывают эффективный доступ. Даты файлов не подтверждают успешное резервирование или восстановление.</p></section>')
    }
    if (@($script:WindowsAuditRows).Count -gt 0) {
        [void]$sb.Append("<section class='card'><h2>Основные механизмы защиты Windows</h2><div class='tablewrap'><table><thead><tr><th>Механизм</th><th>Наблюдаемый статус</th></tr></thead><tbody>")
        foreach ($item in @(
            @{Name='Defender: антивирус';Item='AntivirusEnabled';On='Включён';Off='Не включён по данным провайдера'},
            @{Name='Defender: защита в реальном времени';Item='RealTimeProtectionEnabled';On='Включена';Off='Не включена по данным провайдера'},
            @{Name='Defender: защита от изменения настроек';Item='IsTamperProtected';On='Включена';Off='Не включена по данным провайдера'},
            @{Name='UAC';Item='EnableLUA';On='Включён в настройке';Off='Отключён в настройке'},
            @{Name='SMBv1 (сервер)';Item='Server EnableSMB1Protocol';On='Включён в настройке';Off='Отключён в настройке'},
            @{Name='Обязательная подпись SMB (сервер)';Item='Server RequireSecuritySignature';On='Требуется';Off='Не требуется'},
            @{Name='Обязательная подпись SMB (клиент)';Item='Client RequireSecuritySignature';On='Требуется';Off='Не требуется'}
        )) {
            [void]$sb.Append("<tr><td>$(HtmlEncode $item.Name)</td><td>$(HtmlEncode (Get-ExecutiveProviderStatus $item.Item $item.On $item.Off))</td></tr>")
        }
        [void]$sb.Append('</tbody></table></div><p class="muted">Настройки и статусы доступных провайдеров; не оценка всех действующих защит. Применимость Tamper Protection и сторонние средства требуют отдельной проверки.</p></section>')
    }
    [void]$sb.Append("<section class='card'><h2>Перечень сигналов риска ($($risks.Count))</h2><p class='muted'>Все зарегистрированные правила риска. Записи наблюдений — число уникальных записей доказательств, не обязательно число отдельных объектов. Подтверждение необходимо для всех сигналов.</p>")
    if ($risks.Count -gt 0) {
        [void]$sb.Append("<div class='tablewrap'><table><thead><tr><th>Приоритет</th><th>Наблюдение / правило</th><th>Достоверность</th><th>Записи наблюдений</th></tr></thead><tbody>")
        foreach ($r in $risks) {
            $assessment = if ($r.Unreliable) { 'Эвристика' } else { 'Наблюдение; проверить' }
            [void]$sb.Append("<tr><td>$(Get-SeverityBadge $r.Severity)</td><td>$(HtmlEncode $r.Title)<br><code>$(HtmlEncode $r.Id)</code></td><td>$assessment</td><td>$($r.Count)</td></tr>")
        }
        [void]$sb.Append('</tbody></table></div>')
    }
    if ($infos.Count -gt 0) {
        [void]$sb.Append("<details><summary>Информационные наблюдения ($($infos.Count))</summary><div class='tablewrap'><table><thead><tr><th>Наблюдение / правило</th><th>Записи наблюдений</th></tr></thead><tbody>")
        foreach ($r in $infos) { [void]$sb.Append("<tr><td>$(HtmlEncode $r.Title)<br><code>$(HtmlEncode $r.Id)</code></td><td>$($r.Count)</td></tr>") }
        [void]$sb.Append('</tbody></table></div></details>')
    }
    [void]$sb.Append('</section>')
    if (-not $SkipDiskScan) {
        $rows = for ($index = 0; $index -lt $scanRootsSummary.Count; $index++) {
            $root = $scanRootsSummary[$index]
            "<tr><td>$($index + 1)</td><td>$(HtmlEncode $root.Status)</td><td>$($root.Count)</td><td>$($root.DurationSeconds)</td><td>$($root.AccessErrors)</td><td>$($root.Partial)</td></tr>"
        }
        [void]$sb.Append('<h3>Дисковый аудит</h3>')
        [void]$sb.Append("<p>Глубина: $MaxDepth; кандидатов на корень: $MaxScanFiles; лимит времени на корень: $DiskScanTimeoutSec с; лимит размера копии: $MaxScanFileSizeMB МБ (0 — без ограничения); ошибок доступа: $scanAccessErrors.</p>")
        [void]$sb.Append("<table><thead><tr><th>Номер корня</th><th>Статус</th><th>Кандидаты</th><th>Секунды</th><th>Ошибки доступа</th><th>Неполнота</th></tr></thead><tbody>$($rows -join '')</tbody></table>")
    }
    [void]$sb.Append("<section class='card'><h2>Границы проверки</h2><p>Аудит пассивный: не выполняются подбор паролей, проверка достижимости из Интернета и эксплуатация уязвимостей. Эффективные права, сетевые ограничения и часть журналов требуют уточнения. Это не пентест и не заключение о соответствии требованиям.</p><details><summary>Ограничения покрытия: $($Coverage.Count)</summary><div class='tablewrap'><table><thead><tr><th>Статус</th><th>Количество</th></tr></thead><tbody>")
    $coverageLabels = @{ RuntimeError='Ошибка выполнения'; PermissionDenied='Недостаточно прав / доступ к источнику'; NotImplemented='Проверка не реализована'; NotApplicableOrNoProvider='Источник не применим или не обнаружен'; FormatUnrecognized='Формат не распознан'; SourceLimitation='Ограничение источника'; IntentionallySkipped='Намеренно пропущено'; UnknownOrIncomplete='Неизвестно / неполно' }
    foreach ($st in @($coverageCounts.Keys | Sort-Object)) {
        $caption = if ($coverageLabels.ContainsKey($st)) { $coverageLabels[$st] } else { 'Другой статус' }
        [void]$sb.Append("<tr><td>$(HtmlEncode $caption) <code>$(HtmlEncode $st)</code></td><td>$($coverageCounts[$st])</td></tr>")
    }
    [void]$sb.Append('</tbody></table></div><p class="muted">Ограничения не равны числу ошибок и не позволяют вычислить процент полноты аудита.</p></details></section>')
    $rc=$script:RuleCoverageSummary
    [void]$sb.Append("<section class='card'><h2>Выполнение правил</h2><div class='metrics'><div class='metric'><b>$($rc.catalog_total)</b><span>Правил в каталоге</span></div><div class='metric'><b>$($rc.complete_evaluations)</b><span>Проверено в заявленных границах правила</span></div><div class='metric'><b>$($rc.complete_not_detected)</b><span>Условие проверено, не обнаружено</span></div><div class='metric'><b>$($rc.detected_incomplete_or_unknown)</b><span>Находки с неполным или неизвестным охватом</span></div></div><p class='muted'>Отсутствие находки не означает успешную проверку. Полнота относится только к реализованному условию и заявленному источнику, не ко всей инфраструктуре. Для исследования сравнивайте одинаковые версии и области проверки.</p><details><summary>Статусы всех правил</summary><div class='tablewrap'><table><thead><tr><th>Статус</th><th>Количество</th></tr></thead><tbody>")
    foreach ($st in $script:RuleCoverageStatuses) { [void]$sb.Append("<tr><td><code>$st</code></td><td>$($rc.counts[$st])</td></tr>") }
    [void]$sb.Append('</tbody></table><table><thead><tr><th>Правило</th><th>Статус</th><th>Полнота</th></tr></thead><tbody>')
    foreach ($r in $rc.rules) {
        $scopeLabel=if ($null -eq $r.scope_complete) {'Не определена'} elseif ($r.scope_complete) {'В границах правила'} else {'Нет / не применимо'}
        [void]$sb.Append("<tr><td><code>$($r.id)</code></td><td>$($r.status)</td><td>$scopeLabel</td></tr>")
    }
    [void]$sb.Append('</tbody></table></div><p class="muted">Unknown — результат не подтверждён; часть старых правил ещё не оснащена явными отрицательными статусами.</p></details></section>')
    [void]$sb.Append('<section class="card"><h2>Следующие шаги</h2><p>1. Согласовать с администратором подтверждение приоритетных сигналов. 2. Составить план устранения подтверждённых проблем, проверить совместимость и возможность отката. 3. Повторить аудит после изменений и организовать регулярный контроль событий и конфигурации.</p><p class="muted">Углублённый аудит и мониторинг — отдельные согласованные работы. Отчёт не изменяет настройки и не является гарантией защищённости.</p></section>')
    [void]$sb.Append("<footer>DeepAudit 1C v$ScriptVersion | Справочник версий на $EolDataAsOf. Минимизированный экспорт не гарантирует анонимность: сочетание показателей может идентифицировать инфраструктуру. Передавайте только файлы отдельного каталога share после проверки владельцем; local и транскрипт не передавайте. Идентификатор экспорта: $($script:ExportId). <br>Автоматический отчёт предварительной оценки.</footer></main></body></html>")
    return $sb.ToString()
}

# Generate and validate the minimized view regardless of local diagnostics.
try {
    Assert-ExportInputs
    Assert-RuleCoverageSummary $script:RuleCoverageSummary
    $executiveHtml = New-ExecutiveReportHtml
    $pilotJson = New-MinimizedPilotSummary
    Assert-MinimizedText $executiveHtml
    Assert-MinimizedText $pilotJson
} catch {
    Write-Err 'Safe Export: проверка минимизированного представления не пройдена. Экспорт не создан.'
    exit 3
}
$technicalHtml = $null
if ($TechnicalReport) {
    Write-Warn2 'Локальный технический отчёт: не передавайте без проверки чувствительных данных.'
$h = New-Object System.Text.StringBuilder
[void]$h.Append(@"
<!DOCTYPE html>
<html lang="ru"><head><meta charset="utf-8">
<title>DeepAudit 1C — $(HtmlEncode (Protect-Name $ComputerName)) — run $RunNumber</title>
<style>
:root{--bg:#0f1115;--card:#171a21;--border:#262b36;--text:#e6e8eb;--muted:#9aa3b2;--accent:#5b8def;}
@media (prefers-color-scheme: light){:root{--bg:#f5f6f8;--card:#ffffff;--border:#e1e4ea;--text:#1a1d23;--muted:#5b6473;--accent:#2a63d8;}}
*{box-sizing:border-box}
body{background:var(--bg);color:var(--text);font-family:Segoe UI,Arial,sans-serif;margin:0;padding:24px;line-height:1.5}
h1,h2,h3{font-weight:600}
.card{background:var(--card);border:1px solid var(--border);border-radius:10px;padding:16px 20px;margin-bottom:18px}
table{width:100%;border-collapse:collapse;margin-top:8px;font-size:14px}
th,td{border:1px solid var(--border);padding:6px 10px;text-align:left;vertical-align:top}
th{background:rgba(127,127,127,0.08)}
.badge{display:inline-block;padding:2px 10px;border-radius:999px;font-size:12px;font-weight:600;color:#fff}
.sev-critical{background:#b3261e}.sev-high{background:#d1690d}.sev-medium{background:#b08900}
.sev-low{background:#3d6fa8}.sev-info{background:#5b6473}
.summary-counts{display:flex;gap:14px;flex-wrap:wrap}
.summary-counts div{background:rgba(127,127,127,0.08);border-radius:8px;padding:10px 16px;min-width:90px;text-align:center}
.summary-counts b{font-size:22px;display:block}
.finding{border-left:4px solid var(--border);padding:10px 14px;margin:10px 0;background:rgba(127,127,127,0.04);border-radius:0 8px 8px 0}
.finding.Critical{border-color:#b3261e}.finding.High{border-color:#d1690d}.finding.Medium{border-color:#b08900}
.finding.Low{border-color:#3d6fa8}.finding.Info{border-color:#5b6473}
pre{white-space:pre-wrap;word-break:break-all;background:rgba(127,127,127,0.07);padding:8px;border-radius:6px;font-size:12.5px}
code{background:rgba(127,127,127,0.12);padding:1px 5px;border-radius:4px}
.muted{color:var(--muted)}
.unreliable{font-size:12px;color:#b08900;font-weight:600}
details{margin-top:8px}
details summary{cursor:pointer;padding:4px 0}
.rdp-chart-wrap{margin:14px 0 18px;max-width:780px}
.rdp-chart-wrap h4{margin:0 0 12px;font-size:16px}
.rdp-donut-layout{display:flex;align-items:center;gap:24px;flex-wrap:wrap}
.rdp-donut{display:block;width:180px;max-width:100%;height:auto;flex:none;color:var(--text)}
.rdp-donut-legend{flex:1 1 240px;min-width:0;max-width:100%}
.rdp-legend-row{display:grid;grid-template-columns:12px minmax(0,1fr) auto;gap:10px;align-items:center;padding:8px 0;border-bottom:1px solid var(--border);font-size:14px}
.rdp-swatch{display:block;width:12px;height:12px;border-radius:3px}
.rdp-legend-row strong{white-space:normal;font-variant-numeric:tabular-nums}
.rdp-legend-row small{color:var(--muted);font-weight:400}
.rdp-chart-stats{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(100%,180px),1fr));gap:10px;margin:14px 0 8px}
.rdp-chart-stats div{background:rgba(127,127,127,0.08);border-radius:8px;padding:10px 12px}
.rdp-chart-stats b{display:block;font-size:22px;margin-bottom:2px}
.rdp-chart-stats span{font-size:13px;color:var(--muted)}
</style></head><body>
"@)
[void]$h.Append("<h1>DeepAudit 1C — локальный технический отчёт — $(HtmlEncode (Protect-Name $ComputerName)) — run #$RunNumber</h1>")
[void]$h.Append("<p class='muted'>Скрипт v$ScriptVersion (правила v$RulesVersion, EOL-данные на $EolDataAsOf) | Пользователь: $(HtmlEncode (Protect-Name $CurrentUser)) | Admin: $IsAdmin | $($Timestamp.ToString('yyyy-MM-dd HH:mm:ss')) | Профиль: $EffectiveProfile | Технический режим ядра: $Mode | disk_scan_skipped=$([bool]$SkipDiskScan) | Анонимизация: $(if ($UseAnonymize) { if ($UseLessAnonymize) { 'LessAnonymize' } else { 'включена (best-effort)' } } else { 'выключена' })")
if ($Authorized) { [void]$h.Append(' | Разрешение заявлено оператором') }
[void]$h.Append("</p>")
$reportStorageNote = if ($skipReportFiles) { 'В этом режиме HTML/state.json не сохраняются самим скриптом.' } else { 'В стандартном режиме HTML-отчёт и state.json сохраняются локально; защитите их как документы с чувствительными сведениями об инфраструктуре.' }
[void]$h.Append("<div class='card'><b>Локальный технический отчёт: не предназначен для передачи как анонимный экспорт.</b> <b>Это экспресс-аудит конфигурации, а не тест на проникновение и не заключение о соответствии требованиям.</b> Скрипт не подбирает пароли, не эксплуатирует уязвимости, не сканирует сеть и не изменяет настройки ОС/1С. Он читает доступные сведения. $reportStorageNote Права и доступность проверок зависят от учётной записи. $(HtmlEncode $coverageNote)</div>")
[void]$h.Append("<div class='card'><h2>Резюме</h2><div class='summary-counts'>")
foreach ($s in @('Critical', 'High', 'Medium', 'Low', 'Info')) { [void]$h.Append("<div><b>$($sevCounts[$s])</b>$s</div>") }
[void]$h.Append("</div>")
$newDisplay    = if ($newFindings.Count -gt 0) { " (" + ((@($newFindings) | Select-Object -Unique) -join ', ') + ")" } else { '' }
$closedDisplay = if ($closedIds.Count   -gt 0) { " (" + ((@($closedIds)   | Select-Object -Unique) -join ', ') + ")" } else { '' }
$unconfirmedDisplay = if ($unconfirmedIds.Count -gt 0) { @($unconfirmedIds | Select-Object -Unique) -join ", " } else { 'нет' }
[void]$h.Append("<p>Новых находок: $($newFindings.Count)$newDisplay | Повторно обнаружено из предыдущей истории: $($stillOpen.Count) | Закрыто с прошлого прогона: $($closedIds.Count)$closedDisplay | Статус не подтверждён из-за неполной проверки: $($unconfirmedIds.Count) ($unconfirmedDisplay)</p></div>")

$criticalHigh = [int]$sevCounts.Critical + [int]$sevCounts.High
[void]$h.Append("<div class='card'><h2>Что важно руководителю</h2>")
if ($criticalHigh -gt 0) {
    [void]$h.Append("<p>Автоматическая проверка выявила $($sevCounts.Critical) критичных и $($sevCounts.High) высокоприоритетных сигналов. Приоритет показывает, что проверить в первую очередь; он не доказывает взлом, доступность из Интернета или вину конкретного администратора. Подтвердите каждую находку совместно с ответственным специалистом.</p>")
} else {
    [void]$h.Append("<p>Автоматическая проверка не выявила замечаний уровней Critical и High в выполненных проверках. Не проверенные области перечислены отдельно; этот результат не означает, что сервер полностью защищён.</p>")
}
$managementItems = @($Findings | Where-Object { $_.Severity -in @('Critical', 'High') } | Sort-Object { $sevOrder[$_.Severity] } | Select-Object -First 5)
if (@($managementItems).Count -gt 0) {
    [void]$h.Append("<ul>")
    foreach ($mf in $managementItems) { [void]$h.Append("<li><b>$(HtmlEncode $mf.Title)</b> — $(HtmlEncode $mf.WhyBusiness)</li>") }
    [void]$h.Append("</ul>")
}
[void]$h.Append("<p class='muted'>Рекомендуется назначить владельца и срок устранения каждой подтверждённой находки, затем повторить аудит.</p></div>")

[void]$h.Append("<div class='card'><h2>Технический отчёт</h2>")
foreach ($f in ($Findings | Sort-Object { $sevOrder[$_.Severity] })) {
    [void]$h.Append("<div class='finding $($f.Severity)'>")
    [void]$h.Append((Get-SeverityBadge $f.Severity) + " <b>$(HtmlEncode $f.Id)</b> — $(HtmlEncode (Get-ExecutiveFindingTitle $f.Id))")
    if ($f.Unreliable) { [void]$h.Append(" <span class='unreliable'>⚠ эвристический сигнал; требуется ручное подтверждение</span>") }
    [void]$h.Append("<p><b>Evidence</b></p><pre>$(HtmlEncode $f.Evidence)</pre>")
    $businessText = switch ($f.Id) {
        'SA_IN_USE' { 'Сохранённые параметры содержат имя sa. Фактические подключения, действующие права и пароль не проверены.' }
        'PG_LISTEN_ALL' { 'В прочитанном конфигурационном файле указана широкая привязка. Фактическое прослушивание и доступность не подтверждены.' }
        default { $f.WhyBusiness }
    }
    if ($businessText) { [void]$h.Append("<p><b>Почему это важно</b><br>$(HtmlEncode $businessText)</p>") }
    $technicalText = if ($f.Id -eq 'SA_IN_USE') { 'Статические данные конфигурации; имя sa связано с привилегированной встроенной учётной записью SQL Server. Фактические права и активные подключения требуют проверки.' } else { $f.WhyTech }
    if ($technicalText) { [void]$h.Append("<p><b>Технически</b><br>$(HtmlEncode $technicalText)</p>") }
    if ($f.Fix) { [void]$h.Append("<p><b>Рекомендация</b><br><code>$(HtmlEncode $f.Fix)</code></p>") }
    [void]$h.Append("</div>")
}
[void]$h.Append("</div>")

if (@($Coverage).Count -gt 0) {
    [void]$h.Append("<div class='card'><h2>Покрытие проверки (ограничения и исключения)</h2>")
    [void]$h.Append("<p class='muted'>Записи сгруппированы по статусу. Это не ошибки проверок, а ограничения покрытия. <code>RuntimeError</code> часто означает недоступность источника (провайдера, класса WMI), а не отказ самой проверки.</p>")
    $statusOrder = @('RuntimeError','PermissionDenied','NotImplemented','NotApplicableOrNoProvider','FormatUnrecognized','SourceLimitation','IntentionallySkipped','UnknownOrIncomplete')
    $byStatus = @{}
    foreach ($c in $Coverage) {
        if (-not $byStatus.ContainsKey($c.Status)) { $byStatus[$c.Status] = New-Object System.Collections.Generic.List[PSObject] }
        $byStatus[$c.Status].Add($c) | Out-Null
    }
    $orderedStatuses = @($statusOrder | Where-Object { $byStatus.ContainsKey($_) })
    $orderedStatuses += @(@($byStatus.Keys | Where-Object { $statusOrder -notcontains $_ }) | Sort-Object)
    foreach ($st in $orderedStatuses) {
        $items = $byStatus[$st]
        [void]$h.Append("<details><summary><b>$(HtmlEncode $st): $($items.Count)</b></summary><table><tr><th>Область</th><th>Причина</th></tr>")
        foreach ($c in $items) { [void]$h.Append("<tr><td>$(HtmlEncode $c.Area)</td><td>$(HtmlEncode $c.Reason)</td></tr>") }
        [void]$h.Append("</table></details>")
    }
    [void]$h.Append("</div>")
}

if ($hardware) {
    [void]$h.Append("<div class='card'><h3>Железо</h3><table><tr><th>Параметр</th><th>Значение</th></tr>")
    [void]$h.Append("<tr><td>Производитель/модель</td><td>$(HtmlEncode "$($hardware.Manufacturer) $($hardware.Model)")</td></tr>")
    [void]$h.Append("<tr><td>RAM</td><td>$($hardware.TotalRAMGB) GB</td></tr>")
    [void]$h.Append("<tr><td>CPU</td><td>$(HtmlEncode $hardware.CPU) ($($hardware.CPUCores) cores / $($hardware.CPULogical) logical)</td></tr>")
    [void]$h.Append("<tr><td>Uptime</td><td>$(HtmlEncode $hardware.UptimeHuman) (последняя загрузка $($hardware.LastBoot))</td></tr></table></div>")
}
if ($osInfo) {
    [void]$h.Append("<div class='card'><h3>ОС и обновления</h3><table><tr><th>Параметр</th><th>Значение</th></tr>")
    [void]$h.Append("<tr><td>ОС</td><td>$(HtmlEncode $osInfo.Caption)</td></tr>")
    [void]$h.Append("<tr><td>Версия/сборка</td><td>$(HtmlEncode $osInfo.Version) / $(HtmlEncode $osInfo.FullBuild) $(if ($osInfo.DisplayVersion) { '(' + (HtmlEncode $osInfo.DisplayVersion) + ')' })</td></tr>")
    [void]$h.Append("<tr><td>Последняя запись Win32_QFE (неполный источник)</td><td>$(HtmlEncode $osInfo.LastHotfixKB) от $($osInfo.LastHotfixDate) ($($osInfo.DaysSinceHotfix) дней назад)</td></tr>")
    if ($osInfo.LatestBuild) { [void]$h.Append("<tr><td>Контрольная сборка по справочнику</td><td>$(HtmlEncode $osInfo.LatestBuild) (на $($osInfo.LatestBuildAsOf))</td></tr>") }
    $osEolDisplay = if ($osInfo.EOL) { '❌ ' + (HtmlEncode ($osInfo.EOLReason -replace 'окончание расширенной поддержки', 'расширенная поддержка завершилась')) } elseif ($osInfo.EOLKnown) { '✅ ' + (HtmlEncode ($osInfo.EOLReason -replace 'окончание расширенной поддержки', 'поддержка до')) } else { '⚠ срок поддержки не определён по справочнику' }
    [void]$h.Append("<tr><td>Жизненный цикл</td><td>$osEolDisplay</td></tr>")
    [void]$h.Append("<tr><td>Pending reboot</td><td>$(if ($osInfo.PendingReboot) { '⚠ да' } else { '✅ нет' })</td></tr></table></div>")
}
if (@($platforms).Count -gt 0) {
    [void]$h.Append("<div class='card'><h3>Платформы 1С</h3><table><tr><th>Версия</th><th>Путь</th></tr>")
    foreach ($p in $platforms) { [void]$h.Append("<tr><td>$(HtmlEncode $p.Version)</td><td>$(HtmlEncode (Protect-Path $p.Path))</td></tr>") }
    [void]$h.Append("</table></div>")
}
if (@($svcEnriched).Count -gt 0) {
    [void]$h.Append("<div class='card'><h3>Службы 1С / PostgreSQL / лицензирования</h3><table><tr><th>Служба</th><th>Категория</th><th>Состояние</th><th>Учётка</th><th>Риск</th><th>Рекомендация</th></tr>")
    foreach ($s in $svcEnriched) { [void]$h.Append("<tr><td>$(HtmlEncode $s.DisplayName)</td><td>$(HtmlEncode $s.Category)</td><td>$($s.State)</td><td>$(HtmlEncode $s.AccountStatus)</td><td>Контекст: $(HtmlEncode $s.AccountStatus)</td><td>Проверить требования поставщика и фактические права; изменения только по согласованному плану.</td></tr>") }
    [void]$h.Append("</table></div>")
}
if (@($script:FreeVolumeLocal).Count -gt 0) {
    [void]$h.Append('<div class="card"><h3>Локальные идентификаторы томов</h3><table><tr><th>Том</th><th>Идентификатор</th><th>Роль</th></tr>')
    foreach ($v in $script:FreeVolumeLocal) {[void]$h.Append("<tr><td>$($v.ordinal)</td><td>$([Net.WebUtility]::HtmlEncode([string]$v.identifier))</td><td>$(HtmlEncode $v.role)</td></tr>")}
    [void]$h.Append('</table></div>')
}
if (@($script:FreeStorageLocal).Count -gt 0) {
    [void]$h.Append('<div class="card"><h3>Storage · объекты Get-PhysicalDisk (локально, могут быть логическими)</h3><table><tr><th>Модель</th><th>Шина / тип</th><th>Температура</th><th>Износ</th><th>Ошибки чтения/записи</th><th>Часы работы</th></tr>')
    foreach ($d in $script:FreeStorageLocal) {
        [void]$h.Append("<tr><td>$(HtmlEncode $d.Model)</td><td>$(HtmlEncode $d.BusType) / $(HtmlEncode $d.MediaType)</td><td>$(HtmlEncode (Get-FreeScalarText $d.Temperature))</td><td>$(HtmlEncode (Get-FreeScalarText $d.Wear))</td><td>$(HtmlEncode (Get-FreeScalarText $d.ReadErrorsTotal)) / $(HtmlEncode (Get-FreeScalarText $d.WriteErrorsTotal))</td><td>$(HtmlEncode (Get-FreeScalarText $d.PowerOnHours))</td></tr>")
    }
    [void]$h.Append('</table><p>Провайдер может показывать логические RAID-устройства. Физические члены RAID не идентифицированы.</p></div>')
}
if (@($script:RdpAuditRows).Count -gt 0) {
    [void]$h.Append("<div class='card'><h3>RDP Audit — локальная инвентаризация</h3><p>Пассивная проверка: сетевой доступ, эффективные права входа и MFA не подтверждаются. Кандидаты Firewall не доказывают открытый порт.</p>")
    $rdpMetrics = Get-RdpInventoryMetrics
    $rdpChartHtml = New-RdpInventoryChartHtml -Metrics $rdpMetrics
    if ($rdpChartHtml) { [void]$h.Append($rdpChartHtml) }
    [void]$h.Append("<table><tr><th>Параметр</th><th>Значение</th><th>Источник</th><th>Ограничение</th></tr>")
    foreach ($rr in $script:RdpAuditRows) {
        [void]$h.Append("<tr><td>$(HtmlEncode $rr.Item)</td><td>$(HtmlEncode $rr.Value)</td><td>$(HtmlEncode $rr.Source)</td><td>$(HtmlEncode $rr.Note)</td></tr>")
    }
    [void]$h.Append('</table></div>')
}
if (@($script:WindowsAuditRows).Count -gt 0) {
    [void]$h.Append("<div class='card'><h3>Windows Hardening Audit</h3><p>Сигналы риска приведены в техническом отчёте. Настройки и документированные умолчания не равны фактической защите. Справочник ОС: $(HtmlEncode $script:WinAuditBaseline).</p><details><summary>Техническая инвентаризация Windows (раскрыть)</summary><p class='muted'>NotSet — параметр не задан явно; DefaultEnabled/DefaultDisabled — справочная оценка; ReportedStatus — статус провайдера.</p>")
    foreach ($waGroup in @($script:WindowsAuditRows | Group-Object Area)) {
        [void]$h.Append("<h4>$(HtmlEncode $waGroup.Name)</h4><table><tr><th>Параметр</th><th>Значение</th><th>Статус</th><th>Источник</th><th>Ограничение</th></tr>")
        foreach ($wa in $waGroup.Group) {
            [void]$h.Append("<tr><td>$(HtmlEncode $wa.Item)</td><td>$(HtmlEncode $wa.Value)</td><td>$(HtmlEncode $wa.State)</td><td>$(HtmlEncode $wa.Source)</td><td>$(HtmlEncode $wa.Note)</td></tr>")
        }
        [void]$h.Append('</table>')
    }
    [void]$h.Append('</details></div>')
}
if (@($script:WebAuditRows).Count -gt 0) {
    [void]$h.Append("<div class='card'><h3>Web Audit — статическая инвентаризация</h3><p>Связи по физическому пути; активность, наследование и сетевой доступ не подтверждены.</p><table><tr><th>Объект</th><th>Контекст</th><th>TLS директива</th><th>AuthType</th><th>Require</th><th>Сертификат</th><th>Основание связи</th></tr>")
    foreach ($wr in $script:WebAuditRows) {
        [void]$h.Append("<tr><td>$(HtmlEncode $wr.Object)</td><td>$(HtmlEncode $wr.Context)</td><td>$(HtmlEncode $wr.TLS)</td><td>$(HtmlEncode $wr.Auth)</td><td>$(HtmlEncode $wr.Require)</td><td>$(HtmlEncode $wr.Certificate)</td><td>$(HtmlEncode $wr.Reason)</td></tr>")
    }
    [void]$h.Append('</table></div>')
}
if (@($allListening).Count -gt 0) {
    [void]$h.Append("<div class='card'><h3>Слушающие порты 1С</h3>")
    [void]$h.Append("<p class='muted'><b>Что значат адреса:</b> ")
    [void]$h.Append("<b>🌍 все интерфейсы</b> (0.0.0.0/::) — локальная привязка ко всем интерфейсам; доступность зависит от firewall и маршрутизации. ")
    [void]$h.Append("<b>🔒 только локально</b> (127.0.0.1/::1) — доступ только с этого же сервера. ")
    [void]$h.Append("<b>🎯 конкретный IP</b> — локальная привязка к конкретному адресу; источник соединения не ограничен этим фактом. ")
    [void]$h.Append("Риск требует проверки сетевых ограничений.</p>")
    [void]$h.Append("<table><tr><th>Порт</th><th>Процесс</th><th>Назначение</th><th>Привязка</th><th>Приоритет сигнала wildcard</th><th>Рекомендация</th></tr>")
    $byPort = @{}
    foreach ($g in ($allListening | Group-Object Port,Proc)) {
        $port = [int]$g.Group[0].Port
        $procs = @($g.Group | ForEach-Object { $_.Proc } | Select-Object -Unique)
        $addrs = @($g.Group | ForEach-Object { $_.Address } | Select-Object -Unique)
        $procName = if (@($procs).Count -gt 0) { $procs[0] } else { 'unknown' }
        $byPort[$g.Name] = @{ Port=$port; Proc = $procName; Addrs = $addrs; Info = (Get-PortPurposeByProcess -port $port -proc $procName) }
    }
    $script:GetScopeInfo = {
        param([string[]]$addrs)
        $hasAll = $false; $hasLocal = $false; $specific = @()
        foreach ($a in $addrs) {
            if ($a -in @('0.0.0.0','::','[::]')) { $hasAll = $true }
            elseif ($a -in @('127.0.0.1','::1','[::1]')) { $hasLocal = $true }
            else { $specific += $a }
        }
        if ($hasAll) { return @{ Icon = '🌍'; Label = 'все интерфейсы (0.0.0.0/::)' } }
        if (@($specific).Count -gt 0) { return @{ Icon = '🎯'; Label = ("привязка к конкретному адресу: " + (($specific | Select-Object -Unique) -join ', ')) } }
        if ($hasLocal) { return @{ Icon = '🔒'; Label = 'только локально' } }
        return @{ Icon = '❓'; Label = 'неизвестно' }
    }
    $rows = New-Object System.Collections.Generic.List[PSObject]
    foreach ($e in @($byPort.Values | Sort-Object Port,Proc)) {
        $scope=& $script:GetScopeInfo -addrs $e.Addrs
        $wildcard=@($e.Addrs | Where-Object {$_ -in @('0.0.0.0','::','[::]')}).Count -gt 0
        $families=@(foreach ($address in $e.Addrs) { if ($address -match ':') {'IPv6'} else {'IPv4'} })
        $scope.Label += ' · ' + (($families | Sort-Object -Unique) -join '/')
        $rows.Add([PSCustomObject]@{PortDisplay="$($e.Port)";Proc=$e.Proc;Purpose=$e.Info.Purpose;Scope=$scope;Risk=$(if ($wildcard) {'Medium'} else {'Info'});Rec=$e.Info.Rec}) | Out-Null
    }
    $riskOrder = @{ Critical = 0; High = 1; Medium = 2; Low = 3; Info = 4 }
    foreach ($r in @($rows | Sort-Object { $riskOrder[$_.Risk] })) {
        [void]$h.Append("<tr><td>$($r.PortDisplay)</td><td>$(HtmlEncode $r.Proc)</td><td>$(HtmlEncode $r.Purpose)</td><td>$($r.Scope.Icon) $(HtmlEncode $r.Scope.Label)</td><td>$($r.Risk)</td><td>$(HtmlEncode $r.Rec)</td></tr>")
    }
    [void]$h.Append("</table></div>")
}
if (@($softwareVersions).Count -gt 0) {
    [void]$h.Append("<div class='card'><h3>Версии ПО</h3><table><tr><th>Продукт</th><th>Версия</th><th>Источник</th></tr>")
    foreach ($sw in $softwareVersions) { [void]$h.Append("<tr><td>$(HtmlEncode $sw.Product)</td><td>$(HtmlEncode $sw.Version)</td><td>$(HtmlEncode (Protect-Path $sw.Source))</td></tr>") }
    [void]$h.Append("</table></div>")
}
[void]$h.Append("</body></html>")
$technicalHtml = $h.ToString()
}
$htmlReport = $executiveHtml
$script:Perf.report_build_seconds = $reportClock.Elapsed.TotalSeconds

# ---------- Вывод ----------
if ($Stdout) { Write-Output $htmlReport }
if ($ReportsDir -and -not $skipReportFiles) {
    $stage = $null
    try {
        # Do not publish incomplete pairs. Build both files in a private staging
        # directory, then rename it into the share tree on the same volume.
        $stage = Join-Path $ReportsDir ('stage_' + $script:ExportId)
        $target = Join-Path $ShareDir ('run_' + $script:ExportId)
        if ((Test-Path -LiteralPath $stage) -or (Test-Path -LiteralPath $target)) { throw 'Export directory already exists.' }
        $stageClock = [Diagnostics.Stopwatch]::StartNew()
        $stage = New-PrivateExportDirectory $stage
        [IO.File]::WriteAllText((Join-Path $stage 'DeepAudit1C_Report.html'),$htmlReport,$Utf8NoBom)
        [IO.File]::WriteAllText((Join-Path $stage 'DeepAudit1C_Pilot.json'),$pilotJson,$Utf8NoBom)
        $script:Perf.stage_write_seconds = $stageClock.Elapsed.TotalSeconds
        $stateClock = [Diagnostics.Stopwatch]::StartNew()
        $newState.last_run = $RunNumber
        $newState.history = @($state.history) + @([PSCustomObject]@{ run = $RunNumber; ts = $nowIso; counts = $sevCounts; profile=$EffectiveProfile; admin=[bool]$IsAdmin; mode=$Mode })
        Save-State $ReportsDir $newState
        $script:Perf.state_save_seconds = $stateClock.Elapsed.TotalSeconds
        $technicalClock = [Diagnostics.Stopwatch]::StartNew()
        if ($null -ne $technicalHtml) {
            [IO.File]::WriteAllText((Join-Path $ReportsDir ('Technical_' + $script:ExportId + '.html')),$technicalHtml,$Utf8NoBom)
        }
        $script:Perf.technical_save_seconds = $technicalClock.Elapsed.TotalSeconds
        $diag = [ordered]@{ version=$ScriptVersion; run=$RunNumber; profile=$EffectiveProfile; disk_scan_skipped=[bool]$SkipDiskScan; disk_scan_roots=@($scanRootsSummary); mode=$Mode; admin=[bool]$IsAdmin; counts=$sevCounts; coverage=@($Coverage | Group-Object Status | ForEach-Object { @{status=$_.Name; count=$_.Count} }); web=@($script:WebAuditRows); rdp=@($script:RdpAuditRows); windows=@($script:WindowsAuditRows); backup=(Get-MinimizedBackupSummary); accounts=(Get-MinimizedLocalAccountSummary); services=(Get-MinimizedServiceSummary); rule_coverage=$script:RuleCoverageSummary; local_evidence=@{uac=$script:FreeUac;protection=$script:FreeProtection;rdp_accounts=$script:FreeRdpAccounts;logs=$script:FreeLogSummary;storage=$script:FreeStorage;physical_reported=$script:FreeStorageLocal;volume_identifiers_local=$script:FreeVolumeLocal;password_policy=$script:FreePasswordPolicy;os_baseline=$script:FreeOsBaseline}; timings=@($script:SectionTimings); performance=$script:Perf }
        $diagClock = [Diagnostics.Stopwatch]::StartNew()
        $diag | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath (Join-Path $ReportsDir 'diagnostic.json') -Encoding UTF8 -ErrorAction Stop
        $diagClock.Stop()
        $diagMs = $diagClock.Elapsed.TotalMilliseconds
        $publishClock = [Diagnostics.Stopwatch]::StartNew()
        [void](Assert-ExportLocalPath $target)
        [IO.Directory]::Move($stage,$target)
        $publishClock.Stop()
        Write-Head ('Performance output: diagnostic={0:F3}ms; publish={1:F3}ms; stage={2:F3}ms; state={3:F3}ms; technical={4:F3}ms' -f $diagMs,$publishClock.Elapsed.TotalMilliseconds,($script:Perf.stage_write_seconds*1000),($script:Perf.state_save_seconds*1000),($script:Perf.technical_save_seconds*1000))
        Write-Ok ("Экспорт сохранён: {0} (HTML + Pilot JSON)" -f $target)
        Write-Head 'local: state.json, diagnostic.json и опциональный технический HTML. Транскрипт PowerShell не обезличивается.'
    } catch {
        Write-Err 'Safe Export: ошибка сохранения. Новый комплект не опубликован; локальные файлы могли быть обновлены. Проверьте права и свободное место.'
        exit 3
    }
}

Write-Head ('Performance total={0:N2}s; init={1:N2}s; sections={2:N2}s (delay {3:N2}s); aggregate={4:N2}s; report={5:N2}s' -f $script:ExportClock.Elapsed.TotalSeconds,$script:Perf.init_seconds,$script:Perf.sections_wall_seconds,($script:Perf.section_delay_ms/1000),$script:Perf.aggregation_seconds,$script:Perf.report_build_seconds)
Write-Host ''
$rc=$script:RuleCoverageSummary
$rcParts=@($script:RuleCoverageStatuses | ForEach-Object { "{0}={1}" -f $_,$rc.counts[$_] })
Write-Head ('Rule Coverage: catalog={0}; complete={1}; complete detected={2}; complete not detected={3}; {4}' -f $rc.catalog_total,$rc.complete_evaluations,$rc.complete_detected,$rc.complete_not_detected,($rcParts -join '; '))
Write-Head "Готово. Critical=$($sevCounts.Critical) High=$($sevCounts.High) Medium=$($sevCounts.Medium) Low=$($sevCounts.Low) Info=$($sevCounts.Info)"
if (@($Coverage).Count -gt 0) { Write-Warn2 $coverageNote }
if ([int]$sevCounts.Critical -gt 0) { exit 1 }
exit 0

