# DeepAudit1C Free 4.12.0

**Контрольная сборка 4.12.0, 21.12.2026.** Повторная ручная приёмка перед внешней отправкой. Windows PowerShell 5.1 (64-bit) и PowerShell 7, Windows 10/11 и Windows Server. BAT использует Windows PowerShell 5.1. Согласуйте запуск, корни и передачу результатов с владельцем инфраструктуры. Скрипт выполняет пассивные проверки и сохраняет результаты локально.

## Запуск

Распакуйте весь комплект в отдельный локальный каталог. Сверьте хеши командой ниже в каталоге комплекта.

```powershell
Get-Content .\SHA256SUMS.txt | ForEach-Object {
    $expected,$file = $_ -split '  ',2
    if ((Get-FileHash -LiteralPath $file -Algorithm SHA256).Hash -ine $expected) {
        throw "SHA-256 mismatch: $file"
    }
}
```

Двойной щелчок по `DeepAudit1C_v4.12.0.bat` открывает меню. Enter выбирает Quick. Extended перечисляет фиксированные локальные диски, Custom — указанные оператором диски или абсолютные каталоги через точку с запятой. Для полного обхода после предупреждения введите `y`. Отказ возвращает к меню, `0` завершает запуск. После завершения BAT показывает код PowerShell и ожидает нажатия клавиши. В консоли указан фактический профиль и путь сохранённого экспорта.

Для автоматизации используйте явные параметры. Подставьте референс согласования без секретов, допустимые локальные пути. Первую проверку выполните под обычным пользователем, затем повторите в Windows PowerShell, вручную открытом от имени администратора.

```powershell
# Quick, обычная или административная сессия
.\DeepAudit1C_v4.12.0.ps1 -AuditProfile Quick -Anonymize -Authorized 'REF'
.\DeepAudit1C_v4.12.0.bat -Authorized 'REF'

# Quick с заданным корнем целевого Backup Audit
.\DeepAudit1C_v4.12.0.ps1 -AuditProfile Quick -BackupRoots @('E:\Backups') -Authorized 'REF'

# Extended (после согласования окна)
.\DeepAudit1C_v4.12.0.ps1 -AuditProfile Extended -Authorized 'REF' -MaxDepth 6 -MaxScanFiles 200

# Custom, только согласованные локальные корни
.\DeepAudit1C_v4.12.0.ps1 -AuditProfile Custom -ScanRoots @('D:\1C','E:\Backups') -Authorized 'REF' -MaxDepth 6 -MaxScanFiles 200
```

BAT с явными аргументами работает без интерактивного меню и паузы. Команда PS1 без явного профиля сохраняет прежнюю семантику `-SkipDiskScan` и `-ScanRoots`. Для нескольких корней используйте синтаксис массива PowerShell, как в примере. Дополнительные параметры: `-MaxScanFileSizeMB 0` (0 — без ограничения размера резервной копии), `-RdpAgeThresholds @(90,180,365)`, `-OsBuildHighDays 180`, `-ReferenceMaxAgeDays 45`. В интерактивном BAT профиль определяет именно выбор оператора.

Код 0 — выполнение завершено или оператор вышел из меню, 1 — обнаружены Critical либо PowerShell завершился ошибкой, 2 — недопустимые параметры, 3 — ошибка безопасной публикации или контракта. Уточняйте по выводу, в каком случае возвращён код. BAT сохраняет код дочернего процесса.

## Результаты и передача

- В `reports\share\run_…` сохраняются минимизированные HTML и Pilot JSON одного прогона. Если выбран другой корень или указан `-OutPath`, полный путь выводится после сохранения.
- `-TechnicalReport` добавляет локальный технический HTML. `reports\local`, state.json, diagnostic.json, технический отчёт и консоль содержат локальную детализацию. Передавайте только проверенную владельцем пару из share.
- `-Stdout` и `-NoWrite` отключают файловую запись. Для повторной проверки истории используйте один доступный каталог отчётов в сессиях с сопоставимыми правами и областью.
- Quick запускает целевой Backup Audit 1.1.0; Extended/Custom запускают общий поиск с независимыми лимитами 180 секунд и 200 кандидатов на корень, глубина 6. Время контролируется между операциями. Дисковые результаты включают статус, длительность и ошибки по каждому корню. Storage Health выполняется независимо от режима поиска, через локальные штатные источники с ограничением времени, без тестовой нагрузки на диски.
- В JSON схема экспорта 2, добавлены profile, disk_scan, local_evidence, evidence_calls. Старое поле mode сохранено для совместимости семантики Quick/Baseline. Статусы правил и версия локального state.json 3 сохранены; история пополнена областью и ролью, закрытые записи могут сохраняться.
- Источники AV/EDR, WEF, Firewall, UAC, SAM, ACL и Storage отражают только доступную локальную конфигурацию. Unknown, PermissionDenied, Stopped и Partial показывают границы доказательства. Состояние физических членов RAID, эффективные сетевые права, доменные политики, фактическое использование SQL-учёток и соответствие корпоративным требованиям требуют отдельной проверки.

## Справочник

Сравнение версий выполняется офлайн. Общий справочник на 22.11.2026; отдельная сверка Windows Server 2022 на 21.12.2026: security baseline 20348.6016, OOB 20348.6019. При устаревшем референсе нельзя сделать отрицательный вывод о текущей актуальности. Upstream PostgreSQL и сборки поставщика 1С различаются. Точный patch ветки 8.3.27 и поддерживаемая vendor-сборка PG требуют сверки.

Источники: [Windows Server release information](https://learn.microsoft.com/en-us/windows/release-health/windows-server-release-info), [Microsoft Schannel](https://learn.microsoft.com/en-us/windows/win32/secauthn/protocols-in-tls-ssl--schannel-ssp-), [MSFT_Disk](https://learn.microsoft.com/en-us/windows-hardware/drivers/storage/msft-disk), [PostgreSQL Versioning Policy](https://www.postgresql.org/support/versioning/), [руководство администратора 1С 8.3.27](https://1c-dn.com/library/tutorials/1c_enterprise_administrator_guide_file_mode_8_3_27/).

Сборка требует повторной ручной приёмки на площадке. Административные сценарии, реальные физические тома, доступность SACL/Firewall и внешний пилот остаются открыты.

## Дополнение 4.12.0

- Парольная политика собирается один раз для основной карточки и RDP. Источники net accounts (RU/EN) и локальный read-only NetUserModalsGet (уровни 0/3). При расхождении значения становятся Unknown; Never и None отображаются явно.
- Диаграмма приоритетов и карточка RDP рядом, кольца имеют явные размеры, легенды и числовые подписи. 
- Storage: цветовые пороги занятости 80 / 90 / 95 %, настраиваемые через `-StorageSpaceThresholds @(80,90,95)`. Служебные EFI/recovery отмечаются серым при подтверждённой роли; неизвестная роль не создаёт сигнал дефицита. `STORAGE_VOLUME_LOW_FREE_SPACE` Medium при ≥90 % и свободных ≤100 GB, High при ≥95 % и свободных ≤50 GB для системных/базовых разделов данных. Абсолютные пороги настраиваются `-StorageWarningFreeGB 100` и `-StorageCriticalFreeGB 50`. Единицы десятичные GB. Никаких операций очистки.
- Установленная LCU из справочника сопоставляется по точной сборке. Последняя запись Get-HotFix/QFE — отдельное поле, может быть SSU, LCU или иной записью.
- JSON schema 2 сохранена с дополнительными полями; каталог 106 правил; локальный state schema 3. 

Источники парольной политики: [NetUserModalsGet](https://learn.microsoft.com/en-us/windows/win32/api/lmaccess/nf-lmaccess-netusermodalsget), [USER_MODALS_INFO_0](https://learn.microsoft.com/en-us/windows/win32/api/lmaccess/ns-lmaccess-user_modals_info_0), [USER_MODALS_INFO_3](https://learn.microsoft.com/en-us/windows/win32/api/lmaccess/ns-lmaccess-user_modals_info_3).