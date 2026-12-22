param([string]$Root,[string]$Target,[switch]$Extended)
$ErrorActionPreference='Stop'
if ($Extended) {
    & $Target -AuditProfile Custom -ScanRoots @("$Root/fixtures/first","$Root/fixtures/middle","$Root/fixtures/first/redirect","$Root/fixtures/last",'\\invalid\network') -MaxScanFiles 1 -DelayMs 0 -OutPath "$Root/custom-output" -TechnicalReport -Authorized 'PILOT-FIXTURE'
} else {
    & $Target -AuditProfile Quick -BackupRoots @("$Root/fixtures/middle") -DelayMs 0 -OutPath "$Root/quick-output" -TechnicalReport -Authorized 'PILOT-FIXTURE'
}
exit $LASTEXITCODE
