#Requires -Version 7.2
# Read-only Windows Security log export. Run only on an authorized lab host.
[CmdletBinding()]
param([Parameter(Mandatory)][string]$Output,
      [ValidateRange(1,24)][int]$Hours=1,
      [ValidateRange(1,2000)][int]$Limit=500)
$ErrorActionPreference='Stop'
if (!$IsWindows) { throw 'Windows required' }
# Ephemeral keyed pseudonyms: comparable within one export, not across runs.
$key=[Security.Cryptography.RandomNumberGenerator]::GetBytes(32)
$hmac=[Security.Cryptography.HMACSHA256]::new($key)
function Get-EvidenceAlias([string]$Value,[string]$Prefix) {
    if ([string]::IsNullOrWhiteSpace($Value) -or $Value -eq '-') { return $null }
    $bytes=[Text.Encoding]::UTF8.GetBytes($Prefix+':'+$Value.ToUpperInvariant())
    $Prefix+'-'+[Convert]::ToHexString($hmac.ComputeHash($bytes)).Substring(0,24).ToLowerInvariant()
}
try {
    $records=@(Get-WinEvent -FilterHashtable @{LogName='Security';Id=4624,4625;StartTime=(Get-Date).AddHours(-$Hours)} -MaxEvents $Limit)
    $lines=foreach($event in $records) {
        [xml]$xml=$event.ToXml()
        $account=@($xml.Event.EventData.Data | Where-Object Name -eq 'TargetUserName' | ForEach-Object { $_.'#text' }) | Select-Object -First 1
        $domain=@($xml.Event.EventData.Data | Where-Object Name -eq 'TargetDomainName' | ForEach-Object { $_.'#text' }) | Select-Object -First 1
        $hostAlias=Get-EvidenceAlias $event.MachineName 'host'
        if (!$hostAlias) { throw 'Missing host evidence' }
        $accountAlias=if ($account -and $account -ne '-') { Get-EvidenceAlias "$domain\$account" 'acct' } else { $null }
        [ordered]@{id=("win-"+$event.RecordId);time=$event.TimeCreated.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ss.ffffffZ');source='windows';host=$hostAlias;account=$accountAlias;kind=$(if($event.Id -eq 4625){'auth_failure'}else{'auth_success'});image=$null;argument_kind=$null} | ConvertTo-Json -Compress
    }
    $bytes=[Text.Encoding]::UTF8.GetBytes(($lines -join "`n")+"`n")
    $stream=[IO.File]::Open([IO.Path]::GetFullPath($Output),[IO.FileMode]::CreateNew,[IO.FileAccess]::Write)
    try { $stream.Write($bytes,0,$bytes.Length) } finally { $stream.Dispose() }
    "Exported $($records.Count) metadata records. Review timestamps and identifiers before sharing."
} finally { $hmac.Dispose(); [Array]::Clear($key,0,$key.Length) }
