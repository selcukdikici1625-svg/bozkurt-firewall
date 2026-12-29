<#
  Bozkurt: Windows oturum açmalarını duvara bildirir. Etki alanı denetleyicisinde (DC) çalışır.
  Kullanıcı Windows'a girdiğinde duvar onu ayrıca parola sormadan tanır.

  Kurulum (DC üzerinde, yönetici PowerShell):
    1. Duvarda:  users.agents listesine DC'nin adresini ekleyin, "secret agent" ile anahtar belirleyin.
    2. Uyarı sertifikasını (http://giris.<alan>/kok.crt) DC'de "Güvenilen Kök" deposuna ekleyin.
    3. .\etki-alani-oturum-bildir.ps1 -Kur -Portal giris.kurum.lan
  Yalnız başarılı Kerberos bileti olaylarını (4768) okur; parola ya da başka veri göndermez.
#>
param([switch]$Kur, [string]$Portal)
$ErrorActionPreference = 'Stop'
$Klasor = Join-Path $env:ProgramData 'Bozkurt'
$Ayar = Join-Path $Klasor 'ayar.json'

if ($Kur) {
    if (-not $Portal) { throw '-Portal gerekli (örnek: giris.kurum.lan)' }
    New-Item -ItemType Directory -Force $Klasor | Out-Null
    # Klasörü yalnız SYSTEM ve yöneticiler okuyabilir (S-1-5-32-544: Administrators)
    & icacls.exe $Klasor /inheritance:r /grant '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' | Out-Null
    $gizli = Read-Host 'Bildirim anahtarı' -AsSecureString
    $anahtar = [Runtime.InteropServices.Marshal]::PtrToStringAuto([Runtime.InteropServices.Marshal]::SecureStringToBSTR($gizli))
    @{ Portal = $Portal; Anahtar = $anahtar } | ConvertTo-Json | Set-Content -Encoding UTF8 $Ayar
    Copy-Item $PSCommandPath (Join-Path $Klasor 'bildir.ps1') -Force
    & auditpol.exe /set /subcategory:'{0CCE9242-69AE-11D9-BED3-505054503030}' /success:enable | Out-Null
    $eylem = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument "-NoProfile -ExecutionPolicy Bypass -File `"$Klasor\bildir.ps1`""
    $tetik = New-ScheduledTaskTrigger -AtStartup
    $secenek = New-ScheduledTaskSettingsSet -RestartCount 999 -RestartInterval (New-TimeSpan -Minutes 1) -ExecutionTimeLimit ([TimeSpan]::Zero)
    Register-ScheduledTask -TaskName 'Bozkurt oturum bildirimi' -Action $eylem -Trigger $tetik -Settings $secenek -User 'SYSTEM' -RunLevel Highest -Force | Out-Null
    Start-ScheduledTask -TaskName 'Bozkurt oturum bildirimi'
    Write-Host 'Kuruldu ve başlatıldı.'
    exit
}

[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
$a = Get-Content -Raw $Ayar | ConvertFrom-Json
$son = Get-Date
while ($true) {
    Start-Sleep -Seconds 5
    try {
        $simdi = Get-Date
        $olay = @(Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = 4768; StartTime = $son; EndTime = $simdi } -ErrorAction SilentlyContinue)
        $liste = @{}
        foreach ($o in $olay) {
            $v = @{}
            ([xml]$o.ToXml()).Event.EventData.Data | ForEach-Object { $v[$_.Name] = $_.'#text' }
            $ip = "$($v['IpAddress'])" -replace '^::ffff:', ''
            if ($v['Status'] -eq '0x0' -and $v['TargetUserName'] -notlike '*$' -and $ip -match '^\d+\.\d+\.\d+\.\d+$' -and -not $liste.ContainsKey($ip)) {
                $liste[$ip] = $v['TargetUserName']      # olaylar yeniden eskiye gelir: ilk görülen en yenisidir
            }
        }
        $kayit = @($liste.GetEnumerator() | ForEach-Object { @{ kullanici = $_.Value; ip = $_.Key } })
        for ($i = 0; $i -lt $kayit.Count; $i += 400) {
            $govde = ConvertTo-Json -Compress -InputObject @($kayit[$i..([Math]::Min($i + 399, $kayit.Count - 1))])
            Invoke-RestMethod -Method Post -Uri "https://$($a.Portal)/api/oturum" -Headers @{ 'X-Bozkurt-Anahtar' = $a.Anahtar } -ContentType 'application/json; charset=utf-8' -Body ([Text.Encoding]::UTF8.GetBytes($govde)) -TimeoutSec 20 | Out-Null
        }
        $son = $simdi
    } catch {
        Write-Warning $_        # duvara ulaşılamazsa aynı aralık yeniden denenir
        if (((Get-Date) - $son).TotalMinutes -gt 60) { $son = (Get-Date).AddMinutes(-60) }
    }
}
