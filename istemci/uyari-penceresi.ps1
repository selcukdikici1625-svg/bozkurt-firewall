<#
  Bozkurt: kullanıcı yasak bir alana erişmek isterse ekranına yanıp sönen ünlemli uyarı penceresi açar.
  Grup İlkesi ile kullanıcı oturum açma betiği olarak dağıtın:
    powershell.exe -NoProfile -WindowStyle Hidden -ExecutionPolicy Bypass -File \\kurum.lan\netlogon\uyari-penceresi.ps1 -Portal giris.kurum.lan
  Yalnız duvardan bu bilgisayarın uyarılarını sorar; ekranı, tuşları ya da dosyaları izlemez.
#>
param([Parameter(Mandatory)][string]$Portal, [int]$Saniye = 15)
Add-Type -AssemblyName System.Windows.Forms, System.Drawing
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

function Goster($u) {
    $f = New-Object Windows.Forms.Form -Property @{ Text = 'Bozkurt'; Size = '640,430'; StartPosition = 'CenterScreen'; TopMost = $true; FormBorderStyle = 'FixedDialog'; MaximizeBox = $false; MinimizeBox = $false; BackColor = [Drawing.Color]::FromArgb(22, 36, 58); ForeColor = 'White' }
    $unlem = New-Object Windows.Forms.Label -Property @{ Text = '!'; Font = New-Object Drawing.Font('Segoe UI', 72, [Drawing.FontStyle]::Bold); ForeColor = [Drawing.Color]::FromArgb(255, 90, 77); TextAlign = 'MiddleCenter'; Location = '20,10'; Size = '590,130' }
    $baslik = New-Object Windows.Forms.Label -Property @{ Text = $u.title; Font = New-Object Drawing.Font('Segoe UI', 15, [Drawing.FontStyle]::Bold); TextAlign = 'MiddleCenter'; Location = '20,140'; Size = '590,36' }
    $hedef = ($u.uyarilar | ForEach-Object { $_.hedef } | Select-Object -Unique) -join ', '
    $metin = New-Object Windows.Forms.Label -Property @{ Text = "$($u.message)`r`n`r`nKullanıcı: $($u.kullanici)`r`nHedef: $hedef`r`n$($u.contact)"; Font = New-Object Drawing.Font('Segoe UI', 10); Location = '30,182'; Size = '570,150' }
    $dugme = New-Object Windows.Forms.Button -Property @{ Text = 'Okudum, anladım'; Font = New-Object Drawing.Font('Segoe UI', 11); Location = '220,340'; Size = '190,40'; BackColor = [Drawing.Color]::FromArgb(242, 165, 22); ForeColor = 'Black'; FlatStyle = 'Flat'; DialogResult = 'OK' }
    $f.Controls.AddRange(@($unlem, $baslik, $metin, $dugme)); $f.AcceptButton = $dugme
    $zaman = New-Object Windows.Forms.Timer -Property @{ Interval = 600 }
    $zaman.Add_Tick({ $unlem.Visible = -not $unlem.Visible }.GetNewClosure())
    $zaman.Start(); [void]$f.ShowDialog(); $zaman.Stop(); $zaman.Dispose(); $f.Dispose()
}

while ($true) {
    try {
        $y = Invoke-WebRequest -UseBasicParsing -Uri "https://$Portal/api/uyari" -TimeoutSec 10
        $u = [Text.Encoding]::UTF8.GetString($y.RawContentStream.ToArray()) | ConvertFrom-Json
        if (@($u.uyarilar).Count -gt 0) {
            Goster $u
            Invoke-WebRequest -UseBasicParsing -Method Post -Uri "https://$Portal/onayla" -Body '' -TimeoutSec 10 | Out-Null
        }
    } catch { }        # ağ yoksa sessizce yeniden dener
    Start-Sleep -Seconds $Saniye
}
