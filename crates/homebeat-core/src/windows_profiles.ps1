$profiles = @(Get-CimInstance Win32_UserProfile -Filter 'Loaded = TRUE AND Special = FALSE' -ErrorAction SilentlyContinue |
    Where-Object { $_.LocalPath -match '^[A-Za-z]:\\' -and $_.SID })
