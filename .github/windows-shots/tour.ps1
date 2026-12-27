Step 'the machine' {
  Get-CimInstance Win32_OperatingSystem | ForEach-Object { Say "$($_.Caption) $($_.Version)" }
  Get-CimInstance Win32_VideoController | ForEach-Object { Say "display: $($_.Name) $($_.DriverVersion) $($_.CurrentHorizontalResolution)x$($_.CurrentVerticalResolution)" }
  Say "modes: $([W]::Modes()) dpi: $([W]::Dpi())"
  Say "resolution change: $([W]::Resolution(1920, 1080))"
  Nap 2000
  Say "screen $([W]::Screen([IntPtr]::Zero)) work $([W]::Work([IntPtr]::Zero)) dpi $([W]::Dpi())"
  [W]::Windows() | ForEach-Object { Write-Host "    $_" }
  ShotScreen '00-desktop'
}
Step 'vault' {
  New-Item -ItemType Directory -Force "$env:APPDATA\pm" | Out-Null
  & "$root\target\release\examples\shots_vault.exe" "$env:APPDATA\pm\my-passwords.pmv"
  Say "made: $(Test-Path "$env:APPDATA\pm\my-passwords.pmv")"
}
Theme 0
Step 'tray window, dark, 100' {
  Launch 'dark 100'
  ShotScreen '01-dark100-start-screen'
  Shot '02-dark100-flyout-locked'
  Unlock
  Shot '03-dark100-flyout-list'
  [W]::Key($DOWN, $false); [W]::Key($DOWN, $false); [W]::Key($ENTER, $false); Nap 500
  Say "enter copied the picked password: $((Clip) -eq 'made-up Allotment Club 41!')"
  Shot '04-dark100-flyout-copied'
  Say "clipboard formats: $([Windows.Forms.Clipboard]::GetDataObject().GetFormats() -join ', ')"
  Nap 21500
  Say "clipboard after the time is empty: $((Clip) -eq '')"
  Shot '05-dark100-flyout-cleared'
}
Step 'main window, dark, 100' {
  Dump ($AE::FromHandle($script:h)) 'flyout'
  Press 'Open full app' | Out-Null; Nap 800
  Shot '10-dark100-main'
  Press 'Email' | Out-Null
  Shot '11-dark100-detail'
  [W]::Key(0x50, $true); Nap 400
  Say "ctrl+p copied: $((Clip) -eq 'made-up Email 41!')"
  Shot '12-dark100-copied'
  [W]::Key(0x4B, $true); Nap 500
  Shot '13-dark100-finder'
  [W]::Type('ban'); Nap 400
  Shot '14-dark100-finder-typed'
  [W]::Key($ENTER, $false); Nap 500
  [W]::Key(0x54, $true); Nap 400
  Say "ctrl+t copied six digits: $((Clip) -match '^\d{6}$')"
  [W]::Key(0x55, $true); Nap 400
  Say "ctrl+u copied the username: $((Clip) -eq 'morgan.keller@example.com')"
  Shot '15-dark100-bank'
  Press 'More' | Out-Null; Shot '16-dark100-more'
  [W]::Key($ESC, $false)
  Press 'Health check' | Out-Null; Nap 600; Shot '17-dark100-health'
  Press 'Health check' | Out-Null
  [W]::Key(0x4E, $true); Nap 400; Shot '18-dark100-new'
  Dump ($AE::FromHandle($script:h)) 'main'
  [W]::Key($ESC, $false)
}
Step 'closing and the tray icon' {
  Press 'Cancel' | Out-Null
  [W]::Key(0x50, $true)
  [W]::PostMessage($script:h, 0x10, [IntPtr]::Zero, [IntPtr]::Zero) | Out-Null; Nap 1200
  Say "after X: running=$(-not $script:proc.HasExited) $([W]::About($script:h)) clipboard empty: $((Clip) -eq '')"
  $cond = New-Object Windows.Automation.PropertyCondition($AE::ClassNameProperty, 'Shell_TrayWnd')
  $bar = $AE::RootElement.FindFirst([Windows.Automation.TreeScope]::Children, $cond)
  if ($bar) { Dump $bar 'taskbar' } else { Say 'NO TASKBAR' }
  ClickTray -shot '20-dark100-tray-icon' | Out-Null
  Say "after tray click: $([W]::About($script:h))"
  ShotCorner '21-dark100-tray-reopened'
  ClickTray -Right | Out-Null
  ShotCorner '22-dark100-tray-menu'
  [W]::Key($ESC, $false)
}
Stop-Pm
Theme 1
Step 'light, 100' {
  Launch 'light 100'
  Shot '30-light100-flyout-locked'
  Unlock
  [W]::Key($DOWN, $false); Nap 300
  Shot '31-light100-flyout-list'
  Press 'Open full app' | Out-Null; Nap 800
  Press 'Email' | Out-Null
  [W]::Key(0x50, $true); Nap 400
  Shot '32-light100-detail'
  Press 'Lock' | Out-Null; Nap 600
  Shot '33-light100-locked'
}
Stop-Pm
Step '150 percent' {
  Say "scale set: $([W]::Scale(2))"; Nap 3000
  Say "dpi now $([W]::Dpi()) screen $([W]::Screen([IntPtr]::Zero)) work $([W]::Work([IntPtr]::Zero))"
}
foreach ($t in 0, 1) {
  $n = @('dark150', 'light150')[$t]
  Theme $t
  Step $n {
    Launch $n
    ShotCorner "4$t-$n-start"
    Unlock
    [W]::Key($DOWN, $false); Nap 300
    Shot "4$t-$n-flyout-list"
    Press 'Open full app' | Out-Null; Nap 1000
    ShotScreen "4$t-$n-main-screen"
    Press 'Email' | Out-Null
    [W]::Key(0x50, $true); Nap 400
    Shot "4$t-$n-detail"
  }
  Stop-Pm
}
Say 'done'
