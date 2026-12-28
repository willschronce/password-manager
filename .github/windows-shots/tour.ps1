function Settle($label) {
  # Every place the window has been, sampled quickly from its first moment.
  $seen = @(); $clock = [Diagnostics.Stopwatch]::StartNew()

  while ($clock.ElapsedMilliseconds -lt 2500) {
    $w = [W]::Find($script:proc.Id, 'Password Manager')
    if ($w -ne [IntPtr]::Zero -and [W]::IsWindowVisible($w)) {
      $r = "$([W]::Frame($w))"
      if ($seen.Count -eq 0 -or $seen[-1] -ne $r) { $seen += $r; Write-Host "    $label $($clock.ElapsedMilliseconds) ms $r"; [W]::Shot("$Out\flash-$label-$($seen.Count).png", 900, 200, 1920, 1080) | Out-Null }
    }
    Nap 5
  }
}

Step 'the machine' { Say "resolution change: $([W]::Resolution(1920, 1080))"; Nap 2000 }
Step 'vault' {
  New-Item -ItemType Directory -Force "$env:APPDATA\pm" | Out-Null
  & "$root\target\release\examples\shots_vault.exe" "$env:APPDATA\pm\my-passwords.pmv"
}
Theme 0
Step 'start' {
  $script:proc = Start-Process $pmExe -PassThru; Settle 'start100'
  $script:h = [W]::Find($script:proc.Id, 'Password Manager')
  Say "$([W]::About($script:h))"; ShotCorner '01-start'
  Unlock
}
Step 'minimized full app, then the tray icon' {
  Press 'Open full app' | Out-Null; Nap 800
  [W]::ShowWindow($script:h, 6) | Out-Null; Nap 1500
  ClickTray | Out-Null; Nap 1000
  Say "after tray click: iconic=$([W]::IsIconic($script:h)) $([W]::About($script:h))"
  ShotCorner '02-from-minimized'
}
Step 'minimized tray window, then the tray icon' {
  [W]::ShowWindow($script:h, 6) | Out-Null; Nap 1500
  ClickTray | Out-Null; Nap 1000
  Say "after tray click: iconic=$([W]::IsIconic($script:h)) $([W]::About($script:h))"
}
Step 'maximized, then the tray icon' {
  Press 'Open full app' | Out-Null; Nap 800
  [W]::ShowWindow($script:h, 3) | Out-Null; Nap 1000
  Press 'Bank' | Out-Null
  ShotScreen '03-maximized'
  [W]::PostMessage($script:h, 0x10, [IntPtr]::Zero, [IntPtr]::Zero) | Out-Null; Nap 1200
  ClickTray | Out-Null; Nap 500
  Say "after tray click: $([W]::About($script:h))"
  ShotCorner '04-from-maximized'
  Unlock
}
Step 'maximized tray window, then the full app' {
  [W]::ShowWindow($script:h, 3) | Out-Null; Nap 1000
  ShotScreen '05-tray-window-maximized'
  Press 'Open full app' | Out-Null; Nap 1000
  Say "full: $([W]::About($script:h))"
  Press 'Bank' | Out-Null
}
Step 'live theme' {
  foreach ($t in 1, 0) { Theme $t; Say "one message: $([W]::About($script:h))"; [W]::Broadcast('ImmersiveColorSet'); Nap 1000; Say "two messages: $([W]::About($script:h))"; Shot "06-live-$t" }
}
Step 'tray menu' {
  [W]::PostMessage($script:h, 0x10, [IntPtr]::Zero, [IntPtr]::Zero) | Out-Null; Nap 1200
  ClickTray -Right | Out-Null
  ShotCorner '07-tray-menu'
  [W]::Windows() | Select-Object -First 5 | ForEach-Object { Write-Host "    $_" }
  $menu = $AE::RootElement.FindFirst([Windows.Automation.TreeScope]::Children, (New-Object Windows.Automation.PropertyCondition($AE::ClassNameProperty, '#32768')))
  if ($menu) { Dump $menu 'menu'; $q = FindIn $menu 'Quit'; $b = $q.Current.BoundingRectangle; [W]::Click([int]($b.X + 20), [int]($b.Y + $b.Height / 2)); Nap 1500 }
  Say "quit from the menu: exited=$($script:proc.HasExited)"
}
Stop-Pm
foreach ($k in @(@(2, 150), @(3, 175))) {
  Step "$($k[1]) percent" {
    Say "scale set: $([W]::Scale($k[0]))"; Nap 2500
    $script:proc = Start-Process $pmExe -PassThru; Settle "start$($k[1])"
    $script:h = [W]::Find($script:proc.Id, 'Password Manager')
    Say "$([W]::About($script:h))"; ShotCorner "08-start-$($k[1])"
  }
  Stop-Pm
}
Say 'done'
