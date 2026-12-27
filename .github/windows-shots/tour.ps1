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
  $script:proc = Start-Process $pmExe -PassThru; Settle 'start'
  $script:h = [W]::Find($script:proc.Id, 'Password Manager')
  ShotCorner '01-start'
  Unlock
}
Step 'main window' {
  Press 'Open full app' | Out-Null; Nap 800
  Press 'Bank' | Out-Null
  [W]::Key(0x50, $true); Nap 700
  Say "ctrl+p copied: $((Clip) -eq 'made-up Bank 41!')"
  Shot '12-copied'
  [W]::Key(0x4B, $true); Nap 1200
  [W]::Type('ban')
  foreach ($i in 1..4) { Shot "13-finder-$i"; Nap 500 }
  [W]::Key(0x08, $false); Shot '13-finder-back-1'; Nap 1200; Shot '13-finder-back-2'
  [W]::Key($ESC, $false); Nap 300
  Press 'Copy' -Hover | Out-Null; Nap 900; Shot '14-hover'
  Press 'Show' | Out-Null; Nap 500; Shot '15-revealed'
  Press 'Edit' | Out-Null; Nap 700; Shot '16-edit'
  Press 'Cancel' | Out-Null
  Press 'More' | Out-Null; Press 'Browser extension' | Out-Null; Nap 500; Shot '17-extension'
  [W]::Key($ESC, $false); Nap 300
  Press 'More' | Out-Null; Press 'Change master password' | Out-Null; Nap 500; Shot '18-master'
  [W]::Key($ESC, $false); Nap 300
  Press 'Delete' | Out-Null; Nap 500; Shot '19-delete'
  [W]::Key($ESC, $false); Nap 300
}
Step 'live theme' { Theme 1; Shot '20-live-light'; Theme 0; Nap 500; Shot '21-live-dark' }
Step 'tray' {
  [W]::PostMessage($script:h, 0x10, [IntPtr]::Zero, [IntPtr]::Zero) | Out-Null; Nap 1200
  ClickTray | Out-Null
  Say "after tray click: $([W]::About($script:h))"
  ShotCorner '30-reopened'
  Unlock; Shot '31-typed-without-a-click'
}
Step 'minimized, then the tray icon' {
  Press 'Open full app' | Out-Null; Nap 800
  [W]::ShowWindow($script:h, 6) | Out-Null; Nap 1500
  Say "minimized: iconic=$([W]::IsIconic($script:h)) $([W]::About($script:h))"
  ClickTray | Out-Null; Nap 1000
  Say "after tray click: iconic=$([W]::IsIconic($script:h)) $([W]::About($script:h))"
  ShotCorner '32-from-minimized'
  if ([W]::IsIconic($script:h)) { [W]::ShowWindow($script:h, 9) | Out-Null; Nap 800; Say "restored by hand: $([W]::About($script:h))" }
}
Step 'maximized, then the tray icon' {
  Press 'Open full app' | Out-Null; Nap 800
  [W]::ShowWindow($script:h, 3) | Out-Null; Nap 1000
  Press 'Bank' | Out-Null
  ShotScreen '33-maximized'
  [W]::PostMessage($script:h, 0x10, [IntPtr]::Zero, [IntPtr]::Zero) | Out-Null; Nap 1200
  ClickTray | Out-Null; Nap 500
  Say "after tray click: $([W]::About($script:h))"
  ShotCorner '34-from-maximized'
}
Step 'tray menu' {
  ClickTray -Right | Out-Null
  ShotCorner '35-tray-menu'
  [W]::Windows() | Select-Object -First 4 | ForEach-Object { Write-Host "    $_" }
  $menu = $AE::RootElement.FindFirst([Windows.Automation.TreeScope]::Children, (New-Object Windows.Automation.PropertyCondition($AE::ClassNameProperty, '#32768')))
  if ($menu) { Dump $menu 'menu'; $q = FindIn $menu 'Quit'; $b = $q.Current.BoundingRectangle; [W]::Click([int]($b.X + 20), [int]($b.Y + $b.Height / 2)); Nap 1500 }
  Say "quit from the menu: exited=$($script:proc.HasExited)"
}
Stop-Pm
Step 'idle lock' {
  Launch 'idle'; Unlock
  Press 'Pass' | Out-Null
  Say "copied by click: $((Clip) -like 'made-up*')"
  Nap 303000
  ShotCorner '40-idle-locked'
}
Step 'live 150 percent' {
  Unlock; Press 'Open full app' | Out-Null; Nap 800; Press 'Bank' | Out-Null
  Say "scale set: $([W]::Scale(2))"; Nap 3000
  Say "main after the change: $([W]::About($script:h))"
  ShotScreen '50-live150-main'
}
Stop-Pm
Step '150' {
  Launch '150'; ShotCorner '51-150-start'; Unlock
  Press 'Open full app' | Out-Null; Nap 1000; Press 'Bank' | Out-Null
  Say "main: $([W]::About($script:h))"
  ShotScreen '52-150-main'
  Say "scale back: $([W]::Scale(0))"; Nap 2500
  Say "main after the change: $([W]::About($script:h))"
}
Stop-Pm
Step '175' {
  Say "scale set: $([W]::Scale(3))"; Nap 2500; Say "dpi $([W]::Dpi())"
  Launch '175'; ShotCorner '53-175-start'; Unlock
  Press 'Open full app' | Out-Null; Nap 1000; Press 'Bank' | Out-Null
  Say "main: $([W]::About($script:h))"
  ShotScreen '54-175-main'
}
Stop-Pm
Say 'done'
