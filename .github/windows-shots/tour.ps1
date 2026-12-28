
Step 'the machine' { Say "resolution change: $([W]::Resolution(1920, 1080))"; Nap 2000 }
$file = "$env:APPDATA\pm\my-passwords.pmv"
Theme 0; [W]::Broadcast('ImmersiveColorSet')
Step 'first run' {
  Launch 'first'; ShotCorner 'dark-100-tray-first-run'
  Press 'Open full app' | Out-Null; Nap 900; Shot 'dark-100-set-up'
}
Stop-Pm
Step 'vault' { & "$root\target\release\examples\shots_vault.exe" $file }
foreach ($scale in @(@(0, 100), @(2, 150))) {
  [W]::Scale($scale[0]) | Out-Null; Nap 2500
  foreach ($t in 0, 1) {
    $n = "$(@('dark', 'light')[$t])-$($scale[1])"
    Theme $t; [W]::Broadcast('ImmersiveColorSet'); Nap 800
    Step $n {
      Launch $n; ShotCorner "$n-tray-locked"; Unlock
      [W]::Key($DOWN, $false); Nap 300
      Press 'Pass' | Out-Null; Say "copied: $((Clip) -eq 'made-up Airline 41!')"
      ShotCorner "$n-tray-copied"
      Press 'Lock' | Out-Null; Nap 500; Say "lock cleared the clipboard: $((Clip) -eq '')"
      Unlock; Press 'Open full app' | Out-Null; Nap 900
      Press 'Bank' | Out-Null; [W]::Key(0x50, $true); Nap 500
      Shot "$n-login"; if ($t -eq 0) { ShotScreen "$n-screen" }
      [W]::Key(0x4B, $true); Nap 900; Shot "$n-finder"; [W]::Key($ESC, $false); Nap 400
      Press 'More' | Out-Null; Nap 400; Shot "$n-more"; [W]::Key($ESC, $false); Nap 300
      Press 'Health check' | Out-Null; Nap 600; Shot "$n-health"; Press 'Back' | Out-Null
      Press 'Edit' | Out-Null; Nap 700; Shot "$n-edit"; Press 'Cancel' | Out-Null
      Press 'Sync' | Out-Null; Nap 600; Shot "$n-sync"; [W]::Key($ESC, $false); Nap 300
      Press 'Lock' | Out-Null; Nap 700; Shot "$n-locked"
    }
    if ($n -eq 'dark-100') {
      Step 'import' {
        Unlock; Press 'More' | Out-Null; Press 'Import logins' | Out-Null; Nap 2500
        ShotScreen 'dark-100-import'; [W]::Key($ESC, $false); Nap 800
      }
      Step 'quit' {
        ClickTray -Right | Out-Null; ShotCorner 'dark-100-tray-menu'
        $m = [W]::Windows() | Where-Object { $_ -like '*#32768*' } | Select-Object -First 1; Say "menu $m"
        if ($m -match '\[(-?\d+),(-?\d+) - (-?\d+),(-?\d+)') { [W]::Click([int]$Matches[1] + 50, [int]$Matches[4] - 14) }
        Nap 1500; Say "quit from the menu: exited=$($script:proc.HasExited)"
      }
    }
    Stop-Pm
  }
}
Say 'done'
