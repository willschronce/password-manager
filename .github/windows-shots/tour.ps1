$dir = "$env:APPDATA\pm"; $file = "$dir\my-passwords.pmv"; $json = "$dir\settings.json"
function Saved { if (Test-Path $json) { ((Get-Content $json -Raw) -replace '\s+', '') } else { 'none' } }
function Report($what) { Nap 1100; Say "$what | $([W]::About($script:h)) | $(Saved)" }
function Put($text) { if (Test-Path $json) { attrib -R $json }; [IO.File]::WriteAllText($json, $text) }
function Full { Press 'Open full app' | Out-Null; Nap 900 }
function ToTray { [W]::PostMessage($script:h, 0x10, [IntPtr]::Zero, [IntPtr]::Zero) | Out-Null; Nap 1000 }
function Quit {
  ClickTray -Right | Out-Null
  $m = [W]::Windows() | Where-Object { $_ -like '*#32768*' } | Select-Object -First 1
  if ($m -match '\[(-?\d+),(-?\d+) - (-?\d+),(-?\d+)') { [W]::Click([int]$Matches[1] + 50, [int]$Matches[4] - [int](14 * [W]::Dpi() / 96)) }
  Nap 1500; Say "quit: exited=$($script:proc.HasExited)"; Stop-Pm
}
function DragTo($w, $h) {
  # By its corner, as a person would. The sizes are of the frame that can be seen.
  $r = [W]::Frame($script:h); [W]::Drag($r.R - 2, $r.B - 2, $r.L + $w, $r.T + $h)
}
function OpenSettings { Press 'More' | Out-Null; Press 'Settings' | Out-Null; Nap 500 }
function System($light) { Theme $light; [W]::Broadcast('ImmersiveColorSet'); Nap 800 }

Step 'the machine' { Say "resolution change: $([W]::Resolution(1920, 1080))"; Nap 2000 }
System 0
Step 'suggest a passphrase on the first run' {
  Launch 'first'; Full; Shot 'suggest-1-before'
  Press 'Suggest a passphrase' | Out-Null; Nap 600; Shot 'suggest-2-after'
  Press 'Another' | Out-Null; Nap 500; Shot 'suggest-3-another'
  $phrase = $null
  foreach ($e in (Elements ($AE::FromHandle($script:h)))) { if ($e.Current.Name -match '^[a-z]+(-[a-z]+){5,}$') { $phrase = $e.Current.Name } }
  Say "found the phrase: $([bool]$phrase), clipboard untouched: $((Clip) -eq '')"
  if ($phrase) {
    Dump ($AE::FromHandle($script:h)) 'set up'
    $boxes = @(Elements ($AE::FromHandle($script:h)) | Where-Object { $_.Current.ControlType.ProgrammaticName -eq 'ControlType.Edit' })
    $b = $boxes[1].Current.BoundingRectangle; [W]::Click([int]($b.X + 60), [int]($b.Y + $b.Height / 2)); Nap 300
    [W]::Type($phrase); Nap 400; Shot 'suggest-4-typed'
    [W]::Key($ENTER, $false); Nap 4000; Shot 'suggest-5-set-up'
  }
  Report 'after set up'
}
Stop-Pm
Remove-Item $dir -Recurse -Force
Step 'vault' { New-Item -ItemType Directory -Force $dir | Out-Null; & "$root\target\release\examples\shots_vault.exe" $file }

foreach ($s in @(@(0, 100, 1240, 800, 1000, 700), @(2, 150, 1700, 940, 1300, 850))) {
  $n = $s[1]; [W]::Scale($s[0]) | Out-Null; Nap 2500
  Step "remembered size, $n" {
    if (Test-Path $json) { Remove-Item $json }
    Launch "$n"; Unlock; Full; Report 'first full'
    DragTo $s[2] $s[3]; Report 'dragged'; Shot "size-$n-dragged"
    ToTray; ClickTray | Out-Null; Report 'tray window'; Full; Report 'full again'
    ToTray; ClickTray | Out-Null; Quit
    Launch "$n again"; Report 'restarted'; Unlock; Full; Report 'full after a restart'; Shot "size-$n-restarted"
    DragTo $s[4] $s[5]; Quit
    Say "saved after a drag and a quick quit: $(Saved)"
    Launch "$n third"; Unlock; Full; Report 'full after a quick quit'
    [W]::ShowWindow($script:h, 3) | Out-Null; Report 'maximized'; ShotScreen "size-$n-maximized"
    ToTray; ClickTray | Out-Null; Report 'tray window after maximized'; ShotCorner "size-$n-tray-after-maximized"
    Full; Report 'full after maximized'
    [W]::ShowWindow($script:h, 6) | Out-Null; Report 'minimized'
    ClickTray | Out-Null; Report 'tray window after minimized'
    Full; Report 'full after minimized'
    [W]::ShowWindow($script:h, 3) | Out-Null; Nap 1000; [W]::ShowWindow($script:h, 6) | Out-Null; Report 'maximized, then minimized'
    ClickTray | Out-Null; Report 'tray window after both'; Full; Report 'full after both'
    [W]::ShowWindow($script:h, 3) | Out-Null; Nap 1000; Quit; Say "after quitting maximized: $(Saved)"
  }
  Stop-Pm
  Step "too large, $n" {
    Put '{"window":[5000,4000]}'
    Launch "$n large"; Report 'tray window'; ShotCorner "large-$n-tray"; Unlock; Full; Report 'full'; ShotScreen "large-$n-full"
    ToTray; ClickTray | Out-Null; Full; Report 'full again'
  }
  Stop-Pm
}
Step 'a size from a larger screen comes back' {
  Put '{"window":[1200,900]}'
  Launch 'small screen'; Unlock; Full; Report 'at 150'; Quit
  [W]::Scale(0) | Out-Null; Nap 2500
  Launch 'large screen'; Unlock; Full; Report 'at 100'
}
Stop-Pm
Put '{}'
Step 'theme' {
  System 1
  Launch 'system light'; Unlock; Full; Report 'system light, no choice'
  OpenSettings; Shot 'theme-1-settings-light'
  Press 'Dark' | Out-Null; Report 'chose dark'; Shot 'theme-2-dark-on-light-windows'
  System 0; Report 'windows went dark'; System 1; Report 'windows went light'
  Press 'Light' | Out-Null; Report 'chose light'; System 0; Report 'light on dark windows'; Shot 'theme-3-light-on-dark-windows'
  Press 'Same as*' | Out-Null; Report 'chose system'; Shot 'theme-4-system-dark'
  Press 'Light' | Out-Null; Nap 900; Press 'Close' | Out-Null; Quit
  Launch 'light on dark'; Report 'restarted, light on dark'; ShotCorner 'theme-5-light-restarted'; Quit
  System 1; Put '{"theme":"dark"}'
  $script:proc = Start-Process $pmExe -PassThru
  foreach ($i in 1..60) {
    $w = [W]::Find($script:proc.Id, 'Password Manager')
    if ($w -ne [IntPtr]::Zero -and [W]::IsWindowVisible($w)) { $script:h = $w; ShotCorner "theme-6-first-moment-$i"; Nap 60; ShotCorner "theme-7-next-moment"; break }
    Nap 10
  }
  Report 'restarted, dark on light'; ShotCorner 'theme-8-dark-restarted'
}
Stop-Pm
System 0
Step 'damaged settings' {
  foreach ($text in '{"theme":"li', "`0`0`0`0`0`0") {
    Put $text; Launch 'damaged'; Report 'damaged'; Unlock; Full; Report 'damaged, full'
    OpenSettings; Press 'Light' | Out-Null; Report 'then a choice'; Shot 'damaged-then-light'; Stop-Pm
  }
}
Stop-Pm
Step 'read-only settings' {
  Put '{"theme":"light","window":[1000,650]}'; attrib +R $json
  Launch 'read-only'; Unlock; Full; Report 'read-only, full'; Shot 'read-only-1'
  OpenSettings; Press 'Dark' | Out-Null; Report 'then dark'; Shot 'read-only-2-settings'
  Press 'Close' | Out-Null; DragTo 1200 750; Report 'then larger'; ToTray; ClickTray | Out-Null; Full; Report 'full again'
  Quit; Launch 'read-only again'; Report 'restarted'
}
Stop-Pm
foreach ($s in @(@(0, 100), @(2, 150))) {
  $n = $s[1]; [W]::Scale($s[0]) | Out-Null; Nap 2500
  Step "words, $n" {
    Put '{}'; Launch "words $n"; Unlock; Full
    [W]::Key(0x4E, $true); Nap 600; Press 'Words' | Out-Null; Press 'Generate' | Out-Null; Press 'Show the password' | Out-Null
    Nap 400; Shot "words-$n-editor"; Report 'words chosen'
    foreach ($w in 'Capitals', 'Number', 'Dot') { Press $w | Out-Null }; Press 'Generate' | Out-Null; Shot "words-$n-options"
    DragTo 300 300; Report 'smallest'; Shot "words-$n-smallest"
    Press 'Cancel' | Out-Null; OpenSettings; Shot "words-$n-settings"; [W]::Key($ESC, $false); Nap 400
    Press 'More' | Out-Null; Press 'Change master password' | Out-Null; Nap 400
    Press 'Suggest a passphrase' | Out-Null; Nap 500; Shot "words-$n-change-master"; [W]::Key($ESC, $false); Nap 400
    Quit; Launch "words $n again"; Unlock; Full; [W]::Key(0x4E, $true); Nap 600; Shot "words-$n-restarted"
  }
  Stop-Pm
}
Say 'done'
