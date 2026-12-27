param([string]$Out)
$ErrorActionPreference = 'Continue'
Add-Type -AssemblyName System.Windows.Forms, System.Drawing, UIAutomationClient, UIAutomationTypes
Add-Type -Path "$PSScriptRoot\native.cs" -ReferencedAssemblies System.Drawing, System.Core
[W]::Aware()
New-Item -ItemType Directory -Force $Out | Out-Null
$root = (Resolve-Path "$PSScriptRoot\..\..").Path
$pmExe = "$root\target\release\pm.exe"
$UP, $DOWN, $ENTER, $ESC, $TAB = 0x26, 0x28, 0x0D, 0x1B, 0x09
$AE = [Windows.Automation.AutomationElement]
$script:h = [IntPtr]::Zero
$script:proc = $null

function Say($t) { Write-Host "$(Get-Date -Format HH:mm:ss.fff) $t" }
function Nap($ms) { Start-Sleep -Milliseconds $ms }
function Shot($name, $margin = 14) {
  $r = [W]::Frame($script:h)
  $size = [W]::Shot("$Out\$name.png", $r.L - $margin, $r.T - $margin, $r.R + $margin, $r.B + $margin)
  Say "shot $name $size | $([W]::About($script:h))"
}
function ShotScreen($name) { $r = [W]::Screen([IntPtr]::Zero); Say "screen $name $([W]::Shot("$Out\$name.png", $r.L, $r.T, $r.R, $r.B))" }
function ShotCorner($name) { $r = [W]::Screen([IntPtr]::Zero); $k = [W]::Dpi() / 96; Say "corner $name $([W]::Shot("$Out\$name.png", $r.R - 560 * $k, $r.B - 620 * $k, $r.R, $r.B))" }
function Elements($from) { $from.FindAll([Windows.Automation.TreeScope]::Descendants, [Windows.Automation.Condition]::TrueCondition) }
function Dump($from, $label) {
  Say "tree of $label"
  foreach ($e in (Elements $from)) { $c = $e.Current; $b = $c.BoundingRectangle; Write-Host "    $($c.ControlType.ProgrammaticName) '$($c.Name)' $b off=$($c.IsOffscreen)" }
}
function FindIn($from, $like) { foreach ($e in (Elements $from)) { if ($e.Current.Name -like $like -and $e.Current.BoundingRectangle.Width -gt 0) { return $e } } }
function Press($like, [switch]$Hover) {
  $e = FindIn ($AE::FromHandle($script:h)) $like
  if (-not $e) { Say "MISSING '$like'"; return $false }
  $b = $e.Current.BoundingRectangle
  $x = [int]($b.X + $b.Width / 2); $y = [int]($b.Y + $b.Height / 2)
  if ($Hover) { [W]::Move($x, $y) } else { [W]::Click($x, $y) }
  Nap 350; return $true
}
function Clip() { try { [Windows.Forms.Clipboard]::GetText() } catch { "READ FAILED $_" } }
function Theme($light) {
  $k = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Themes\Personalize'
  New-Item $k -Force -ErrorAction SilentlyContinue | Out-Null
  Set-ItemProperty $k AppsUseLightTheme $light -Type DWord; Set-ItemProperty $k SystemUsesLightTheme $light -Type DWord
  [W]::Broadcast('ImmersiveColorSet'); Nap 1200
}
function Launch($note, $file) {
  $script:proc = if ($file) { Start-Process $pmExe -ArgumentList $file -PassThru } else { Start-Process $pmExe -PassThru }
  $clock = [Diagnostics.Stopwatch]::StartNew(); $script:h = [IntPtr]::Zero
  while ($clock.ElapsedMilliseconds -lt 20000) {
    $script:h = [W]::Find($script:proc.Id, 'Password Manager')
    if ($script:h -ne [IntPtr]::Zero -and [W]::IsWindowVisible($script:h)) { break }
    if ($script:proc.HasExited) { Say "EXITED $($script:proc.ExitCode)"; break }
    Nap 30
  }
  Say "launched $note, window after $($clock.ElapsedMilliseconds) ms"
  Nap 1500
}
function Stop-Pm { if ($script:proc -and -not $script:proc.HasExited) { $script:proc.Kill(); $script:proc.WaitForExit() }; Nap 400 }
function Unlock { [W]::Type('correct horse battery staple'); Nap 200; [W]::Key($ENTER, $false); Nap 3500 }
function Step($name, $what) { Say "== $name"; try { & $what } catch { Say "FAILED ${name}: $_ $($_.ScriptStackTrace)" } }
function TaskbarButton($like) {
  foreach ($class in 'Shell_TrayWnd', 'TopLevelWindowForOverflowXamlIsland', 'NotifyIconOverflowWindow') {
    $cond = New-Object Windows.Automation.PropertyCondition($AE::ClassNameProperty, $class)
    $w = $AE::RootElement.FindFirst([Windows.Automation.TreeScope]::Children, $cond)
    if ($w) { $e = FindIn $w $like; if ($e) { return $e } }
  }
}
function ClickTray([switch]$Right, $shot) {
  $icon = TaskbarButton 'Password Manager*'
  if (-not $icon) {
    $more = TaskbarButton '*hidden icons*'
    if ($more) { $b = $more.Current.BoundingRectangle; [W]::Click([int]($b.X + $b.Width / 2), [int]($b.Y + $b.Height / 2)); Nap 1200 }
    $icon = TaskbarButton 'Password Manager*'
  }
  if ($shot) { ShotCorner $shot }
  if (-not $icon) { Say 'NO TRAY ICON'; return $false }
  $b = $icon.Current.BoundingRectangle; Say "tray icon '$($icon.Current.Name)' at $b"
  $x = [int]($b.X + $b.Width / 2); $y = [int]($b.Y + $b.Height / 2)
  if ($Right) { [W]::RightClick($x, $y) } else { [W]::Click($x, $y) }
  Nap 1200; return $true
}
. "$PSScriptRoot\tour.ps1"
