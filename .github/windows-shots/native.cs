using System;
using System.Collections.Generic;
using System.Drawing;
using System.Drawing.Imaging;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;

public static class W {
  [StructLayout(LayoutKind.Sequential)] public struct RECT { public int L, T, R, B;
    public override string ToString() { return "[" + L + "," + T + " - " + R + "," + B + " = " + (R-L) + "x" + (B-T) + "]"; } }
  [StructLayout(LayoutKind.Sequential)] struct MONITORINFO { public int cb; public RECT mon, work; public uint flags; }
  [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)] public struct DEVMODE {
    [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 32)] public string name;
    public short spec, drv, size, extra; public int fields, x, y, orient, fixedOut;
    public short color, duplex, yres, tt, collate;
    [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 32)] public string form;
    public short logpix; public int bpp, w, h, flags, freq, a, b, c, d, e, f, g, i; }
  delegate bool EnumProc(IntPtr h, IntPtr l);
  [DllImport("user32.dll")] static extern bool EnumWindows(EnumProc p, IntPtr l);
  [DllImport("user32.dll")] static extern uint GetWindowThreadProcessId(IntPtr h, out uint pid);
  [DllImport("user32.dll", CharSet = CharSet.Unicode)] static extern int GetWindowText(IntPtr h, StringBuilder s, int n);
  [DllImport("user32.dll", CharSet = CharSet.Unicode)] static extern int GetClassName(IntPtr h, StringBuilder s, int n);
  [DllImport("user32.dll")] public static extern bool IsWindowVisible(IntPtr h);
  [DllImport("user32.dll")] static extern bool GetWindowRect(IntPtr h, out RECT r);
  [DllImport("user32.dll")] static extern bool GetClientRect(IntPtr h, out RECT r);
  [DllImport("user32.dll")] public static extern bool IsIconic(IntPtr h);
  [DllImport("user32.dll", CharSet = CharSet.Unicode)] static extern IntPtr FindWindow(string c, string t);
  public static bool Overflow() { var h = FindWindow("TopLevelWindowForOverflowXamlIsland", null); return h != IntPtr.Zero && IsWindowVisible(h); }
  [DllImport("user32.dll")] public static extern IntPtr GetForegroundWindow();
  [DllImport("user32.dll")] public static extern bool SetForegroundWindow(IntPtr h);
  [DllImport("user32.dll")] public static extern bool ShowWindow(IntPtr h, int how);
  [DllImport("user32.dll")] public static extern bool PostMessage(IntPtr h, uint m, IntPtr w, IntPtr l);
  [DllImport("user32.dll")] static extern int GetWindowLong(IntPtr h, int i);
  [DllImport("user32.dll")] static extern uint GetDpiForWindow(IntPtr h);
  [DllImport("user32.dll")] static extern uint GetDpiForSystem();
  [DllImport("user32.dll")] static extern IntPtr MonitorFromWindow(IntPtr h, uint f);
  [DllImport("user32.dll")] static extern bool GetMonitorInfo(IntPtr m, ref MONITORINFO i);
  [DllImport("shcore.dll")] static extern int GetDpiForMonitor(IntPtr m, int t, out uint x, out uint y);
  [DllImport("user32.dll")] static extern IntPtr SetThreadDpiAwarenessContext(IntPtr c);
  [DllImport("user32.dll")] static extern bool SetCursorPos(int x, int y);
  [DllImport("user32.dll")] static extern void mouse_event(uint f, int x, int y, int d, UIntPtr e);
  [DllImport("user32.dll")] static extern void keybd_event(byte vk, byte sc, uint f, UIntPtr e);
  [DllImport("user32.dll")] static extern uint MapVirtualKey(uint c, uint t);
  [DllImport("user32.dll")] static extern bool SystemParametersInfo(uint a, int p, IntPtr v, uint f);
  [DllImport("user32.dll", CharSet = CharSet.Unicode)] static extern IntPtr SendMessageTimeout(IntPtr h, uint m, IntPtr w, string l, uint f, uint t, out IntPtr r);
  [DllImport("user32.dll", CharSet = CharSet.Unicode)] static extern bool EnumDisplaySettings(string d, int n, ref DEVMODE m);
  [DllImport("user32.dll", CharSet = CharSet.Unicode)] static extern int ChangeDisplaySettings(ref DEVMODE m, int f);
  [DllImport("dwmapi.dll")] static extern int DwmGetWindowAttribute(IntPtr h, int a, out RECT r, int n);
  [DllImport("dwmapi.dll")] static extern int DwmGetWindowAttribute(IntPtr h, int a, out int r, int n);

  public static void Aware() { SetThreadDpiAwarenessContext(new IntPtr(-4)); }
  static string Text(IntPtr h) { var s = new StringBuilder(300); GetWindowText(h, s, 300); return s.ToString(); }
  static string Class(IntPtr h) { var s = new StringBuilder(300); GetClassName(h, s, 300); return s.ToString(); }

  public static IntPtr Find(int pid, string title) {
    IntPtr found = IntPtr.Zero;
    EnumWindows((h, l) => { uint p; GetWindowThreadProcessId(h, out p);
      if (p == pid && Text(h) == title && Class(h) != "tray_icon_app") { found = h; return false; } return true; }, IntPtr.Zero);
    return found;
  }
  public static string[] Windows() {
    var all = new List<string>();
    EnumWindows((h, l) => { if (IsWindowVisible(h)) { uint p; GetWindowThreadProcessId(h, out p);
      RECT r; GetWindowRect(h, out r); all.Add(p + " " + Class(h) + " '" + Text(h) + "' " + r); } return true; }, IntPtr.Zero);
    return all.ToArray();
  }
  public static RECT Frame(IntPtr h) { Aware(); RECT r; if (DwmGetWindowAttribute(h, 9, out r, 16) != 0) GetWindowRect(h, out r); return r; }
  public static RECT Work(IntPtr h) { Aware(); var i = new MONITORINFO(); i.cb = Marshal.SizeOf(i); GetMonitorInfo(MonitorFromWindow(h, 1), ref i); return i.work; }
  public static RECT Screen(IntPtr h) { Aware(); var i = new MONITORINFO(); i.cb = Marshal.SizeOf(i); GetMonitorInfo(MonitorFromWindow(h, 1), ref i); return i.mon; }
  public static string About(IntPtr h) { Aware();
    RECT o, c; GetWindowRect(h, out o); GetClientRect(h, out c); int dark = -1; DwmGetWindowAttribute(h, 20, out dark, 4);
    return "visible=" + IsWindowVisible(h) + " front=" + (GetForegroundWindow() == h) + " dpi=" + GetDpiForWindow(h) + " frame=" + Frame(h) + " outer=" + o
      + " client=" + c.R + "x" + c.B + " work=" + Work(h) + " topmost=" + ((GetWindowLong(h, -20) & 8) != 0) + " darktitle=" + dark; }
  public static uint Dpi() { Aware(); uint x, y; GetDpiForMonitor(MonitorFromWindow(IntPtr.Zero, 1), 0, out x, out y); return x; }

  public static void Move(int x, int y) { Aware(); SetCursorPos(x - 2, y); Thread.Sleep(40); SetCursorPos(x, y); mouse_event(1, 1, 0, 0, UIntPtr.Zero); Thread.Sleep(40); SetCursorPos(x, y); Thread.Sleep(80); }
  public static void Click(int x, int y) { Move(x, y); mouse_event(2, 0, 0, 0, UIntPtr.Zero); Thread.Sleep(60); mouse_event(4, 0, 0, 0, UIntPtr.Zero); Thread.Sleep(150); }
  public static void RightClick(int x, int y) { Move(x, y); mouse_event(8, 0, 0, 0, UIntPtr.Zero); Thread.Sleep(60); mouse_event(16, 0, 0, 0, UIntPtr.Zero); Thread.Sleep(150); }
  public static void Drag(int x, int y, int tx, int ty) { Move(x, y); Thread.Sleep(200); mouse_event(2, 0, 0, 0, UIntPtr.Zero); Thread.Sleep(150);
    for (int i = 1; i <= 20; i++) { SetCursorPos(x + (tx - x) * i / 20, y + (ty - y) * i / 20); Thread.Sleep(30); }
    Thread.Sleep(150); mouse_event(4, 0, 0, 0, UIntPtr.Zero); Thread.Sleep(200); }
  static void K(byte vk, bool up) { bool ext = vk >= 0x21 && vk <= 0x2E; keybd_event(vk, (byte)MapVirtualKey(vk, 0), (up ? 2u : 0u) | (ext ? 1u : 0u), UIntPtr.Zero); Thread.Sleep(25); }
  public static void Key(int vk, bool ctrl) { if (ctrl) K(0x11, false); K((byte)vk, false); K((byte)vk, true); if (ctrl) K(0x11, true); Thread.Sleep(120); }
  public static void Type(string s) { foreach (char c in s.ToUpperInvariant()) { byte ch = c == '-' ? (byte)0xBD : (byte)c; K(ch, false); K(ch, true); } }

  public static string Shot(string path, int l, int t, int r, int b) { Aware();
    RECT m = Screen(IntPtr.Zero); l = Math.Max(l, m.L); t = Math.Max(t, m.T); r = Math.Min(r, m.R); b = Math.Min(b, m.B);
    using (var bmp = new Bitmap(r - l, b - t, PixelFormat.Format24bppRgb)) { using (var g = Graphics.FromImage(bmp)) g.CopyFromScreen(l, t, 0, 0, bmp.Size);
      bmp.Save(path, ImageFormat.Png); } return (r - l) + "x" + (b - t); }

  public static bool Scale(int step) { return SystemParametersInfo(0x9F, step, IntPtr.Zero, 1); }
  public static void Broadcast(string what) { IntPtr r; SendMessageTimeout(new IntPtr(0xFFFF), 0x1A, IntPtr.Zero, what, 2, 2000, out r); }
  public static string Modes() { var all = new SortedSet<string>(); var m = new DEVMODE(); m.size = (short)Marshal.SizeOf(m);
    for (int n = 0; EnumDisplaySettings(null, n, ref m); n++) all.Add(m.w + "x" + m.h); return string.Join(" ", all); }
  public static int Resolution(int w, int h) { var m = new DEVMODE(); m.size = (short)Marshal.SizeOf(m); EnumDisplaySettings(null, -1, ref m);
    m.w = w; m.h = h; m.fields = 0x180000; return ChangeDisplaySettings(ref m, 0); }
}
