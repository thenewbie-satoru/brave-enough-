#!/usr/bin/env python3
"""
Brave Dual Ops — Launcher + Kill Switch. Windows only. Stdlib only.
Double-click. No args. No pip install.

Triggers (all target ONLY the secret Brave from ~/BraveDualProfile/brave_dual.pid):
  - SLAM cursor top-left (<=8px, >=1800px/s over 200ms)
        -> mute secret Brave audio + SW_HIDE window (off taskbar too)
  - Home x5 in 2s     -> unmute + restore + focus the window
  - Mute key x5 in 2s -> FINISHING KILL: WM_CLOSE the window (process ends)

Slow drag into the corner is IGNORED. Normal Brave is NEVER touched.

NOTE: the mute key is an OS-level toggle. Pressing it 5x flips the
      system mute state 5x before the kill fires. That is the OS, not us.

Logs to console AND ~/BraveDualProfile/killswitch.log.
Ctrl+C or close console to disarm.
"""

import os
import sys
import time
import math
import shutil
import subprocess
import ctypes
from collections import deque
from ctypes import (
    wintypes, POINTER, byref, cast, c_void_p, c_long, c_int,
    Structure, WINFUNCTYPE, c_size_t, c_uint32, c_uint16, c_ubyte, c_ulong,
)
from datetime import datetime
from pathlib import Path

if sys.platform != "win32":
    print("Windows only.")
    sys.exit(1)

user32   = ctypes.windll.user32
kernel32 = ctypes.windll.kernel32
ole32    = ctypes.windll.ole32

# ---------- CONFIG ----------
PROFILE_DIR   = Path.home() / "BraveDualProfile"
PID_FILE      = PROFILE_DIR / "brave_dual.pid"
LOG_FILE      = PROFILE_DIR / "killswitch.log"
START_URL     = ""

CORNER_PX       = 8
POLL_HZ         = 100
STARTUP_GRACE   = 2.0

# Home x5 -> restore
HOME_COUNT      = 5
HOME_WINDOW_SEC = 2.0

# Mute x5 -> FINISHING KILL
MUTE_COUNT      = 5
MUTE_WINDOW_SEC = 2.0

# Slam gate
SLAM_WINDOW_SEC   = 0.20
SLAM_MIN_SPEED    = 1800.0
SLAM_MIN_DISTANCE = 250.0

# VK codes
VK_HOME             = 0x24
VK_MENU             = 0x12   # Alt
VK_F4               = 0x73
VK_VOLUME_MUTE      = 0xAD
KEYEVENTF_KEYUP     = 0x0002

# Window messages / commands
WM_CLOSE    = 0x0010
SW_HIDE     = 0
SW_SHOW     = 5
SW_RESTORE  = 9

TH32CS_SNAPPROCESS = 0x00000002
# ----------------------------


def log(msg: str):
    line = f"[{datetime.now().isoformat(timespec='seconds')}] {msg}"
    print(line, flush=True)
    try:
        LOG_FILE.parent.mkdir(parents=True, exist_ok=True)
        with LOG_FILE.open("a", encoding="utf-8") as f:
            f.write(line + "\n")
    except Exception:
        pass


# ============================================================
#  COM plumbing
# ============================================================

HRESULT = c_long


class GUID(Structure):
    _fields_ = [
        ("Data1", c_uint32),
        ("Data2", c_uint16),
        ("Data3", c_uint16),
        ("Data4", c_ubyte * 8),
    ]

    def __init__(self, s: str = None):
        super().__init__()
        if s:
            s = s.strip("{}").replace("-", "")
            self.Data1 = int(s[0:8], 16)
            self.Data2 = int(s[8:12], 16)
            self.Data3 = int(s[12:16], 16)
            for i, b in enumerate(bytes.fromhex(s[16:32])):
                self.Data4[i] = b


def _vtbl(iface_ptr, index):
    vtbl = cast(iface_ptr, POINTER(POINTER(c_void_p)))[0]
    return vtbl[index]


def _call(iface_ptr, index, restype, *argtypes):
    proto = WINFUNCTYPE(restype, c_void_p, *argtypes)
    return proto(_vtbl(iface_ptr, index))


def com_release(ptr):
    if ptr:
        try:
            _call(ptr, 2, c_ulong)(ptr)
        except Exception:
            pass


def com_qi(ptr, iid_str):
    iid = GUID(iid_str)
    out = c_void_p()
    hr = _call(ptr, 0, HRESULT, POINTER(GUID), POINTER(c_void_p))(ptr, byref(iid), byref(out))
    return None if hr < 0 else out


def com_create(clsid_str, iid_str):
    clsid = GUID(clsid_str)
    iid = GUID(iid_str)
    out = c_void_p()
    hr = ole32.CoCreateInstance(byref(clsid), None, 0x17, byref(iid), byref(out))
    return None if hr < 0 else out


# ============================================================
#  Process tree
# ============================================================

class PROCESSENTRY32W(Structure):
    _fields_ = [
        ("dwSize", wintypes.DWORD),
        ("cntUsage", wintypes.DWORD),
        ("th32ProcessID", wintypes.DWORD),
        ("th32DefaultHeapID", c_size_t),
        ("th32ModuleID", wintypes.DWORD),
        ("cntThreads", wintypes.DWORD),
        ("th32ParentProcessID", wintypes.DWORD),
        ("pcPriClassBase", c_long),
        ("dwFlags", wintypes.DWORD),
        ("szExeFile", wintypes.WCHAR * 260),
    ]


def process_tree(root_pid: int):
    if not root_pid:
        return set()
    snap = kernel32.CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)
    if snap in (0, -1):
        return {root_pid}
    children = {}
    entry = PROCESSENTRY32W()
    entry.dwSize = ctypes.sizeof(PROCESSENTRY32W)
    ok = kernel32.Process32FirstW(snap, byref(entry))
    while ok:
        children.setdefault(entry.th32ParentProcessID, []).append(entry.th32ProcessID)
        ok = kernel32.Process32NextW(snap, byref(entry))
    kernel32.CloseHandle(snap)
    result = {root_pid}
    queue = [root_pid]
    while queue:
        pid = queue.pop()
        for child in children.get(pid, []):
            if child not in result:
                result.add(child)
                queue.append(child)
    return result


# ============================================================
#  Per-process audio mute
# ============================================================

CLSID_MMDeviceEnumerator  = "{BCDE0395-E52F-467C-8E3D-C4579291692E}"
IID_IMMDeviceEnumerator   = "{A95664D2-9614-4F35-A746-DE8DB63617E6}"
IID_IAudioSessionControl2 = "{BFB7FF88-7239-4FC9-8FA2-07C950BE9C6D}"
IID_ISimpleAudioVolume    = "{87CE5498-68D6-44E5-9215-6DA47EF883D8}"


def audio_set_mute_for_pids(target_pids: set, mute: bool) -> int:
    if not target_pids:
        return 0
    enum_ptr = com_create(CLSID_MMDeviceEnumerator, IID_IMMDeviceEnumerator)
    if not enum_ptr:
        log("  [audio] CoCreateInstance IMMDeviceEnumerator failed")
        return 0
    device_ptr = c_void_p()
    hr = _call(enum_ptr, 4, HRESULT, c_int, c_int, POINTER(c_void_p))(
        enum_ptr, 0, 1, byref(device_ptr)
    )
    if hr < 0 or not device_ptr:
        log("  [audio] GetDefaultAudioEndpoint failed")
        com_release(enum_ptr); return 0
    iid_sm2 = GUID("{77AA99A0-1BD6-484F-8BC7-2C654C9A9B6F}")
    sm2_ptr = c_void_p()
    hr = _call(device_ptr, 3, HRESULT, POINTER(GUID), wintypes.DWORD, c_void_p, POINTER(c_void_p))(
        device_ptr, byref(iid_sm2), 0x17, None, byref(sm2_ptr)
    )
    if hr < 0 or not sm2_ptr:
        log("  [audio] Activate IAudioSessionManager2 failed")
        com_release(device_ptr); com_release(enum_ptr); return 0
    sess_enum_ptr = c_void_p()
    hr = _call(sm2_ptr, 5, HRESULT, POINTER(c_void_p))(sm2_ptr, byref(sess_enum_ptr))
    if hr < 0 or not sess_enum_ptr:
        log("  [audio] GetSessionEnumerator failed")
        com_release(sm2_ptr); com_release(device_ptr); com_release(enum_ptr); return 0
    count = c_int()
    _call(sess_enum_ptr, 3, HRESULT, POINTER(c_int))(sess_enum_ptr, byref(count))
    muted = 0
    for i in range(count.value):
        sess_ptr = c_void_p()
        hr = _call(sess_enum_ptr, 4, HRESULT, c_int, POINTER(c_void_p))(sess_enum_ptr, i, byref(sess_ptr))
        if hr < 0 or not sess_ptr:
            continue
        try:
            ctrl2 = com_qi(sess_ptr, IID_IAudioSessionControl2)
            if not ctrl2:
                continue
            try:
                pid = wintypes.DWORD()
                hr = _call(ctrl2, 14, HRESULT, POINTER(wintypes.DWORD))(ctrl2, byref(pid))
                if hr < 0 or pid.value not in target_pids:
                    continue
                sav = com_qi(sess_ptr, IID_ISimpleAudioVolume)
                if sav:
                    try:
                        hr = _call(sav, 5, HRESULT, wintypes.BOOL, c_void_p)(
                            sav, wintypes.BOOL(1 if mute else 0), None
                        )
                        if hr == 0:
                            muted += 1
                    finally:
                        com_release(sav)
            finally:
                com_release(ctrl2)
        finally:
            com_release(sess_ptr)
    com_release(sess_enum_ptr); com_release(sm2_ptr)
    com_release(device_ptr); com_release(enum_ptr)
    return muted


def mute_secret_brave(root_pid: int, mute: bool) -> int:
    tree = process_tree(root_pid)
    n = audio_set_mute_for_pids(tree, mute)
    action = "MUTED" if mute else "UNMUTED"
    log(f"  [audio] {action} {n} session(s) across {len(tree)} PID(s)")
    return n


# ============================================================
#  Window / launcher helpers
# ============================================================

def find_brave() -> str:
    log("Searching for Brave executable...")
    for name in ("brave-browser", "brave", "Brave Browser"):
        found = shutil.which(name)
        if found:
            log(f"  PATH hit: {found}")
            return found
    candidates = []
    for env in ("ProgramFiles", "ProgramFiles(x86)", "LOCALAPPDATA"):
        root = os.environ.get(env)
        if root:
            candidates.append(Path(root) / "BraveSoftware" / "Brave-Browser" / "Application" / "brave.exe")
    for p in candidates:
        log(f"  checking: {p}")
        if p.exists():
            log(f"  FOUND: {p}")
            return str(p)
    log("  NOT FOUND anywhere.")
    return ""


def is_brave_top_window(hwnd, require_visible: bool = True) -> bool:
    if not hwnd:
        return False
    if require_visible and not user32.IsWindowVisible(hwnd):
        return False
    buf = ctypes.create_unicode_buffer(256)
    user32.GetClassNameW(hwnd, buf, 256)
    return buf.value.startswith("Chrome_WidgetWin")


def find_brave_by_pid(pid: int, require_visible: bool = True) -> int:
    found = []
    ENUMPROC = WINFUNCTYPE(wintypes.BOOL, wintypes.HWND, wintypes.LPARAM)

    def cb(hwnd, _):
        if not is_brave_top_window(hwnd, require_visible=require_visible):
            return True
        pid_out = wintypes.DWORD()
        user32.GetWindowThreadProcessId(hwnd, ctypes.byref(pid_out))
        if pid_out.value == pid:
            found.append(hwnd)
        return True

    user32.EnumWindows(ENUMPROC(cb), 0)
    return found[0] if found else 0


def force_foreground(hwnd) -> bool:
    fg = user32.GetForegroundWindow()
    if fg == hwnd:
        return True
    try:
        cur_tid = kernel32.GetCurrentThreadId()
        fg_tid = user32.GetWindowThreadProcessId(fg, None) if fg else 0
        target_tid = user32.GetWindowThreadProcessId(hwnd, None)
        attached = []
        try:
            if fg_tid and user32.AttachThreadInput(cur_tid, fg_tid, True):
                attached.append(fg_tid)
            if target_tid and target_tid not in attached:
                if user32.AttachThreadInput(cur_tid, target_tid, True):
                    attached.append(target_tid)
            if user32.IsIconic(hwnd):
                user32.ShowWindow(hwnd, SW_RESTORE)
            user32.SetForegroundWindow(hwnd)
            user32.BringWindowToTop(hwnd)
        finally:
            for tid in attached:
                user32.AttachThreadInput(cur_tid, tid, False)
    except Exception as e:
        log(f"  [focus] error: {e}")
    return user32.GetForegroundWindow() == hwnd


def close_window(hwnd) -> bool:
    """FINISHING KILL — close the entire Brave window (WM_CLOSE, Alt+F4 fallback)."""
    if not hwnd or not user32.IsWindow(hwnd):
        log("  [close] invalid hwnd")
        return False
    try:
        # Method 1: WM_CLOSE — graceful, works on hidden windows, no focus needed
        user32.PostMessageW(hwnd, WM_CLOSE, 0, 0)
        time.sleep(0.35)
        if not user32.IsWindow(hwnd):
            return True

        # Method 2: Alt+F4 fallback (requires focus)
        log("  [close] WM_CLOSE didn't kill it — trying Alt+F4")
        if not user32.IsWindowVisible(hwnd) or user32.IsIconic(hwnd):
            user32.ShowWindow(hwnd, SW_RESTORE)
        time.sleep(0.03)
        force_foreground(hwnd)
        time.sleep(0.05)

        user32.keybd_event(VK_MENU, 0, 0, 0)
        time.sleep(0.01)
        user32.keybd_event(VK_F4, 0, 0, 0)
        time.sleep(0.01)
        user32.keybd_event(VK_F4, 0, KEYEVENTF_KEYUP, 0)
        time.sleep(0.01)
        user32.keybd_event(VK_MENU, 0, KEYEVENTF_KEYUP, 0)

        time.sleep(0.25)
        return not user32.IsWindow(hwnd)
    except Exception as e:
        log(f"  [close] error: {e}")
        return False


def launch_brave(brave_path: str) -> int:
    PROFILE_DIR.mkdir(parents=True, exist_ok=True)
    cmd = [
        brave_path,
        f"--user-data-dir={PROFILE_DIR}",
        "--no-first-run",
        "--no-default-browser-check",
        "--new-window",
    ]
    if START_URL:
        cmd.append(START_URL)
    log(f"Launching: {' '.join(cmd)}")
    try:
        proc = subprocess.Popen(
            cmd, close_fds=True,
            creationflags=subprocess.CREATE_NEW_PROCESS_GROUP,
        )
    except Exception as e:
        log(f"LAUNCH FAILED: {e}")
        return 0
    log(f"Spawned PID {proc.pid}")
    try:
        PID_FILE.write_text(str(proc.pid), encoding="utf-8")
    except Exception as e:
        log(f"PID file write failed: {e}")
    return proc.pid


def wait_for_window(pid: int, timeout: float = 30.0) -> int:
    log(f"Waiting for Brave window (PID {pid}, {timeout}s max)...")
    start = time.time()
    last_note = 0
    while time.time() - start < timeout:
        hwnd = find_brave_by_pid(pid)
        if hwnd:
            log(f"Window acquired: hwnd={hwnd} after {time.time()-start:.1f}s")
            return hwnd
        if time.time() - last_note > 5:
            log("  ...still waiting")
            last_note = time.time()
        time.sleep(0.25)
    log("TIMEOUT waiting for window.")
    return 0


# ============================================================
#  Generic key-counter (edge-triggered N presses within window)
# ============================================================

class KeyCounter:
    def __init__(self, vk: int, count: int, window: float):
        self.vk = vk
        self.count = count
        self.window = window
        self.prev_down = False
        self.times = []

    def update(self) -> bool:
        down = bool(user32.GetAsyncKeyState(self.vk) & 0x8000)
        now = time.time()
        fired = False
        if down and not self.prev_down:
            self.times.append(now)
            while self.times and now - self.times[0] > self.window:
                self.times.pop(0)
            if len(self.times) >= self.count:
                self.times.clear()
                fired = True
        self.prev_down = down
        return fired


def evaluate_slam(pos_history: deque):
    if len(pos_history) < 3:
        return (False, 0.0, 0.0, 0.0)
    t0, x0, y0 = pos_history[0]
    t1, x1, y1 = pos_history[-1]
    dt = t1 - t0
    if dt <= 0.02:
        return (False, 0.0, 0.0, dt * 1000.0)
    dist = math.hypot(x1 - x0, y1 - y0)
    speed = dist / dt
    ok = dist >= SLAM_MIN_DISTANCE and speed >= SLAM_MIN_SPEED
    return (ok, speed, dist, dt * 1000.0)


# ============================================================
#  Kill switch main loop
# ============================================================

def arm_killswitch(secret_pid: int, initial_hwnd: int):
    log("=== Kill switch ARMED — TARGET LOCKED TO SECRET BRAVE ===")
    log(f"  Secret PID  : {secret_pid}")
    log(f"  Initial hwnd: {initial_hwnd}")
    log(f"  Slam gate   : top-left {CORNER_PX}px, >= {SLAM_MIN_SPEED:.0f}px/s "
        f"& >= {SLAM_MIN_DISTANCE:.0f}px over {SLAM_WINDOW_SEC*1000:.0f}ms -> MUTE+HIDE")
    log(f"  Restore     : Home x{HOME_COUNT} in {HOME_WINDOW_SEC}s -> UNMUTE+SHOW")
    log(f"  FINISHING KILL: Mute x{MUTE_COUNT} in {MUTE_WINDOW_SEC}s -> CLOSE WINDOW")
    log(f"  Normal Brave is NEVER touched.")
    log("  Disarm: Ctrl+C or close console")

    home_counter = KeyCounter(VK_HOME, HOME_COUNT, HOME_WINDOW_SEC)
    mute_counter = KeyCounter(VK_VOLUME_MUTE, MUTE_COUNT, MUTE_WINDOW_SEC)

    target_hwnd = initial_hwnd or find_brave_by_pid(secret_pid)
    hidden_by_us = False
    was_in_corner = False
    grace_until = time.time() + STARTUP_GRACE
    pos_history = deque(maxlen=64)

    while True:
        # ---------- RESTORE (Home x5) ----------
        if home_counter.update() and hidden_by_us and target_hwnd:
            user32.ShowWindow(target_hwnd, SW_SHOW)
            user32.ShowWindow(target_hwnd, SW_RESTORE)
            user32.SetForegroundWindow(target_hwnd)
            log(f"RESTORE hwnd={target_hwnd}")
            mute_secret_brave(secret_pid, mute=False)
            hidden_by_us = False

        # ---------- FINISHING KILL (Mute x5) ----------
        if mute_counter.update():
            if not (target_hwnd and user32.IsWindow(target_hwnd)):
                target_hwnd = find_brave_by_pid(secret_pid, require_visible=False)
            if target_hwnd:
                log(f"FINISHING KILL -> CLOSE WINDOW hwnd={target_hwnd}")
                ok = close_window(target_hwnd)
                if ok:
                    log("  [close] window closed. Secret instance terminated.")
                    target_hwnd = 0
                    hidden_by_us = False
                else:
                    log("  [close] window survived — check log")
            else:
                log("Mute x5 detected but no secret Brave window")

        # ---------- CURSOR TRACKING ----------
        pt = wintypes.POINT()
        user32.GetCursorPos(ctypes.byref(pt))
        now = time.time()

        pos_history.append((now, pt.x, pt.y))
        while pos_history and now - pos_history[0][0] > SLAM_WINDOW_SEC:
            pos_history.popleft()

        corner = (pt.x < CORNER_PX and pt.y < CORNER_PX)

        # ---------- SLAM -> MUTE + HIDE ----------
        if corner and not was_in_corner and now > grace_until:
            is_slam, speed, dist, win_ms = evaluate_slam(pos_history)
            if is_slam:
                if not (target_hwnd and user32.IsWindow(target_hwnd)):
                    target_hwnd = find_brave_by_pid(secret_pid, require_visible=False)
                if target_hwnd:
                    mute_secret_brave(secret_pid, mute=True)
                    user32.ShowWindow(target_hwnd, SW_HIDE)
                    hidden_by_us = True
                    log(f"SLAM -> MUTE+HIDE hwnd={target_hwnd} "
                        f"(speed={speed:.0f}px/s dist={dist:.0f}px win={win_ms:.0f}ms)")
                else:
                    log("Slam detected but secret Brave window not found")
            else:
                log(f"Corner entry IGNORED — too slow "
                    f"(speed={speed:.0f}px/s dist={dist:.0f}px win={win_ms:.0f}ms)")

        was_in_corner = corner
        time.sleep(1.0 / POLL_HZ)


# ============================================================
#  Entry
# ============================================================

def main() -> int:
    log("========== Brave Dual Ops ==========")

    hr = ole32.CoInitializeEx(None, 0)
    if hr < 0:
        log(f"CoInitializeEx warning hr=0x{hr & 0xFFFFFFFF:08x}")

    brave = find_brave()
    if not brave:
        log("ABORT: Brave not found.")
        input("Press Enter to close...")
        return 1

    secret_pid = 0
    existing_hwnd = 0
    try:
        if PID_FILE.exists():
            old = int(PID_FILE.read_text().strip())
            existing_hwnd = find_brave_by_pid(old, require_visible=False)
            if existing_hwnd:
                secret_pid = old
                log(f"Existing secret Brave detected: PID {secret_pid}, hwnd {existing_hwnd}")
    except Exception:
        pass

    if not secret_pid:
        secret_pid = launch_brave(brave)
        if not secret_pid:
            log("ABORT: launch failed.")
            input("Press Enter to close...")
            return 1
        existing_hwnd = wait_for_window(secret_pid)
        if not existing_hwnd:
            log("WARNING: no window found — arming anyway.")

    try:
        arm_killswitch(secret_pid, existing_hwnd)
    except KeyboardInterrupt:
        log("Disarmed by user.")
    finally:
        ole32.CoUninitialize()
    return 0


if __name__ == "__main__":
    try:
        rc = main()
    except Exception as e:
        log(f"FATAL: {e}")
        import traceback
        traceback.print_exc()
        input("Press Enter to close...")
        rc = 1
    sys.exit(rc)