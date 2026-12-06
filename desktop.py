import os
import sys
import threading
import time
import urllib.request
import logging
from pathlib import Path

import uvicorn
import webview

from instance_lock import acquire_single_instance, AlreadyRunningError
from app import app

logger = logging.getLogger("servicewatch.desktop")
_instance_guard = None
try:
    _instance_guard = acquire_single_instance(os.path.dirname(os.path.abspath(__file__)))
except AlreadyRunningError as exc:
    raise SystemExit("ServiceWatch уже запущен. Закройте существующее окно перед повторным запуском.") from exc

if sys.platform == "win32":
    try:
        import ctypes
        from ctypes import wintypes
        shell32 = ctypes.windll.shell32
        shell32.SetCurrentProcessExplicitAppUserModelID.argtypes = [wintypes.LPCWSTR]
        shell32.SetCurrentProcessExplicitAppUserModelID.restype = ctypes.c_long
        shell32.SetCurrentProcessExplicitAppUserModelID("ServiceWatch.Desktop")
    except Exception as exc:
        logger.warning("Windows application identity could not be set (%s)", type(exc).__name__)

HOST = "127.0.0.1"
# Bind the socket before starting Uvicorn so another process cannot win the port race.
import socket
listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
listener.bind((HOST, 0))
listener.listen(128)
PORT = listener.getsockname()[1]
server = uvicorn.Server(
    uvicorn.Config(app, host=HOST, port=PORT, log_level="warning")
)

def run_server():
    server.run(sockets=[listener])

thread = threading.Thread(target=run_server, daemon=True)
thread.start()

url = f"http://{HOST}:{PORT}"
for _ in range(100):
    if not thread.is_alive():
        raise RuntimeError("The local ServiceWatch server stopped unexpectedly.")
    try:
        with urllib.request.urlopen(url, timeout=1) as response:
            if response.status == 200:
                break
    except Exception:
        time.sleep(0.2)
else:
    server.should_exit = True
    raise RuntimeError("ServiceWatch did not become ready in time.")

# Give Windows a stable application identity so the taskbar groups the app
# under ServiceWatch rather than the generic Python process.
_icon_handle = None

def apply_windows_taskbar_icon(*_args):
    global _icon_handle
    if sys.platform != "win32":
        return
    try:
        import ctypes
        from ctypes import wintypes

        shell32 = ctypes.windll.shell32
        shell32.SetCurrentProcessExplicitAppUserModelID.argtypes = [wintypes.LPCWSTR]
        shell32.SetCurrentProcessExplicitAppUserModelID.restype = ctypes.c_long
        shell32.SetCurrentProcessExplicitAppUserModelID("ServiceWatch.Desktop")
        icon_file = Path(__file__).with_name("servicewatch.ico")
        if not icon_file.exists():
            return

        user32 = ctypes.windll.user32
        IMAGE_ICON = 1
        LR_LOADFROMFILE = 0x0010
        WM_SETICON = 0x0080
        ICON_SMALL = 0
        ICON_BIG = 1

        user32.LoadImageW.argtypes = [wintypes.HANDLE, wintypes.LPCWSTR, wintypes.UINT,
                                      ctypes.c_int, ctypes.c_int, wintypes.UINT]
        user32.LoadImageW.restype = wintypes.HANDLE
        user32.FindWindowW.argtypes = [wintypes.LPCWSTR, wintypes.LPCWSTR]
        user32.FindWindowW.restype = wintypes.HWND
        user32.SendMessageW.argtypes = [wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM]
        user32.SendMessageW.restype = ctypes.c_ssize_t
        _icon_handle = user32.LoadImageW(
            None, str(icon_file), IMAGE_ICON, 0, 0, LR_LOADFROMFILE
        )
        if not _icon_handle:
            return

        hwnd = user32.FindWindowW(None, "ServiceWatch")
        if hwnd:
            user32.SendMessageW(hwnd, WM_SETICON, ICON_SMALL, _icon_handle)
            user32.SendMessageW(hwnd, WM_SETICON, ICON_BIG, _icon_handle)
    except Exception as exc:
        # The app should still start, but retain a diagnostic in servicewatch.log.
        logger.warning("Windows taskbar icon could not be applied (%s)", type(exc).__name__)


window = webview.create_window(
    "ServiceWatch",
    url,
    width=1200,
    height=800,
    min_size=(850, 600),
    background_color="#191919",
)

def stop_server():
    server.should_exit = True
    try:
        listener.close()
    except OSError:
        pass

window.events.loaded += apply_windows_taskbar_icon
window.events.closed += stop_server
webview.start()
server.should_exit = True
