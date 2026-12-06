"""Per-user desktop process lock for ServiceWatch."""

import os
import sys


class AlreadyRunningError(RuntimeError):
    pass


class InstanceGuard:
    def __init__(self, *, mutex_handle=None, lock_file=None):
        self._mutex_handle = mutex_handle
        self._lock_file = lock_file

    def release(self):
        if self._mutex_handle:
            import ctypes
            from ctypes import wintypes
            kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
            kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
            kernel32.CloseHandle(self._mutex_handle)
            self._mutex_handle = None
        if self._lock_file:
            self._lock_file.close()
            self._lock_file = None


def acquire_single_instance(directory, app_name="ServiceWatch"):
    """Acquire an OS-level lock; the handle must be retained for app lifetime."""
    if sys.platform == "win32":
        import ctypes
        from ctypes import wintypes

        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel32.CreateMutexW.argtypes = [wintypes.LPVOID, wintypes.BOOL, wintypes.LPCWSTR]
        kernel32.CreateMutexW.restype = wintypes.HANDLE
        mutex_name = f"Local\\{app_name}.Desktop.Singleton"
        ctypes.set_last_error(0)
        handle = kernel32.CreateMutexW(None, False, mutex_name)
        if not handle:
            raise ctypes.WinError(ctypes.get_last_error())
        if ctypes.get_last_error() == 183:  # ERROR_ALREADY_EXISTS
            kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
            kernel32.CloseHandle(handle)
            raise AlreadyRunningError(f"{app_name} уже запущен")
        return InstanceGuard(mutex_handle=handle)

    # POSIX fallback also protects non-Windows desktop runs used in diagnostics.
    import fcntl
    os.makedirs(directory, exist_ok=True)
    lock_path = os.path.join(directory, f".{app_name.lower()}.lock")
    lock_file = open(lock_path, "a+")
    try:
        fcntl.flock(lock_file.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError as exc:
        lock_file.close()
        raise AlreadyRunningError(f"{app_name} уже запущен") from exc
    return InstanceGuard(lock_file=lock_file)
