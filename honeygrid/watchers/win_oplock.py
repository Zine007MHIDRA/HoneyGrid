"""
Windows-only: detects any process opening a file, without admin rights.

Directory change notifications never report reads, and Explorer or PowerShell copies don't update the
last-access time either. A batch oplock does cover them: while we hold one, Windows tells us before
anyone else's open of the file completes. We release it at once, so the other process isn't held up.
"""
import ctypes
import threading
from ctypes import wintypes
from typing import Callable

GENERIC_READ = 0x80000000
SHARE_ALL = 0x1 | 0x2 | 0x4  # read, write, delete: never lock the file against its visitors
OPEN_EXISTING = 3
FILE_FLAG_OVERLAPPED = 0x40000000
FSCTL_REQUEST_BATCH_OPLOCK = 0x00090008
ERROR_IO_PENDING = 997
WAIT_OBJECT_0 = 0
INVALID_HANDLE = ctypes.c_void_p(-1).value


class _Overlapped(ctypes.Structure):
    _fields_ = [("Internal", ctypes.c_void_p), ("InternalHigh", ctypes.c_void_p),
                ("Offset", wintypes.DWORD), ("OffsetHigh", wintypes.DWORD), ("hEvent", wintypes.HANDLE)]


_k32 = ctypes.WinDLL("kernel32", use_last_error=True)
_k32.CreateFileW.restype = wintypes.HANDLE
_k32.CreateFileW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, ctypes.c_void_p,
                             wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE]
_k32.CreateEventW.restype = wintypes.HANDLE
_k32.CreateEventW.argtypes = [ctypes.c_void_p, wintypes.BOOL, wintypes.BOOL, wintypes.LPCWSTR]
_k32.DeviceIoControl.argtypes = [wintypes.HANDLE, wintypes.DWORD, ctypes.c_void_p, wintypes.DWORD, ctypes.c_void_p,
                                 wintypes.DWORD, ctypes.c_void_p, ctypes.c_void_p]
_k32.WaitForSingleObject.argtypes = [wintypes.HANDLE, wintypes.DWORD]
_k32.WaitForSingleObject.restype = wintypes.DWORD
_k32.CloseHandle.argtypes = [wintypes.HANDLE]


def _wait_for_open(path: str, stop: threading.Event, armed: threading.Event) -> bool:
    """Blocks until another process opens the file. False if the watch couldn't be set or was stopped."""
    handle = _k32.CreateFileW(path, GENERIC_READ, SHARE_ALL, None, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, None)
    if handle == INVALID_HANDLE:
        return False
    event = _k32.CreateEventW(None, True, False, None)
    overlapped = _Overlapped(hEvent=event)
    pending = False
    try:
        ok = _k32.DeviceIoControl(handle, FSCTL_REQUEST_BATCH_OPLOCK, None, 0, None, 0, None, ctypes.byref(overlapped))
        if ok or ctypes.get_last_error() != ERROR_IO_PENDING:
            return False  # someone already has it open, or the filesystem has no oplocks
        pending = True
        armed.set()
        while not stop.is_set():
            if _k32.WaitForSingleObject(event, 500) == WAIT_OBJECT_0:
                return True
        return False
    finally:
        _k32.CloseHandle(handle)  # releases the oplock, letting the other process continue
        if pending:
            # The kernel writes to `overlapped` until the request completes; don't free it before then
            _k32.WaitForSingleObject(event, 5000)
        _k32.CloseHandle(event)


def watch_opens(path: str, on_open: Callable[[], None], stop: threading.Event, armed: threading.Event):
    """Calls on_open each time the file is opened, re-arming afterwards, until stop is set."""
    while not stop.is_set():
        if _wait_for_open(path, stop, armed):
            on_open()
        stop.wait(0.25)  # the visitor may still hold the file, or it may be missing for now
