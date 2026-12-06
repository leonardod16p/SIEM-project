import ctypes
from ctypes import wintypes
from dataclasses import dataclass
import socket
import time


PROCESS_CHANNEL = "Processos"
PROCESS_STARTED = 1
PROCESS_EXITED = 2
SNAPSHOT_PROCESSES = 0x00000002
INVALID_HANDLE = ctypes.c_void_p(-1).value
ERROR_NO_MORE_FILES = 18
SAMPLE_INTERVAL = 0.5


class ProcessEntry(ctypes.Structure):
    _fields_ = [
        ("dwSize", wintypes.DWORD),
        ("cntUsage", wintypes.DWORD),
        ("th32ProcessID", wintypes.DWORD),
        ("th32DefaultHeapID", ctypes.c_size_t),
        ("th32ModuleID", wintypes.DWORD),
        ("cntThreads", wintypes.DWORD),
        ("th32ParentProcessID", wintypes.DWORD),
        ("pcPriClassBase", wintypes.LONG),
        ("dwFlags", wintypes.DWORD),
        ("szExeFile", wintypes.WCHAR * 260),
    ]


@dataclass(frozen=True)
class Process:
    pid: int
    parent_pid: int
    name: str


class WindowsProcessSnapshot:
    def __init__(self):
        kernel = ctypes.WinDLL("kernel32", use_last_error=True)
        self.create_snapshot = kernel.CreateToolhelp32Snapshot
        self.create_snapshot.argtypes = [wintypes.DWORD, wintypes.DWORD]
        self.create_snapshot.restype = wintypes.HANDLE
        self.first = kernel.Process32FirstW
        self.next = kernel.Process32NextW
        for function in (self.first, self.next):
            function.argtypes = [wintypes.HANDLE, ctypes.POINTER(ProcessEntry)]
            function.restype = wintypes.BOOL
        self.close = kernel.CloseHandle
        self.close.argtypes = [wintypes.HANDLE]
        self.close.restype = wintypes.BOOL

    def read(self):
        handle = self.create_snapshot(SNAPSHOT_PROCESSES, 0)
        if handle == INVALID_HANDLE:
            raise ctypes.WinError(ctypes.get_last_error())
        try:
            entry = ProcessEntry()
            entry.dwSize = ctypes.sizeof(entry)
            result = {}
            found = self.first(handle, ctypes.byref(entry))
            while found:
                process = Process(entry.th32ProcessID, entry.th32ParentProcessID, entry.szExeFile)
                result[process.pid] = process
                found = self.next(handle, ctypes.byref(entry))
            error = ctypes.get_last_error()
            if error != ERROR_NO_MORE_FILES:
                raise ctypes.WinError(error)
            return result
        finally:
            self.close(handle)


class ProcessMonitor:
    def __init__(self):
        self.snapshot = WindowsProcessSnapshot()
        self.computer = socket.gethostname()
        self.previous = self.snapshot.read()
        self.next_sample = time.monotonic() + SAMPLE_INTERVAL

    def poll(self):
        if time.monotonic() < self.next_sample:
            return []
        current = self.snapshot.read()
        self.next_sample = time.monotonic() + SAMPLE_INTERVAL
        timestamp = time.time_ns() // 1_000
        records = process_changes(self.previous, current, timestamp, self.computer)
        self.previous = current
        return records


def process_changes(previous, current, timestamp_us, computer):
    records = []
    for snapshot, other, code in (
        (previous, current, PROCESS_EXITED), (current, previous, PROCESS_STARTED),
    ):
        for pid, process in snapshot.items():
            if pid == 0 or other.get(pid) == process:
                continue
            parent = snapshot.get(process.parent_pid)
            records.append({
                "timestamp_us": timestamp_us,
                "channel": PROCESS_CHANNEL,
                "provider": process.name,
                "event_code": code,
                "level": 4,
                "computer": computer,
                "record_id": None,
                "details": {
                    "execution": {"ProcessID": process.pid, "ParentProcessID": process.parent_pid},
                    "fields": [["Processo pai", parent.name]] if parent else [],
                },
            })
    return records
