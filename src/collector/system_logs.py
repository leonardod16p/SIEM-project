from contextlib import ExitStack, closing
from dataclasses import dataclass, field
import threading

from .capture import CaptureError
from .windows_events import CHANNEL_LABELS, CHANNELS, EVENT_BATCH_SIZE, WindowsEvents, supported
from .windows_processes import PROCESS_CHANNEL, ProcessMonitor


SYSTEM_SOURCES = (*CHANNELS, PROCESS_CHANNEL)


@dataclass
class LogCapture:
    session_id: int
    stopping: threading.Event = field(default_factory=threading.Event)
    worker: threading.Thread | None = None


class SystemLogService:
    def __init__(self, store):
        self.store = store
        self.lock = threading.Lock()
        self.active = None

    def active_state(self):
        with self.lock:
            if not self.active:
                return None
            return {"id": self.active.session_id, "stopping": self.active.stopping.is_set()}

    def start(self, channels):
        if not supported():
            raise CaptureError("A coleta de eventos do sistema está disponível no Windows.")
        if (not isinstance(channels, list) or not channels
                or any(channel not in SYSTEM_SOURCES for channel in channels)):
            raise CaptureError("Escolha pelo menos uma fonte do Windows.")
        channels = tuple(channel for channel in SYSTEM_SOURCES if channel in channels)
        with self.lock:
            if self.active:
                raise CaptureError("Já existe uma coleta de eventos ativa.")
            label = " · ".join(CHANNEL_LABELS.get(channel, channel) for channel in channels)
            session_id = self.store.create_session(",".join(channels), label, source="system")
            active = LogCapture(session_id)
            active.worker = threading.Thread(
                target=self.collect, args=(active, channels), name="eventos-windows", daemon=True,
            )
            self.active = active
            active.worker.start()
            return session_id

    def collect(self, active, channels):
        status, error = "stopped", None
        try:
            log_channels = tuple(channel for channel in channels if channel in CHANNELS)
            with ExitStack() as sources, closing(self.store.connect()) as db:
                windows = WindowsEvents() if log_channels else None
                subscription = sources.enter_context(windows.listen(log_channels)) if windows else None
                processes = ProcessMonitor() if PROCESS_CHANNEL in channels else None
                self.store.set_running(active.session_id)
                while True:
                    records = windows.read_batch(subscription) if windows else []
                    for record in records:
                        self.store.insert_system_event(db, active.session_id, record)
                    if processes:
                        for record in processes.poll():
                            self.store.insert_system_event(db, active.session_id, record)
                    if active.stopping.wait(0 if len(records) == EVENT_BATCH_SIZE else 0.2):
                        break
        except Exception as exc:
            status, error = "error", f"Coleta do sistema: {exc}"
        finally:
            try:
                self.store.finish(active.session_id, status, error)
            finally:
                with self.lock:
                    self.active = None

    def stop(self, session_id=None):
        with self.lock:
            active = self.active
            if not active:
                return
            if session_id is not None and active.session_id != session_id:
                raise CaptureError("A sessão selecionada já foi encerrada.")
            active.stopping.set()
        active.worker.join(timeout=4)
