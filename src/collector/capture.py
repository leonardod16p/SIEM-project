from contextlib import closing
from dataclasses import dataclass, field
import json
import subprocess
import tempfile
import threading


class CaptureError(Exception):
    pass


@dataclass
class ActiveCapture:
    session_id: int
    process: subprocess.Popen
    stopping: threading.Event = field(default_factory=threading.Event)
    worker: threading.Thread | None = None


class CaptureService:
    def __init__(self, sniffer, store, local_port):
        self.sniffer = sniffer
        self.store = store
        self.local_port = local_port
        self.lock = threading.Lock()
        self.active = None

    def interfaces(self):
        try:
            result = subprocess.run(
                [str(self.sniffer), "--list-interfaces"], capture_output=True,
                encoding="utf-8", errors="replace", timeout=5, check=True,
            )
            return json.loads(result.stdout)
        except subprocess.CalledProcessError as exc:
            raise CaptureError(exc.stderr.strip() or "O sniffer falhou ao listar interfaces.") from exc
        except (OSError, ValueError, subprocess.TimeoutExpired) as exc:
            raise CaptureError(f"Não foi possível listar as interfaces: {exc}") from exc

    def active_state(self):
        with self.lock:
            if not self.active:
                return None
            return {
                "id": self.active.session_id,
                "stopping": self.active.stopping.is_set(),
            }

    def start(self, interface):
        with self.lock:
            if self.active:
                raise CaptureError("Já existe uma captura ativa.")
            device = next((device for device in self.interfaces()
                           if device["name"] == interface), None)
            if device is None:
                raise CaptureError("Escolha uma interface da lista.")
            session_id = self.store.create_session(interface, device["description"] or interface)
            errors = tempfile.TemporaryFile()
            try:
                process = subprocess.Popen(
                    [str(self.sniffer), "--capture", interface,
                     "--exclude-collector-port", str(self.local_port)],
                    stdout=subprocess.PIPE, stderr=errors, text=True,
                    encoding="utf-8", errors="replace",
                )
            except OSError as exc:
                errors.close()
                self.store.finish(session_id, "error", str(exc))
                raise CaptureError(f"Não foi possível iniciar a captura: {exc}") from exc

            active = ActiveCapture(session_id, process)
            active.worker = threading.Thread(
                target=self.read_packets, args=(active, errors), name="captura", daemon=True,
            )
            self.active = active
            active.worker.start()
            return session_id

    def read_packets(self, active, errors):
        process = active.process
        status, error = "stopped", None
        try:
            with closing(self.store.connect()) as db, process.stdout as output:
                first = output.readline()
                ready = bool(first) and json.loads(first) == {"ready": True}
                if ready:
                    self.store.set_running(active.session_id)
                    for line in output:
                        # A stop may interrupt the last pipe write. Keep complete records.
                        if not line.endswith("\n") and active.stopping.is_set():
                            break
                        self.store.insert_packet(db, active.session_id, json.loads(line))
                if process.wait() != 0 and not active.stopping.is_set():
                    errors.seek(0)
                    error = errors.read(4096).decode("utf-8", errors="replace").strip()
                    status, error = "error", error or "O processo de captura foi encerrado."
                elif not ready and not active.stopping.is_set():
                    status, error = "error", "O sniffer encerrou antes de iniciar a captura."
        except Exception as exc:
            status, error = "error", str(exc)
        finally:
            if process.poll() is None:
                terminate(process)
                process.wait()
            errors.close()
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
            terminate(active.process)
        active.worker.join(timeout=4)


def terminate(process):
    try:
        process.terminate()
    except OSError:
        if process.poll() is None:
            raise
