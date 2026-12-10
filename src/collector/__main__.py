import argparse
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import sqlite3
import subprocess
import threading
from urllib.parse import parse_qs, urlsplit
import webbrowser

from .capture import CaptureError, CaptureService
from .store import Store
from .system_logs import SYSTEM_SOURCES, SystemLogService
from .timeline import KINDS, parse_cursor, parse_focus, timeline_page
from .windows_events import CHANNEL_LABELS, defender_status, event_display, supported as windows_events_supported


ROOT = Path(__file__).resolve().parents[2]
WEB = Path(__file__).with_name("web")
ASSETS = {
    "/": ("index.html", "text/html; charset=utf-8"),
    "/timeline": ("timeline.html", "text/html; charset=utf-8"),
    "/app.js": ("app.js", "text/javascript; charset=utf-8"),
    "/timeline.js": ("timeline.js", "text/javascript; charset=utf-8"),
    "/mesh.svg": ("mesh.svg", "image/svg+xml"),
    "/icons.svg": ("icons.svg", "image/svg+xml"),
    "/style.css": ("style.css", "text/css; charset=utf-8"),
}


class RequestError(Exception):
    def __init__(self, status, message):
        super().__init__(message)
        self.status = status


class CollectorHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        self.dispatch(False)

    def do_POST(self):
        self.dispatch(True)

    def dispatch(self, write):
        try:
            allowed_hosts = {f"127.0.0.1:{self.server.server_port}",
                             f"localhost:{self.server.server_port}"}
            host = self.headers.get("Host")
            if host not in allowed_hosts:
                raise RequestError(HTTPStatus.FORBIDDEN, "Use o endereço local do coletor.")
            if write and self.headers.get("Origin") not in (None, f"http://{host}"):
                raise RequestError(HTTPStatus.FORBIDDEN, "Origem da solicitação inválida.")
            route = urlsplit(self.path)
            if not write and route.path in ASSETS:
                filename, content_type = ASSETS[route.path]
                self.send_body(HTTPStatus.OK, content_type, (WEB / filename).read_bytes())
                return
            data, status = self.route_api(route, write)
            self.send_json(status, data)
        except CaptureError as exc:
            self.send_json(HTTPStatus.CONFLICT, {"error": str(exc)})
        except RequestError as exc:
            self.send_json(exc.status, {"error": str(exc)})
        except (ValueError, OverflowError):
            self.send_json(HTTPStatus.BAD_REQUEST, {"error": "Parâmetros inválidos."})
        except sqlite3.Error as exc:
            self.log_error("SQLite: %s", exc)
            self.send_json(HTTPStatus.SERVICE_UNAVAILABLE, {"error": "Erro ao consultar a base local."})
        except (BrokenPipeError, ConnectionResetError):
            pass

    def route_api(self, route, write):
        capture = self.server.capture
        store = capture.store
        system = self.server.system
        parts = route.path.strip("/").split("/")
        if write:
            data = self.read_json()
            if parts == ["api", "capture", "start"]:
                interface = data.get("interface")
                if not isinstance(interface, str) or not interface:
                    raise RequestError(HTTPStatus.BAD_REQUEST, "Escolha uma interface.")
                return {"id": capture.start(interface)}, HTTPStatus.CREATED
            if parts == ["api", "logs", "start"]:
                return {"id": system.start(data.get("channels"))}, HTTPStatus.CREATED
            if parts in (["api", "capture", "stop"], ["api", "logs", "stop"]):
                session_id = data.get("id")
                if type(session_id) is not int or session_id < 1:
                    raise RequestError(HTTPStatus.BAD_REQUEST, "Selecione a sessão ativa.")
                service = system if parts[1] == "logs" else capture
                service.stop(session_id)
                return {"active": service.active_state()}, HTTPStatus.OK
        elif parts == ["api", "interfaces"]:
            return capture.interfaces(), HTTPStatus.OK
        elif parts == ["api", "timeline"]:
            query = parse_qs(route.query)
            kind = query.get("kind", [""])[0]
            if kind and kind not in KINDS:
                raise RequestError(HTTPStatus.BAD_REQUEST, "Tipo de registro inválido.")
            since = int(query["since"][0]) if "since" in query else None
            until = int(query["until"][0]) if "until" in query else None
            if since is not None and until is not None and since > until:
                raise RequestError(HTTPStatus.BAD_REQUEST, "A data inicial deve vir antes da final.")
            try:
                focus = parse_focus(query.get("ip", [""])[0].strip())
            except ValueError as exc:
                raise RequestError(HTTPStatus.BAD_REQUEST, "Informe um endereço IPv4 ou IPv6 válido.") from exc
            return timeline_page(store, kind, query.get("search", [""])[0][:120],
                                 since, until, parse_cursor(query.get("before", [""])[0]), focus), HTTPStatus.OK
        elif parts == ["api", "log-channels"]:
            return {
                "channels": SYSTEM_SOURCES if windows_events_supported() else [],
                "labels": CHANNEL_LABELS,
                "timeline": True,
            }, HTTPStatus.OK
        elif parts == ["api", "defender", "status"]:
            if not windows_events_supported():
                raise RequestError(HTTPStatus.NOT_FOUND, "Esse estado está disponível no Windows.")
            try:
                return defender_status(), HTTPStatus.OK
            except (OSError, ValueError, subprocess.SubprocessError) as exc:
                self.log_error("Consulta ao Defender: %s", exc)
                raise RequestError(HTTPStatus.SERVICE_UNAVAILABLE,
                                   "O Windows não retornou o estado atual do Defender.") from exc
        elif parts[:2] == ["api", "sessions"]:
            return self.read_sessions(parts[2:], parse_qs(route.query))
        raise RequestError(HTTPStatus.NOT_FOUND, "Página não encontrada.")

    def read_sessions(self, parts, query):
        def value(name, default=""):
            return query.get(name, [default])[0]

        source = value("source", "network")
        if source not in ("network", "system"):
            raise RequestError(HTTPStatus.BAD_REQUEST, "Fonte de dados inválida.")
        service = self.server.system if source == "system" else self.server.capture
        store = service.store
        active = service.active_state()
        if not parts:
            sessions = store.sessions(source)
            for session in sessions:
                self.capture_status(session, active)
            return {"active": active, "sessions": sessions}, HTTPStatus.OK

        session_id = int(parts[0])
        if len(parts) == 1:
            session = store.session(session_id, source)
            if session is None:
                raise RequestError(HTTPStatus.NOT_FOUND, "Sessão não encontrada.")
            self.capture_status(session, active)
            return session, HTTPStatus.OK

        records_key = "events" if source == "system" else "packets"
        if parts[1] != records_key or len(parts) > 3:
            raise RequestError(HTTPStatus.NOT_FOUND, "Página não encontrada.")
        if not store.has_session(session_id, source):
            raise RequestError(HTTPStatus.NOT_FOUND, "Sessão não encontrada.")
        if len(parts) == 3:
            record = store.record_detail(source, session_id, int(parts[2]))
            if record is None:
                raise RequestError(HTTPStatus.NOT_FOUND, "Registro não encontrado nesta sessão.")
            if source == "system":
                record.update(event_display(record))
            return record, HTTPStatus.OK
        before = int(value("before", "0"))
        if source == "system":
            rows, before = store.system_events(
                session_id, value("search")[:120], value("channel")[:128], value("level"), before,
            )
            for row in rows:
                row.update(event_display(row))
        else:
            rows, before = store.packets(
                session_id, value("ip")[:64], value("protocol")[:24], before,
            )
        return {records_key: rows, "before": before}, HTTPStatus.OK

    @staticmethod
    def capture_status(session, active):
        if session["status"] in ("starting", "running"):
            if not active or session["id"] != active["id"]:
                session["status"] = "interrupted"
            elif active["stopping"]:
                session["status"] = "stopping"

    def read_json(self):
        if self.headers.get_content_type() != "application/json":
            raise RequestError(HTTPStatus.UNSUPPORTED_MEDIA_TYPE, "Envie dados em JSON.")
        size = int(self.headers.get("Content-Length", "0"))
        if not 0 < size <= 8192:
            raise RequestError(HTTPStatus.BAD_REQUEST, "Tamanho da solicitação inválido.")
        data = json.loads(self.rfile.read(size))
        if not isinstance(data, dict):
            raise RequestError(HTTPStatus.BAD_REQUEST, "Esperado um objeto JSON.")
        return data

    def send_json(self, status, data):
        self.send_body(status, "application/json; charset=utf-8",
                       json.dumps(data, ensure_ascii=False).encode())

    def send_body(self, status, content_type, body):
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Content-Security-Policy",
                         "default-src 'self'; base-uri 'none'; frame-ancestors 'none'")
        self.end_headers()
        self.wfile.write(body)

    def log_request(self, code="-", size="-"):
        if isinstance(code, int) and code >= 400:
            super().log_request(code, size)


class CollectorServer(ThreadingHTTPServer):
    def __init__(self, port, sniffer, db_path):
        super().__init__(("127.0.0.1", port), CollectorHandler)
        try:
            store = Store(db_path)
            self.capture = CaptureService(sniffer, store, self.server_port)
            self.system = SystemLogService(store)
        except Exception:
            self.server_close()
            raise


def main():
    parser = argparse.ArgumentParser(description="Interface local de coleta do SIEM")
    parser.add_argument("--sniffer", type=Path, default=ROOT / "src/sniffer/capture_packets")
    parser.add_argument("--db", type=Path, default=ROOT / "data/capture.sqlite3")
    parser.add_argument("--port", type=int, default=8765)
    parser.add_argument("--open", action="store_true", help="Abre a interface no navegador")
    args = parser.parse_args()
    sniffer = args.sniffer.resolve()
    if not sniffer.is_file():
        parser.error(f"Executável do sniffer não encontrado em {sniffer}. Compile antes de iniciar.")
    try:
        with CollectorServer(args.port, sniffer, args.db.resolve()) as server:
            url = f"http://127.0.0.1:{server.server_port}"
            print(f"Interface do coletor: {url}", flush=True)
            print(f"Arquivo de dados: {args.db.resolve()}", flush=True)
            if args.open:
                threading.Thread(target=webbrowser.open, args=(url,), daemon=True).start()
            try:
                server.serve_forever()
            except KeyboardInterrupt:
                pass
            finally:
                server.capture.stop()
                server.system.stop()
    except (OSError, sqlite3.Error) as exc:
        parser.exit(1, f"Não foi possível iniciar o coletor: {exc}\n")


if __name__ == "__main__":
    main()
