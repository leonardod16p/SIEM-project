from contextlib import contextmanager
import ctypes
from ctypes import wintypes
from datetime import datetime, timezone
import json
import subprocess
import sys
import time
import xml.etree.ElementTree as ET


PLUG_AND_PLAY = "Microsoft-Windows-Kernel-PnP/Configuration"
WINDOWS_UPDATE = "Microsoft-Windows-WindowsUpdateClient/Operational"
DEFENDER = "Microsoft-Windows-Windows Defender/Operational"
UPDATE_PROVIDER = "Microsoft-Windows-WindowsUpdateClient"
CHANNEL_LABELS = {
    "System": "System",
    "Application": "Application",
    PLUG_AND_PLAY: "Plug and Play",
    WINDOWS_UPDATE: "Windows Update",
    DEFENDER: "Microsoft Defender",
}
CHANNELS = tuple(CHANNEL_LABELS)
SUBSCRIBE_TO_FUTURE_EVENTS = 1
RENDER_EVENT_XML = 1
FORMAT_EVENT_MESSAGE = 1
ERROR_INSUFFICIENT_BUFFER = 122
ERROR_NO_MORE_ITEMS = 259
ERROR_TIMEOUT = 1460
ERROR_INVALID_OPERATION = 4317
EVENT_BATCH_SIZE = 32
NAMESPACE = {"e": "http://schemas.microsoft.com/win/2004/08/events/event"}
EVENT_ACTIONS = {
    ("Microsoft-Windows-Kernel-PnP", PLUG_AND_PLAY): {
        400: "Dispositivo configurado",
        410: "Dispositivo iniciado",
        411: "Falha ao iniciar dispositivo",
        420: "Dispositivo removido da configuração",
        430: "Instalação adicional necessária",
    },
    (UPDATE_PROVIDER, "System"): {
        19: "Atualização instalada",
        20: "Falha na instalação",
        21: "Reinicialização necessária",
        43: "Instalação iniciada",
        44: "Download iniciado",
    },
    (UPDATE_PROVIDER, WINDOWS_UPDATE): {
        25: "Falha ao verificar atualizações",
        31: "Falha no download",
    },
    ("Microsoft-Windows-Windows Defender", DEFENDER): {
        1000: "Verificação iniciada",
        1001: "Verificação concluída",
        1116: "Ameaça detectada",
        1117: "Ação sobre uma ameaça",
        3002: "Falha na proteção em tempo real",
        5000: "Proteção em tempo real ativada",
        5001: "Proteção em tempo real desativada",
        5007: "Configuração alterada",
        5010: "Verificação de spyware desativada",
        5012: "Verificação de vírus desativada",
        5013: "Alteração bloqueada pela proteção do Defender",
    },
}


def supported():
    return sys.platform == "win32"


def defender_status():
    command = (
        "Get-MpComputerStatus -ErrorAction Stop | "
        "Select-Object AntivirusEnabled,RealTimeProtectionEnabled | ConvertTo-Json -Compress"
    )
    result = subprocess.run(
        ["powershell.exe", "-NoLogo", "-NoProfile", "-NonInteractive", "-Command", command],
        capture_output=True, encoding="utf-8", errors="replace", check=True, timeout=10,
        creationflags=subprocess.CREATE_NO_WINDOW,
    )
    status = json.loads(result.stdout)
    if not isinstance(status, dict):
        raise ValueError("O Windows não retornou os campos de proteção esperados.")

    def reading(key):
        value = status.get(key)
        return value if isinstance(value, bool) else None

    return {
        "antivirus_enabled": reading("AntivirusEnabled"),
        "realtime_enabled": reading("RealTimeProtectionEnabled"),
        "checked_at_ms": time.time_ns() // 1_000_000,
    }


def event_display(event):
    channel = event["channel"]
    provider = event["provider"]
    source = WINDOWS_UPDATE if channel == "System" and provider == UPDATE_PROVIDER else channel
    return {
        "source_label": CHANNEL_LABELS.get(source, source),
        "action": EVENT_ACTIONS.get((provider, channel), {}).get(event["event_code"]),
    }


def subscription_query(channels):
    selectors = [f"<Select Path='{channel}'>*</Select>" for channel in channels]
    if WINDOWS_UPDATE in channels and "System" not in channels:
        # The provider publishes installation outcomes in System and other events in Operational.
        selectors.append(f'<Select Path="System">*[System[Provider[@Name="{UPDATE_PROVIDER}"]]]</Select>')
    return "<QueryList><Query Id='0'>" + "".join(selectors) + "</Query></QueryList>"


def _bind(dll, name, arguments, result):
    function = getattr(dll, name)
    function.argtypes = arguments
    function.restype = result
    return function


class WindowsEvents:
    def __init__(self):
        events = ctypes.WinDLL("wevtapi", use_last_error=True)
        kernel = ctypes.WinDLL("kernel32", use_last_error=True)
        handle = wintypes.HANDLE
        dword = wintypes.DWORD
        pointer = wintypes.LPVOID
        string = wintypes.LPCWSTR
        boolean = wintypes.BOOL
        dword_ptr = ctypes.POINTER(dword)
        self.subscribe = _bind(events, "EvtSubscribe",
                               [handle, handle, string, string, handle, pointer, pointer, dword], handle)
        self.next = _bind(events, "EvtNext",
                          [handle, dword, ctypes.POINTER(handle), dword, dword, dword_ptr], boolean)
        self.render = _bind(events, "EvtRender",
                            [handle, handle, dword, dword, pointer, dword_ptr, dword_ptr], boolean)
        self.open_metadata = _bind(events, "EvtOpenPublisherMetadata",
                                   [handle, string, string, dword, dword], handle)
        self.format_message = _bind(events, "EvtFormatMessage",
                                    [handle, handle, dword, dword, pointer, dword, dword, pointer, dword_ptr],
                                    boolean)
        self.close_event = _bind(events, "EvtClose", [handle], boolean)
        self.create_signal = _bind(kernel, "CreateEventW", [pointer, boolean, boolean, string], handle)
        self.close_signal = _bind(kernel, "CloseHandle", [handle], boolean)
        self.publishers = {}

    @contextmanager
    def listen(self, channels):
        signal = self.create_signal(None, True, False, None)
        if not signal:
            raise ctypes.WinError(ctypes.get_last_error())
        subscription = None
        try:
            subscription = self.subscribe(
                None, signal, None, subscription_query(channels), None, None, None, SUBSCRIBE_TO_FUTURE_EVENTS,
            )
            if not subscription:
                raise ctypes.WinError(ctypes.get_last_error())
            yield subscription
        finally:
            for publisher in self.publishers.values():
                if publisher:
                    self.close_event(publisher)
            self.publishers.clear()
            if subscription:
                self.close_event(subscription)
            self.close_signal(signal)

    def read_batch(self, subscription):
        handles = (wintypes.HANDLE * EVENT_BATCH_SIZE)()
        returned = wintypes.DWORD()
        # Read the pending subscription records even if Windows has not signaled the handle.
        if not self.next(subscription, len(handles), handles, 0, 0, ctypes.byref(returned)):
            error = ctypes.get_last_error()
            # Polling again after exhaustion can return INVALID_OPERATION until
            # another event arrives on the still-active pull subscription.
            if error in (ERROR_NO_MORE_ITEMS, ERROR_TIMEOUT, ERROR_INVALID_OPERATION):
                return []
            raise ctypes.WinError(error)
        records = []
        try:
            for index in range(returned.value):
                handle = handles[index]
                event = normalize_event(self.event_xml(handle))
                if event["provider"] and not event["details"]["message"]:
                    event["details"]["message"] = self.event_message(handle, event["provider"])
                records.append(event)
        finally:
            for index in range(returned.value):
                self.close_event(handles[index])
        return records

    def event_xml(self, handle):
        used = wintypes.DWORD()
        count = wintypes.DWORD()
        self.render(None, handle, RENDER_EVENT_XML, 0, None,
                    ctypes.byref(used), ctypes.byref(count))
        error = ctypes.get_last_error()
        if error != ERROR_INSUFFICIENT_BUFFER:
            raise ctypes.WinError(error)
        buffer = ctypes.create_unicode_buffer(used.value // ctypes.sizeof(ctypes.c_wchar))
        if not self.render(None, handle, RENDER_EVENT_XML, ctypes.sizeof(buffer), buffer,
                           ctypes.byref(used), ctypes.byref(count)):
            raise ctypes.WinError(ctypes.get_last_error())
        return buffer.value

    def event_message(self, event, provider):
        if provider not in self.publishers:
            self.publishers[provider] = self.open_metadata(None, provider, None, 0, 0)
        publisher = self.publishers[provider]
        if not publisher:
            return ""
        used = wintypes.DWORD()
        self.format_message(publisher, event, 0, 0, None, FORMAT_EVENT_MESSAGE, 0, None, ctypes.byref(used))
        if ctypes.get_last_error() != ERROR_INSUFFICIENT_BUFFER:
            return ""
        buffer = ctypes.create_unicode_buffer(used.value)
        if self.format_message(publisher, event, 0, 0, None, FORMAT_EVENT_MESSAGE,
                               len(buffer), buffer, ctypes.byref(used)):
            return buffer.value
        return ""


def _element_fields(element, prefix=""):
    name = element.tag.rsplit("}", 1)[-1]
    key = f"{prefix}/{name}" if prefix else name
    if element.text and element.text.strip():
        yield [key, element.text.strip()]
    for name, value in element.attrib.items():
        yield [f"{key}/@{name}", value]
    for child in element:
        yield from _element_fields(child, key)


def normalize_event(xml):
    root = ET.fromstring(xml)
    system = root.find("e:System", NAMESPACE)

    def text(tag):
        return system.findtext(f"e:{tag}", default="", namespaces=NAMESPACE)

    def attributes(tag):
        element = system.find(f"e:{tag}", NAMESPACE)
        return element.attrib if element is not None else {}

    stamp = attributes("TimeCreated")["SystemTime"]
    instant = datetime.fromisoformat(stamp.replace("Z", "+00:00"))
    since_epoch = instant - datetime(1970, 1, 1, tzinfo=timezone.utc)
    timestamp = (since_epoch.days * 86400 + since_epoch.seconds) * 1_000_000 + since_epoch.microseconds
    provider = attributes("Provider").get("Name", "")
    fields = []
    for tag in ("EventData", "UserData"):
        section = root.find(f"e:{tag}", NAMESPACE)
        if section is None:
            continue
        for index, element in enumerate(section, 1):
            if element.tag == f"{{{NAMESPACE['e']}}}Data" and len(element) == 0:
                fields.append([element.get("Name") or f"Dado {index}", element.text or ""])
            else:
                fields.extend(_element_fields(element))

    return {
        "timestamp_us": timestamp,
        "channel": text("Channel"),
        "provider": provider,
        "event_code": int(text("EventID")),
        "level": int(text("Level") or 0),
        "computer": text("Computer"),
        "record_id": int(text("EventRecordID")) if text("EventRecordID") else None,
        "details": {
            "execution": attributes("Execution"),
            "correlation": attributes("Correlation"),
            "fields": fields,
            "message": root.findtext("e:RenderingInfo/e:Message", default="", namespaces=NAMESPACE),
        },
    }
