from contextlib import contextmanager
import ctypes
from ctypes import wintypes
from datetime import datetime, timezone
import sys
import xml.etree.ElementTree as ET


CHANNELS = ("System", "Application")
SUBSCRIBE_TO_FUTURE_EVENTS = 1
RENDER_EVENT_XML = 1
FORMAT_EVENT_MESSAGE = 1
ERROR_INSUFFICIENT_BUFFER = 122
ERROR_NO_MORE_ITEMS = 259
ERROR_TIMEOUT = 1460
ERROR_INVALID_OPERATION = 4317
NAMESPACE = {"e": "http://schemas.microsoft.com/win/2004/08/events/event"}


def supported():
    return sys.platform == "win32"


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
            query = "<QueryList><Query Id='0'>" + "".join(
                f"<Select Path='{channel}'>*</Select>" for channel in channels
            ) + "</Query></QueryList>"
            subscription = self.subscribe(
                None, signal, None, query, None, None, None, SUBSCRIBE_TO_FUTURE_EVENTS,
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

    def records(self, subscription, stopping):
        handles = (wintypes.HANDLE * 32)()
        returned = wintypes.DWORD()
        # Read the pending subscription records even if Windows has not signaled the handle.
        while True:
            stopping_now = stopping.is_set()
            if not self.next(subscription, len(handles), handles, 0, 0, ctypes.byref(returned)):
                error = ctypes.get_last_error()
                # Polling again after exhaustion can return INVALID_OPERATION until
                # another event arrives on the still-active pull subscription.
                if error not in (ERROR_NO_MORE_ITEMS, ERROR_TIMEOUT, ERROR_INVALID_OPERATION):
                    raise ctypes.WinError(error)
                if stopping_now:
                    return
                stopping.wait(0.2)
                continue
            try:
                for index in range(returned.value):
                    handle = handles[index]
                    event = normalize_event(self.event_xml(handle))
                    if event["provider"] and not event["details"]["message"]:
                        event["details"]["message"] = self.event_message(handle, event["provider"])
                    yield event
            finally:
                for index in range(returned.value):
                    self.close_event(handles[index])
            if stopping_now:
                return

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
