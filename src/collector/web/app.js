"use strict";

const byId = (id) => document.getElementById(id);
const ui = Object.fromEntries([
    "sessions", "no-sessions", "service-status", "interface", "reload-interfaces",
    "start", "stop", "error", "packet-count", "total-bytes", "session-start",
    "viewing", "filters", "ip-filter", "protocol-filter", "packet-rows",
    "empty", "latest", "older",
].map((id) => [id, byId(id)]));

const labels = {
    starting: "Iniciando", running: "Capturando", stopping: "Encerrando",
    stopped: "Encerrada", error: "Falhou", interrupted: "Interrompida",
};
const state = {
    active: null, session: null, before: null, next: null, busy: false,
    refreshing: false, revision: 0, updated: false,
};
const formatNumber = new Intl.NumberFormat("pt-BR");
const formatTime = new Intl.DateTimeFormat("pt-BR", {
    hour: "2-digit", minute: "2-digit", second: "2-digit", fractionalSecondDigits: 3,
});
const formatStart = new Intl.DateTimeFormat("pt-BR", {
    day: "2-digit", month: "2-digit", hour: "2-digit", minute: "2-digit",
});

async function request(path, data) {
    const options = data === undefined ? {} : {
        method: "POST", headers: { "Content-Type": "application/json" },
        body: JSON.stringify(data),
    };
    const response = await fetch(path, options);
    if (!response.ok) {
        const body = await response.json().catch(() => ({}));
        throw new Error(body.error || "O serviço local está indisponível.");
    }
    return response.json();
}

function showError(message = "") {
    ui.error.textContent = message;
    ui.error.hidden = !message;
}

function updateControls(status) {
    ui.start.hidden = Boolean(state.active);
    ui.stop.hidden = !state.active;
    ui.start.disabled = state.busy || !ui.interface.value;
    ui.stop.disabled = state.busy || Boolean(state.active?.stopping);
    ui.interface.disabled = Boolean(state.active) || ui.interface.options.length < 2;
    ui["reload-interfaces"].disabled = Boolean(state.active) || state.busy;
    if (status) {
        ui["service-status"].dataset.state = status;
        ui["service-status"].textContent = labels[status] || "Pronto";
    }
}

async function loadInterfaces() {
    const previous = ui.interface.value;
    try {
        const devices = await request("/api/interfaces");
        ui.interface.replaceChildren(
            new Option(devices.length ? "Selecione uma interface" : "Nenhuma interface encontrada", ""),
            ...devices.map(({ name, description }) => new Option(description || name, name)),
        );
        if (devices.some(({ name }) => name === previous)) ui.interface.value = previous;
        showError();
    } catch (error) {
        showError(error.message);
    }
    updateControls();
}

function renderSessions(sessions) {
    ui["no-sessions"].hidden = sessions.length !== 0;
    for (const session of sessions) {
        let button = ui.sessions.querySelector('[data-id="' + session.id + '"]');
        if (!button) {
            button = document.createElement("button");
            button.type = "button";
            button.className = "session-button";
            button.dataset.id = session.id;
            button.append(document.createElement("span"), document.createElement("span"));
            button.addEventListener("click", () => selectSession(session.id));
            ui.sessions.prepend(button);
        }
        button.setAttribute("aria-current", String(state.session === session.id));
        button.firstChild.textContent = session.label;
        button.firstChild.title = session.label;
        button.lastChild.textContent = formatStart.format(session.started_ms) + " · " + labels[session.status];
    }
    const ids = new Set(sessions.map(({ id }) => String(id)));
    for (const button of [...ui.sessions.children]) {
        if (!ids.has(button.dataset.id)) button.remove();
    }
}

function formatVolume(bytes) {
    const units = ["B", "kB", "MB", "GB", "TB"];
    const unit = bytes ? Math.min(units.length - 1, Math.floor(Math.log10(bytes) / 3)) : 0;
    return new Intl.NumberFormat("pt-BR", { maximumFractionDigits: unit ? 1 : 0 })
        .format(bytes / (1000 ** unit)) + " " + units[unit];
}

function renderSummary(session) {
    ui["packet-count"].textContent = formatNumber.format(session.packet_count);
    ui["total-bytes"].textContent = formatVolume(session.total_bytes);
    ui["session-start"].textContent = formatStart.format(session.started_ms);
    ui.viewing.textContent = "Sessão " + session.id + " · " + labels[session.status];
    if (session.error) showError(session.error);
}

function cell(row, value, className) {
    const column = row.insertCell();
    column.textContent = value;
    if (className) column.className = className;
    return column;
}

function addressCell(row, address, port) {
    const endpoint = port !== null && address?.includes(":") ? "[" + address + "]" : address;
    const column = cell(row, endpoint ?? "—");
    if (port !== null) {
        const tag = document.createElement("span");
        tag.className = "port";
        tag.textContent = ":" + port;
        column.append(tag);
    }
}

function renderPackets({ packets, before }) {
    const rows = document.createDocumentFragment();
    for (const packet of packets) {
        const row = document.createElement("tr");
        const time = new Date(packet.timestamp_us / 1000);
        cell(row, formatTime.format(time)).title = time.toISOString();
        addressCell(row, packet.source_ip, packet.source_port);
        addressCell(row, packet.destination_ip, packet.destination_port);
        const protocol = document.createElement("span");
        protocol.className = "protocol";
        protocol.dataset.protocol = packet.protocol;
        protocol.textContent = packet.protocol;
        row.insertCell().append(protocol);
        cell(row, formatNumber.format(packet.length) + " B", "size");
        rows.append(row);
    }
    ui["packet-rows"].replaceChildren(rows);
    ui.empty.hidden = packets.length > 0;
    ui.empty.textContent = ui["ip-filter"].value || ui["protocol-filter"].value
        ? "Nenhum pacote corresponde aos filtros."
        : "Nenhum pacote registrado nesta sessão.";
    state.next = before;
    ui.latest.parentElement.hidden = !state.before && !state.next;
    ui.latest.disabled = !state.before;
    ui.older.disabled = !state.next;
}

async function refresh() {
    if (state.refreshing) {
        state.updated = true;
        return;
    }
    state.refreshing = true;
    let revision = state.revision;
    try {
        const info = await request("/api/sessions");
        state.active = info.active;
        state.session ??= info.active?.id ?? info.sessions[0]?.id ?? null;
        renderSessions([...info.sessions].reverse());
        const active = info.sessions.find(({ id }) => id === info.active?.id);
        updateControls(active?.status || "idle");
        revision = state.revision;
        if (state.session === null) return;
        const query = new URLSearchParams({
            ip: ui["ip-filter"].value.trim(), protocol: ui["protocol-filter"].value,
        });
        if (state.before) query.set("before", state.before);
        const base = "/api/sessions/" + state.session;
        const [session, result] = await Promise.all([
            request(base), request(base + "/packets?" + query),
        ]);
        if (revision !== state.revision) return;
        renderSummary(session);
        renderPackets(result);
    } catch (error) {
        if (revision === state.revision) showError(error.message);
    } finally {
        state.refreshing = false;
        if (state.updated) {
            state.updated = false;
            refresh();
        }
    }
}

function changePage(before = null) {
    state.before = before;
    state.revision++;
    refresh();
}

function selectSession(id) {
    state.session = id;
    showError();
    changePage();
}

async function changeCapture(action) {
    state.busy = true;
    showError();
    updateControls();
    try {
        if (action === "start") {
            const { id } = await request("/api/capture/start", { interface: ui.interface.value });
            state.active = { id };
            selectSession(id);
        } else {
            const { active } = await request("/api/capture/stop", { id: state.active.id });
            state.active = active;
            if (!active) updateControls("idle");
        }
    } catch (error) {
        showError(error.message);
    } finally {
        state.busy = false;
        updateControls();
        refresh();
    }
}

ui.interface.addEventListener("change", () => updateControls());
ui["reload-interfaces"].addEventListener("click", loadInterfaces);
ui.start.addEventListener("click", () => changeCapture("start"));
ui.stop.addEventListener("click", () => changeCapture("stop"));
ui.filters.addEventListener("submit", (event) => {
    event.preventDefault();
    changePage();
});
ui["ip-filter"].addEventListener("input", () => changePage());
ui["protocol-filter"].addEventListener("change", () => changePage());
ui.latest.addEventListener("click", () => changePage());
ui.older.addEventListener("click", () => changePage(state.next));
loadInterfaces();
refresh();
setInterval(refresh, 1500);
