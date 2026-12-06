"use strict";

const byId = (id) => document.getElementById(id);
const ui = Object.fromEntries([
    "sessions", "no-sessions", "service-status", "interface", "reload-interfaces",
    "start", "stop", "error", "packet-count", "total-bytes", "session-start",
    "viewing", "filters", "ip-filter", "protocol-filter", "packet-rows",
    "empty", "latest", "older",
    "network-source", "system-source", "heading", "network-settings", "system-settings",
    "log-channels", "channels-note", "count-label", "volume-label", "packets-title",
    "network-filters", "system-filters", "event-filter", "channel-filter", "level-filter",
    "network-columns", "system-columns", "detail-title", "detail-note", "detail-sections",
    "record-label", "defender-status", "defender-result", "check-defender", "timeline-link",
].map((id) => [id, byId(id)]));

const labels = {
    starting: "Iniciando", running: "Capturando", stopping: "Encerrando",
    stopped: "Encerrada", error: "Falhou", interrupted: "Interrompida",
};
const state = {
    active: null, session: null, before: null, next: null, busy: false,
    refreshing: false, revision: 0, updated: false,
    source: "network", selected: null, detailRequest: 0, rowsKey: "", defenderAvailable: false,
    history: { network: null, system: null },
};
const levels = ["Não especificado", "Crítico", "Erro", "Aviso", "Informação", "Detalhado"];
const processSource = "Processos";
const processActions = { 1: "Início", 2: "Encerramento" };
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
    const system = state.source === "system";
    ui["defender-status"].hidden = !system || !state.defenderAvailable;
    ui.start.hidden = Boolean(state.active);
    ui.stop.hidden = !state.active;
    ui.start.disabled = state.busy || (system ? selectedChannels().length === 0 : !ui.interface.value);
    ui.stop.disabled = state.busy || Boolean(state.active?.stopping);
    ui.interface.disabled = Boolean(state.active) || ui.interface.options.length < 2;
    ui["system-settings"].disabled = Boolean(state.active);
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
    } catch (error) {
        if (state.source === "network") showError(error.message);
    }
    updateControls();
}

function selectedChannels() {
    return [...ui["log-channels"].querySelectorAll("input:checked")].map((input) => input.value);
}

async function loadChannels() {
    try {
        const { channels, labels, timeline } = await request("/api/log-channels");
        ui["timeline-link"].hidden = !timeline;
        state.defenderAvailable = channels.some((channel) => labels?.[channel] === "Microsoft Defender");
        ui["channels-note"].textContent = channels.length
            ? "Escolha as fontes que quer acompanhar nesta sessão."
            : "A coleta de eventos do sistema está disponível no Windows.";
        for (const channel of channels) {
            const name = labels?.[channel] || channel;
            const label = document.createElement("label");
            const checkbox = document.createElement("input");
            checkbox.type = "checkbox";
            checkbox.value = channel;
            checkbox.checked = channel === "System" || channel === "Application";
            checkbox.addEventListener("change", () => updateControls());
            label.append(checkbox, name);
            ui["log-channels"].append(label);
            ui["channel-filter"].add(new Option(name, channel));
        }
    } catch (error) {
        ui["channels-note"].textContent = error.message;
    }
    updateControls();
}

async function checkDefender() {
    const button = ui["check-defender"];
    const output = ui["defender-result"];
    button.disabled = true;
    output.textContent = "Consultando o estado no Windows…";
    try {
        const status = await request("/api/defender/status");
        const reading = (value, on, off) => value === true ? on : value === false ? off : "Indisponível";
        const antivirus = reading(status.antivirus_enabled, "Ativo", "Desativado");
        const realtime = reading(status.realtime_enabled, "Ativa", "Desativada");
        output.textContent = "Antivírus: " + antivirus + " · Proteção em tempo real: "
            + realtime + " · " + formatTime.format(status.checked_at_ms);
    } catch (error) {
        output.textContent = error.message;
    } finally {
        button.disabled = false;
    }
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
    const system = state.source === "system";
    ui["packet-count"].textContent = formatNumber.format(system ? session.event_count : session.packet_count);
    ui["total-bytes"].textContent = system ? session.label : formatVolume(session.total_bytes);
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

function renderRecords(result, query) {
    const system = state.source === "system";
    const records = system ? result.events : result.packets;
    const key = state.source + "/" + state.session + "/" + records.map(({ id }) => id).join(",");
    if (key !== state.rowsKey) {
        const rows = document.createDocumentFragment();
        for (const record of records) rows.append(recordRow(record, system));
        ui["packet-rows"].replaceChildren(rows);
        state.rowsKey = key;
    }
    ui.empty.hidden = records.length > 0;
    const filtered = [...query.entries()].some(([key, value]) => key !== "source" && key !== "before" && value);
    ui.empty.textContent = filtered
        ? "Nenhum registro corresponde aos filtros."
        : system ? "Nenhum evento registrado nesta sessão." : "Nenhum pacote registrado nesta sessão.";
    state.next = result.before;
    ui.latest.parentElement.hidden = !state.before && !state.next;
    ui.latest.disabled = !state.before;
    ui.older.disabled = !state.next;
}

function recordRow(record, system) {
    const row = document.createElement("tr");
    row.dataset.record = record.id;
    row.classList.toggle("selected-row", state.selected === record.id);
    const time = new Date(record.timestamp_us / 1000);
    const control = document.createElement("button");
    control.className = "inspect-record";
    control.type = "button";
    control.textContent = formatTime.format(time);
    control.title = time.toISOString() + " · Ver detalhes";
    control.setAttribute("aria-label", "Detalhes do registro " + record.id + " às " + control.textContent);
    control.setAttribute("aria-pressed", String(state.selected === record.id));
    row.insertCell().append(control);
    row.addEventListener("click", () => inspectRecord(record.id));
    if (system) {
        cell(row, record.source_label || record.channel).title = record.channel;
        cell(row, record.provider || "—", "provider").title = record.provider;
        const action = record.channel === processSource ? processActions[record.event_code]
            : record.action ? record.event_code + " · " + record.action : record.event_code;
        cell(row, action, "event-summary").title = action;
        row.insertCell().append(badge(levelName(record.level), "level-" + record.level));
    } else {
        addressCell(row, record.source_ip, record.source_port);
        addressCell(row, record.destination_ip, record.destination_port);
        row.insertCell().append(badge(record.protocol, record.protocol));
        cell(row, formatNumber.format(record.length) + " B", "size");
    }
    return row;
}

function badge(text, style) {
    const element = document.createElement("span");
    element.className = "protocol";
    element.dataset.protocol = style;
    element.textContent = text;
    return element;
}

function levelName(level) {
    return levels[level] || "Nível " + level;
}

function clearInspector(note) {
    state.detailRequest++;
    state.selected = null;
    ui["record-label"].textContent = "";
    ui["detail-sections"].replaceChildren();
    ui["detail-note"].textContent = note || (state.source === "system"
        ? "Selecione um evento da lista." : "Selecione um pacote da lista.");
    ui["detail-note"].hidden = false;
}

function detailSection(name, fields, open = false) {
    const section = document.createElement("details");
    section.open = open;
    const summary = document.createElement("summary");
    summary.textContent = name;
    const list = document.createElement("dl");
    for (const [key, value] of fields) {
        if (value === null || value === undefined) continue;
        const term = document.createElement("dt");
        const definition = document.createElement("dd");
        term.textContent = key;
        definition.textContent = value;
        list.append(term, definition);
    }
    section.append(summary, list);
    return section;
}

function recordSections(record) {
    const time = new Date(record.timestamp_us / 1000).toISOString();
    const details = record.details;
    if (state.source === "system" && record.channel === processSource) {
        return [detailSection("Atividade de processo", [
            ["Horário observado (UTC)", time],
            ["Ação", processActions[record.event_code]],
            ["Executável", record.provider],
            ["PID", details.execution.ProcessID],
            ["PID do processo pai", details.execution.ParentProcessID],
            ...details.fields,
            ["Computador", record.computer],
        ], true)];
    }
    if (state.source === "system") {
        const sections = [detailSection("Evento do Windows", [
            ["Horário (UTC)", time], ["Ação", record.action], ["Canal", record.channel], ["Provedor", record.provider],
            ["ID do evento", record.event_code], ["Nível", levelName(record.level)],
            ["Computador", record.computer], ["Número do registro no canal", record.record_id],
        ], true)];
        const execution = Object.entries(details.execution);
        const correlation = Object.entries(details.correlation);
        const fields = details.message ? [["Mensagem", details.message], ...details.fields] : details.fields;
        if (fields.length) sections.push(detailSection("Dados do evento", fields, true));
        if (execution.length) sections.push(detailSection("Execução", execution));
        if (correlation.length) sections.push(detailSection("Correlação", correlation));
        return sections;
    }
    const sections = [detailSection("Quadro capturado", [
        ["Horário (UTC)", time], ["Tamanho original (bytes)", record.length],
        ["Bytes lidos pelo sensor", details?.captured_length], ["Protocolo", record.protocol],
    ], true)];
    if (details) {
        sections.push(...details.layers.map(({ name, fields }) => detailSection(name, fields)));
    } else {
        sections.push(detailSection("Metadados da captura anterior", [
            ["IP de origem", record.source_ip], ["Porta de origem", record.source_port],
            ["IP de destino", record.destination_ip], ["Porta de destino", record.destination_port],
        ], true));
    }
    return sections;
}

async function inspectRecord(id) {
    clearInspector("Lendo os detalhes…");
    const token = state.detailRequest;
    state.selected = id;
    for (const row of ui["packet-rows"].rows) {
        const selected = Number(row.dataset.record) === id;
        row.classList.toggle("selected-row", selected);
        row.querySelector("button").setAttribute("aria-pressed", String(selected));
    }
    const source = state.source;
    const records = source === "system" ? "events" : "packets";
    try {
        const record = await request("/api/sessions/" + state.session + "/" + records + "/" + id + "?source=" + source);
        if (token !== state.detailRequest) return;
        ui["detail-note"].hidden = true;
        ui["record-label"].textContent = source === "system" ? "Registro " + id : "Pacote " + id;
        ui["detail-sections"].replaceChildren(...recordSections(record));
        ui["detail-title"].scrollIntoView({ block: "nearest" });
    } catch (error) {
        if (token === state.detailRequest) ui["detail-note"].textContent = error.message;
    }
}

async function refresh() {
    if (state.refreshing) {
        state.updated = true;
        return;
    }
    state.refreshing = true;
    let revision = state.revision;
    const source = state.source;
    try {
        const info = await request("/api/sessions?source=" + source);
        if (source !== state.source) return;
        state.active = info.active;
        state.session ??= info.active?.id ?? info.sessions[0]?.id ?? null;
        renderSessions([...info.sessions].reverse());
        const active = info.sessions.find(({ id }) => id === info.active?.id);
        updateControls(active?.status || "idle");
        revision = state.revision;
        if (state.session === null) return;
        const system = source === "system";
        const records = system ? "events" : "packets";
        const query = new URLSearchParams(system ? {
            source, search: ui["event-filter"].value.trim(), channel: ui["channel-filter"].value,
            level: ui["level-filter"].value,
        } : { source, ip: ui["ip-filter"].value.trim(), protocol: ui["protocol-filter"].value });
        if (state.before) query.set("before", state.before);
        const base = "/api/sessions/" + state.session;
        const [session, result] = await Promise.all([
            request(base + "?source=" + source), request(base + "/" + records + "?" + query),
        ]);
        if (revision !== state.revision) return;
        renderSummary(session);
        renderRecords(result, query);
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
    clearInspector();
    state.rowsKey = "";
    showError();
    changePage();
}

function selectSource(source) {
    if (state.source === source || state.busy) return;
    state.history[state.source] = state.session;
    state.source = source;
    state.session = state.history[source];
    state.active = null;
    state.rowsKey = "";
    const system = source === "system";
    ui["network-source"].setAttribute("aria-pressed", String(!system));
    ui["system-source"].setAttribute("aria-pressed", String(system));
    ui.heading.textContent = system ? "Eventos do sistema" : "Coleta de rede";
    ui["network-settings"].hidden = system;
    ui["reload-interfaces"].hidden = system;
    ui["system-settings"].hidden = !system;
    ui["network-filters"].hidden = system;
    ui["system-filters"].hidden = !system;
    ui["network-columns"].hidden = system;
    ui["system-columns"].hidden = !system;
    ui["count-label"].textContent = system ? "Eventos registrados" : "Pacotes registrados";
    ui["volume-label"].textContent = system ? "Fontes da sessão" : "Volume observado";
    ui["packets-title"].textContent = system ? "Eventos" : "Pacotes";
    ui["detail-title"].textContent = system ? "Detalhes do evento" : "Detalhes do pacote";
    ui.start.textContent = system ? "Iniciar coleta" : "Iniciar captura";
    ui.stop.textContent = system ? "Parar coleta" : "Parar captura";
    for (const id of ["packet-count", "total-bytes", "session-start"]) ui[id].textContent = "—";
    ui.viewing.textContent = "";
    ui["packet-rows"].replaceChildren();
    ui.empty.textContent = system ? "Inicie uma coleta para ver os eventos da sessão."
        : "Inicie uma captura para ver os pacotes da sessão.";
    ui.empty.hidden = false;
    ui.latest.parentElement.hidden = true;
    ui["service-status"].textContent = "Consultando";
    ui["service-status"].dataset.state = "idle";
    ui.start.disabled = true;
    ui.stop.hidden = true;
    ui.start.hidden = false;
    ui["defender-status"].hidden = !system || !state.defenderAvailable;
    showError();
    clearInspector();
    changePage();
}

async function changeCapture(action) {
    state.busy = true;
    showError();
    updateControls();
    const system = state.source === "system";
    const root = system ? "/api/logs" : "/api/capture";
    try {
        if (action === "start") {
            const data = system ? { channels: selectedChannels() } : { interface: ui.interface.value };
            const { id } = await request(root + "/start", data);
            state.active = { id };
            selectSession(id);
        } else {
            const { active } = await request(root + "/stop", { id: state.active.id });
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
ui["network-source"].addEventListener("click", () => selectSource("network"));
ui["system-source"].addEventListener("click", () => selectSource("system"));
ui["reload-interfaces"].addEventListener("click", loadInterfaces);
ui["check-defender"].addEventListener("click", checkDefender);
ui.start.addEventListener("click", () => changeCapture("start"));
ui.stop.addEventListener("click", () => changeCapture("stop"));
ui.filters.addEventListener("submit", (event) => {
    event.preventDefault();
    changePage();
});
ui["ip-filter"].addEventListener("input", () => changePage());
ui["protocol-filter"].addEventListener("change", () => changePage());
ui["event-filter"].addEventListener("input", () => changePage());
ui["channel-filter"].addEventListener("change", () => changePage());
ui["level-filter"].addEventListener("change", () => changePage());
ui.latest.addEventListener("click", () => changePage());
ui.older.addEventListener("click", () => changePage(state.next));
loadInterfaces();
loadChannels();
const linkedRecord = new URLSearchParams(location.search);
if (linkedRecord.get("source") === "system") selectSource("system");
const linkedSessionId = Number(linkedRecord.get("session"));
const linkedRecordId = Number(linkedRecord.get("record"));
if (Number.isSafeInteger(linkedSessionId) && linkedSessionId > 0) {
    selectSession(linkedSessionId);
    if (Number.isSafeInteger(linkedRecordId) && linkedRecordId > 0) inspectRecord(linkedRecordId);
}
refresh();
setInterval(refresh, 1500);
