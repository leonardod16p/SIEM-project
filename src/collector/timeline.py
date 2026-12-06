from contextlib import closing

from .windows_events import event_display
from .windows_processes import PROCESS_CHANNEL, PROCESS_EXITED, PROCESS_STARTED


KINDS = ("packet", "process", "windows")
PAGE_SIZE = 100


def parse_cursor(value):
    if not value:
        return None
    timestamp, rank, record_id = map(int, value.split(":"))
    if timestamp < 0 or rank not in (0, 1) or record_id < 1:
        raise ValueError("Cursor inválido")
    return timestamp, rank, record_id


def timeline_page(store, kind, search, since, until, before):
    conditions, values = [], []
    if since is not None:
        conditions.append("timestamp_us >= ?")
        values.append(since)
    if until is not None:
        conditions.append("timestamp_us <= ?")
        values.append(until)

    queries, parameters = [], []
    if kind in ("", "packet"):
        where, args = conditions.copy(), values.copy()
        if before:
            where.append("(timestamp_us, 0, id) < (?, ?, ?)")
            args.extend(before)
        if search:
            where.append("""(instr(source_ip, ?) > 0 OR instr(destination_ip, ?) > 0
                             OR instr(lower(protocol), lower(?)) > 0)""")
            args.extend((search, search, search))
        queries.append(_bounded("""
            SELECT 0 AS rank, id, session_id, timestamp_us,
                   source_ip, source_port, destination_ip, destination_port, protocol, length,
                   NULL AS channel, NULL AS provider, NULL AS event_code, NULL AS level,
                   NULL AS computer
            FROM packets
        """, where))
        parameters.extend(args)
    if kind in ("", "process", "windows"):
        where, args = conditions.copy(), values.copy()
        if before:
            where.append("(timestamp_us, 1, id) < (?, ?, ?)")
            args.extend(before)
        if kind:
            where.append("channel = ?" if kind == "process" else "channel <> ?")
            args.append(PROCESS_CHANNEL)
        if search:
            where.append("""(instr(lower(provider), lower(?)) > 0
                             OR instr(lower(channel), lower(?)) > 0
                             OR instr(lower(computer), lower(?)) > 0 OR CAST(event_code AS TEXT) = ?)""")
            args.extend((search, search, search, search))
        queries.append(_bounded("""
            SELECT 1 AS rank, id, session_id, timestamp_us,
                   NULL AS source_ip, NULL AS source_port, NULL AS destination_ip,
                   NULL AS destination_port, NULL AS protocol, NULL AS length,
                   channel, provider, event_code, level, computer
            FROM system_events
        """, where))
        parameters.extend(args)

    sql = " UNION ALL ".join(queries) + f" ORDER BY timestamp_us DESC, rank DESC, id DESC LIMIT {PAGE_SIZE + 1}"
    with closing(store.connect()) as db:
        rows = [dict(row) for row in db.execute(sql, parameters)]
    page = rows[:PAGE_SIZE]
    cursor = None
    if len(rows) > PAGE_SIZE:
        last = page[-1]
        cursor = f"{last['timestamp_us']}:{last['rank']}:{last['id']}"
    return {"events": [_normalize(row) for row in page], "before": cursor}


def _bounded(select, conditions):
    where = " WHERE " + " AND ".join(conditions) if conditions else ""
    return f"SELECT * FROM ({select}{where} ORDER BY timestamp_us DESC, id DESC LIMIT {PAGE_SIZE + 1})"


def _normalize(row):
    source = "system" if row["rank"] else "network"
    record = {
        "key": f"{source}:{row['id']}",
        "source": source,
        "session_id": row["session_id"],
        "record_id": row["id"],
        "timestamp_us": row["timestamp_us"],
        "host": row["computer"] or None,
        "level": row["level"],
    }
    if source == "network":
        return {
            **record,
            "kind": "packet",
            "source_label": "Rede",
            "time_basis": "captured",
            "action": "Pacote observado",
            "network": {key: row[key] for key in (
                "source_ip", "source_port", "destination_ip", "destination_port", "protocol", "length",
            )},
        }
    if row["channel"] == PROCESS_CHANNEL:
        actions = {PROCESS_STARTED: "Processo iniciado", PROCESS_EXITED: "Processo encerrado"}
        return {
            **record,
            "kind": "process",
            "source_label": "Processos",
            "time_basis": "observed",
            "action": actions.get(row["event_code"], "Atividade de processo"),
            "executable": row["provider"],
        }
    display = event_display(row)
    return {
        **record,
        "kind": "windows",
        "source_label": display["source_label"],
        "time_basis": "reported",
        "action": display["action"] or f"Evento {row['event_code']}",
        "windows": {"channel": row["channel"], "provider": row["provider"], "event_code": row["event_code"]},
    }
