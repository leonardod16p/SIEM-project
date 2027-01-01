from contextlib import closing
from ipaddress import ip_address
from socket import AF_INET6, inet_ntop

from .windows_events import event_display
from .windows_processes import PROCESS_CHANNEL, PROCESS_EXITED, PROCESS_STARTED


KINDS = ("packet", "process", "windows")
PAGE_SIZE = 100
PEER_LIMIT = 20


def parse_cursor(value):
    if not value:
        return None
    timestamp, rank, record_id = map(int, value.split(":"))
    if timestamp < 0 or rank not in (0, 1) or record_id < 1:
        raise ValueError("Cursor inválido")
    return timestamp, rank, record_id


def parse_focus(value):
    if not value:
        return None
    if "%" in value:
        raise ValueError("Informe um IPv4 ou IPv6 sem a zona da interface.")
    address = ip_address(value)
    aliases = {address.compressed}
    if address.version == 6:
        aliases.add(address.exploded)
        aliases.add(inet_ntop(AF_INET6, address.packed).lower())
        if address.ipv4_mapped:
            aliases.add(f"::ffff:{address.ipv4_mapped}")
    return address.compressed, tuple(sorted(aliases))


def _matches(column, aliases):
    return column + " COLLATE NOCASE IN (" + ", ".join("?" for _ in aliases) + ")"


def timeline_page(store, kind, search, since, until, before, focus=None):
    conditions, values = [], []
    if since is not None:
        conditions.append("timestamp_us >= ?")
        values.append(since)
    if until is not None:
        conditions.append("timestamp_us <= ?")
        values.append(until)

    queries, parameters = [], []
    if focus or kind in ("", "packet"):
        where, args = conditions.copy(), values.copy()
        if search:
            where.append("""(instr(source_ip, ?) > 0 OR instr(destination_ip, ?) > 0
                             OR instr(lower(protocol), lower(?)) > 0)""")
            args.extend((search, search, search))
        if focus:
            aliases = focus[1]
            source_matches = _matches("source_ip", aliases)
            destination_matches = _matches("destination_ip", aliases)
            where.append(f"({source_matches} OR {destination_matches})")
            args.extend((*aliases, *aliases))
            focus_where, focus_parameters = where.copy(), args.copy()
        if before:
            where.append("(timestamp_us, 0, id) < (?, ?, ?)")
            args.extend(before)
        queries.append(_bounded("""
            SELECT 0 AS rank, id, session_id, timestamp_us,
                   source_ip, source_port, destination_ip, destination_port, protocol, length,
                   NULL AS channel, NULL AS provider, NULL AS event_code, NULL AS level,
                   NULL AS computer
            FROM packets
        """, where))
        parameters.extend(args)
    if not focus and kind in ("", "process", "windows"):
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
        db.execute("BEGIN")
        rows = [dict(row) for row in db.execute(sql, parameters)]
        summary = _ip_summary(db, focus_where, focus_parameters, aliases) if focus and not before else None
    page = rows[:PAGE_SIZE]
    cursor = None
    if len(rows) > PAGE_SIZE:
        last = page[-1]
        cursor = f"{last['timestamp_us']}:{last['rank']}:{last['id']}"
    result = {"events": [_normalize(row, focus) for row in page], "before": cursor}
    if focus:
        result["ip"] = focus[0]
        if summary is not None:
            result["summary"] = summary
    return result


def _ip_summary(db, where, parameters, aliases):
    source_matches = _matches("source_ip", aliases)
    destination_matches = _matches("destination_ip", aliases)
    conditions = " AND ".join(where)
    rows = db.execute(f"""
        WITH matched AS (
            SELECT source_ip, destination_ip, length,
                   {source_matches} AS from_ip, {destination_matches} AS to_ip
            FROM packets WHERE {conditions}
        ), directions AS (
            SELECT CASE WHEN from_ip AND to_ip THEN NULL
                        WHEN from_ip THEN destination_ip ELSE source_ip END AS peer,
                   CASE WHEN from_ip AND to_ip THEN 1 ELSE 0 END AS same_ip,
                   from_ip, length
            FROM matched
        ), peers AS (
            SELECT peer, same_ip, COUNT(*) AS packets, SUM(length) AS bytes,
                   SUM(CASE WHEN same_ip = 0 AND from_ip THEN 1 ELSE 0 END) AS sent,
                   SUM(CASE WHEN same_ip = 0 AND (from_ip IS NULL OR NOT from_ip)
                            THEN 1 ELSE 0 END) AS received
            FROM directions GROUP BY peer, same_ip
        )
        SELECT *, SUM(packets) OVER () AS total_packets,
                  SUM(bytes) OVER () AS total_bytes,
                  SUM(sent) OVER () AS total_sent,
                  SUM(received) OVER () AS total_received,
                  SUM(CASE WHEN same_ip THEN packets ELSE 0 END) OVER () AS total_same_ip,
                  COUNT(peer) OVER () AS peer_count
        FROM peers ORDER BY packets DESC, bytes DESC, peer LIMIT {PEER_LIMIT}
    """, (*aliases, *aliases, *parameters)).fetchall()
    totals = rows[0] if rows else None
    return {
        "packets": totals["total_packets"] if totals else 0,
        "bytes": totals["total_bytes"] if totals else 0,
        "sent": totals["total_sent"] if totals else 0,
        "received": totals["total_received"] if totals else 0,
        "same_ip": totals["total_same_ip"] if totals else 0,
        "peer_count": totals["peer_count"] if totals else 0,
        "peers": [{key: row[key] for key in ("peer", "same_ip", "packets", "bytes", "sent", "received")}
                  for row in rows],
    }


def _bounded(select, conditions):
    where = " WHERE " + " AND ".join(conditions) if conditions else ""
    return f"SELECT * FROM ({select}{where} ORDER BY timestamp_us DESC, id DESC LIMIT {PAGE_SIZE + 1})"


def _normalize(row, focus=None):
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
        if focus:
            aliases = focus[1]
            outgoing = (row["source_ip"] or "").lower() in aliases
            incoming = (row["destination_ip"] or "").lower() in aliases
            record["direction"] = "same" if outgoing and incoming else "sent" if outgoing else "received"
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
