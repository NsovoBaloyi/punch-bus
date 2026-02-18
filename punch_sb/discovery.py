"""Discover and enumerate Azure Service Bus resources."""

import logging
from datetime import datetime, timezone
from typing import Any

from rich.table import Table
from rich.console import Console

from punch_sb.connection import SBConnection

logger = logging.getLogger(__name__)
console = Console()


def enumerate_queues(conn: SBConnection) -> list[dict[str, Any]]:
    """List all queues and their properties."""
    admin = conn.get_admin_client()
    results = []
    for q in admin.list_queues():
        props = admin.get_queue_runtime_properties(q.name)
        info = {
            "name": q.name,
            "status": str(q.status),
            "max_size_mb": q.max_size_in_megabytes,
            "lock_duration": str(q.lock_duration),
            "requires_session": q.requires_session,
            "dead_lettering_on_expiration": q.dead_lettering_on_message_expiration,
            "requires_duplicate_detection": q.requires_duplicate_detection,
            "enable_partitioning": q.enable_partitioning,
            "max_delivery_count": q.max_delivery_count,
            "active_message_count": props.active_message_count,
            "dead_letter_message_count": props.dead_letter_message_count,
            "scheduled_message_count": props.scheduled_message_count,
            "total_message_count": props.total_message_count,
            "size_in_bytes": props.size_in_bytes,
            "authorization_rules": _get_auth_rules(admin, "queue", q.name),
        }
        results.append(info)
    return results


def enumerate_topics(conn: SBConnection) -> list[dict[str, Any]]:
    """List all topics and their subscriptions."""
    admin = conn.get_admin_client()
    results = []
    for t in admin.list_topics():
        props = admin.get_topic_runtime_properties(t.name)
        subs = list_subscriptions(conn, t.name)
        info = {
            "name": t.name,
            "status": str(t.status),
            "max_size_mb": t.max_size_in_megabytes,
            "requires_duplicate_detection": t.requires_duplicate_detection,
            "enable_partitioning": t.enable_partitioning,
            "support_ordering": t.support_ordering,
            "subscription_count": props.subscription_count,
            "scheduled_message_count": props.scheduled_message_count,
            "size_in_bytes": props.size_in_bytes,
            "subscriptions": subs,
            "authorization_rules": _get_auth_rules(admin, "topic", t.name),
        }
        results.append(info)
    return results


def list_subscriptions(conn: SBConnection, topic_name: str) -> list[dict[str, Any]]:
    """List subscriptions for a topic."""
    admin = conn.get_admin_client()
    results = []
    for s in admin.list_subscriptions(topic_name):
        props = admin.get_subscription_runtime_properties(topic_name, s.name)
        results.append({
            "name": s.name,
            "status": str(s.status),
            "lock_duration": str(s.lock_duration),
            "requires_session": s.requires_session,
            "max_delivery_count": s.max_delivery_count,
            "dead_lettering_on_expiration": s.dead_lettering_on_message_expiration,
            "active_message_count": props.active_message_count,
            "dead_letter_message_count": props.dead_letter_message_count,
            "total_message_count": props.total_message_count,
        })
    return results


def _get_auth_rules(admin, entity_type: str, entity_name: str) -> list[dict]:
    """Attempt to list authorization rules on an entity (queue/topic level SAS policies)."""
    rules = []
    try:
        if entity_type == "queue":
            q_props = admin.get_queue(entity_name)
            if q_props.authorization_rules:
                for r in q_props.authorization_rules:
                    rules.append({
                        "key_name": r.key_name,
                        "rights": [str(right) for right in r.rights],
                        "primary_key": r.primary_key if r.primary_key else "<hidden>",
                        "secondary_key": r.secondary_key if r.secondary_key else "<hidden>",
                    })
        elif entity_type == "topic":
            t_props = admin.get_topic(entity_name)
            if t_props.authorization_rules:
                for r in t_props.authorization_rules:
                    rules.append({
                        "key_name": r.key_name,
                        "rights": [str(right) for right in r.rights],
                        "primary_key": r.primary_key if r.primary_key else "<hidden>",
                        "secondary_key": r.secondary_key if r.secondary_key else "<hidden>",
                    })
    except Exception as e:
        logger.debug(f"Could not retrieve auth rules for {entity_type}/{entity_name}: {e}")
    return rules


def print_queue_table(queues: list[dict]):
    table = Table(title="Queues", show_lines=True)
    table.add_column("Name", style="cyan")
    table.add_column("Status")
    table.add_column("Active Msgs", justify="right")
    table.add_column("DLQ Msgs", justify="right")
    table.add_column("Size (bytes)", justify="right")
    table.add_column("Session?")
    table.add_column("Partitioned?")
    table.add_column("Max Delivery")
    table.add_column("SAS Policies")

    for q in queues:
        sas_count = len(q.get("authorization_rules", []))
        table.add_row(
            q["name"],
            q["status"],
            str(q["active_message_count"]),
            str(q["dead_letter_message_count"]),
            str(q["size_in_bytes"]),
            str(q["requires_session"]),
            str(q["enable_partitioning"]),
            str(q["max_delivery_count"]),
            str(sas_count),
        )
    console.print(table)


def print_topic_table(topics: list[dict]):
    table = Table(title="Topics", show_lines=True)
    table.add_column("Name", style="cyan")
    table.add_column("Status")
    table.add_column("Subscriptions", justify="right")
    table.add_column("Size (bytes)", justify="right")
    table.add_column("Partitioned?")
    table.add_column("SAS Policies")

    for t in topics:
        sas_count = len(t.get("authorization_rules", []))
        table.add_row(
            t["name"],
            t["status"],
            str(t["subscription_count"]),
            str(t["size_in_bytes"]),
            str(t["enable_partitioning"]),
            str(sas_count),
        )
    console.print(table)

    # Print subscription details
    for t in topics:
        if t["subscriptions"]:
            sub_table = Table(title=f"  Subscriptions for '{t['name']}'", show_lines=True)
            sub_table.add_column("Subscription", style="green")
            sub_table.add_column("Status")
            sub_table.add_column("Active Msgs", justify="right")
            sub_table.add_column("DLQ Msgs", justify="right")
            sub_table.add_column("Session?")
            for s in t["subscriptions"]:
                sub_table.add_row(
                    s["name"],
                    s["status"],
                    str(s["active_message_count"]),
                    str(s["dead_letter_message_count"]),
                    str(s["requires_session"]),
                )
            console.print(sub_table)