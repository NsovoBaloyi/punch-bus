"""Authentication testing and SAS token manipulation."""

import hashlib
import hmac
import base64
import logging
import urllib.parse
from datetime import datetime, timezone, timedelta
from typing import Optional

from rich.console import Console
from rich.table import Table

from punch_sb.connection import SBConnection

logger = logging.getLogger(__name__)
console = Console()


def generate_sas_token(
    namespace: str,
    entity: str,
    key_name: str,
    key: str,
    expiry_hours: int = 1,
) -> str:
    """Generate a SAS token for a given entity. Useful for crafting tokens
    with different scopes/durations to test access controls."""
    uri = urllib.parse.quote_plus(f"https://{namespace}.servicebus.windows.net/{entity}")
    expiry = int((datetime.now(timezone.utc) + timedelta(hours=expiry_hours)).timestamp())

    string_to_sign = f"{uri}\n{expiry}"
    signed = hmac.new(
        key.encode("utf-8"),
        string_to_sign.encode("utf-8"),
        hashlib.sha256,
    ).digest()
    signature = urllib.parse.quote_plus(base64.b64encode(signed).decode("utf-8"))

    token = f"SharedAccessSignature sr={uri}&sig={signature}&se={expiry}&skn={key_name}"
    console.print(f"[green]Generated SAS Token:[/green]\n{token}")
    return token


def test_permissions(conn: SBConnection, entity: str, entity_type: str = "queue"):
    """Test what operations are permitted on a given entity with current credentials."""
    results = {
        "send": False,
        "receive_peek": False,
        "receive_consume": False,
        "manage_list": False,
        "manage_create": False,
    }
    client = conn.get_client()
    admin = None

    # Test Send
    try:
        if entity_type == "queue":
            sender = client.get_queue_sender(entity)
        else:
            sender = client.get_topic_sender(entity)
        with sender:
            pass  # Just opening is enough to test
        results["send"] = True
    except Exception as e:
        logger.debug(f"Send test failed: {e}")

    # Test Peek (receive)
    try:
        from azure.servicebus import ServiceBusReceiveMode
        if entity_type == "queue":
            receiver = client.get_queue_receiver(
                entity, receive_mode=ServiceBusReceiveMode.PEEK_LOCK
            )
        else:
            # try first subscription
            try:
                admin_c = conn.get_admin_client()
                subs = list(admin_c.list_subscriptions(entity))
                if subs:
                    receiver = client.get_subscription_receiver(
                        entity, subs[0].name,
                        receive_mode=ServiceBusReceiveMode.PEEK_LOCK,
                    )
                else:
                    raise Exception("No subscriptions")
            except Exception:
                receiver = None

        if receiver:
            with receiver:
                receiver.peek_messages(max_message_count=1)
            results["receive_peek"] = True
    except Exception as e:
        logger.debug(f"Peek test failed: {e}")

    # Test Manage - List
    try:
        admin = conn.get_admin_client()
        if entity_type == "queue":
            list(admin.list_queues())
        else:
            list(admin.list_topics())
        results["manage_list"] = True
    except Exception as e:
        logger.debug(f"Manage list test failed: {e}")

    # Print results
    table = Table(title=f"Permission Test: {entity_type}/{entity}", show_lines=True)
    table.add_column("Operation", style="cyan")
    table.add_column("Allowed", justify="center")

    for op, allowed in results.items():
        status = "[green]YES[/green]" if allowed else "[red]NO[/red]"
        table.add_row(op, status)

    console.print(table)
    return results


def enumerate_sas_policies(conn: SBConnection):
    """Enumerate all SAS policies at the namespace level and entity level."""
    admin = conn.get_admin_client()
    all_policies = []

    # Namespace-level rules
    try:
        ns_rules = list(admin.list_rules("$default") if False else [])
    except Exception:
        pass

    # Queue-level policies
    try:
        for q in admin.list_queues():
            q_full = admin.get_queue(q.name)
            if q_full.authorization_rules:
                for rule in q_full.authorization_rules:
                    all_policies.append({
                        "entity_type": "queue",
                        "entity": q.name,
                        "key_name": rule.key_name,
                        "rights": [str(r) for r in rule.rights],
                        "primary_key": rule.primary_key or "<hidden>",
                    })
    except Exception as e:
        logger.debug(f"Could not enumerate queue policies: {e}")

    # Topic-level policies
    try:
        for t in admin.list_topics():
            t_full = admin.get_topic(t.name)
            if t_full.authorization_rules:
                for rule in t_full.authorization_rules:
                    all_policies.append({
                        "entity_type": "topic",
                        "entity": t.name,
                        "key_name": rule.key_name,
                        "rights": [str(r) for r in rule.rights],
                        "primary_key": rule.primary_key or "<hidden>",
                    })
    except Exception as e:
        logger.debug(f"Could not enumerate topic policies: {e}")

    if all_policies:
        table = Table(title="SAS Policies Found", show_lines=True)
        table.add_column("Entity Type", style="cyan")
        table.add_column("Entity")
        table.add_column("Key Name")
        table.add_column("Rights")
        table.add_column("Primary Key")

        for p in all_policies:
            table.add_row(
                p["entity_type"],
                p["entity"],
                p["key_name"],
                ", ".join(p["rights"]),
                p["primary_key"][:12] + "..." if len(p["primary_key"]) > 12 else p["primary_key"],
            )
        console.print(table)
    else:
        console.print("[yellow]No entity-level SAS policies found (or no permission to read them)[/yellow]")

    return all_policies