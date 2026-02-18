"""Message sniffing, dumping, injecting, and manipulation."""

import json
import logging
import time
from datetime import datetime, timezone, timedelta
from typing import Optional

from azure.servicebus import ServiceBusClient, ServiceBusMessage, ServiceBusReceiveMode
from azure.servicebus.management import ServiceBusAdministrationClient
from rich.console import Console
from rich.table import Table
from rich.syntax import Syntax

from punch_sb.connection import SBConnection

logger = logging.getLogger(__name__)
console = Console()


def sniff_messages(
    conn: SBConnection,
    entity: str,
    entity_type: str = "queue",
    subscription: Optional[str] = None,
    max_messages: int = 10,
    timeout: int = 5,
    save_file: Optional[str] = None,
) -> list[dict]:
    """Peek at messages without consuming them (non-destructive)."""
    client = conn.get_client()
    messages_data = []

    if entity_type == "queue":
        receiver = client.get_queue_receiver(entity, receive_mode=ServiceBusReceiveMode.PEEK_LOCK)
    elif entity_type == "topic" and subscription:
        receiver = client.get_subscription_receiver(
            entity, subscription, receive_mode=ServiceBusReceiveMode.PEEK_LOCK
        )
    elif entity_type == "deadletter":
        receiver = client.get_queue_receiver(
            entity,
            sub_queue="deadletter",
            receive_mode=ServiceBusReceiveMode.PEEK_LOCK,
        )
    else:
        raise ValueError("For topics, provide a subscription name")

    with receiver:
        peeked = receiver.peek_messages(max_message_count=max_messages)
        for msg in peeked:
            msg_info = _extract_message_info(msg)
            messages_data.append(msg_info)

    if save_file:
        with open(save_file, "w") as f:
            json.dump(messages_data, f, indent=2, default=str)
        console.print(f"[green]Saved {len(messages_data)} messages to {save_file}[/green]")

    _print_messages(messages_data)
    return messages_data


def dump_messages(
    conn: SBConnection,
    entity: str,
    entity_type: str = "queue",
    subscription: Optional[str] = None,
    max_messages: int = 100,
    timeout: int = 10,
    save_file: Optional[str] = None,
) -> list[dict]:
    """Receive and consume messages (destructive — removes from queue)."""
    client = conn.get_client()
    messages_data = []

    if entity_type == "queue":
        receiver = client.get_queue_receiver(
            entity, receive_mode=ServiceBusReceiveMode.RECEIVE_AND_DELETE
        )
    elif entity_type == "topic" and subscription:
        receiver = client.get_subscription_receiver(
            entity, subscription,
            receive_mode=ServiceBusReceiveMode.RECEIVE_AND_DELETE,
        )
    else:
        raise ValueError("For topics provide a subscription name")

    with receiver:
        received = receiver.receive_messages(
            max_message_count=max_messages, max_wait_time=timeout
        )
        for msg in received:
            msg_info = _extract_message_info(msg)
            messages_data.append(msg_info)

    if save_file:
        with open(save_file, "w") as f:
            json.dump(messages_data, f, indent=2, default=str)
        console.print(f"[green]Saved {len(messages_data)} messages to {save_file}[/green]")

    console.print(f"[bold red]DESTRUCTIVE: Consumed {len(messages_data)} messages[/bold red]")
    _print_messages(messages_data)
    return messages_data


def inject_message(
    conn: SBConnection,
    entity: str,
    entity_type: str = "queue",
    body: str = "",
    content_type: Optional[str] = None,
    subject: Optional[str] = None,
    correlation_id: Optional[str] = None,
    message_id: Optional[str] = None,
    custom_properties: Optional[dict] = None,
    session_id: Optional[str] = None,
    count: int = 1,
):
    """Send crafted messages to a queue or topic."""
    client = conn.get_client()

    if entity_type == "queue":
        sender = client.get_queue_sender(entity)
    else:
        sender = client.get_topic_sender(entity)

    with sender:
        for i in range(count):
            msg = ServiceBusMessage(body)
            if content_type:
                msg.content_type = content_type
            if subject:
                msg.subject = subject
            if correlation_id:
                msg.correlation_id = correlation_id
            if message_id:
                msg.message_id = f"{message_id}-{i}" if count > 1 else message_id
            if session_id:
                msg.session_id = session_id
            if custom_properties:
                msg.application_properties = {
                    k.encode(): v.encode() if isinstance(v, str) else v
                    for k, v in custom_properties.items()
                }
            sender.send_messages(msg)

    console.print(f"[green]Injected {count} message(s) into {entity_type} '{entity}'[/green]")


def flood_messages(
    conn: SBConnection,
    entity: str,
    entity_type: str = "queue",
    body: str = "FLOOD",
    count: int = 1000,
    batch_size: int = 50,
):
    """Flood a queue/topic with messages (DoS testing)."""
    client = conn.get_client()
    if entity_type == "queue":
        sender = client.get_queue_sender(entity)
    else:
        sender = client.get_topic_sender(entity)

    sent = 0
    with sender:
        while sent < count:
            batch = sender.create_message_batch()
            for _ in range(min(batch_size, count - sent)):
                try:
                    batch.add_message(ServiceBusMessage(body))
                except ValueError:
                    break
            sender.send_messages(batch)
            sent += len(batch)
            console.print(f"  Sent {sent}/{count}...", end="\r")

    console.print(f"\n[bold red]Flooded {entity_type} '{entity}' with {sent} messages[/bold red]")


def replay_messages(
    conn: SBConnection,
    source_file: str,
    target_entity: str,
    entity_type: str = "queue",
):
    """Replay previously captured messages from a JSON dump file."""
    with open(source_file) as f:
        messages = json.load(f)

    client = conn.get_client()
    if entity_type == "queue":
        sender = client.get_queue_sender(target_entity)
    else:
        sender = client.get_topic_sender(target_entity)

    with sender:
        for m in messages:
            msg = ServiceBusMessage(m.get("body", ""))
            if m.get("content_type"):
                msg.content_type = m["content_type"]
            if m.get("subject"):
                msg.subject = m["subject"]
            if m.get("correlation_id"):
                msg.correlation_id = m["correlation_id"]
            if m.get("application_properties"):
                msg.application_properties = {
                    k.encode(): v.encode() if isinstance(v, str) else v
                    for k, v in m["application_properties"].items()
                }
            sender.send_messages(msg)

    console.print(
        f"[green]Replayed {len(messages)} messages to {entity_type} '{target_entity}'[/green]"
    )


def _extract_message_info(msg) -> dict:
    body = str(msg)
    try:
        body = msg.body.decode("utf-8") if isinstance(msg.body, bytes) else str(msg)
    except Exception:
        body = str(msg)

    app_props = {}
    if msg.application_properties:
        app_props = {
            (k.decode() if isinstance(k, bytes) else str(k)):
            (v.decode() if isinstance(v, bytes) else str(v))
            for k, v in msg.application_properties.items()
        }

    return {
        "message_id": msg.message_id,
        "body": body,
        "content_type": msg.content_type,
        "subject": msg.subject,
        "correlation_id": msg.correlation_id,
        "session_id": msg.session_id,
        "enqueued_time": str(msg.enqueued_time_utc) if msg.enqueued_time_utc else None,
        "sequence_number": msg.sequence_number,
        "application_properties": app_props,
        "time_to_live": str(msg.time_to_live) if msg.time_to_live else None,
    }


def _print_messages(messages: list[dict]):
    if not messages:
        console.print("[yellow]No messages found[/yellow]")
        return

    for i, m in enumerate(messages):
        console.print(f"\n[bold cyan]── Message {i + 1} ──[/bold cyan]")
        console.print(f"  ID:             {m['message_id']}")
        console.print(f"  Sequence:       {m['sequence_number']}")
        console.print(f"  Content-Type:   {m['content_type']}")
        console.print(f"  Subject:        {m['subject']}")
        console.print(f"  Correlation ID: {m['correlation_id']}")
        console.print(f"  Session ID:     {m['session_id']}")
        console.print(f"  Enqueued:       {m['enqueued_time']}")
        console.print(f"  TTL:            {m['time_to_live']}")
        if m["application_properties"]:
            console.print(f"  Properties:     {json.dumps(m['application_properties'], indent=4)}")

        # Pretty-print body
        body = m["body"]
        try:
            parsed = json.loads(body)
            body = json.dumps(parsed, indent=2)
            console.print("  Body:")
            console.print(Syntax(body, "json", padding=1))
        except (json.JSONDecodeError, TypeError):
            console.print(f"  Body:           {body[:500]}")