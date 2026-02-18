"""CLI interface for punch-sb Tool."""

import click
from punch_sb.__init__ import __version__
from rich.console import Console

from punch_sb.connection import SBConnection
from punch_sb.utils import setup_logging, export_results, load_config



NAME = 'punch-sb'
console = Console()
BANNER = rf"""
__________                    .__                ___________________ 
\______   \__ __  ____   ____ |  |__            /   _____/\______   \
 |     ___/  |  \/    \_/ ___\|  |  \   ______  \_____  \  |    |  _/
 |    |   |  |  /   |  \  \___|   Y  \ /_____/  /        \ |    |   \
 |____|   |____/|___|  /\___  >___|  /         /_______  / |______  /
                     \/     \/     \/                  \/         \/ 
                                v{__version__}
            A small utility to play with Azure Service Bus
"""


def _build_connection(ctx) -> SBConnection:
    return SBConnection(
        namespace=ctx.obj["namespace"],
        connection_string=ctx.obj.get("connection_string"),
        tenant_id=ctx.obj.get("tenant_id"),
        client_id=ctx.obj.get("client_id"),
        client_secret=ctx.obj.get("client_secret"),
        sas_key_name=ctx.obj.get("sas_key_name"),
        sas_key=ctx.obj.get("sas_key"),
        use_default_credential=ctx.obj.get("default_cred", False),
    )


@click.group()
@click.option("--namespace", "-n", help="Service Bus namespace (e.g. mynamespace)")
@click.option("--connection-string", "-c", envvar="AZURE_SB_CONNECTION_STRING", help="Full connection string")
@click.option("--sas-key-name", help="SAS policy name")
@click.option("--sas-key", help="SAS key value")
@click.option("--tenant-id", envvar="AZURE_TENANT_ID", help="AAD tenant ID")
@click.option("--client-id", envvar="AZURE_CLIENT_ID", help="AAD client/app ID")
@click.option("--client-secret", envvar="AZURE_CLIENT_SECRET", help="AAD client secret")
@click.option("--default-cred", is_flag=True, help="Use DefaultAzureCredential")
@click.option("--config", type=click.Path(exists=True), help="YAML config file")
@click.option("--verbose", "-v", is_flag=True, help="Enable debug logging")
@click.pass_context
def main(ctx, namespace, connection_string, sas_key_name, sas_key,
         tenant_id, client_id, client_secret, default_cred, config, verbose):
    """Azure Service Bus Penetration Testing Tool."""
    console.print(BANNER, style="bold red")
    setup_logging(verbose)

    ctx.ensure_object(dict)

    if config:
        cfg = load_config(config)
        ctx.obj.update(cfg)

    ctx.obj["namespace"] = namespace
    if connection_string:
        ctx.obj["connection_string"] = connection_string
    if sas_key_name:
        ctx.obj["sas_key_name"] = sas_key_name
    if sas_key:
        ctx.obj["sas_key"] = sas_key
    if tenant_id:
        ctx.obj["tenant_id"] = tenant_id
    if client_id:
        ctx.obj["client_id"] = client_id
    if client_secret:
        ctx.obj["client_secret"] = client_secret
    ctx.obj["default_cred"] = default_cred


# ── Discovery ──────────────────────────────────────────────────────────────────

@main.group()
def discover():
    """Enumerate and discover Service Bus resources."""
    pass


@discover.command("queues")
@click.option("--output", "-o", help="Export results to file")
@click.pass_context
def discover_queues(ctx, output):
    """Enumerate all queues and their properties."""
    from punch_sb.discovery import enumerate_queues, print_queue_table
    conn = _build_connection(ctx)
    queues = enumerate_queues(conn)
    print_queue_table(queues)
    if output:
        export_results({"queues": queues}, output)


@discover.command("topics")
@click.option("--output", "-o", help="Export results to file")
@click.pass_context
def discover_topics(ctx, output):
    """Enumerate all topics and subscriptions."""
    from punch_sb.discovery import enumerate_topics, print_topic_table
    conn = _build_connection(ctx)
    topics = enumerate_topics(conn)
    print_topic_table(topics)
    if output:
        export_results({"topics": topics}, output)


@discover.command("all")
@click.option("--output", "-o", help="Export results to file")
@click.pass_context
def discover_all(ctx, output):
    """Full enumeration of the namespace."""
    from punch_sb.discovery import (
        enumerate_queues, enumerate_topics, print_queue_table, print_topic_table,
    )
    conn = _build_connection(ctx)
    queues = enumerate_queues(conn)
    topics = enumerate_topics(conn)
    print_queue_table(queues)
    print_topic_table(topics)
    if output:
        export_results({"queues": queues, "topics": topics}, output)


# ── Messages ───────────────────────────────────────────────────────────────────

@main.group()
def messages():
    """Sniff, dump, inject, and replay messages."""
    pass


@messages.command("sniff")
@click.option("--queue", "-q", help="Queue name")
@click.option("--topic", "-t", help="Topic name")
@click.option("--subscription", "-s", help="Subscription name (required for topics)")
@click.option("--dlq", is_flag=True, help="Read from dead-letter queue")
@click.option("--max-messages", "-m", default=10, help="Max messages to peek")
@click.option("--save", help="Save messages to JSON file")
@click.pass_context
def sniff(ctx, queue, topic, subscription, dlq, max_messages, save):
    """Peek at messages without consuming them."""
    from punch_sb.messages import sniff_messages
    conn = _build_connection(ctx)

    if dlq and queue:
        sniff_messages(conn, queue, "deadletter", max_messages=max_messages, save_file=save)
    elif queue:
        sniff_messages(conn, queue, "queue", max_messages=max_messages, save_file=save)
    elif topic and subscription:
        sniff_messages(conn, topic, "topic", subscription, max_messages=max_messages, save_file=save)
    else:
        raise click.UsageError("Specify --queue or --topic with --subscription")


@messages.command("dump")
@click.option("--queue", "-q", help="Queue name")
@click.option("--topic", "-t", help="Topic name")
@click.option("--subscription", "-s", help="Subscription name")
@click.option("--max-messages", "-m", default=100, help="Max messages")
@click.option("--timeout", default=10, help="Receive timeout in seconds")
@click.option("--save", help="Save messages to JSON file")
@click.pass_context
def dump(ctx, queue, topic, subscription, max_messages, timeout, save):
    """Consume and dump messages (destructive!)."""
    from punch_sb.messages import dump_messages
    conn = _build_connection(ctx)

    if queue:
        dump_messages(conn, queue, "queue", max_messages=max_messages, timeout=timeout, save_file=save)
    elif topic and subscription:
        dump_messages(conn, topic, "topic", subscription, max_messages=max_messages, timeout=timeout, save_file=save)
    else:
        raise click.UsageError("Specify --queue or --topic with --subscription")


@messages.command("inject")
@click.option("--queue", "-q", help="Queue name")
@click.option("--topic", "-t", help="Topic name")
@click.option("--body", "-b", required=True, help="Message body")
@click.option("--content-type", help="Content-Type header")
@click.option("--subject", help="Message subject")
@click.option("--correlation-id", help="Correlation ID")
@click.option("--message-id", help="Message ID")
@click.option("--session-id", help="Session ID (for session-enabled entities)")
@click.option("--properties", "-p", help='Custom properties as JSON: {"key":"value"}')
@click.option("--count", default=1, help="Number of messages to send")
@click.pass_context
def inject(ctx, queue, topic, body, content_type, subject,
           correlation_id, message_id, session_id, properties, count):
    """Inject crafted messages into a queue or topic."""
    from punch_sb.messages import inject_message
    conn = _build_connection(ctx)

    custom_props = json.loads(properties) if properties else None
    entity = queue or topic
    entity_type = "queue" if queue else "topic"

    if not entity:
        raise click.UsageError("Specify --queue or --topic")

    inject_message(
        conn, entity, entity_type, body=body,
        content_type=content_type, subject=subject,
        correlation_id=correlation_id, message_id=message_id,
        custom_properties=custom_props, session_id=session_id,
        count=count,
    )


@messages.command("flood")
@click.option("--queue", "-q", help="Queue name")
@click.option("--topic", "-t", help="Topic name")
@click.option("--body", "-b", default="FLOOD", help="Message body")
@click.option("--count", default=1000, help="Number of messages")
@click.pass_context
def flood(ctx, queue, topic, body, count):
    """Flood a queue/topic with messages (DoS test)."""
    from punch_sb.messages import flood_messages
    conn = _build_connection(ctx)

    entity = queue or topic
    entity_type = "queue" if queue else "topic"

    if not entity:
        raise click.UsageError("Specify --queue or --topic")

    flood_messages(conn, entity, entity_type, body=body, count=count)


@messages.command("replay")
@click.option("--file", "-f", "source_file", required=True, help="JSON file with captured messages")
@click.option("--queue", "-q", help="Target queue")
@click.option("--topic", "-t", help="Target topic")
@click.pass_context
def replay(ctx, source_file, queue, topic):
    """Replay previously captured messages."""
    from punch_sb.messages import replay_messages
    conn = _build_connection(ctx)

    entity = queue or topic
    entity_type = "queue" if queue else "topic"

    if not entity:
        raise click.UsageError("Specify --queue or --topic")

    replay_messages(conn, source_file, entity, entity_type)


# ── Auth ───────────────────────────────────────────────────────────────────────

@main.group()
def auth():
    """Authentication and authorization testing."""
    pass


@auth.command("test-perms")
@click.option("--queue", "-q", help="Queue to test")
@click.option("--topic", "-t", help="Topic to test")
@click.pass_context
def test_perms(ctx, queue, topic):
    """Test permissions on a specific entity."""
    from punch_sb.auth import test_permissions
    conn = _build_connection(ctx)

    entity = queue or topic
    entity_type = "queue" if queue else "topic"

    if not entity:
        raise click.UsageError("Specify --queue or --topic")

    test_permissions(conn, entity, entity_type)


@auth.command("enum-sas")
@click.pass_context
def enum_sas(ctx):
    """Enumerate SAS policies across all entities."""
    from punch_sb.auth import enumerate_sas_policies
    conn = _build_connection(ctx)
    enumerate_sas_policies(conn)


@auth.command("gen-token")
@click.option("--entity", "-e", required=True, help="Entity path (queue or topic name)")
@click.option("--key-name", required=True, help="SAS key name")
@click.option("--key", required=True, help="SAS key value")
@click.option("--hours", default=1, help="Token validity in hours")
@click.pass_context
def gen_token(ctx, entity, key_name, key, hours):
    """Generate a SAS token for an entity."""
    from punch_sb.auth import generate_sas_token
    generate_sas_token(ctx.obj["namespace"], entity, key_name, key, hours)


# ── Exploit ────────────────────────────────────────────────────────────────────

@main.group()
def exploit():
    """Security testing and exploit modules."""
    pass


@exploit.command("audit")
@click.option("--output", "-o", help="Export findings to file")
@click.pass_context
def audit(ctx, output):
    """Run a comprehensive security audit."""
    from punch_sb.exploits import security_audit
    conn = _build_connection(ctx)
    results = security_audit(conn)
    if output:
        export_results(results, output)


@exploit.command("inject-payloads")
@click.option("--queue", "-q", help="Target queue")
@click.option("--topic", "-t", help="Target topic")
@click.option("--payloads-file", help="Custom payloads file (one per line)")
@click.pass_context
def inject_payloads(ctx, queue, topic, payloads_file):
    """Test injection of crafted payloads (XXE, SSRF, deserialization, etc.)."""
    from punch_sb.exploits import test_message_injection
    conn = _build_connection(ctx)

    entity = queue or topic
    entity_type = "queue" if queue else "topic"

    if not entity:
        raise click.UsageError("Specify --queue or --topic")

    payloads = None
    if payloads_file:
        with open(payloads_file) as f:
            payloads = [line.strip() for line in f if line.strip()]

    test_message_injection(conn, entity, entity_type, payloads)


@exploit.command("hijack-sub")
@click.option("--topic", "-t", required=True, help="Topic to test")
@click.pass_context
def hijack_sub(ctx, topic):
    """Test if you can create a subscription to intercept topic messages."""
    from punch_sb.exploits import test_topic_subscription_hijack
    conn = _build_connection(ctx)
    test_topic_subscription_hijack(conn, topic)


@exploit.command("test-manage")
@click.pass_context
def test_manage(ctx):
    """Test if credentials have Manage permissions (queue creation)."""
    from punch_sb.exploits import test_queue_creation
    conn = _build_connection(ctx)
    test_queue_creation(conn)


@main.group()
def enum():
    """Namespace enumeration and reconnaissance."""
    pass

@enum.command("mutate")
@click.option("--words", "-w", required=True, help="Comma-separated base words (e.g. 'contoso,fabrikam')")
@click.option("--output", "-o", required=True, help="Output wordlist file")
@click.pass_context
def mutate_wordlist(ctx, words, output):
    """Generate a mutated wordlist from base org/company names."""
    from punch_sb.enum_namespace import generate_mutations
    base = [w.strip() for w in words.split(",")]
    mutations = generate_mutations(base)
    with open(output, "w") as f:
        for m in mutations:
            f.write(m + "\n")
    console.print(f"[green]Generated {len(mutations)} mutations → {output}[/green]")

@enum.command()
@click.option("--wordlist", "-w", required=True, type=click.Path(exists=True),
              help="Path to wordlist file (one name per line)")
@click.option("--method", "-m", type=click.Choice(["dns", "https"]), default="dns",
              help="Probe method: dns (fast) or https (more info)")
@click.option("--threads", "-t", default=50, help="Number of concurrent threads")
@click.option("--timeout", default=5, help="HTTP timeout in seconds (https method only)")
@click.option("--prefix", help="Prefix to prepend to each word (e.g. 'contoso-')")
@click.option("--suffix", help="Suffix to append to each word (e.g. '-prod')")
@click.option("--output", "-o", help="Save results to JSON file")
def namespaces(wordlist, method, threads, timeout, prefix, suffix, output):
    """Enumerate Azure Service Bus namespaces from a wordlist."""
    
    from punch_sb.enum_namespace import enumerate_namespaces
    enumerate_namespaces(
        wordlist=wordlist,
        method=method,
        threads=threads,
        timeout=timeout,
        prefix=prefix,
        suffix=suffix,
        save_file=output,
    )



if __name__ == "__main__":
    main()