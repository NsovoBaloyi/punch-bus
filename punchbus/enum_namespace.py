"""Enumerate valid Azure Service Bus namespaces from a wordlist."""

import asyncio
import socket
import logging
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Optional

import requests
from rich.console import Console
from rich.table import Table
from rich.progress import Progress, SpinnerColumn, BarColumn, TextColumn

logger = logging.getLogger(__name__)
console = Console()

SB_SUFFIX = ".servicebus.windows.net"


def _check_namespace_dns(name: str) -> dict:
    """Check if a namespace exists via DNS resolution."""
    fqdn = f"{name}{SB_SUFFIX}"
    result = {"namespace": name, "fqdn": fqdn, "exists": False, "ip": None, "method": "dns"}
    try:
        ip = socket.gethostbyname(fqdn)
        result["exists"] = True
        result["ip"] = ip
    except socket.gaierror:
        pass
    return result


def _check_namespace_https(name: str, timeout: int = 5) -> dict:
    """Check namespace existence via HTTPS probe to the management endpoint."""
    fqdn = f"{name}{SB_SUFFIX}"
    url = f"https://{fqdn}/"
    result = {
        "namespace": name,
        "fqdn": fqdn,
        "exists": False,
        "ip": None,
        "status_code": None,
        "method": "https",
    }
    try:
        resp = requests.get(url, timeout=timeout, allow_redirects=False)
        result["status_code"] = resp.status_code
        # A valid namespace returns 401 or other HTTP response; connection refused / DNS fail means invalid
        result["exists"] = True
        try:
            result["ip"] = socket.gethostbyname(fqdn)
        except socket.gaierror:
            pass
    except requests.exceptions.ConnectionError:
        # Could be DNS failure or connection refused — try DNS separately
        try:
            ip = socket.gethostbyname(fqdn)
            result["exists"] = True
            result["ip"] = ip
        except socket.gaierror:
            pass
    except requests.exceptions.Timeout:
        pass
    except Exception as e:
        logger.debug(f"Error checking {fqdn}: {e}")
    return result


def enumerate_namespaces(
    wordlist: str,
    method: str = "dns",
    threads: int = 50,
    timeout: int = 5,
    prefix: Optional[str] = None,
    suffix: Optional[str] = None,
    save_file: Optional[str] = None,
) -> list[dict]:
    """
    Enumerate Azure Service Bus namespaces from a wordlist.

    Args:
        wordlist: Path to a file with one name per line.
        method: 'dns' for DNS-only or 'https' for HTTPS probe.
        threads: Number of concurrent threads.
        timeout: HTTP timeout in seconds (only for https method).
        prefix: Optional prefix to prepend to each word.
        suffix: Optional suffix to append to each word.
        save_file: Optional file path to write results.
    """
    with open(wordlist) as f:
        names = [line.strip() for line in f if line.strip() and not line.startswith("#")]

    # Apply prefix/suffix mutations
    if prefix or suffix:
        mutated = []
        for name in names:
            base = f"{prefix or ''}{name}{suffix or ''}"
            mutated.append(base)
            # Also try common patterns
            if prefix:
                mutated.append(f"{name}-{prefix.rstrip('-')}")
            if suffix:
                mutated.append(f"{suffix.lstrip('-')}-{name}")
        names = list(dict.fromkeys(mutated))  # deduplicate, preserve order

    check_fn = _check_namespace_https if method == "https" else _check_namespace_dns

    found = []
    total = len(names)

    console.print(f"[bold]Enumerating {total} namespace candidates ({method} method, {threads} threads)[/bold]\n")

    with Progress(
        SpinnerColumn(),
        TextColumn("[progress.description]{task.description}"),
        BarColumn(),
        TextColumn("{task.completed}/{task.total}"),
        console=console,
    ) as progress:
        task = progress.add_task("Probing namespaces...", total=total)

        with ThreadPoolExecutor(max_workers=threads) as pool:
            if method == "https":
                futures = {pool.submit(check_fn, name, timeout): name for name in names}
            else:
                futures = {pool.submit(check_fn, name): name for name in names}

            for future in as_completed(futures):
                result = future.result()
                progress.advance(task)
                if result["exists"]:
                    found.append(result)
                    progress.console.print(
                        f"  [green]FOUND:[/green] {result['fqdn']}"
                        + (f"  ({result['ip']})" if result.get("ip") else "")
                        + (f"  [HTTP {result['status_code']}]" if result.get("status_code") else "")
                    )

    # Print summary table
    console.print()
    if found:
        table = Table(title=f"Valid Service Bus Namespaces ({len(found)} found)", show_lines=True)
        table.add_column("Namespace", style="cyan")
        table.add_column("FQDN")
        table.add_column("IP Address")
        if method == "https":
            table.add_column("HTTP Status")

        for r in sorted(found, key=lambda x: x["namespace"]):
            row = [r["namespace"], r["fqdn"], r.get("ip") or "N/A"]
            if method == "https":
                row.append(str(r.get("status_code") or "N/A"))
            table.add_row(*row)

        console.print(table)
    else:
        console.print("[yellow]No valid namespaces found.[/yellow]")

    # Save results
    if save_file:
        import json
        with open(save_file, "w") as f:
            json.dump(found, f, indent=2)
        console.print(f"[green]Results saved to {save_file}[/green]")

    return found


def generate_mutations(base_words: list[str]) -> list[str]:
    """Generate common namespace mutations from a base word list.
    Useful for targeted orgs — e.g. 'contoso' produces:
      contoso, contoso-sb, contoso-servicebus, contoso-prod, contoso-dev, etc.
    """
    suffixes = [
        "", "-sb", "-servicebus", "-bus", "-messaging",
        "-prod", "-dev", "-staging", "-stage", "-uat", "-test", "-qa",
        "-events", "-notifications", "-commands", "-integration",
        "-east", "-west", "-eu", "-us", "-apac",
        "-01", "-02", "-1", "-2",
    ]
    prefixes = [
        "", "sb-", "bus-", "asb-",
    ]
    mutations = set()
    for word in base_words:
        for s in suffixes:
            mutations.add(f"{word}{s}")
        for p in prefixes:
            mutations.add(f"{p}{word}")
    return sorted(mutations)