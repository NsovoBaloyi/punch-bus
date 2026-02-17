"""CLI interface for punch-bus Tool."""

import click
from punchbus.__init__ import __version__
from rich.console import Console


NAME = 'punch-bus'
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

@click.group()
@click.option("--namespace", "-n", help="Service Bus namespace (e.g. mynamespace)")
@click.option("--connection-string", "-c", envvar="AZURE_SB_CONNECTION_STRING", help="Full connection string")
@click.option("--verbose", "-v", is_flag=True, help="Enable debug logging")
def main(namespace, connection_string, verbose):
    console.print(BANNER, style="bold red")

@main.command()
def version():
    """
        Prints the current punch-bus version
    """

    click.secho(f'punch-bus version {__version__}')

# ── Auth ───────────────────────────────────────────────────────────────────────

@main.group()
def auth():
    """Authentication and authorization testing."""
    pass


# ── Discover ─────────────────────────────────────────────────────────────────────
@main.group()
def discover():
    """Enumerate and discover Service Bus resources."""
    pass


# ── Enum ─────────────────────────────────────────────────────────────────────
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
    from punchbus.enum_namespace import generate_mutations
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
    
    from punchbus.enum_namespace import enumerate_namespaces
    enumerate_namespaces(
        wordlist=wordlist,
        method=method,
        threads=threads,
        timeout=timeout,
        prefix=prefix,
        suffix=suffix,
        save_file=output,
    )

# ── Messages ───────────────────────────────────────────────────────────────────

@main.group()
def messages():
    """Sniff, dump, inject, and replay messages."""
    pass

# ── Exploit ────────────────────────────────────────────────────────────────────

@main.group()
def exploit():
    """Security testing and exploit modules."""
    pass





if __name__ == "__main__":
    main()
