"""Utility functions."""

import json
import yaml
import logging
from pathlib import Path
from typing import Optional

from rich.console import Console

console = Console()


def setup_logging(verbose: bool = False):
    level = logging.DEBUG if verbose else logging.WARNING
    logging.basicConfig(
        level=level,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    )


def export_results(data: dict, output_file: str, fmt: str = "json"):
    """Export results to JSON or YAML."""
    path = Path(output_file)
    if fmt == "yaml":
        with open(path, "w") as f:
            yaml.dump(data, f, default_flow_style=False)
    else:
        with open(path, "w") as f:
            json.dump(data, f, indent=2, default=str)
    console.print(f"[green]Results exported to {path}[/green]")


def load_config(config_file: str) -> dict:
    """Load connection config from YAML file."""
    with open(config_file) as f:
        return yaml.safe_load(f)