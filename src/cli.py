#!/usr/bin/env python3
import argparse
import sys
import yaml
from rich.console import Console
from .core import DetectionEngine
from .reporter import ReportGenerator

console = Console()

def main():
    parser = argparse.ArgumentParser(description="Appliance Artifact Correlator")
    parser.add_argument("--config", required=True, help="Path to YAML config")
    parser.add_argument("--target", required=True, help="Path to logs or root directory to scan")
    parser.add_argument("--output", default="report.json", help="Output report file")
    
    args = parser.parse_args()
    
    try:
        with open(args.config, 'r') as f:
            config = yaml.safe_load(f)
    except Exception as e:
        console.print(f"[red]Error loading config: {e}[/red]")
        sys.exit(1)

    console.print("[bold blue]Starting Appliance Artifact Correlation...[/bold blue]")
    engine = DetectionEngine(config)
    findings = engine.run_scan(args.target)
    
    reporter = ReportGenerator(findings)
    reporter.save(args.output)
    reporter.print_summary(console)

if __name__ == "__main__":
    main()