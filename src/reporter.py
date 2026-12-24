import json
from rich.table import Table

class ReportGenerator:
    def __init__(self, findings):
        self.findings = findings

    def save(self, output_path):
        with open(output_path, 'w') as f:
            json.dump(self.findings, f, indent=4)

    def print_summary(self, console):
        if not self.findings:
            console.print("[green]No threats detected.[/green]")
            return

        table = Table(title="Forensic Findings Summary")
        table.add_column("Severity", style="bold")
        table.add_column("Rule Name")
        table.add_column("Type")
        table.add_column("Location")

        for f in self.findings:
            color = "red" if f['severity'] == "CRITICAL" else "yellow"
            table.add_row(
                f"[{color}]{f['severity']}[/{color}]",
                f['rule'],
                f['type'],
                f['location']
            )
        console.print(table)