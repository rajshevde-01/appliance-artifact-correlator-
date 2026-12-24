import os
import re
from pathlib import Path

class DetectionEngine:
    def __init__(self, config):
        self.rules = config.get('detection_rules', {})
        self.findings = []

    def run_scan(self, target_path):
        target = Path(target_path)
        if not target.exists():
            return []

        for rule_id, rule in self.rules.items():
            # Log Scanning
            if target.is_dir():
                for root, _, files in os.walk(target):
                    for file in files:
                        if file.endswith('.log') or 'access' in file:
                            self._scan_file_content(Path(root) / file, rule)
            elif target.is_file():
                self._scan_file_content(target, rule)

            # File Pattern Scanning (e.g. looking for .jsp in specific dirs)
            if 'file_patterns' in rule and target.is_dir():
                for pattern in rule['file_patterns']:
                    for match in target.glob(pattern):
                        self.findings.append({
                            "rule": rule['name'],
                            "cve": rule.get('cve'),
                            "type": "SUSPICIOUS_FILE",
                            "location": str(match),
                            "severity": rule['severity']
                        })
        return self.findings

    def _scan_file_content(self, file_path, rule):
        try:
            with open(file_path, 'r', errors='ignore') as f:
                for line_no, line in enumerate(f, 1):
                    for pattern in rule.get('log_patterns', []):
                        if pattern.lower() in line.lower():
                            self.findings.append({
                                "rule": rule['name'],
                                "cve": rule.get('cve'),
                                "type": "LOG_MATCH",
                                "location": f"{file_path}:{line_no}",
                                "evidence": line.strip(),
                                "severity": rule['severity']
                            })
        except Exception:
            pass