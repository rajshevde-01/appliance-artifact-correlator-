# Appliance Artifact & Log Correlator (AALC)

A high-performance forensic triage tool designed for SOC analysts to detect exploitation of critical appliances, specifically targeting Zyxel and Zoho ManageEngine vulnerabilities listed in the CISA KEV catalog.

## Features
- **Log Correlation**: Scans web access logs for exploitation patterns (e.g., ManageEngine UploadServlet hits).
- **Credential Abuse Detection**: Identifies login attempts for hardcoded accounts (e.g., Zyxel's `zyfsext`).
- **File Integrity Monitoring**: Locates suspicious web shells (.jsp, .jar) in application directories.
- **JSON/Rich Reporting**: Generates structured forensic reports for SIEM ingestion or human review.

## Targeted CVEs
- **CVE-2020-29583**: Zyxel Hard-coded Credentials.
- **CVE-2019-8394 / CVE-2020-10189**: Zoho ManageEngine File Upload vulnerabilities.

## Setup
```bash
pip install -r requirements.txt
python src/cli.py --config config.example.yaml --target /var/log/appliance
```