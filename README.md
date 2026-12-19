# CloudGuard – Automated Google Cloud Safety & Cost Checker

[![CI](https://github.com/wilfb-debug/cloudguard-gcp-governance/actions/workflows/ci.yml/badge.svg)](https://github.com/wilfb-debug/cloudguard-gcp-governance/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/Python-3.12-3776AB?logo=python&logoColor=white)
![GCP](https://img.shields.io/badge/GCP-Cloud_Run-4285F4?logo=googlecloud&logoColor=white)
![Tests](https://img.shields.io/badge/tests-41_passing-brightgreen)
![Coverage](https://img.shields.io/badge/coverage-80%25+-brightgreen)

**Live Demo:** *Taken offline after testing to avoid ongoing cloud costs. See the screenshots below for live run evidence.*

## What This Project Does (In Plain English)
When companies use the cloud, it is easy to accidentally leave a virtual server open to the internet or forget to delete unused storage you are still paying for.

CloudGuard acts like an automated daily inspector for Google Cloud. Every day, it lists what exists in the cloud project, runs a checklist of safety and cost rules, and saves any problems it finds into a searchable database.

## How It Works (Step by Step)
1. **The Alarm Clock (Cloud Scheduler):** Once a day, it calls the `/scan` web address to start a check.
2. **The App (Cloud Run):** A small Python app (built with Flask) wakes up only when called, so you do not pay for an idle server.
3. **The Inspector (Cloud Asset Inventory):** The app asks Google Cloud for a list of everything currently running in the project.
4. **The Checklist (Custom Rules):** The app checks that list against four simple rules.
5. **The Logbook (BigQuery):** Any issues it finds are saved as rows in a BigQuery database so they can be searched or turned into charts later.

## What It Checks For (Version 1)
- **Public IPs on VMs:** Flags virtual machines exposed directly to the public internet.
- **Open Firewall Rules:** Flags rules that let too much traffic in.
- **Missing Labels:** Flags resources without owner/team labels (making it harder to know who pays for them).
- **Unattached Disks:** Flags storage disks that are no longer connected to any server, which wastes money.
- **Severity:** Labels each issue by how serious it is.

## Security & Permissions
Instead of giving the app full admin access to the whole cloud account, it only gets the exact permissions it needs to do its job:
- **Cloud Asset Viewer:** Read-only access to list resources (cannot delete or change them).
- **BigQuery Data Editor & Job User:** Permission to save the scan results into BigQuery.

## Architecture
![CloudGuard Architecture](docs/images/cloudguard-architecture-diagram.png)

## Live Evidence
### Cloud Run Scan Output
![Cloud Run Scan Results](docs/evidence/cloud-run-scan-results.png)

### BigQuery Findings Stored
![BigQuery Findings](docs/evidence/bigquery-findings-ingested.png)

### Cloud Run Service Running
![Cloud Run Home](docs/evidence/cloud-run-home-working.png)

### Scheduler Triggered Scan
![Scheduler Triggered Scan](docs/evidence/scheduler-triggered-scan.png)

## Tech Stack
- **Google Cloud:** Cloud Run, Cloud Scheduler, Cloud Asset Inventory, BigQuery
- **Code:** Python 3.12, Flask

## Project Structure
```text
cloudguard-gcp-governance/
├── app/
│   ├── main.py       # Starts the web server and exposes /scan
│   ├── scanner.py    # Pulls the resource list from Google Cloud
│   └── rules.py      # The checklist of safety and cost rules
├── docs/
│   ├── images/       # Architecture diagram
│   └── evidence/     # Screenshots proving it ran live and locally
├── requirements.txt
└── README.md


