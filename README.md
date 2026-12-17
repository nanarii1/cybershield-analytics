# CyberShield Analytics

![Python](https://img.shields.io/badge/Python-3776AB?style=flat-square) ![SQLite](https://img.shields.io/badge/SQLite-003B57?style=flat-square) [![CI](https://github.com/nanarii1/cybershield-analytics/actions/workflows/test.yml/badge.svg)](https://github.com/nanarii1/cybershield-analytics/actions/workflows/test.yml)

![Failed authentication events from the generated dataset](media/login-failures.jpg)

A defensive security monitoring prototype that converts authentication logs into explainable alerts for human review.

**Python · SQLite · CSV validation · rule-based detection · automated tests**

## Pipeline
```mermaid
flowchart LR
  CSV[Authentication events] --> Validate --> SQLite
  SQLite --> Rules[Time-window rules]
  Rules --> JSON[Alert report]
  SQLite --> SQL[Grouped failure counts]
```

- Validate timestamps, source IPs, outcomes and unique event IDs.
- Store normalized events in SQLite and aggregate failures with SQL.
- Flag five failed logins for the same account/IP within ten minutes (medium).
- Flag a successful login following five recent failures (high).
- Export evidence and event counts as JSON for further review.


### Configurable detection

Run `python analytics.py --threshold 5 --window-minutes 10` (defaults preserved). The bounded inputs allow authorized defensive analysts to compare reporting scenarios. One repeated-failure notification is emitted per continuous sequence; success or a gap beyond the window resets it. Changing thresholds can increase missed events or false positives.

## Run

```bash
python data/generate.py
python analytics.py
python -m unittest discover -s tests -v
```

See [example report](example/report.json). The generated fixture has 186 events, including a scripted scenario that produces two alerts. All identities and IP addresses are fictional or reserved documentation addresses.

## Analyst triage

Review the account context, timestamp, source and expected user activity; correlate with other authorized logs; document the explanation and escalate to a qualified responder if needed. Alerts are not proof of compromise. The tool does not attack systems, access accounts, probe networks or automate enforcement.

Limitations: small in-memory database; no distributed detection, live monitoring or identity correlation; success resets the failure window. Rules may produce false positives and require careful tuning.

**Portfolio note:** independent learning project for Mariana Bernardes, initially developed with AI assistance for review and practice. No employer data or code is used.

**PT-BR:** análise defensiva de logs fictícios, com SQL, validação de dados e alertas explicáveis.
