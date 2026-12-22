# What Triton does

Triton is the local-model triage step for the SecureSeaHorse SIEM, made by Secured Cyber Solutions.

It reads one alert, asks a self-hosted model for a structured verdict, and checks that answer before anyone relies on it. The check covers the JSON schema, ATT&CK technique IDs, and fixed guardrails the model cannot talk its way past.

Detection stays with the SIEM's rules and classical models. Triton suggests a verdict, a severity, technique IDs, evidence and next steps. It does not close an alert, quarantine a host, or change infrastructure.
