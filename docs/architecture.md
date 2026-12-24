# Architecture

```mermaid
flowchart TD
 A[Simulated telemetry] --> B[Monitoring Agent]
 B --> C[Detection Agent]
 C --> D[Investigation Orchestrator]
 D --> E[Metrics Agent]
 D --> F[Logs Agent]
 D --> G[Events Agent]
 E --> H[Correlation Agent]
 F --> H
 G --> H
 H --> I[Diagnosis Agent]
 I --> J[Report and Audit]
 J --> K[Streamlit Dashboard]
```

Investigation agents only read generated metrics, logs and events. Simulator controls modify only local synthetic data. There are no production mutation or remediation tools.
