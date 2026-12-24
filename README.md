# RootLens AI
Autonomous Incident Detection & Root Cause Intelligence.

## Run

```bash
python -m venv .venv
# Windows: .venv\\Scripts\\activate
# macOS/Linux: source .venv/bin/activate
pip install -r requirements.txt
streamlit run app.py
```

Open `http://localhost:8501`. Use Incident Simulator to trigger Database, Memory or Deployment scenarios. Then open AI Investigation and run the investigation. Review evidence, confidence, candidates and audit trail. Reset simulator between demos.

Optional API: `uvicorn api:app --reload` then visit `http://127.0.0.1:8000/docs`.

## What it demonstrates
- Periodic synthetic telemetry for five services.
- Threshold/baseline anomaly detection.
- Separate metrics, logs and event investigation agents.
- Timestamp-aware evidence collection and correlation.
- Ranked root-cause hypotheses and transparent heuristic confidence.
- Read-only investigation audit trail.
- Downloadable JSON report.

## Safety and limitations
This is a local simulated platform, not a connection to production infrastructure. Investigation agents have read-only methods; simulator controls only alter local synthetic data. Confidence is not a calibrated probability. Do not claim production integration or measured benchmark results.

See `docs/architecture.md` and `docs/methodology.md`.
