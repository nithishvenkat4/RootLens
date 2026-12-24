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


## Live Gemini agents (optional)

Install the updated dependencies:
```bash
pip install -r requirements.txt
```

Create a Gemini API key in [Google AI Studio](https://aistudio.google.com/app/apikey). Then either:
- Paste the key into **AI Agent Configuration** in the Streamlit sidebar (session only), or
- Copy `.env.example` to `.env` and set `GEMINI_API_KEY=...`.

Restart Streamlit after editing `.env`. The default model is `gemini-2.5-flash`; change it in the sidebar if your account exposes a different model.

When a key is available, separate Gemini-powered Metrics, Logs, Events, Correlation, Diagnosis and Reporting agents run during each investigation. Without a key, the app transparently falls back to local evidence-based logic. Detection remains deterministic and grounded in measured telemetry. The diagnosis agent may select only from locally generated candidate causes; model-generated evidence is not accepted as source evidence.

Gemini free-tier access, available models and request limits depend on account, region and current Google AI Studio quotas. Check [Google AI Studio documentation](https://aistudio.google.com/docs/get-started) for current availability. Keep your key private and never commit `.env`.
