# PromptShield Proxy setup

## Supabase

1. Create a Supabase project and enable Google and/or GitHub under **Authentication → Providers**.
2. Set the provider credentials and add the app origin plus `/auth/callback` to the Supabase redirect URL allowlist.
3. Run [`schema.sql`](./schema.sql) in the Supabase SQL editor.
4. In the Supabase dashboard, use **Connect** for the project URL and **Settings → API Keys** for the default publishable and secret keys.
5. Copy `frontend/.env.example` to `frontend/.env.local` and replace the placeholders. The publishable key is intended for browser use; keep `SUPABASE_SECRET_KEY` server-side and never add a `NEXT_PUBLIC_` prefix to it.
6. In `frontend/`, run `npm install` and `npm run dev`.

The browser uses the Supabase publishable key and cookie-based OAuth session. Key creation is authenticated and stores only a SHA-256 hash; the plaintext key is returned once. The secret-key client is restricted to server routes for telemetry and aggregate metrics. Legacy `anon` and `service_role` keys are also accepted as fallbacks. Sandbox telemetry stores decisions, timings, and trigger IDs/categories only, not prompt text or matched excerpts.

## Python proxy engine

1. Create and activate a Python virtual environment in `engine/`, then install `engine/requirements.txt`.
2. Copy `engine/.env.example` to `engine/.env` and configure the Supabase secret key and upstream API credentials.
3. Start the service with `uvicorn main:app --app-dir engine --reload`.
4. Send OpenAI-compatible chat-completion JSON to `/v1/chat/completions` with the generated token in `x-proxy-key`.

The proxy now runs a **2-stage hybrid pipeline**:

| Stage | Mechanism | Latency |
|---|---|---|
| Stage-1 | Deterministic regex fast rules (INJ, PII, EXF, OBF) | < 1 ms |
| Stage-2 | TF-IDF + LogisticRegression trained on built-in OWASP LLM01 corpus | < 10 ms |

Stage-2 is engaged only when Stage-1 scores below 50. Its score boosts the final `risk_score` only when it exceeds the 0.65 confidence threshold, preventing false positives on benign prompts.

**Optional local ML model** (`ENABLE_LOCAL_ML=true`): loads `ProtectAI/deberta-v3-base-prompt-injection-v2` from HuggingFace on first run (~700 MB). Falls back to TF-IDF/LogReg on import failure.

**Optional external classifier** (`SEMANTIC_CLASSIFIER_URL`): must accept `POST {"text":"..."}` and return `{"risk_score":0.0-1.0}`. Keep it on a trusted network; prompt text is sent to that endpoint.

Every response and `scan_logs` row now includes `stage` (`"Stage-1 Only"` or `"Stage-1 + Stage-2 Hybrid"`) and `stage2_score`.

### Benchmark

```bash
# Terminal 1 — start proxy
uvicorn main:app --app-dir engine --reload --port 8000

# Terminal 2 — run thesis benchmark
.venv\Scripts\python docs\benchmark.py
```

Results are written to `docs/benchmark_results.csv` and `docs/benchmark_summary.md`. The `/v1/evaluate` endpoint (accepts `x-proxy-key` with `plp_bench_` prefix) runs both stages and returns `{ decision, risk_score, stage2_score, stage1_ms, stage2_ms, total_ms, triggers }` without forwarding to OpenAI.
