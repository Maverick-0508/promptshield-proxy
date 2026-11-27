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

The default Stage-2 classifier uses local lexical intent signals. An optional private classifier endpoint may be configured with `SEMANTIC_CLASSIFIER_URL`; it must accept `POST {"text":"..."}` and return `{"risk_score":0.0-1.0}`. Keep it on a trusted network because prompt text is sent to that endpoint. The proxy does not forward prompts classified as `FLAG` or `BLOCK`.
