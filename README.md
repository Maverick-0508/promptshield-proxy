# PromptShield Proxy

PromptShield Proxy is a guardrail layer for OpenAI-compatible agent requests. The monorepo contains the Next.js dashboard, Supabase schema, and Python FastAPI proxy engine.

## Frontend

1. Copy `frontend/.env.example` to `frontend/.env.local`.
2. Set `NEXT_PUBLIC_SUPABASE_URL`, `NEXT_PUBLIC_SUPABASE_PUBLISHABLE_KEY`, `SUPABASE_URL`, and `SUPABASE_SECRET_KEY`. Keep the secret key server-side.
3. Run `docs/schema.sql` in the Supabase SQL editor and configure the OAuth providers and callback URL.
4. From `frontend/`, run:

   ```powershell
   npm install
   npm run dev
   ```

The site runs at `http://localhost:3000`.

## Python proxy engine

1. Create a virtual environment and install `engine/requirements.txt`.
2. Copy `engine/.env.example` to `engine/.env` and set the Supabase secret key and upstream LLM credentials.
3. From the project root, start the engine:

   ```powershell
   uvicorn main:app --app-dir engine --reload
   ```

The proxy accepts OpenAI-compatible requests at `/v1/chat/completions` and authenticates clients through the `x-proxy-key` header.
