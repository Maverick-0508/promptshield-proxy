create table if not exists public.api_keys (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references auth.users (id) on delete cascade,
  key_hash text not null unique,
  key_prefix text not null,
  plan_tier text not null default 'sandbox'
    check (plan_tier in ('sandbox', 'pro', 'enterprise')),
  created_at timestamptz not null default now()
);

create table if not exists public.scan_logs (
  id uuid primary key default gen_random_uuid(),
  api_key_id uuid references public.api_keys (id) on delete set null,
  decision text not null check (decision in ('ALLOW', 'FLAG', 'BLOCK')),
  risk_score smallint not null check (risk_score between 0 and 100),
  latency_ms double precision not null check (latency_ms >= 0),
  triggers_json jsonb not null default '[]'::jsonb,
  created_at timestamptz not null default now()
);

create index if not exists scan_logs_created_at_idx
  on public.scan_logs (created_at desc);
create index if not exists scan_logs_decision_idx
  on public.scan_logs (decision);
create index if not exists api_keys_user_id_idx
  on public.api_keys (user_id);

alter table public.api_keys enable row level security;
alter table public.scan_logs enable row level security;

revoke all on public.api_keys from anon, authenticated;
revoke all on public.scan_logs from anon, authenticated;
grant select, insert on public.api_keys to service_role;
grant insert on public.scan_logs to service_role;

drop policy if exists "Users can create their own API keys" on public.api_keys;

create or replace view public.scan_metrics as
select
  count(*)::bigint as total_scans,
  percentile_cont(0.95) within group (order by latency_ms) as p95_latency_ms,
  count(*) filter (where decision = 'BLOCK')::double precision
    / nullif(count(*), 0) as block_rate
from public.scan_logs;

revoke all on public.scan_metrics from anon, authenticated;
grant select on public.scan_metrics to service_role;
