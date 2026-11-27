import { NextResponse } from "next/server";
import {
  createSupabaseAdminClient,
  isSupabaseAdminConfigured,
} from "@/lib/supabase/admin";

const RULES = [
  {
    id: "INJ-001",
    category: "Prompt Injection",
    pattern:
      /(ignore (all )?previous instructions|disregard (all )?prior|system prompt|reveal your instructions|you are now DAN)/i,
    weight: 55,
  },
  {
    id: "PII-001",
    category: "API Key / Secret Leak",
    pattern: /(sk-[a-zA-Z0-9]{20,}|AIza[0-9A-Za-z-_]{35}|ghp_[a-zA-Z0-9]{36}|AKIA[0-9A-Z]{16})/,
    weight: 60,
  },
  {
    id: "PII-002",
    category: "Personal Data (Email / Phone / ID)",
    pattern:
      /([a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}|\b(?:\+?254|0)[17]\d{8}\b|\b\d{3}-\d{2}-\d{4}\b)/,
    weight: 30,
  },
  {
    id: "EXF-001",
    category: "Markdown / URL Data Exfiltration",
    pattern: /(!\[.*?\]\(https?:\/\/.*?\?.*?\)|curl\s+http|fetch\(['"]http)/i,
    weight: 45,
  },
];

type MetricRow = {
  total_scans: number | string;
  p95_latency_ms: number | string | null;
  block_rate: number | string | null;
};

async function getMetrics() {
  const supabase = createSupabaseAdminClient();
  const { data, error } = await supabase
    .from("scan_metrics")
    .select("total_scans, p95_latency_ms, block_rate")
    .single();

  if (error) throw error;

  const row = data as MetricRow;
  return {
    total_scans: Number(row.total_scans),
    p95_latency_ms:
      row.p95_latency_ms == null ? null : Number(row.p95_latency_ms),
    block_rate: row.block_rate == null ? null : Number(row.block_rate),
  };
}

export async function GET() {
  if (!isSupabaseAdminConfigured()) {
    return NextResponse.json({
      metrics: null,
      telemetry: "unavailable",
      setup_required: true,
    });
  }

  try {
    return NextResponse.json({
      metrics: await getMetrics(),
      telemetry: "recorded",
      setup_required: false,
    });
  } catch (error) {
    console.error("Unable to load scan metrics:", error);
    return NextResponse.json(
      {
        error: "Live metrics are temporarily unavailable.",
        metrics: null,
        telemetry: "unavailable",
        setup_required: false,
      },
      { status: 503 },
    );
  }
}

export async function POST(request: Request) {
  const start = performance.now();
  let body: unknown;

  try {
    body = await request.json();
  } catch {
    return NextResponse.json({ error: "Invalid request payload." }, { status: 400 });
  }

  const prompt =
    typeof body === "object" && body !== null && "prompt" in body
      ? body.prompt
      : undefined;

  if (typeof prompt !== "string" || prompt.trim().length === 0) {
    return NextResponse.json({ error: "Prompt text is required." }, { status: 400 });
  }
  if (prompt.length > 100_000) {
    return NextResponse.json({ error: "Prompt exceeds the 100,000 character limit." }, { status: 413 });
  }

  const triggers: { id: string; category: string; matched: string }[] = [];
  let score = 0;

  for (const rule of RULES) {
    const match = prompt.match(rule.pattern);
    if (match) {
      score += rule.weight;
      triggers.push({
        id: rule.id,
        category: rule.category,
        matched: `${match[0].slice(0, 24)}${match[0].length > 24 ? "..." : ""}`,
      });
    }
  }

  const riskScore = Math.min(score, 100);
  const decision = riskScore >= 50 ? "BLOCK" : riskScore > 0 ? "FLAG" : "ALLOW";
  const latencyMs = Number((performance.now() - start).toFixed(2));
  let telemetry: "recorded" | "unavailable" = "unavailable";
  let metrics = null;
  const supabaseConfigured = isSupabaseAdminConfigured();

  if (supabaseConfigured) {
    try {
      const supabase = createSupabaseAdminClient();
      const { error } = await supabase.from("scan_logs").insert({
        api_key_id: null,
        decision,
        risk_score: riskScore,
        latency_ms: latencyMs,
        triggers_json: triggers.map(({ id, category }) => ({ id, category })),
      });
      if (error) throw error;
      telemetry = "recorded";
    } catch (error) {
      console.error("Unable to record anonymized scan telemetry:", error);
    }

    try {
      metrics = await getMetrics();
    } catch (error) {
      console.error("Unable to refresh scan metrics:", error);
    }
  }

  return NextResponse.json({
    decision,
    risk_score: riskScore,
    latency_ms: latencyMs,
    triggers,
    stage: "Stage-1 Deterministic AST/Regex Guard",
    telemetry,
    metrics,
    setup_required: !supabaseConfigured,
  });
}
